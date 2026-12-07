import { fetchTodaysCves } from "./nvd";
import { fetchCveRecords, mergeCveRecords } from "./cve";
import { OSV_STATE_KEY, refreshOsv } from "./osv";
import { renderPage } from "./page";
import { renderRss } from "./rss";
import {
  addDays, buildSnapshot, getSnapshotView, HISTORY_DAYS, isDate, SNAPSHOT_KEY_PREFIX, snapshotExpiration, STALE_AFTER_MS,
} from "./snapshot";
import type { Env, Snapshot, SnapshotView } from "./types";

const OSV_STATE_TTL_SECONDS = 24 * 60 * 60;
// The 23:55 refresh can still be writing a day's snapshot shortly after midnight.
const PAST_DAY_CACHE_SECONDS = 60 * 60;

const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

export default {
  fetch: handleRequest,
  async scheduled(_controller, env) {
    await refreshSnapshot(env);
  },
} satisfies ExportedHandler<Env>;

export async function handleRequest(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  now = new Date(),
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(null, { status: 405, headers: { ...SECURITY_HEADERS, Allow: "GET, HEAD" } });
  }

  const url = new URL(request.url);
  if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
  if (url.pathname === "/robots.txt") {
    return new Response(request.method === "HEAD" ? null : "User-agent: *\nAllow: /\n", {
      headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=86400" },
    });
  }
  const day = url.pathname.match(/^\/api\/days\/([^/]+)\.json$/)?.[1];
  if (url.pathname !== "/" && url.pathname !== "/api/today.json" && url.pathname !== "/api/today.rss" && day === undefined) {
    return textResponse(request, 404, "Not found");
  }

  const today = now.toISOString().slice(0, 10);
  const oldest = addDays(today, -HISTORY_DAYS);
  let date = today;
  if (day !== undefined) {
    if (!isDate(day)) return textResponse(request, 400, "Invalid date");
    date = day;
  } else if (url.pathname === "/" && url.searchParams.has("date")) {
    const requested = url.searchParams.get("date")!;
    // Give each day one URL, so invalid, future, or expired dates cannot multiply cache entries.
    if (!isDate(requested) || requested >= today || requested < oldest) {
      return new Response(null, { status: 302, headers: { ...SECURITY_HEADERS, Location: "/", "Cache-Control": "no-store" } });
    }
    date = requested;
  }

  // Ignore other query strings so arbitrary visitor parameters cannot multiply KV reads.
  url.search = url.pathname === "/" && date !== today ? `?date=${date}` : "";
  const cacheKey = new Request(url, { method: "GET" });
  try {
    const cached = await caches.default.match(cacheKey);
    if (cached) {
      // Cache API responses can inherit the zone's longer browser TTL.
      const headers = new Headers(cached.headers);
      headers.set("Cache-Control", "public, max-age=0, must-revalidate");
      return new Response(request.method === "HEAD" ? null : cached.body, { status: cached.status, headers });
    }
  } catch (error) {
    console.warn("Edge cache read failed", error);
  }

  let view: SnapshotView;
  try {
    const inHistory = date >= oldest && date <= today;
    const snapshot = inHistory ? await env.CVE_STATUS.get<Snapshot>(`${SNAPSHOT_KEY_PREFIX}${date}`, "json") : null;
    view = getSnapshotView(snapshot, now, date);
  } catch (error) {
    console.error("Snapshot read failed", error);
    view = { date, today, status: "unavailable", snapshot: null };
  }

  const isApi = url.pathname === "/api/today.json" || day !== undefined;
  const isRss = url.pathname === "/api/today.rss";
  const status = view.status === "unavailable" || ((isApi || isRss) && view.status === "pending") ? 503
    : view.status === "missing" ? 404 : 200;
  const headers = new Headers(SECURITY_HEADERS);
  headers.set("Content-Type", isApi ? "application/json; charset=utf-8" : isRss ? "application/rss+xml; charset=utf-8" : "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  if (status === 503) headers.set("Retry-After", "300");

  if (view.status === "ready" && view.snapshot) {
    const midnight = Date.parse(`${view.date}T00:00:00.000Z`) + 86_400_000;
    const staleAt = Date.parse(view.snapshot.updatedAt) + STALE_AFTER_MS;
    const ttl = date === today
      ? Math.min(300, Math.floor((Math.min(midnight, staleAt) - now.getTime()) / 1000))
      : PAST_DAY_CACHE_SECONDS;
    if (ttl > 0) headers.set("Cache-Control", `public, max-age=0, s-maxage=${ttl}, must-revalidate`);
  }

  const body = isApi
    ? JSON.stringify({ ...view.snapshot, date: view.date, status: view.status, verdict: view.snapshot?.verdict ?? null })
    : isRss ? renderRss(view, url) : renderPage(view);
  const response = new Response(body, { status, headers });
  if (view.status === "ready" && headers.get("Cache-Control") !== "no-store") {
    ctx.waitUntil(caches.default.put(cacheKey, response.clone()).catch((error: unknown) => {
      console.warn("Edge cache write failed", error);
    }));
  }
  return request.method === "HEAD" ? new Response(null, response) : response;
}

export async function refreshSnapshot(env: Env, now = new Date()): Promise<void> {
  let saved = false;
  try {
    const [records, nvdCves, osv] = await Promise.all([
      fetchCveRecords(now, env.CIRCL_API_KEY),
      fetchTodaysCves(now, env.NVD_API_KEY),
      refreshOsv(env.CVE_STATUS, now),
    ]);
    const cves = mergeCveRecords(records, nvdCves, osv.state.records);
    const snapshot = buildSnapshot(cves, now, { complete: osv.complete, through: osv.state.cursor });
    const value = JSON.stringify(snapshot);
    await env.CVE_STATUS.put(`${SNAPSHOT_KEY_PREFIX}${snapshot.date}`, value, { expiration: snapshotExpiration(snapshot.date) });
    saved = true;
    console.log("Snapshot refreshed", {
      date: snapshot.date, ...snapshot.totals, osv: snapshot.osv, bytes: new TextEncoder().encode(value).byteLength,
    });
    // Saving OSV progress only after the snapshot keeps it from recording packages the snapshot lacks.
    if (osv.updated) {
      await env.CVE_STATUS.put(OSV_STATE_KEY, JSON.stringify(osv.state), { expirationTtl: OSV_STATE_TTL_SECONDS });
    }
  } catch (error) {
    console.error(saved
      ? "OSV progress save failed; the snapshot was saved and the next refresh repeats this OSV work"
      : "Snapshot refresh failed; keeping the last successful result", error);
    throw error;
  }
}

function textResponse(request: Request, status: number, body: string): Response {
  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" },
  });
}
