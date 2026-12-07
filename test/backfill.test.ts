import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { backfill, type BulkEntry, type Dependencies, fetchDay, missingDays, OUTPUT_PATH } from "../scripts/backfill";
import { buildSnapshot } from "../src/snapshot";
import { cve, nvdCve } from "./helpers";

const files = vi.hoisted(() => new Map<string, string>());
vi.mock("node:fs/promises", () => ({
  mkdir: vi.fn(),
  readFile: vi.fn(async (path: string) => {
    if (!files.has(path)) throw Object.assign(new Error("missing"), { code: "ENOENT" });
    return files.get(path);
  }),
  writeFile: vi.fn(async (path: string, data: string) => { files.set(path, data); }),
}));

const now = new Date("2026-12-04T12:00:00.000Z");
const namespaceId = "b".repeat(32);
const environment = { CLOUDFLARE_KV_NAMESPACE_ID: namespaceId };
const live = { name: "snapshot:2026-12-04" };

beforeEach(() => {
  files.clear();
  vi.spyOn(console, "log").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("missingDays", () => {
  it("fills the 30 days before the oldest live snapshot, skipping days already saved", () => {
    const days = missingDays([live, { name: "snapshot:2026-12-05" }, { name: "snapshot:2026-11-10", metadata: { backfilled: true } }], now);
    expect(days).toHaveLength(29);
    expect(days[0]).toBe("2026-11-04");
    expect(days.at(-1)).toBe("2026-12-03");
    expect(days).not.toContain("2026-11-10");
  });

  it("does not reach further back once the backfill is done", () => {
    const backfilled = missingDays([live], now).map((date) => ({ name: `snapshot:${date}`, metadata: { backfilled: true } }));
    expect(missingDays([live, ...backfilled], now)).toEqual([]);
  });

  it("skips days that already left the history window", () => {
    expect(missingDays([live], new Date("2027-11-20T00:00:00Z"))[0]).toBe("2026-11-20");
  });

  it.each([[[]], [[{ name: "snapshot:2026-11-10", metadata: { backfilled: true } }]]])(
    "refuses to guess where history begins %#",
    (keys) => {
      expect(() => missingDays(keys, now)).toThrow("history has not begun");
    },
  );
});

describe("backfill", () => {
  function dependencies(keys: unknown[]): Dependencies & { wrangler: ReturnType<typeof vi.fn> } {
    return {
      wrangler: vi.fn(async (args: string[]) => args[1] === "key" ? JSON.stringify(keys) : ""),
      fetchDay: vi.fn(async (date: string) => ({ ...buildSnapshot([], new Date(`${date}T23:59:59.999Z`), { complete: false, through: null }), backfilledAt: now.toISOString() })),
      sleep: vi.fn(async () => {}),
      now: () => now,
    };
  }

  it("fetches missing days into a review file without uploading", async () => {
    const deps = dependencies([live]);
    await backfill(false, environment, deps);
    expect(deps.wrangler).toHaveBeenCalledOnce();
    expect(deps.wrangler).toHaveBeenCalledWith(["kv", "key", "list", "--namespace-id", namespaceId, "--remote", "--prefix", "snapshot:"]);
    expect(deps.fetchDay).toHaveBeenCalledTimes(30);
    expect(deps.sleep).toHaveBeenCalledTimes(29);
    const entries: BulkEntry[] = JSON.parse(files.get(OUTPUT_PATH)!);
    expect(entries[0]).toMatchObject({
      key: "snapshot:2026-11-04",
      expiration: Date.parse("2027-11-05T00:00:00Z") / 1000,
      metadata: { backfilled: true },
    });
    expect(JSON.parse(entries[0]!.value)).toMatchObject({ date: "2026-11-04", backfilledAt: now.toISOString() });
  });

  it("keeps the other days when one day fails, and reports it", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const deps = dependencies([live]);
    const fetchDay = deps.fetchDay;
    deps.fetchDay = vi.fn(async (date: string, at: Date) => {
      if (date === "2026-11-10") throw new Error("CVE feed pagination exceeded the free-tier subrequest budget");
      return fetchDay(date, at);
    });
    await expect(backfill(false, environment, deps)).rejects.toThrow("Could not rebuild 2026-11-10");
    const entries: BulkEntry[] = JSON.parse(files.get(OUTPUT_PATH)!);
    expect(entries).toHaveLength(29);
    expect(entries.map(({ key }) => key)).not.toContain("snapshot:2026-11-10");
  });

  it("resumes from the review file and drops days saved since", async () => {
    files.set(OUTPUT_PATH, JSON.stringify([
      { key: "snapshot:2026-11-04", value: "{}", expiration: 1, metadata: { backfilled: true } },
      { key: "snapshot:2026-11-05", value: "{}", expiration: 1, metadata: { backfilled: true } },
    ]));
    const deps = dependencies([live, { name: "snapshot:2026-11-05", metadata: { backfilled: true } }]);
    await backfill(false, environment, deps);
    expect(deps.fetchDay).toHaveBeenCalledTimes(28);
    expect(deps.fetchDay).not.toHaveBeenCalledWith("2026-11-04", now);
    const keys = (JSON.parse(files.get(OUTPUT_PATH)!) as BulkEntry[]).map(({ key }) => key);
    expect(keys).toHaveLength(29);
    expect(keys[0]).toBe("snapshot:2026-11-04");
    expect(keys).not.toContain("snapshot:2026-11-05");
  });

  it("refuses to upload without a review file", async () => {
    await expect(backfill(true, environment, dependencies([live]))).rejects.toThrow("Nothing to upload");
  });

  it("uploads the reviewed file in one bulk write", async () => {
    files.set(OUTPUT_PATH, JSON.stringify([{ key: "snapshot:2026-11-04", value: "{}", expiration: 1, metadata: { backfilled: true } }]));
    const deps = dependencies([live]);
    await backfill(true, environment, deps);
    expect(deps.wrangler).toHaveBeenLastCalledWith(["kv", "bulk", "put", OUTPUT_PATH, "--namespace-id", namespaceId, "--remote"]);
    expect(deps.fetchDay).not.toHaveBeenCalled();
  });

  it("refuses to overwrite a day saved since the review file was made", async () => {
    files.set(OUTPUT_PATH, JSON.stringify([{ key: "snapshot:2026-12-04", value: "{}", expiration: 1, metadata: { backfilled: true } }]));
    const deps = dependencies([live]);
    await expect(backfill(true, environment, deps)).rejects.toThrow("refusing to overwrite: snapshot:2026-12-04");
    expect(deps.wrangler).toHaveBeenCalledOnce();
  });

  it.each([undefined, "not-an-id"])("requires the namespace ID (%s)", async (id) => {
    const deps = dependencies([live]);
    await expect(backfill(false, { CLOUDFLARE_KV_NAMESPACE_ID: id }, deps)).rejects.toThrow("CLOUDFLARE_KV_NAMESPACE_ID");
    expect(deps.wrangler).not.toHaveBeenCalled();
  });
});

describe("fetchDay", () => {
  function mockFeeds(records: unknown[]) {
    const fetchMock = vi.fn(async (input: URL, _init?: RequestInit) => input.hostname === "vulnerability.circl.lu"
      ? Response.json(records)
      : Response.json({ startIndex: 0, totalResults: 1, vulnerabilities: [{ cve: nvdCve({ published: "2026-11-18T08:00:00.000" }) }] }));
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  function record(id: string, datePublished: string) {
    return {
      cveMetadata: { cveId: id, state: "PUBLISHED", datePublished },
      containers: { cna: { descriptions: cve().descriptions, metrics: [{ cvssV3_1: { version: "3.1", baseScore: 8.1 } }] } },
    };
  }

  it("rebuilds a past day up to its end, without OSV, and marks it backfilled", async () => {
    const fetchMock = mockFeeds([record("CVE-2026-1000", "2026-11-18T08:00:00.000Z"), record("CVE-2026-1001", "2026-11-19T00:00:01.000Z")]);
    const snapshot = await fetchDay("2026-11-18", now);
    const [cveUrl, nvdUrl] = fetchMock.mock.calls.map(([url]) => url);
    expect(cveUrl!.searchParams.get("since")).toBe("2026-11-18T00:00:00Z");
    expect(nvdUrl!.searchParams.get("pubEndDate")).toBe("2026-11-18T23:59:59.999Z");
    expect(snapshot).toMatchObject({
      date: "2026-11-18",
      verdict: "YES",
      totals: { published: 1, high: 1 },
      osv: { complete: false, through: null },
      updatedAt: now.toISOString(),
      backfilledAt: now.toISOString(),
    });
  });

  it("sends each source its own API key", async () => {
    const fetchMock = mockFeeds([record("CVE-2026-1000", "2026-11-18T08:00:00.000Z")]);
    await fetchDay("2026-11-18", now, { circl: "circl-key", nvd: "nvd-key" });
    const [cveHeaders, nvdHeaders] = fetchMock.mock.calls.map(([, init]) => init?.headers);
    expect(cveHeaders).toMatchObject({ "X-API-KEY": "circl-key" });
    expect(nvdHeaders).toEqual({ apiKey: "nvd-key" });
  });

  it("fails rather than reporting NO for a day with no publications", async () => {
    mockFeeds([record("CVE-2026-1001", "2026-11-19T00:00:01.000Z")]);
    await expect(fetchDay("2026-11-18", now)).rejects.toThrow("no records published on 2026-11-18");
  });
});
