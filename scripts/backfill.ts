import { spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";
import { fetchCveRecords, mergeCveRecords } from "../src/cve.ts";
import { fetchTodaysCves } from "../src/nvd.ts";
import { addDays, buildSnapshot, HISTORY_DAYS, SNAPSHOT_KEY_PREFIX, snapshotExpiration } from "../src/snapshot.ts";
import type { Snapshot } from "../src/types.ts";

const require = createRequire(import.meta.url);

export const BACKFILL_DAYS = 30;
export const OUTPUT_PATH = ".wrangler/backfill/snapshots.json";
// NVD allows 5 anonymous requests per 30 seconds and CIRCL 20 per minute. Each day makes about
// one NVD request and a few CIRCL requests, so this gap keeps a run of days within both limits.
const DAY_SPACING_MS = 7000;

type Environment = Record<string, string | undefined>;

interface KvKey {
  name: string;
  metadata?: { backfilled?: boolean };
}

export interface BulkEntry {
  key: string;
  value: string;
  expiration: number;
  metadata: { backfilled: true };
}

export interface Dependencies {
  wrangler(args: string[]): Promise<string>;
  fetchDay(date: string, now: Date): Promise<Snapshot>;
  sleep(ms: number): Promise<void>;
  now(): Date;
}

// Without --write, fetches the missing days into OUTPUT_PATH for review. With --write, uploads that
// file, after checking again that none of its days has been saved since.
export async function backfill(write: boolean, environment: Environment, deps: Dependencies): Promise<void> {
  const namespaceId = environment.CLOUDFLARE_KV_NAMESPACE_ID?.trim();
  if (!namespaceId || !/^[a-f0-9]{32}$/i.test(namespaceId)) {
    throw new Error("CLOUDFLARE_KV_NAMESPACE_ID must be set to a 32-character hexadecimal ID.");
  }
  const keys: KvKey[] = JSON.parse(await deps.wrangler([
    "kv", "key", "list", "--namespace-id", namespaceId, "--remote", "--prefix", SNAPSHOT_KEY_PREFIX,
  ]));
  const existing = new Set(keys.map(({ name }) => name));

  if (write) {
    const entries = await readEntries();
    if (!entries.length) throw new Error(`Nothing to upload. Run without --write to fill ${OUTPUT_PATH}.`);
    const saved = entries.filter(({ key }) => existing.has(key)).map(({ key }) => key);
    if (saved.length) throw new Error(`Already saved, refusing to overwrite: ${saved.join(", ")}. Fetch again.`);
    await deps.wrangler(["kv", "bulk", "put", OUTPUT_PATH, "--namespace-id", namespaceId, "--remote"]);
    console.log(`Uploaded ${entries.length} backfilled days.`);
    return;
  }

  const days = missingDays(keys, deps.now());
  // Resume from days fetched by an earlier run that were not uploaded yet.
  const entries = (await readEntries()).filter(({ key }) => days.includes(key.slice(SNAPSHOT_KEY_PREFIX.length)));
  const pending = days.filter((date) => !entries.some(({ key }) => key === `${SNAPSHOT_KEY_PREFIX}${date}`));
  if (!pending.length) {
    console.log(entries.length ? `All ${entries.length} days are in ${OUTPUT_PATH}. Run with --write to upload.` : "Nothing to backfill.");
    return;
  }
  await mkdir(dirname(OUTPUT_PATH), { recursive: true });
  const failed: string[] = [];
  for (const [index, date] of pending.entries()) {
    if (index > 0) await deps.sleep(DAY_SPACING_MS);
    let snapshot: Snapshot;
    try {
      snapshot = await deps.fetchDay(date, deps.now());
    } catch (error) {
      // A failed day stays missing, so a later run can retry it without redoing the others.
      console.error(date, error instanceof Error ? error.message : error);
      failed.push(date);
      continue;
    }
    const value = JSON.stringify(snapshot);
    entries.push({ key: `${SNAPSHOT_KEY_PREFIX}${date}`, value, expiration: snapshotExpiration(date), metadata: { backfilled: true } });
    entries.sort((a, b) => a.key.localeCompare(b.key));
    // Saving after each day keeps the progress of a long run if it stops early.
    await writeFile(OUTPUT_PATH, JSON.stringify(entries));
    console.log(date, { verdict: snapshot.verdict, ...snapshot.totals, bytes: new TextEncoder().encode(value).byteLength });
  }
  console.log(`${entries.length} days are in ${OUTPUT_PATH}. Review them, then run with --write to upload.`);
  if (failed.length) throw new Error(`Could not rebuild ${failed.join(", ")}. Run again to retry them.`);
}

async function readEntries(): Promise<BulkEntry[]> {
  try {
    return JSON.parse(await readFile(OUTPUT_PATH, "utf8"));
  } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") return [];
    throw error;
  }
}

// The 30 days before the oldest snapshot saved by a scheduled refresh, so running again later
// fills only what is still missing instead of reaching further back.
export function missingDays(keys: KvKey[], now: Date): string[] {
  const live = keys.filter(({ metadata }) => !metadata?.backfilled).map(({ name }) => name.slice(SNAPSHOT_KEY_PREFIX.length)).sort();
  if (!live.length) throw new Error("No snapshot from a scheduled refresh exists yet, so history has not begun.");
  const existing = new Set(keys.map(({ name }) => name));
  const oldest = addDays(now.toISOString().slice(0, 10), -HISTORY_DAYS);
  return Array.from({ length: BACKFILL_DAYS }, (_, index) => addDays(live[0]!, index - BACKFILL_DAYS))
    .filter((date) => date >= oldest && !existing.has(`${SNAPSHOT_KEY_PREFIX}${date}`));
}

// Rebuilds a past day as the last refresh of that day would, from the records as they are now.
export async function fetchDay(date: string, now: Date, keys: { circl?: string; nvd?: string } = {}): Promise<Snapshot> {
  const end = new Date(Date.parse(`${addDays(date, 1)}T00:00:00.000Z`) - 1);
  const [records, nvdCves] = await Promise.all([fetchCveRecords(end, keys.circl), fetchTodaysCves(end, keys.nvd)]);
  // OSV's change list only reaches back to recent changes, so past days have no package names.
  const snapshot = buildSnapshot(mergeCveRecords(records, nvdCves, []), end, { complete: false, through: null });
  // A whole day without CVE Program publications means the feed failed, not a quiet day.
  if (!snapshot.totals.published) throw new Error(`The CVE feed returned no records published on ${date}.`);
  return { ...snapshot, updatedAt: now.toISOString(), backfilledAt: now.toISOString() };
}

function executeWrangler(args: string[], environment: Environment): Promise<string> {
  const cli = join(dirname(require.resolve("wrangler/package.json")), "bin", "wrangler.js");
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { stdio: ["ignore", "pipe", "inherit"], env: environment });
    let output = "";
    child.stdout.on("data", (chunk) => { output += chunk; });
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (code === 0) resolve(output);
      else reject(new Error(`Wrangler ${args.slice(0, 3).join(" ")} failed (${signal ?? `exit code ${code}`}).`));
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const args = process.argv.slice(2);
    if (args.some((arg) => arg !== "--write")) throw new Error("Only --write is supported.");
    const keys = {
      circl: process.env.CIRCL_API_KEY?.trim() || undefined,
      nvd: process.env.NVD_API_KEY?.trim() || undefined,
    };
    await backfill(args.includes("--write"), process.env, {
      wrangler: (wranglerArgs) => executeWrangler(wranglerArgs, process.env),
      fetchDay: (date, now) => fetchDay(date, now, keys),
      sleep: (ms) => new Promise((done) => setTimeout(done, ms)),
      now: () => new Date(),
    });
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Backfill failed.");
    process.exitCode = 1;
  }
}
