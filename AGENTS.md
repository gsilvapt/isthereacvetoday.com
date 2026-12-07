# Project guide

This is a TypeScript Cloudflare Worker that reports whether any High or Critical CVEs were first published today, in UTC. It serves HTML, JSON, and RSS from the same daily KV snapshot, and keeps one snapshot per day for a 365-day history. Read [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and contribution rules.

## Code map

- `src/index.ts`: HTTP routes, date validation, security headers, edge caching, and scheduled refresh. `refreshSnapshot` fetches CVE, NVD, and OSV data concurrently, merges records, builds a snapshot, writes it to KV only after success, then writes the OSV state.
- `src/cve.ts`: CVE Program records from CIRCL's `cvelistv5` mirror, read oldest first from midnight and stopping at the requested time, validation, latest-revision deduplication, NVD enrichment by uppercase CVE ID, and OSV package consolidation by CVE alias.
- `src/nvd.ts`: paginated NVD client with request timeouts and rate-limit spacing.
- `src/osv.ts`: OSV client. Streams the newest-first `modified_id.csv` change list through a 2 MiB Range request and stops reading at the scan bound, one hour before the later of the cursor and today's UTC midnight. It keeps package-registry ecosystems only, skips `MAL-` reports, and fetches at most 9 records per run, 4 at a time. Failed records stop the cursor before them. Its KV state (key `osv`) resets each UTC day and records a sticky gap when the range ends before the scan bound.
- `src/snapshot.ts`: CVSS selection, UTC-day filtering, totals, affected software labels, freshness, and day helpers. Each day's KV key is `snapshot:YYYY-MM-DD`.
- `src/classify.ts`: category definitions and ordered classification rules. When `CATEGORIES` changes, update the category dropdowns in `.github/ISSUE_TEMPLATE/category_correction.yml`.
- `src/page.ts` and `src/styles.css`: escaped server-rendered HTML and inline CSS. Expandable lists use native `<details>` elements.
- `src/rss.ts` renders RSS 2.0 items with stable CVE IDs and builds the channel and feed links from the request URL.
- `src/types.ts`: source record types, snapshots, freshness views, and Worker bindings.
- `test/`: Vitest tests matching the source modules. Reuse the record factories in `test/helpers.ts` and the public fixtures in `test/fixtures/`.
- `wrangler.jsonc`: Worker entry point, CSS text imports, the `CVE_STATUS` KV binding, the `*/30 * * * *` cron schedule, and a `55 23 * * *` refresh that captures each day's last half hour before it is archived. Do not move that refresh close to midnight: overlapping runs can exceed CIRCL's 20-requests-per-minute limit. That anonymous budget can be shared with other clients, while a `CIRCL_API_KEY`, sent as `X-API-KEY`, gets its own 40 requests per minute.
- `scripts/backfill.ts`: one-off local rebuild of the 30 days before the oldest snapshot saved by a scheduled refresh. `pnpm backfill` fetches the missing days into `.wrangler/backfill/snapshots.json` for review, and `pnpm backfill --write` uploads that file in one bulk write. It never overwrites a saved day, and it marks its keys with `backfilled` metadata and its snapshots with `backfilledAt`.
- `scripts/deploy.ts`: environment validation, temporary private deployment config, and cleanup. Use `pnpm run deploy` rather than a bare Wrangler deployment.
- `.github/workflows/deploy.yml`: checks for `src/**` changes and production deployment only after a checked push to `main`. Pull requests never receive deployment credentials.
- `docs/deployment.md`: required GitHub secrets and local deployment setup. Keep account and namespace identifiers in environment configuration, not tracked files.

## Secrets

- The Worker's runtime secrets, `CIRCL_API_KEY` and `NVD_API_KEY`, are optional. Set and rotate them directly on the Worker, in the Cloudflare dashboard or with `wrangler secret put`. Deployments keep existing secrets.
- Do not add runtime secrets to `.env` files, GitHub secrets, or the deployment script. `.env.production` holds only deployment settings: the account ID, the KV namespace ID, and the Cloudflare API token.
- For local debugging, copy `.dev.vars.example` to `.dev.vars` and set keys there. Wrangler reads `.dev.vars` only during `pnpm dev`, and it is never committed.

## Data invariants

- Determine publication day only from CVE Program `cveMetadata.datePublished`. Normalize timestamps to UTC, exclude future records, and never substitute reservation, disclosure, revision, mirror-ingestion, or NVD dates.
- Count canonical uppercase CVE IDs once across sources and packages. Separate IDs stay separate. NVD-only records cannot establish CVE publication or enter the totals.
- OSV adds package names only, matched by CVE alias. It never creates CVEs or changes the totals or the verdict, though its packages can move a CVE into the Open-Source Libraries category. Read only package-registry ecosystems, whose sources have reviewed licenses, and keep their attribution in the README and page.
- Use the latest authoritative CVE revision and exclude rejections. Missing required dates, conflicting states at the same revision, invalid responses, or incomplete pagination must fail the refresh rather than publish a guessed or partial result.
- Select the highest valid CVSS 4.0, 3.1, or 3.0 base score across source metrics. Prefer the newer version on a tie and preserve score provenance. High is `>= 7` and `< 9`; Critical is `>= 9`. Missing or v2-only scores are unscored, not zero.
- YES requires at least one High or Critical record. A successfully fetched day with no qualifying records is NO. Missing data must never produce NO.
- Assign each listed CVE one category. Classification precedence is specialist publisher, affected product/vulnerable CPE, description, OSV package-registry package, coarse CPE type, then Other. Generic vulnerability terms must not imply a product category.
- Preserve distinct affected package names, merge duplicate software labels, and fall back to vulnerable CPEs when names are absent. Show an explicit unknown-software label if no name is available. Keep one CVE Program record link per card and escape all upstream text.

## Storage and request behavior

- Only scheduled refreshes fetch upstream data. Visitor requests must not trigger refreshes or control upstream queries. The `/__scheduled` test endpoint belongs to local Wrangler, not the application's public routes.
- Replace the day's complete snapshot in one KV write to `snapshot:YYYY-MM-DD`. It expires at a fixed time, 366 days after the day's midnight, so it stays available for the 365-day history window. On failure, retain the previous value.
- Write the OSV state to the second KV key, `osv`, with a 24-hour expiration and only after the snapshot write succeeds. OSV failures, caps, and gaps never block publication. They set `osv.complete` to false in the snapshot, and the page shows a note.
- Backfilled snapshots come from the records as they are when rebuilt, not as they were on the day, and have no OSV packages. Label them as rebuilt on the page, and fail rather than save a day with no CVE Program publications.
- Never show a prior day's snapshot as today's. Same-day snapshots become stale after 90 minutes and remain visible with a warning. Past days no longer refresh, so their last check is final and never stale.
- `GET /` serves today's HTML dashboard. `GET /?date=YYYY-MM-DD` serves a past day within the history window. Malformed, future, today's, and expired dates redirect to `/`, so each day has one URL.
- `GET /api/today.json` serves the snapshot with `ready`, `stale`, `pending`, or `unavailable` status. It returns HTTP 503 and a null verdict when no current result exists.
- `GET /api/days/YYYY-MM-DD.json` serves any day the same way. Today's date matches `/api/today.json`. A past or out-of-window day with no snapshot returns HTTP 404 with `missing` status and a null verdict. Malformed dates return HTTP 400.
- `GET /api/today.rss` serves an RSS 2.0 feed of today's qualifying CVEs only. Missing current data returns HTTP 503 with an empty feed. All routes support HEAD.
- Cache today's ready responses for at most five minutes, never past UTC midnight or the staleness threshold. Cache past days for one hour, because the 23:55 refresh can finish after midnight. Only the validated date creates distinct cache keys. Other query strings are ignored. Pending, stale, missing, and unavailable responses use `no-store`.
- Preserve bounded pagination, request timeouts, and rate-limit spacing. The project targets Workers Free. Local tests and builds do not establish production CPU compliance.

## Making changes

Use the Node.js and pnpm versions specified in `package.json`. Keep strict TypeScript, the dependency-free runtime, and the HTML/CSS-only interface. Follow existing modules and test helpers before introducing new abstractions or dependencies.

Run these checks for code changes:

```sh
pnpm test
pnpm typecheck
pnpm build
```

Tests mock network calls and storage. Add or extend regression tests for behavior changes. `pnpm build` is a Wrangler dry run, not a deployment. Do not deploy or change remote Cloudflare resources unless explicitly requested.

Keep the README focused on the public project and CONTRIBUTING focused on contributors. These files and this guide must contain only public project information, never credentials, account identifiers, private context, internal tracking, or session notes. Do not commit local state, logs, or generated output.
