# Contributing

This is a small project built to stay within Cloudflare Workers Free. Keep changes focused, dependencies few, and upstream requests bounded.

## Bugs and feature requests

Open an issue in the [project repository](https://github.com/gsilvapt/isthereacvetoday.com) using one of its issue forms.

For a bug, include what happened, what you expected, and how to reproduce it. For incorrect CVE results, include the CVE ID, the date you checked, and links to the source records. Screenshots help with layout problems. Never attach API keys, tokens, or local credential files.

Discuss new data sources, dependencies, or larger changes before building them. Data published by an upstream source can be delayed or incorrect. Distinguish a source-data problem from a dashboard bug.

## Development

Fork the repository and create a focused topic branch. Use Node.js 22.12+ and pnpm 12.5.1.

```sh
pnpm install
pnpm dev
```

Wrangler prints the local URL. KV is emulated in `.wrangler/state/`; development does not need Cloudflare credentials or a deployment. The page shows CHECKING until the first successful data refresh.

Wrangler does not run cron automatically during development. To populate local KV, request the scheduled-event endpoint at the URL Wrangler printed. For example, if it prints `http://localhost:8787`:

```sh
curl 'http://localhost:8787/__scheduled?cron=*/30+*+*+*+*'
```

Reload the page after the request finishes. This fetches live CVE Program, NVD, and OSV data, so avoid repeatedly triggering it. The endpoint is local-only and is not exposed by the deployed application. Local snapshots persist between runs, one per day, and expire with the 365-day history window.

To preview a past day without waiting for one, copy a saved snapshot to an earlier key, changing its `date` field to match. For example, save the JSON from `/api/today.json`, edit `date`, and store it with `pnpm exec wrangler kv key put --binding CVE_STATUS --local snapshot:YYYY-MM-DD --path snapshot.json`.

CIRCL and NVD API keys are optional. Without a CIRCL key, CIRCL allows 20 requests per minute, a budget that other anonymous clients can use up, and refreshes then fail. A key has its own budget of 40. To use keys, create a [CIRCL account](https://vulnerability.circl.lu/user/signup) and copy the key from your profile, or request a [free NVD key](https://nvd.nist.gov/developers/request-an-api-key). Then copy `.dev.vars.example` to `.dev.vars` and set `CIRCL_API_KEY` or `NVD_API_KEY` there. Never commit `.dev.vars`.

## Data rules

Preserve these rules when changing ingestion, aggregation, or presentation:

- Determine the publication day from CVE Program `cveMetadata.datePublished`. Do not substitute reservation, disclosure, update, NVD ingestion, or advisory dates. Use UTC internally.
- Join and count by canonical CVE ID. Multiple sources or affected packages must not create duplicate CVE counts. Separate CVE IDs remain separate even when one advisory covers both.
- Exclude rejected records. Do not guess publication dates or publish incomplete pagination as a complete result.
- Use valid CVSS v3/v4 base scores. Preserve the selected score's source. Missing scores remain unscored, not zero. EPSS is not a CVSS severity score.
- Keep affected software names visible, with one advisory link per card. Escape all upstream text before rendering HTML.
- Use OSV only to add package names to CVE Program records, matched by CVE alias. OSV names merge case-insensitively with the other software labels, so each name shows once per CVE. OSV must never create CVEs or change the totals or the verdict, though its packages can move a CVE into the Open-Source Libraries category. OSV failures, caps, or change-list gaps mark OSV incomplete but never block the snapshot.
- Read OSV only from package-registry ecosystems (`REGISTRY_ECOSYSTEMS` in `src/osv.ts`). Their sources use CC BY 4.0, CC0 1.0, Apache 2.0, or MIT. Other OSV sources, such as some Linux distributions, use licenses like CC BY-SA or CC BY-NC-ND. Adding an ecosystem needs a licensing review and attribution in the README and page.
- Keep browser requests independent of upstream APIs. Only the scheduled refresh fetches source data. Each refresh replaces the current day's snapshot, and failed refreshes retain the last good one. A missing day must never show NO.

New feeds need explicit field precedence, alias handling, attribution, licensing review, and failure behavior. Overlapping sources must not inflate CVE counts.

## Tests and resource limits

Before submitting a pull request, run:

```sh
pnpm test
pnpm typecheck
pnpm build
```

`pnpm build` is a dry run, not a deployment. Add regression tests for behavior changes. Mock network calls and storage in unit tests. Keep fixtures small, use public data, and document their source. For UI changes, check narrow and wide viewports and include screenshots in the pull request.

Use `pnpm test:watch` while working. The existing fixtures are reduced public records fetched on 2026-11-19 unless noted:

- `test/fixtures/nvd-sample.json` contains five NVD records from the previous UTC day. Unused fields are omitted and the last two descriptions shortened. `totalResults` is the upstream count, not the fixture length. Its NVD dates do not establish CVE publication dates.
- `test/fixtures/cve-photo-album.json` contains the CVE Program record for `CVE-2026-129048`, whose reservation, disclosure, and publication dates differ. Publication-day tests use only `cveMetadata.datePublished`.
- `test/fixtures/osv-records.json`, fetched on 2026-11-20, contains two lines from the OSV `modified_id.csv` change list and the OSV records for `EEF-CVE-2026-49757` (Hex) and `GHSA-6f4g-xm8v-pgv6` (GitHub Actions and PyPI). Records keep only `id`, `modified`, `aliases`, and affected package names. The Hex record's non-package affected entry is reduced to `{}`. The change list writes some fractional seconds with fewer digits than the record's `modified` field.

Keep the 30-minute schedule and the 23:55 UTC end-of-day refresh, rate-limit spacing, bounded pagination, and the 365-day snapshot expiration intact unless the change explicitly revisits them. Page caching must not serve yesterday's verdict as today's.

Each day stores one snapshot. November 2026 averaged about 155 KB per day, with a peak of about 410 KB, so a year of history is about 60 MB, well within the 1 GB KV free storage. Each refresh overwrites the current day's key rather than adding a new one.

The clients cap pagination to share the Workers Free limit of 50 subrequests. Each refresh makes at most 36 CVE Program requests (3,600 records, enough for a Patch Tuesday day of over 2,000), 4 NVD requests (8,000 records), 1 OSV change-list request, and 9 OSV record requests. Changes that increase parsing, rendering, or upstream work need measurements on Cloudflare before deployment. Local response durations and successful builds do not prove production CPU compliance. Check the current [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) and [KV limits](https://developers.cloudflare.com/kv/platform/limits/) when changing resource use.

## GitHub deployments

Source changes under `src/` run checks on pull requests and deploy after a push to `main`. Changes outside `src/` do not trigger the workflow. Production deployment requires GitHub environment secrets and uses a temporary private configuration; account and namespace IDs do not belong in the tracked config. See [deployment setup](docs/deployment.md).

## Pull requests

Target `main`. Explain the change, why it is needed, and how you tested it. Link related issues. Keep unrelated cleanup separate and use concise [Conventional Commit](https://www.conventionalcommits.org/) messages, such as `fix: exclude previously published CVEs`.

Do not include `.dev.vars`, `.env` files, local KV data, logs, `node_modules/`, or generated `dist/` files. 

For a suspected security flaw in this website, do not post credentials or unpublished exploit details in a public issue. [Report it privately](https://github.com/gsilvapt/isthereacvetoday.com/security/advisories/new) instead.
