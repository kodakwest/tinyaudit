# TinyAudit

TinyAudit is a single-page, zero-account website health checker. The frontend is plain `index.html`; the backend is a Cloudflare Worker in `workers/tinyaudit-worker.js`.

## Scope

- No framework, package manager, or build step.
- Keep scanned page content out of storage. KV should only hold report metadata and check results.
- Worker endpoints:
  - `POST /scan` accepts `{ "url": "https://example.com" }`.
  - `POST /save` stores a report in `TINYAUDIT_SCANS` for 7 days.
  - `GET /r/:id` returns a saved report.
- Checks should remain bounded and mostly heuristic. Do not add slow blocking external APIs unless explicitly requested.

## Local Notes

Open `index.html` directly for the static UI, or deploy/run the Worker with Wrangler after replacing the KV namespace IDs in `wrangler.toml`.
