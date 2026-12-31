# U.S. Bank Cybersecurity Readiness Index

See README.md for the scoring rubric, evidence tiers, and data pipeline. `npm test` runs the deterministic scoring, schema, passive-parser, and URL/AI-copy unit tests (zero npm dependencies, Node 22+). `npm run test:extract` is the smoke test of the local policy extraction tools, with a tiny stand-in model (needs `.venv-mlx` from `requirements-mlx.txt`).

Data layout:
- `data/overrides.json` — curated consumer brand names and primary consumer domains where FDIC or NCUA legal records differ
- `data/roster.json` — all active FDIC-insured U.S. banks and NCUA-insured U.S. credit unions with a public website (~7,900+ institutions, FDIC CERT / NCUA Charter Number, Federal Reserve RSSD ID, consumer domain)
- `data/policies.json` — Tier 2 cited public policies & Tier 3 reviewer-verified customer reports (every non-null claim carries an exact source URL, contiguous verbatim quote <= 300 chars or redacted-report ID, and verification date; unknowns stay `null`)
- `data/policy-manifest.json` — factual non-copyrightable crawl metadata for the local public policy corpus (`cache/policy-corpus.sqlite`, gitignored)
- `data/feeds.json` — fetched open datasets (FDIC BankFind, NCUA Quarterly Call Report, 2FA Directory, Passkeys Directory, Dashlane audit-only feed, disclose.io, bounty-targets-data, Chromium HSTS Preload)
- `data/passive-scans.json` — strictly passive public DNS/TLS/HTTPS/header/`/.well-known/` observations keyed by unique domain (never probes login forms or private portals)
- `data/index.json` + `dist/data/shards/00.json`..`63.json` — compact national summary plus 64 zero-padded deterministic detail shards (`(cert || ncuaCharter) % 64`) served by the static site

Never guess or fill in unknown policies from memory; leave unverified fields `null`. Never edit vendored kit files in `lib/ai-copy.js` or `lib/url-state.js` directly.

<!-- lab-rules:start -->
## Useful AI Lab rules

This repository is part of the Useful AI Lab (usefulailab.org). The full rules are docs/lab-rules.md in github.com/dcreey/useful-ai-lab; read them before changing this repo. The ones never to break:

- No running cost: no paid servers, no paid or metered APIs (AI included).
- No tracking, ads or third-party scripts.
- No secrets in the repo, ever.
- Pin everything: actions by commit SHA, dependencies in a lock file, tools by version.
- Nothing personal in a URL or link.
- Show unknown as unknown (rule 37); keep code, comments and text concise (rule 39).
- Commit freely; push to main only when the owner says so (main is live).
<!-- lab-rules:end -->
