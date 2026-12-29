# U.S. Bank Cybersecurity Readiness Index

See README.md for the scoring rubric, evidence tiers, and data pipeline. `npm test` runs the deterministic scoring, schema, passive-parser, and URL/AI-copy unit tests (zero npm dependencies, Node 22+).

Data layout:
- `data/overrides.json` — curated consumer brand names and primary consumer domains where FDIC legal records differ
- `data/roster.json` — all active FDIC-insured U.S. banks with a public website (~4,100+ institutions, FDIC CERT, Federal Reserve RSSD ID, consumer domain)
- `data/policies.json` — Tier 2 cited public policies & Tier 3 reviewer-verified customer reports (every non-null claim carries an exact source URL, verbatim quote or redacted-report ID, and verification date; unknowns stay `null`)
- `data/feeds.json` — fetched open datasets (FDIC BankFind, 2FA Directory, Passkeys Directory, Dashlane passkeys-resources, disclose.io, bounty-targets-data)
- `data/passive-scans.json` — strictly passive public DNS/TLS/HTTPS/header/`/.well-known/` observations keyed by unique domain (never probes login forms or private portals)
- `data/index.json` + `data/shards/00.json`..`63.json` — compact national summary plus 64 deterministic detail shards (`cert % 64`) served by the static site

Never guess or fill in unknown policies from memory; leave unverified fields `null`. Never edit vendored kit files in `lib/ai-copy.js` or `lib/url-state.js` directly.

<!-- lab-rules:start -->
## Useful AI Lab rules

This repository is part of the Useful AI Lab (usefulailab.org). The full rules are docs/lab-rules.md in github.com/dcreey/useful-ai-lab; read them before changing this repo. The ones never to break:

- No running cost: no paid servers, no paid or metered APIs (AI included).
- No tracking, ads or third-party scripts.
- No secrets in the repo, ever.
- Pin everything: actions by commit SHA, dependencies in a lock file, tools by version.
- Nothing personal in a URL or link.
- Commit freely; push to main only when the owner says so (main is live).
<!-- lab-rules:end -->
