# U.S. Bank Cybersecurity Readiness Index

Compare how well U.S. banks and credit unions protect your account from takeover, beyond simple passkey and 2FA checkboxes.

Part of the [Useful AI Lab](https://usefulailab.org/projects/bank-security-index) — **free and open source (MIT)**, **$0 running cost** (static site on Cloudflare Workers free plan, refreshed by free scheduled GitHub Actions pull requests, zero paid servers or metered APIs), no ads, no tracking, and no third-party scripts.

- **Live site:** https://bank-security.usefulailab.org
- **Project page:** https://usefulailab.org/projects/bank-security-index
- **Live data served on site:** `/data/index.json`, `/data/passive-scans.json`, `/data/shards/00.json`..`63.json`
- **Repository source files:** `data/roster.json`, `data/overrides.json`, `data/feeds.json`, `data/policies.json`, `data/policy-manifest.json` (full scraped pages stay local-only in gitignored `cache/policy-corpus.sqlite` to avoid redistributing copyrighted text)

## What this measures (and what it doesn't)

Most security trackers treat bank login protection as a binary checkbox (e.g., "supports passkeys"). In practice, an account is only as strong as its **weakest path in**: strong login methods mean far less if an attacker can fall back to SMS codes, guessable recovery questions, or unguarded outbound transfers.

This index scores **all active FDIC-insured U.S. banks and NCUA-insured U.S. credit unions with a public website** (~7,900+ federally insured institutions nationwide, tracked by official **FDIC CERT**, **NCUA Charter Number**, and **Federal Reserve RSSD IDs**) from **0 to 100** across six standards-backed areas:

| Area | Max Points | Standards |
| --- | ---: | --- |
| Login Strength & Enforceable Policy | 30 | NIST SP 800-63B-4, OWASP ASVS 5.0 (V6) |
| Account Recovery & Transfer Lockdowns | 20 | NIST SP 800-63B-4, OWASP ASVS 5.0 (V6.4) |
| Email Anti-Phishing Hygiene | 18 | RFC 9989 / DMARC, RFC 7208 (SPF), BIMI, RFC 8461 (MTA-STS) |
| Web & Encryption Hygiene | 16 | OWASP ASVS 5.0 (V3, V12), RFC 8446 (TLS 1.3), NIST FIPS 203 (ML-KEM) |
| Tokenized Open Banking | 8 | FDX API, OAuth 2.0 / CFPB 1033 |
| Public Vulnerability Disclosure | 8 | RFC 9116 (`security.txt`), ISO/IEC 29147, disclose.io |

**Weakest-link caps:**
- A bank offering passkeys or hardware security keys that cannot fully disable weak SMS/email/voice fallback is capped at **15/30** on Login and **75/100** overall.
- A bank with only SMS/voice/email OTP is capped at **70/100** overall. When the login method is unknown, no cap applies.

**Scope caveat:** This index measures observable customer-facing account-takeover protections and public technical hygiene—not a bank's internal security operations, fraud reimbursement outcomes, or financial safety and soundness.

## Three Evidence Tiers

1. **Tier 1 — Strictly Passive Public Scans (`data/passive-scans.json`):** Automated public DNS (SPF, DMARC, BIMI, MTA-STS, CAA, DNSSEC), port-443 TLS handshake (TLS 1.3 + post-quantum `X25519MLKEM768`), public homepage HTTPS redirect & headers, and standard `/.well-known/` files (`security.txt`, `change-password`, `passkey-endpoints`). Never probes login forms or private portals.
2. **Tier 2 — Cited Public Policies & License-Clean Open Feeds (`data/feeds.json`, `data/policies.json`):** Official FDIC BankFind Suite & NCUA Quarterly Call Report metadata (Public Domain), 2FA Directory (CC-BY-4.0), Passkeys Directory (CC-BY-4.0), disclose.io (CC0-1.0), bounty-targets-data (MIT), Chromium HSTS Preload List (BSD-3-Clause), and verbatim-quoted public institution documentation (optionally surfaced offline using a local open-source LLM and verified character-for-character against cached public pages). Every curated policy claim requires an exact HTTPS URL, contiguous verbatim quote (`<= 300` chars), and date.
3. **Tier 3 — Reviewer-Checked Customer Reports (`data/policies.json`):** Account-holder verified reports on behind-the-login controls (such as disabling SMS fallback or configuring transfer lockdowns), requiring redacted screenshots or step-by-step verification notes reviewed by a maintainer.

Unknown controls stay `null` (**Unverified**) rather than guessed, and each bank displays its verified **Coverage %** alongside its score and pure **Public Hygiene %**.

When nothing answers at the web address in the FDIC or NCUA record, the institution shows as **not scanned**, with no score (`notScanned` and `score: null` in the data), and is left out of averages and percentages.

## Local Development

Zero npm dependencies. Requires Node 22+.

```sh
npm run fetch       # Fetch FDIC + NCUA rosters & open feeds -> data/roster.json, data/feeds.json
npm run scan        # Run strictly passive public checks -> data/passive-scans.json
node tools/passive-scan.js --domains a.com,b.com   # Scan just these, keeping every other saved scan
npm run build-data  # Validate citations and compute scores -> data/index.json
npm run audit       # Run automated pipeline & cross-source quality audit
npm run check       # Syntax-check all Node & client JS files
npm test            # Run fast deterministic unit tests
npm run build       # Build static site into dist/
npm run test:smoke  # Run browser smoke tests in headless Chrome
npm run test:e2e    # Run full browser end-to-end workflow tests
```

## Right of Reply & Contributing

- **Bank security teams:** [Submit a documented Tier 2 correction](https://github.com/dcreey/bank-security-index/issues/new?template=bank-correction.yml) with an exact public URL and verbatim quote.
- **Account holders:** [Submit a redacted Tier 3 report](https://github.com/dcreey/bank-security-index/issues/new?template=customer-report.yml) on behind-the-login security controls (never include personal or account information).

## License

MIT License. See [LICENSE](LICENSE). Open datasets retain their respective upstream licenses and attributions (FDIC & NCUA Public Domain, 2FA Directory CC-BY-4.0, Passkeys Directory CC-BY-4.0, disclose.io CC0-1.0, bounty-targets-data MIT, Chromium HSTS Preload BSD-3-Clause).
