#!/usr/bin/env node
// Stage 4: Deterministic verbatim verifier & review gate for local LLM policy extractions.
// Reads gitignored cache/policy-candidates.jsonl and verifies EVERY proposed claim against
// gitignored cache/policy-corpus.sqlite:
//   1. Exact contiguous verbatim substring check (normalized whitespace only) against the exact cached page
//      matching content_sha256 — rejects 100% of hallucinated, paraphrased, or stitched quotes.
//   2. Fair-use length cap (20 <= len <= 300 chars) so no bulk copyrighted text ever enters git.
//   3. Strict scope === "retail" gate (rejects business-only and generic-education pages).
//   4. Deterministic per-claim keyword & sanity rules.
//   5. Review split:
//      - High-sensitivity / cap-affecting claims (canDisableSmsFallback, noWeakKbaRecovery, transferLockdown,
//        cardFreezeAndSessionRevoke, or medium confidence) -> cache/policy-review-queue.json for human review.
//      - High-confidence verbatim-verified retail claims (passkeysSupported, hardwareKeySupported,
//        authenticatorAppSupported, supportsMultipleStrongKeys, securityAlerts, oauthOpenBanking,
//        appRevocationPortal) -> optionally auto-merged into data/policies.json with --apply
//        (never overwriting manually curated claims).
//
// Usage:
//   node tools/verify-policy-quotes.js           # dry-run verification report + write review queue
//   node tools/verify-policy-quotes.js --apply   # also merge auto-accepted claims into data/policies.json
'use strict';
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const CANDIDATES_PATH = path.join(ROOT, 'cache/policy-candidates.jsonl');
const REVIEW_PATH = path.join(ROOT, 'cache/policy-review-queue.json');
const POLICIES_PATH = path.join(ROOT, 'data/policies.json');

const APPLY = process.argv.includes('--apply');

// Claims that affect weakest-link caps or require high-scrutiny review before merging
const REVIEW_ONLY_CLAIMS = new Set([
  'canDisableSmsFallback',
  'noWeakKbaRecovery',
  'transferLockdown',
  'cardFreezeAndSessionRevoke'
]);

const AUTO_ACCEPT_CLAIMS = new Set([
  'passkeysSupported',
  'hardwareKeySupported',
  'authenticatorAppSupported',
  'supportsMultipleStrongKeys',
  'securityAlerts',
  'oauthOpenBanking',
  'appRevocationPortal'
]);

// Deterministic per-claim keyword gates so misclassified quotes are rejected even if verbatim
const CLAIM_KEYWORDS = {
  passkeysSupported: /\bpasskeys?\b/i,
  hardwareKeySupported: /\b(?:fido2?|yubikey|titan|usb security key|hardware (?:security )?keys?|security keys?|u2f)\b/i,
  authenticatorAppSupported: /\b(?:authenticator|google authenticator|microsoft authenticator|authy|okta verify|symantec|vip access|totp|time[- ]based one[- ]time)\b/i,
  canDisableSmsFallback: /\b(?:sms|text message|voice|fallback|restrict mfa|only use sms|passkeys only)\b/i,
  supportsMultipleStrongKeys: /\b(?:multiple|more than one|additional|backup|two or more|another (?:passkey|key|device))\b/i,
  noWeakKbaRecovery: /\b(?:security questions?|challenge questions?|knowledge[- ]based)\b/i,
  transferLockdown: /\b(?:transfer lock|money transfer|wire|lockdown|block electronic|outbound)\b/i,
  securityAlerts: /\b(?:alerts?|notifications?)\b/i,
  cardFreezeAndSessionRevoke: /\b(?:freeze|lock)\b[\s\S]*\b(?:session|sign out|log out)\b|\b(?:session|sign out|log out)\b[\s\S]*\b(?:freeze|lock)\b/i,
  oauthOpenBanking: /\b(?:without (?:having to )?shar|never have to provide|api|fdx|oauth|tokenized|direct (?:api )?connection)\b/i,
  appRevocationPortal: /\b(?:revoke|remove access|stop sharing|unlink|disconnect|turn off|control hub|control tower|my controls|linked apps|data sharing dashboard)\b/i
};

// Reject quotes from generic cybersecurity education/blog pages, generic advice tips, foreign/business portals, or fraud-advisory news pages
const GENERIC_EDU_URL_RE = /(?:\/(?:blog|blog-detail|articles|post|financial-education|financial-wellbeing|financial-tips|fraud-protection)\b|(?:understanding-multi-factor|what-is-two-factor|the-most-common-types-of|tips-to-keep|safety-tips|two-factor-authentication-scams|stay-one-step-ahead|scam-alert|goodbye-passwords|stop-phishing-with-passkeys|security-awareness|steps-you-can-take|why-you-should-use|protect-yourself-with-multifactor|two-factor-authentication-your-shield))/i;
const GENERIC_TIP_RE = /(?:\b(?:where(?:ver)? possible|when(?:ever)? possible|where available|when available|some accounts (?:let|will)|other online accounts|most major services|are usually a stronger choice|consider a trusted 2fa|prefer an authenticator app|instead of text-message verification|carefully protect 2fa credentials|monitor your accounts closely|review transactions and account alerts|passkeys vs passwords|passkeys might sound complex|next generation of authentication|something you have\b.{0,25}security key|better\s*:\s*authenticator apps|popular, free apps that you can download|what is a passkey|some apps and websites|consider using|you should use|we recommend using|never share your|beware of|learn more about fraudulent emails|applications like google authenticator|lost, stolen, compromised, or disclosed)\b|^(?:•\s*)?authenticator apps?\s*\(e\.g\.|^(?:a )?passkeys?\s*[–,-]\s*a simpler)/i;
const FOREIGN_OR_BIZ_RE = /\b(?:easyweb|webbroker|erzeugen|passwörter|einmal-passwörter|commercial advantage|business online banking)\b/i;
const RESTRICTED_EXCEPTION_RE = /\b(?:who can['’]?t receive an? otp|unable to receive a one[- ]time passcode|do not need a yubikey|by invitation only|pilot program|upon request only|hardship|accessibility accommodation)\b/i;
const NON_FIDO_TOKEN_RE = /\b(?:hard token|soft token|rsa securid|symantec vip token|digipass|one[- ]time (?:password|passcode) token)\b/i;
const ALERT_ADVISORY_RE = /\b(?:security alerts? (?:and|&) fraudulent|fraud(?:ulent)? (?:and|&) questionable emails|scam alerts? (?:page|section)|fraud alert.{0,40}credit (?:bureau|file|report)|hawk alert|victim impact|placed (?:in|on) your credit (?:file|report))\b/i;

function normalizeWs(s) {
  return String(s || '')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/&bull;|&#8226;/gi, '•')
    .replace(/&gt;/gi, '>')
    .replace(/&lt;/gi, '<')
    .replace(/\u00A0/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function main() {
  if (!fs.existsSync(DB_PATH)) throw new Error(`Missing ${DB_PATH}`);
  if (!fs.existsSync(CANDIDATES_PATH)) throw new Error(`Missing ${CANDIDATES_PATH}`);

  const db = new DatabaseSync(DB_PATH, { readOnly: true });
  const getPageBySha = db.prepare('SELECT final_url, url, title, clean_text, content_sha256, fetched_at FROM pages WHERE domain = ? AND content_sha256 = ? LIMIT 1');
  const getPageByUrl = db.prepare('SELECT final_url, url, title, clean_text, content_sha256, fetched_at FROM pages WHERE final_url = ? OR url = ? LIMIT 1');

  const policies = JSON.parse(fs.readFileSync(POLICIES_PATH, 'utf8'));
  const lines = fs.readFileSync(CANDIDATES_PATH, 'utf8').split(/\r?\n/).filter(Boolean);

  const stats = {
    passagesRead: lines.length,
    rejectedScope: 0,
    rejectedUnknownField: 0,
    rejectedLength: 0,
    rejectedNoCachedPage: 0,
    rejectedNotVerbatim: 0,
    rejectedKeyword: 0,
    rejectedGenericTip: 0,
    autoAccepted: 0,
    alreadyCurated: 0,
    queuedForReview: 0
  };

  const acceptedList = [];
  const reviewQueue = [];
  const seenDomainField = new Set();

  for (const line of lines) {
    let rec;
    try { rec = JSON.parse(line); } catch { continue; }
    if (rec.scope !== 'retail' || !rec.claims) {
      stats.rejectedScope++;
      continue;
    }

    const claimEntries = Array.isArray(rec.claims)
      ? rec.claims.map((c) => [c.field, c])
      : Object.entries(rec.claims);
    if (!claimEntries.length) {
      stats.rejectedScope++;
      continue;
    }

    const page = getPageBySha.get(rec.domain, rec.contentSha256) || getPageByUrl.get(rec.url, rec.url);
    if (!page || !page.clean_text) {
      stats.rejectedNoCachedPage++;
      continue;
    }
    const normPage = normalizeWs(page.clean_text);

    for (const [field, prop] of claimEntries) {
      if (!AUTO_ACCEPT_CLAIMS.has(field) && !REVIEW_ONLY_CLAIMS.has(field)) {
        stats.rejectedUnknownField++;
        continue;
      }
      if (!prop || typeof prop.value !== 'boolean' || typeof prop.quote !== 'string') continue;

      const quote = prop.quote.replace(/&bull;|&#8226;/gi, '•').replace(/&gt;/gi, '>').replace(/&lt;/gi, '<').replace(/\s+/g, ' ').trim();
      if (quote.length < 35 || quote.length > 300 || (quote.endsWith('?') && quote.length < 70)) {
        stats.rejectedLength++;
        continue;
      }

      // 1. Deterministic verbatim substring verification against local SQLite corpus
      if (!normPage.includes(normalizeWs(quote))) {
        stats.rejectedNotVerbatim++;
        continue;
      }

      // 2. Deterministic keyword sanity check
      const kw = CLAIM_KEYWORDS[field];
      if (kw && !kw.test(quote)) {
        stats.rejectedKeyword++;
        continue;
      }

      // 3. Reject generic cybersecurity education pages, generic tips, foreign/business portals, title-only quotes, or fraud-news advisory pages
      const srcUrl = page.final_url || rec.url || '';
      const isTitleOnly = page.title && normalizeWs(quote).toLowerCase() === normalizeWs(page.title).toLowerCase();
      if (
        FOREIGN_OR_BIZ_RE.test(quote) ||
        /&(?:uuml|ouml|auml|szlig);/i.test(quote) ||
        isTitleOnly ||
        (prop.value === true && (GENERIC_EDU_URL_RE.test(srcUrl) || GENERIC_TIP_RE.test(quote) || (field === 'securityAlerts' && ALERT_ADVISORY_RE.test(quote))))
      ) {
        stats.rejectedGenericTip++;
        continue;
      }

      const dfKey = `${rec.domain}|${field}`;
      if (seenDomainField.has(dfKey)) continue;
      seenDomainField.add(dfKey);

      const claimObj = {
        value: prop.value,
        tier: 'tier2_policy',
        source: (page.title ? page.title.slice(0, 80) : rec.brand) + ' (local LLM + verbatim verified)',
        sourceUrl: page.final_url || rec.url,
        quote,
        contentSha256: page.content_sha256,
        verifiedDate: (page.fetched_at || rec.fetchedDate || new Date().toISOString()).slice(0, 10)
      };

      const existingDomain = policies.byDomain && policies.byDomain[rec.domain];
      const alreadyExists = Boolean(existingDomain && existingDomain.claims && existingDomain.claims[field]);

      if (alreadyExists) {
        stats.alreadyCurated++;
        continue;
      }

      const isRestrictedException = RESTRICTED_EXCEPTION_RE.test(normPage);
      const isNonFidoHardwareToken = field === 'hardwareKeySupported' && NON_FIDO_TOKEN_RE.test(normPage) && !/\b(?:fido2?|webauthn|yubikey|titan)\b/i.test(normPage);
      if (REVIEW_ONLY_CLAIMS.has(field) || isRestrictedException || isNonFidoHardwareToken || prop.confidence !== 'high' || prop.value === false) {
        stats.queuedForReview++;
        reviewQueue.push({
          domain: rec.domain,
          brand: rec.brand,
          field,
          confidence: prop.confidence || 'unknown',
          reason: isNonFidoHardwareToken ? 'non-fido-otp-token' : (isRestrictedException ? 'restricted-or-exception-only' : (REVIEW_ONLY_CLAIMS.has(field) ? 'cap-or-high-sensitivity' : (prop.value === false ? 'negative-claim' : 'non-high-confidence'))),
          claim: claimObj
        });
      } else {
        stats.autoAccepted++;
        acceptedList.push({ domain: rec.domain, brand: rec.brand, field, claim: claimObj });
      }
    }
  }

  db.close();
  fs.writeFileSync(REVIEW_PATH, JSON.stringify({ generatedAt: new Date().toISOString(), count: reviewQueue.length, items: reviewQueue }, null, 2) + '\n');

  if (APPLY && acceptedList.length > 0) {
    policies.byDomain = policies.byDomain || {};
    for (const item of acceptedList) {
      if (!policies.byDomain[item.domain]) {
        policies.byDomain[item.domain] = { brand: item.brand, claims: {} };
      }
      if (!policies.byDomain[item.domain].claims[item.field]) {
        policies.byDomain[item.domain].claims[item.field] = item.claim;
      }
    }
    policies.audited = new Date().toISOString().slice(0, 10);
    fs.writeFileSync(POLICIES_PATH, JSON.stringify(policies, null, 2) + '\n');
  }

  console.log('=== Verbatim Policy Verification Summary ===');
  console.log(JSON.stringify(stats, null, 2));
  if (acceptedList.length) {
    console.log(`\nAuto-accepted (${acceptedList.length}${APPLY ? ', APPLIED to data/policies.json' : ', dry-run — pass --apply to merge'}):`);
    for (const a of acceptedList) {
      console.log(`  + ${a.domain} :: ${a.field}=${a.claim.value} | "${a.claim.quote.slice(0, 130)}${a.claim.quote.length > 130 ? '...' : ''}"`);
    }
  }
  if (reviewQueue.length) {
    console.log(`\nQueued for human review (${reviewQueue.length} -> ${path.relative(ROOT, REVIEW_PATH)}):`);
    for (const r of reviewQueue.slice(0, 20)) {
      console.log(`  ? ${r.domain} :: ${r.field}=${r.claim.value} (${r.reason}) | "${r.claim.quote.slice(0, 100)}${r.claim.quote.length > 100 ? '...' : ''}"`);
    }
  }
}

main();
