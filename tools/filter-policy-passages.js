#!/usr/bin/env node
// Stage 2: Aggressive deterministic pre-cleaner & passage filter over local cache/policy-corpus.sqlite.
// Dramatically reduces LLM scope (~70-80% fewer passages) BEFORE touching the GPU by:
//   1. Skipping non-U.S. / foreign-language URLs (/de/, /fr/, /es/, /ca/en/, EasyWeb) and business-only portals
//      (/commercial, /business, /treasury, /corporate, Commercial Advantage, ACH Origination).
//   2. Stripping cookie banners, legal footers, credit-bureau fraud-alert paragraphs, and generic scam-advice blurbs.
//   3. Separating high-impact security controls (passkeys, hardware keys, authenticator apps, SMS fallback lock,
//      multi-key, transfer lockdown, OAuth open banking, revocation portals, KBA recovery) from alerts-only pages
//      (alerts-only accounted for ~52% of all passages in Top-200 testing; pass --include-alerts-only to include them).
//   4. Building compact ±1-paragraph windows (<= 950 chars) and computing a bank-name-agnostic `templateHash`
//      so identical vendor pages (Banno, Alkami, Q2, Kasasa, Fiserv) are only run through the LLM ONCE across 7,800+ banks!
// Writes gitignored cache/policy-passages.jsonl. Zero npm dependencies (Node 24 node:sqlite).
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const OUT_PATH = path.join(ROOT, 'cache/policy-passages.jsonl');

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const DOMAINS_ARG = argVal('--domains', null);
const INCLUDE_ALERTS_ONLY = process.argv.includes('--include-alerts-only');
const INCLUDE_KBA_ONLY = process.argv.includes('--include-kba-only');
const MAX_PASSAGES_PER_DOMAIN = parseInt(argVal('--max-per-domain', '4'), 10);
const MAX_PASSAGE_CHARS = parseInt(argVal('--max-chars', '950'), 10);

// Skip foreign-country, non-English, and commercial/business-only pages before extracting passages
const SKIP_PAGE_URL_RE = /(?:\/(?:de|fr|es|ca|uk|en-ca|fr-ca|en-gb|zh|ja|it|pt)(?:\/|$)|\/(?:commercial|business|treasury|corporate|wholesale|wealth-management|private-bank|careers|investor|newsroom|press)\b)/i;
const SKIP_PAGE_TITLE_RE = /\b(?:commercial advantage|business online banking|treasury management|cash management|ach origination|easyweb|webbroker)\b/i;

// Non-English text heuristic (catches German/French/Spanish pages without locale path)
const NON_ENGLISH_RE = /\b(?:erzeugen|passwörter|sicherheit|authentifizierung|kontosicherheit|contraseña|seguridad|banque|sécurité)\b/i;

const HIGH_VALUE_CATEGORIES = [
  { id: 'passkey', re: /\bpasskeys?\b/i },
  { id: 'hardwareKey', re: /\b(?:fido2?|yubikey|google titan|titan key|usb security key|hardware (?:security )?keys?|security keys?|u2f)\b/i },
  { id: 'authenticatorApp', re: /\b(?:authenticator apps?|google authenticator|microsoft authenticator|authy|okta verify|symantec vip|vip access|totp|time[- ]based one[- ]time|duo mobile|authentication apps?)\b/i },
  { id: 'fallbackLock', re: /\b(?:disable sms|remove sms|turn off sms|without sms|restrict mfa|voice call or text message|text message is fully removed|sms fallback|only use sms|passkeys only work|disable mfa|turn off two[- ](?:factor|step))\b/i },
  { id: 'multiKey', re: /\b(?:multiple passkeys|more than one passkey|additional passkey|enroll more than one|multiple security keys|backup (?:security )?key)\b/i },
  { id: 'transferLock', re: /\b(?:money transfer lock|transfer lock|block electronic money movement|outbound (?:wire|transfer)|wire (?:transfer )?limit|set transfer limits?)\b/i },
  { id: 'openBanking', re: /\b(?:open banking|financial data exchange|\bfdx\b|\boauth\b|without (?:having to )?shar(?:e|ing) (?:your )?(?:login|log-in|username|password)|direct api connection|linked apps?|revoke (?:your )?(?:permission|access|authorization)|stop sharing|control tower|control hub|my controls|data sharing dashboard)\b/i },
  { id: 'kbaRecovery', re: /\b(?:(?:no longer|replaced|eliminat(?:e|ed|ing)|remov(?:e|ed|ing)|don't|do not|never) (?:use |rely on |accept |allow )?(?:security|challenge) questions?|(?:security|challenge) questions? (?:are |have been )?(?:no longer|removed|eliminated|replaced|disabled))\b/i },
  { id: 'freezeSessions', re: /\b(?:sign out (?:of )?all (?:devices|sessions)|revoke (?:active )?sessions)\b/i }
];

const BROAD_KBA_CATEGORY = {
  id: 'kbaRecovery',
  re: /\b(?:security questions?|challenge questions?|knowledge[- ]based)\b/i
};

const ALERTS_CATEGORY = {
  id: 'securityAlerts',
  re: /\b(?:security alerts?|fraud alerts?|account alerts?|manage alerts?|custom(?:ize|izable)? (?:your )?alerts?|real[- ]time alerts?)\b/i
};

// Paragraphs to discard before matching (boilerplate, legal disclaimers, credit-bureau fraud alerts, generic scam tips)
const NOISE_PARA_RE = /(cookie preferences|strictly necessary cookies|third-party cookies|advertising cookies|you are leaving .* website|not responsible for the content|member fdic|equal housing lender|all rights reserved|equifax|experian|transunion|credit bureau|credit report|credit file|hawk alert|victim impact|ftc\.gov|identitytheft\.gov|easyweb|some apps and websites)/i;

function computeTemplateHash(passage, brand, domain) {
  let norm = passage.toLowerCase();
  if (brand && brand.length >= 4) {
    const escaped = brand.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    norm = norm.replace(new RegExp(escaped, 'g'), '<BANK>');
  }
  const stem = domain.split('.')[0];
  if (stem && stem.length >= 4) {
    norm = norm.replace(new RegExp(stem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g'), '<BANK>');
  }
  norm = norm.replace(/[^a-z0-9<>\s]/g, '').replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(norm).digest('hex').slice(0, 16);
}

function extractPassagesFromPage(page) {
  const url = page.final_url || page.url || '';
  const title = page.title || '';
  if (SKIP_PAGE_URL_RE.test(url) || SKIP_PAGE_TITLE_RE.test(title)) return { skipped: 'biz-or-locale', passages: [] };

  const rawText = String(page.clean_text || '')
    .replace(/&bull;|&#8226;/gi, '•')
    .replace(/&gt;/gi, '>')
    .replace(/&lt;/gi, '<');
  if (NON_ENGLISH_RE.test(rawText.slice(0, 4000))) return { skipped: 'non-english', passages: [] };

  const paras = rawText
    .split(/\n+/)
    .map((p) => p.replace(/\s+/g, ' ').trim())
    .filter((p) => p.length >= 30 && !NOISE_PARA_RE.test(p));

  const activeCats = [
    ...HIGH_VALUE_CATEGORIES,
    ...(INCLUDE_KBA_ONLY ? [BROAD_KBA_CATEGORY] : []),
    ...(INCLUDE_ALERTS_ONLY ? [ALERTS_CATEGORY] : [])
  ];

  const hits = [];
  for (let i = 0; i < paras.length; i++) {
    const matched = [];
    for (const cat of activeCats) {
      if (cat.re.test(paras[i])) matched.push(cat.id);
    }
    if (matched.length) hits.push({ idx: i, matched });
  }
  if (!hits.length) return { skipped: null, passages: [] };

  // Compact ±1 paragraph window around hit sentences (cuts LLM prompt tokens by ~45%)
  const windows = [];
  for (const h of hits) {
    const start = Math.max(0, h.idx - 1);
    const end = Math.min(paras.length - 1, h.idx + 1);
    const last = windows[windows.length - 1];
    if (last && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
      for (const c of h.matched) last.cats.add(c);
    } else {
      windows.push({ start, end, cats: new Set(h.matched) });
    }
  }

  const passages = windows.map((w) => {
    const lines = [];
    let len = 0;
    for (let i = w.start; i <= w.end; i++) {
      if (len + paras[i].length > MAX_PASSAGE_CHARS && lines.length > 0) break;
      lines.push(paras[i]);
      len += paras[i].length + 1;
    }
    const passage = lines.join('\n');
    let priority = w.cats.size * 3;
    if (w.cats.has('hardwareKey') || w.cats.has('fallbackLock')) priority += 12;
    if (w.cats.has('passkey') || w.cats.has('openBanking') || w.cats.has('authenticatorApp')) priority += 7;
    if (w.cats.has('transferLock') || w.cats.has('multiKey')) priority += 5;
    return {
      url,
      contentSha256: page.content_sha256,
      title,
      fetchedDate: (page.fetched_at || '').slice(0, 10),
      categories: [...w.cats],
      priority,
      passage
    };
  });

  return { skipped: null, passages };
}

function main() {
  if (!fs.existsSync(DB_PATH)) {
    throw new Error(`Missing local policy corpus at ${DB_PATH}. Run tools/fetch-policy-pages.js first.`);
  }
  const db = new DatabaseSync(DB_PATH, { readOnly: true });
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));

  const metaByDomain = new Map();
  for (const b of roster.banks) {
    if (!metaByDomain.has(b.domain)) {
      metaByDomain.set(b.domain, { brand: b.brand, ids: [b.id] });
    } else {
      metaByDomain.get(b.domain).ids.push(b.id);
    }
  }

  const filterDomains = DOMAINS_ARG ? new Set(DOMAINS_ARG.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) : null;
  const domainRows = db.prepare('SELECT DISTINCT domain FROM pages ORDER BY domain').all();
  const pageStmt = db.prepare('SELECT url, final_url, content_sha256, title, clean_text, fetched_at FROM pages WHERE domain = ?');

  const outLines = [];
  const templateCounts = new Map();
  let domainsWithPassages = 0;
  let pagesInspected = 0;
  let pagesSkippedBizOrLocale = 0;
  let pagesSkippedNonEnglish = 0;

  for (const { domain } of domainRows) {
    if (filterDomains && !filterDomains.has(domain)) continue;
    const pages = pageStmt.all(domain);
    pagesInspected += pages.length;
    const allPassages = [];
    for (const p of pages) {
      const res = extractPassagesFromPage(p);
      if (res.skipped === 'biz-or-locale') pagesSkippedBizOrLocale++;
      else if (res.skipped === 'non-english') pagesSkippedNonEnglish++;
      allPassages.push(...res.passages);
    }
    if (!allPassages.length) continue;

    const seen = new Set();
    const top = allPassages
      .sort((a, b) => b.priority - a.priority || a.passage.length - b.passage.length)
      .filter((p) => {
        const key = p.passage.slice(0, 120);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .slice(0, MAX_PASSAGES_PER_DOMAIN);

    if (top.length) {
      domainsWithPassages++;
      const meta = metaByDomain.get(domain) || { brand: domain, ids: [] };
      for (const p of top) {
        const templateHash = computeTemplateHash(p.passage, meta.brand, domain);
        templateCounts.set(templateHash, (templateCounts.get(templateHash) || 0) + 1);
        outLines.push(JSON.stringify({
          domain,
          brand: meta.brand,
          instIds: meta.ids,
          url: p.url,
          contentSha256: p.contentSha256,
          title: p.title,
          fetchedDate: p.fetchedDate,
          categories: p.categories,
          templateHash,
          passage: p.passage
        }));
      }
    }
  }

  db.close();
  fs.writeFileSync(OUT_PATH, outLines.join('\n') + (outLines.length ? '\n' : ''));
  const uniqueTemplates = templateCounts.size;
  const dedupSaved = outLines.length - uniqueTemplates;
  console.log(`Filtered ${pagesInspected} cached pages (skipped ${pagesSkippedBizOrLocale} biz/locale, ${pagesSkippedNonEnglish} non-English, alertsOnly=${INCLUDE_ALERTS_ONLY})`);
  console.log(`  -> ${outLines.length} high-signal passages across ${domainsWithPassages} domains (${uniqueTemplates} unique templates, ${dedupSaved} cross-bank template duplicates)`);
}

main();
