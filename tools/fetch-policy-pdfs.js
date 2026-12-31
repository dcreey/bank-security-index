#!/usr/bin/env node
// Stage 1c: Extracts public MFA/2FA PDF guides linked from cached hub pages via pdftotext into cache/policy-corpus.sqlite.
// Usage: node tools/fetch-policy-pdfs.js [--concurrency 24] [--max-hubs 1500]
'use strict';
const crypto = require('crypto');
const path = require('path');
const { execFileSync } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const {
  DB_PATH, UA, UPSERT_PAGE_SQL, UPDATE_DOMAIN_PAGES_SQL,
  argVal, runPool, readResponseBuffer, exportManifest
} = require('./policy-corpus');

const CONCURRENCY = Math.max(1, Math.min(36, parseInt(argVal('--concurrency', '24'), 10)));
const MAX_HUBS = parseInt(argVal('--max-hubs', '2000'), 10);
const MAX_PDF_BYTES = 5_000_000;

const SKIP_HUB_RE = /\/(?:business|commercial|treasury|corporate|wholesale|es|fr|de|ca|uk|en-ca|fr-ca)\b/i;
const PDF_SIGNAL_RE = /(passkey|fido|yubikey|security[-_ ]?key|hardware[-_ ]?key|2fa|mfa|two[-_ ]?factor|two[-_ ]?step|multi[-_ ]?factor|authenticator|authy|symantec|vip[-_ ]?access|totp|digital[-_ ]?banking|online[-_ ]?banking|mobile[-_ ]?banking|upgrade[-_ ]?guide|user[-_ ]?guide|setup[-_ ]?guide|enrollment[-_ ]?guide|quick[-_ ]?start|how[-_ ]?to|security[-_ ]?guide|authentication)/i;
const PDF_AVOID_RE = /(business|commercial|treasury|ach[-_ ]?origination|wire[-_ ]?form|fee[-_ ]?schedule|rate[-_ ]?sheet|privacy[-_ ]?notice|privacy[-_ ]?policy|truth[-_ ]?in[-_ ]?savings|funds[-_ ]?availability|loan|mortgage|credit[-_ ]?card[-_ ]?agreement|annual[-_ ]?report|spanish|espanol|brochure)/i;

function extractPdfLinks(html, baseUrl) {
  const links = [];
  const seen = new Set();
  const re = /<a\b[^>]*href\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const rawHref = (m[1] || m[2] || '').trim();
    if (!rawHref || !/\.pdf(?:$|\?|#)/i.test(rawHref)) continue;
    const anchor = m[3].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
    try {
      const abs = new URL(rawHref, baseUrl);
      abs.hash = '';
      if (abs.protocol !== 'https:' && abs.protocol !== 'http:') continue;
      const u = abs.toString();
      if (seen.has(u)) continue;
      seen.add(u);
      const combined = `${u} ${anchor}`;
      if (PDF_AVOID_RE.test(combined)) continue;
      if (!PDF_SIGNAL_RE.test(combined)) continue;
      let score = 1;
      if (/(passkey|fido|yubikey|security[-_ ]?key|2fa|mfa|two[-_ ]?factor|two[-_ ]?step|multi[-_ ]?factor|authenticator|authy|totp|authentication)/i.test(combined)) {
        score += 10;
      }
      links.push({ url: u, anchor, score });
    } catch { /* ignore bad href */ }
  }
  return links.sort((a, b) => b.score - a.score).slice(0, 2);
}

function pdfBufferToText(buf) {
  try {
    const out = execFileSync('pdftotext', ['-enc', 'UTF-8', '-', '-'], {
      input: buf,
      maxBuffer: 4 * 1024 * 1024,
      timeout: 10000,
      stdio: ['pipe', 'pipe', 'ignore']
    });
    return out
      .toString('utf8')
      .replace(/\f/g, '\n')
      .replace(/[ \t]+/g, ' ')
      .replace(/\n[ \t]*/g, '\n')
      .replace(/\n{2,}/g, '\n')
      .trim();
  } catch {
    return '';
  }
}

async function fetchBuffer(url, maxBytes, timeout = 12000) {
  try {
    const res = await fetch(url, { headers: { 'User-Agent': UA }, redirect: 'follow', signal: AbortSignal.timeout(timeout) });
    if (!res.ok) return null;
    const ct = (res.headers.get('content-type') || '').toLowerCase();
    const cl = parseInt(res.headers.get('content-length') || '0', 10);
    if (cl && cl > maxBytes) return null;
    const buf = await readResponseBuffer(res, maxBytes, { truncate: false });
    if (!buf) return null;
    return { finalUrl: res.url, contentType: ct, buf };
  } catch {
    return null;
  }
}

async function main() {
  const db = new DatabaseSync(DB_PATH);
  const existingPdfUrls = new Set(
    db.prepare("SELECT url FROM pages WHERE content_type LIKE '%pdf%'").all().map((r) => r.url)
  );
  const hubs = db.prepare(`
    SELECT DISTINCT domain, final_url
    FROM pages
    WHERE (clean_text LIKE '%PDF%' OR clean_text LIKE '%User Guide%' OR clean_text LIKE '%Setup Guide%' OR clean_text LIKE '%Step-by-Step%' OR clean_text LIKE '%Quick Start%' OR clean_text LIKE '%Download%' OR clean_text LIKE '%Instructions%')
      AND (final_url LIKE '%security%' OR final_url LIKE '%2fa%' OR final_url LIKE '%mfa%' OR final_url LIKE '%two-factor%' OR final_url LIKE '%digital-banking%' OR final_url LIKE '%online-banking%' OR final_url LIKE '%help%' OR final_url LIKE '%faq%')
      AND content_type NOT LIKE '%pdf%'
  `).all().filter((r) => !SKIP_HUB_RE.test(r.final_url)).slice(0, MAX_HUBS);

  console.log(`Scanning ${hubs.length} security/digital-banking hub pages for public MFA/2FA PDF guides (concurrency=${CONCURRENCY})...`);

  const upsertPage = db.prepare(UPSERT_PAGE_SQL);
  const updateDomain = db.prepare(UPDATE_DOMAIN_PAGES_SQL);

  let done = 0;
  let pdfLinksFound = 0;
  let pdfsSaved = 0;
  const t0 = Date.now();

  await runPool(hubs, CONCURRENCY, async (hub) => {
    try {
      const res = await fetchBuffer(hub.final_url, 1_500_000, 8000);
      if (res && /html|xhtml/i.test(res.contentType)) {
        for (const pdf of extractPdfLinks(res.buf.toString('utf8'), res.finalUrl)) {
          if (existingPdfUrls.has(pdf.url)) continue;
          existingPdfUrls.add(pdf.url);
          pdfLinksFound++;
          const pRes = await fetchBuffer(pdf.url, MAX_PDF_BYTES, 12000);
          if (!pRes || pRes.buf.length < 100 || pRes.buf.slice(0, 4).toString('ascii') !== '%PDF') continue;
          const text = pdfBufferToText(pRes.buf);
          if (text.length < 150) continue;
          const title = (pdf.anchor || path.basename(new URL(pRes.finalUrl).pathname, '.pdf')).replace(/[-_]+/g, ' ').slice(0, 140);
          const sha = crypto.createHash('sha256').update(text).digest('hex');
          upsertPage.run(
            pdf.url, hub.domain, pRes.finalUrl, 200, 'application/pdf', null, null,
            sha, `${title} (PDF Guide)`, null, text, text.length, new Date().toISOString()
          );
          updateDomain.run(hub.domain, hub.domain);
          pdfsSaved++;
        }
      }
    } catch { /* ignore individual hub errors */ }
    done++;
    if (done % 100 === 0 || done === hubs.length) {
      console.log(`  [PDF ${done}/${hubs.length}] ${((Date.now() - t0) / 1000).toFixed(1)}s | pdf links=${pdfLinksFound} | pdfs saved=${pdfsSaved}`);
    }
  });
  const summary = exportManifest(db);
  db.close();
  console.log(`PDF extraction finished: saved ${pdfsSaved} public security/banking PDF guides (total corpus: ${summary.totalPages} pages).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
