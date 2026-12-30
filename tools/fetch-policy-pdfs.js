#!/usr/bin/env node
// Stage 1c: Targeted public MFA/2FA/Digital-Banking PDF guide extractor.
// Many U.S. community banks and credit unions publish their actual 2FA / Authenticator App / Passkey /
// FIDO setup guides as public PDFs linked from their Digital Banking or Security pages (which HTML-only
// crawling skips).
//
// - Strictly passive & polite: scans only already-discovered retail security/digital-banking hub pages
//   in local cache/policy-corpus.sqlite that mention PDF/Guide, finds high-signal PDF links, downloads
//   PDFs <= 5 MB, extracts text locally via Poppler `pdftotext`, and stores clean text ONLY in local
//   gitignored cache/policy-corpus.sqlite (updating data/policy-manifest.json with factual metadata only).
// - Zero npm dependencies (Node 24 built-in node:sqlite + system pdftotext).
//
// Usage:
//   node tools/fetch-policy-pdfs.js [--concurrency 24] [--max-hubs 1500]
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const MANIFEST_PATH = path.join(ROOT, 'data/policy-manifest.json');

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const CONCURRENCY = Math.max(1, Math.min(36, parseInt(argVal('--concurrency', '24'), 10)));
const MAX_HUBS = parseInt(argVal('--max-hubs', '2000'), 10);
const MAX_PDF_BYTES = 5_000_000;
const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';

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
    const reader = res.body ? res.body.getReader() : null;
    if (!reader) return null;
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* ignore */ }
        return null;
      }
      chunks.push(value);
    }
    return { finalUrl: res.url, contentType: ct, buf: Buffer.concat(chunks) };
  } catch {
    return null;
  }
}

function exportManifest(db) {
  const fetchedDate = new Date().toISOString().slice(0, 10);
  const domRows = db.prepare('SELECT domain, fetched_date, pages_saved, waf_blocked FROM domains ORDER BY domain').all();
  const pageStmt = db.prepare('SELECT final_url, status, etag, content_sha256, text_len, fetched_at FROM pages WHERE domain = ? ORDER BY final_url');
  const domains = {};
  let totalPages = 0;
  let totalWafBlocked = 0;
  let archivedPages = 0;
  for (const d of domRows) {
    const pages = pageStmt.all(d.domain).map((p) => {
      const obj = {
        url: p.final_url,
        status: p.status,
        contentSha256: p.content_sha256,
        textLen: p.text_len,
        fetchedDate: (p.fetched_at || d.fetched_date || fetchedDate).slice(0, 10)
      };
      if (p.etag && p.etag.startsWith('archive:')) {
        obj.archiveSource = p.etag.slice('archive:'.length);
        archivedPages++;
      }
      return obj;
    });
    totalPages += pages.length;
    if (d.waf_blocked && pages.length === 0) totalWafBlocked++;
    domains[d.domain] = {
      fetchedDate: d.fetched_date,
      pagesSaved: pages.length,
      wafBlocked: Boolean(d.waf_blocked && pages.length === 0),
      pages
    };
  }
  writeLinePerEntryJson(MANIFEST_PATH, {
    schemaVersion: '1.0.0',
    updatedDate: fetchedDate,
    note: 'Factual, non-copyrightable crawl metadata only (URLs, HTTP status, SHA-256 text hashes, byte counts, and optional public archive source). Full fetched text stays local-only in gitignored cache/policy-corpus.sqlite.',
    domainsCrawled: domRows.length,
    totalPagesSaved: totalPages,
    archivedPagesSaved: archivedPages,
    wafBlockedDomains: totalWafBlocked,
    domains
  });
  return { domainsCrawled: domRows.length, totalPages, archivedPages, totalWafBlocked };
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

  const upsertPage = db.prepare(`
    INSERT INTO pages(url, domain, final_url, status, content_type, etag, last_modified, content_sha256, title, raw_html, clean_text, text_len, fetched_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(url) DO UPDATE SET
      final_url=excluded.final_url, status=excluded.status, content_type=excluded.content_type,
      content_sha256=excluded.content_sha256, title=excluded.title, clean_text=excluded.clean_text,
      text_len=excluded.text_len, fetched_at=excluded.fetched_at
  `);
  const updateDomain = db.prepare('UPDATE domains SET pages_saved = (SELECT COUNT(*) FROM pages WHERE domain = ?) WHERE domain = ?');

  let idx = 0;
  let done = 0;
  let pdfLinksFound = 0;
  let pdfsSaved = 0;
  const t0 = Date.now();

  async function worker() {
    while (idx < hubs.length) {
      const hub = hubs[idx++];
      try {
        const res = await fetchBuffer(hub.final_url, 1_500_000, 8000);
        if (res && /html|xhtml/i.test(res.contentType)) {
          const pdfs = extractPdfLinks(res.buf.toString('utf8'), res.finalUrl);
          for (const pdf of pdfs) {
            if (existingPdfUrls.has(pdf.url)) continue;
            existingPdfUrls.add(pdf.url);
            pdfLinksFound++;
            const pRes = await fetchBuffer(pdf.url, MAX_PDF_BYTES, 12000);
            if (!pRes) continue;
            // Verify %PDF header magic bytes
            if (pRes.buf.length < 100 || pRes.buf.slice(0, 4).toString('ascii') !== '%PDF') continue;
            const text = pdfBufferToText(pRes.buf);
            if (text.length < 150) continue;
            const title = (pdf.anchor || path.basename(new URL(pRes.finalUrl).pathname, '.pdf')).replace(/[-_]+/g, ' ').slice(0, 140);
            const sha = crypto.createHash('sha256').update(text).digest('hex');
            upsertPage.run(
              pdf.url,
              hub.domain,
              pRes.finalUrl,
              200,
              'application/pdf',
              null,
              null,
              sha,
              `${title} (PDF Guide)`,
              null,
              text,
              text.length,
              new Date().toISOString()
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
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, Math.max(1, hubs.length)) }, () => worker()));
  const summary = exportManifest(db);
  db.close();
  console.log(`PDF extraction finished: saved ${pdfsSaved} public security/banking PDF guides (total corpus: ${summary.totalPages} pages).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
