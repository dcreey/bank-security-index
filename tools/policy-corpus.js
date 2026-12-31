// Shared Stage-1 policy corpus helpers (SQL upserts, HTML cleaning, domain matching, worker pool, manifest export).
// Stage 2-4 tools stay standalone for test/extract-smoke.py.
'use strict';
const path = require('path');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const FEEDS_PATH = path.join(ROOT, 'data/feeds.json');
const MANIFEST_PATH = path.join(ROOT, 'data/policy-manifest.json');
const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';

const MULTI_PART_TLDS = new Set(['com.pr', 'co.uk', 'org.uk', 'com.mx', 'com.br', 'com.au', 'co.jp', 'us.com']);
const US_STATE_SUBZONES = new Set(['k12', 'state', 'lib', 'cc']);

const UPSERT_PAGE_SQL = `
  INSERT INTO pages(url, domain, final_url, status, content_type, etag, last_modified, content_sha256, title, raw_html, clean_text, text_len, fetched_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(url) DO UPDATE SET
    final_url=excluded.final_url, status=excluded.status, content_type=excluded.content_type,
    etag=excluded.etag, last_modified=excluded.last_modified, content_sha256=excluded.content_sha256,
    title=excluded.title, raw_html=excluded.raw_html, clean_text=excluded.clean_text,
    text_len=excluded.text_len, fetched_at=excluded.fetched_at
`;

const UPDATE_DOMAIN_PAGES_SQL = 'UPDATE domains SET pages_saved = (SELECT COUNT(*) FROM pages WHERE domain = ?) WHERE domain = ?';

function argVal(flag, fallback, argv = process.argv) {
  const i = argv.indexOf(flag);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function runPool(items, concurrency, workerFn) {
  let idx = 0;
  const count = Math.min(concurrency, Math.max(1, items.length));
  await Promise.all(Array.from({ length: count }, async () => {
    while (idx < items.length) await workerFn(items[idx++]);
  }));
}

function registrableDomain(host) {
  const parts = String(host || '').toLowerCase().replace(/^www\./, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  // Handle U.S. state-level public suffixes (e.g. *.k12.la.us, *.state.tx.us, *.<st>.us)
  if (parts[parts.length - 1] === 'us' && parts[parts.length - 2].length === 2) {
    if (parts.length >= 4 && US_STATE_SUBZONES.has(parts[parts.length - 3])) {
      return parts.slice(-4).join('.');
    }
    return parts.slice(-3).join('.');
  }
  const last2 = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
  return last2;
}

function sameSite(urlStr, targetDomain) {
  if (!urlStr || !targetDomain) return false;
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const h = u.hostname.toLowerCase();
    const t = targetDomain.toLowerCase();
    return h === t || h.endsWith('.' + t) || registrableDomain(h) === registrableDomain(t);
  } catch {
    return false;
  }
}

function htmlToCleanText(html) {
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 200) : '';
  const body = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<(?:p|div|li|h[1-6]|tr|br|dt|dd|section|article|blockquote)[^>]*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;|&#x27;|&#8217;|&rsquo;|&lsquo;/gi, "'")
    .replace(/&#8220;|&#8221;|&ldquo;|&rdquo;/gi, '"')
    .replace(/&#8209;/gi, '-')
    .replace(/&mdash;|&#8212;/gi, '—')
    .replace(/&ndash;|&#8211;/gi, '–')
    .replace(/&reg;|&#174;/gi, '®')
    .replace(/&trade;|&#8482;/gi, '™')
    .replace(/&bull;|&#8226;/gi, '•')
    .replace(/&#(\d+);/g, (_, n) => { const c = Number(n); return c >= 32 && c < 65535 ? String.fromCharCode(c) : ' '; })
    .replace(/[ \t]+/g, ' ')
    .replace(/\n[ \t]*/g, '\n')
    .replace(/\n{2,}/g, '\n')
    .trim();
  return { title, text: body };
}

async function readResponseBuffer(res, maxBytes, { truncate = false } = {}) {
  const reader = res.body ? res.body.getReader() : null;
  if (!reader) return null;
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      if (truncate) chunks.push(value.slice(0, Math.max(0, value.byteLength - (total - maxBytes))));
      try { await reader.cancel(); } catch { /* ignore */ }
      if (!truncate) return null;
      break;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

function rankDomainsByAssets(roster, feeds) {
  const byDomain = new Map();
  for (const inst of roster.banks) {
    const f = (feeds.banks && feeds.banks[inst.id]) || {};
    const assets = (f.fdic || f.ncua || {}).assetsThousands || 0;
    const prev = byDomain.get(inst.domain);
    if (!prev || assets > prev.assets) {
      byDomain.set(inst.domain, { domain: inst.domain, brand: inst.brand, assets });
    }
  }
  return [...byDomain.values()].sort((a, b) => b.assets - a.assets || a.domain.localeCompare(b.domain));
}

function exportManifest(db, opts = {}) {
  const fetchedDate = opts.fetchedDate || new Date().toISOString().slice(0, 10);
  const outPath = opts.manifestPath || MANIFEST_PATH;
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
      } else if (p.etag === 'source:appstore-us') {
        obj.source = 'appstore-us';
      }
      return obj;
    });
    totalPages += pages.length;
    const stillWafBlocked = Boolean(d.waf_blocked && pages.length === 0);
    if (stillWafBlocked) totalWafBlocked++;
    domains[d.domain] = {
      fetchedDate: d.fetched_date,
      pagesSaved: pages.length,
      wafBlocked: stillWafBlocked,
      pages
    };
  }
  writeLinePerEntryJson(outPath, {
    schemaVersion: '1.0.0',
    updatedDate: fetchedDate,
    note: 'Factual, non-copyrightable crawl metadata only (URLs, HTTP status, SHA-256 text hashes, byte counts, and optional public archive/App Store source). Full fetched text stays local-only in gitignored cache/policy-corpus.sqlite.',
    domainsCrawled: domRows.length,
    totalPagesSaved: totalPages,
    archivedPagesSaved: archivedPages,
    wafBlockedDomains: totalWafBlocked,
    domains
  });
  return { domainsCrawled: domRows.length, totalPages, archivedPages, totalWafBlocked };
}

module.exports = {
  ROOT, DB_PATH, ROSTER_PATH, FEEDS_PATH, MANIFEST_PATH, UA,
  UPSERT_PAGE_SQL, UPDATE_DOMAIN_PAGES_SQL,
  argVal, sleep, runPool, registrableDomain, sameSite,
  htmlToCleanText, readResponseBuffer, rankDomainsByAssets, exportManifest
};
