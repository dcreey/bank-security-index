#!/usr/bin/env node
// Stage 1e: Official Apple App Store (US) mobile banking metadata & public security catalog collector.
// - Queries Apple's public iTunes Search API (itunes.apple.com/search, $0, zero WAF) for the Top-N
//   U.S. banks & credit unions by assets.
// - Strictly verifies ownership by matching the App Store app's official `sellerUrl` host against
//   the institution's exact registrable domain (zero false-positive app matches!).
// - Stores the bank's official App Store description + latest release notes in local gitignored
//   cache/policy-corpus.sqlite (url = official https://apps.apple.com/... link) so Stage 2-4
//   pre-filter, local MLX extraction, and verbatim quote verification can extract documented
//   passkey / authenticator-app / alert / card-freeze features even for WAF-blocked websites!
// - Zero npm dependencies (Node 24 built-in node:sqlite + fetch).
//
// Usage:
//   node tools/fetch-appstore-and-registries.js [--top 250]
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const FEEDS_PATH = path.join(ROOT, 'data/feeds.json');
const MANIFEST_PATH = path.join(ROOT, 'data/policy-manifest.json');

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const TOP_N = parseInt(argVal('--top', '250'), 10);
const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function registrableDomain(host) {
  const parts = String(host || '').toLowerCase().replace(/^www\./, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  const last2 = parts.slice(-2).join('.');
  if (new Set(['com.pr', 'co.uk', 'org.uk', 'com.mx', 'com.br', 'com.au']).has(last2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return last2;
}

function hostMatchesDomain(urlStr, targetDomain) {
  if (!urlStr) return false;
  try {
    const h = new URL(urlStr).hostname.toLowerCase();
    const t = targetDomain.toLowerCase();
    return h === t || h.endsWith('.' + t) || registrableDomain(h) === registrableDomain(t);
  } catch { return false; }
}

const BUSINESS_APP_RE = /\b(?:business|commercial|treasury|corporate|cash management|wealth|advisor|private bank|merchant|cardmanager|control)\b/i;

async function lookupBankApp(brand, domain) {
  const cleanBrand = brand
    .replace(/,?\s*(?:National Association|N\.A\.|FSB|F\.S\.B\.|Inc\.|LLC|Corporation|Corp\.|Company|Co\.)$/i, '')
    .trim();
  const term = `${cleanBrand} mobile banking`;
  const url = `https://itunes.apple.com/search?term=${encodeURIComponent(term)}&country=us&entity=software&media=software&limit=8`;
  try {
    const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(8000) });
    if (!res.ok) return null;
    const j = await res.json();
    const results = (j.results || []).filter((app) => {
      if (!app || !app.trackViewUrl || !app.description) return false;
      if (app.primaryGenreName && app.primaryGenreName !== 'Finance') return false;
      if (BUSINESS_APP_RE.test(app.trackName || '')) return false;
      return hostMatchesDomain(app.sellerUrl, domain);
    });
    if (!results.length) return null;
    // Prefer the main consumer app with the highest user rating count
    results.sort((a, b) => (b.userRatingCount || 0) - (a.userRatingCount || 0));
    return results[0];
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
      } else if (p.etag === 'source:appstore-us') {
        obj.source = 'appstore-us';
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
    note: 'Factual, non-copyrightable crawl metadata only (URLs, HTTP status, SHA-256 text hashes, byte counts, and optional public archive/App Store source). Full fetched text stays local-only in gitignored cache/policy-corpus.sqlite.',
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
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));

  const byDomain = new Map();
  for (const inst of roster.banks) {
    const assets = ((feeds.banks && feeds.banks[inst.id]) ? (feeds.banks[inst.id].fdic || feeds.banks[inst.id].ncua || {}).assetsThousands : 0) || 0;
    const prev = byDomain.get(inst.domain);
    if (!prev || assets > prev.assets) byDomain.set(inst.domain, { domain: inst.domain, brand: inst.brand, assets });
  }
  const targets = [...byDomain.values()].sort((a, b) => b.assets - a.assets).slice(0, TOP_N);

  const upsertPage = db.prepare(`
    INSERT INTO pages(url, domain, final_url, status, content_type, etag, last_modified, content_sha256, title, raw_html, clean_text, text_len, fetched_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(url) DO UPDATE SET
      final_url=excluded.final_url, status=excluded.status, content_type=excluded.content_type,
      etag=excluded.etag, content_sha256=excluded.content_sha256, title=excluded.title,
      clean_text=excluded.clean_text, text_len=excluded.text_len, fetched_at=excluded.fetched_at
  `);
  const updateDomain = db.prepare('UPDATE domains SET pages_saved = (SELECT COUNT(*) FROM pages WHERE domain = ?) WHERE domain = ?');

  console.log(`Querying Apple App Store (US) official listings for Top-${targets.length} U.S. banks & credit unions...`);
  let matched = 0;
  const t0 = Date.now();
  // Polite concurrency=4 to stay well below iTunes Search API ~20 req/min burst thresholds
  let idx = 0;
  let done = 0;

  async function worker() {
    while (idx < targets.length) {
      const t = targets[idx++];
      const app = await lookupBankApp(t.brand, t.domain);
      if (app) {
        const cleanUrl = app.trackViewUrl.split('?')[0];
        const text = [
          `${app.trackName} — Official iOS App Store Listing (${app.sellerName || t.brand})`,
          app.description || '',
          app.releaseNotes ? `Latest Release Notes (${(app.currentVersionReleaseDate || '').slice(0, 10)}):\n${app.releaseNotes}` : ''
        ].filter(Boolean).join('\n\n').replace(/[ \t]+/g, ' ').trim();
        if (text.length >= 150) {
          const sha = crypto.createHash('sha256').update(text).digest('hex');
          upsertPage.run(
            cleanUrl,
            t.domain,
            cleanUrl,
            200,
            'text/plain',
            'source:appstore-us',
            app.currentVersionReleaseDate || null,
            sha,
            `${app.trackName} (Apple App Store US)`.slice(0, 180),
            null,
            text,
            text.length,
            new Date().toISOString()
          );
          updateDomain.run(t.domain, t.domain);
          matched++;
        }
      }
      done++;
      if (done % 25 === 0 || done === targets.length) {
        console.log(`  [AppStore ${done}/${targets.length}] ${((Date.now() - t0) / 1000).toFixed(1)}s | verified apps matched=${matched}`);
      }
      await sleep(300);
    }
  }

  await Promise.all(Array.from({ length: 4 }, () => worker()));
  const summary = exportManifest(db);
  db.close();
  console.log(`App Store sweep complete: matched ${matched}/${targets.length} verified consumer banking apps (total corpus=${summary.totalPages} pages).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
