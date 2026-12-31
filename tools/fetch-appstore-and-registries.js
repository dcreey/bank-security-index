#!/usr/bin/env node
// Stage 1e: Apple App Store (US) iTunes Search collector into local cache/policy-corpus.sqlite (verified via sellerUrl host).
// Usage: node tools/fetch-appstore-and-registries.js [--top 250]
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');
const {
  DB_PATH, ROSTER_PATH, FEEDS_PATH, UA,
  UPSERT_PAGE_SQL, UPDATE_DOMAIN_PAGES_SQL,
  argVal, sleep, runPool, sameSite, rankDomainsByAssets, exportManifest
} = require('./policy-corpus');

const TOP_N = parseInt(argVal('--top', '250'), 10);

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
      return sameSite(app.sellerUrl, domain);
    });
    if (!results.length) return null;
    // Prefer the main consumer app with the highest user rating count
    results.sort((a, b) => (b.userRatingCount || 0) - (a.userRatingCount || 0));
    return results[0];
  } catch {
    return null;
  }
}

async function main() {
  const db = new DatabaseSync(DB_PATH);
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));
  const targets = rankDomainsByAssets(roster, feeds).slice(0, TOP_N);

  const upsertPage = db.prepare(UPSERT_PAGE_SQL);
  const updateDomain = db.prepare(UPDATE_DOMAIN_PAGES_SQL);

  console.log(`Querying Apple App Store (US) official listings for Top-${targets.length} U.S. banks & credit unions...`);
  let matched = 0;
  const t0 = Date.now();
  // Concurrency 4 stays well below iTunes Search API burst thresholds.
  let done = 0;
  await runPool(targets, 4, async (t) => {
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
          cleanUrl, t.domain, cleanUrl, 200, 'text/plain', 'source:appstore-us',
          app.currentVersionReleaseDate || null, sha, `${app.trackName} (Apple App Store US)`.slice(0, 180),
          null, text, text.length, new Date().toISOString()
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
  });
  const summary = exportManifest(db);
  db.close();
  console.log(`App Store sweep complete: matched ${matched}/${targets.length} verified consumer banking apps (total corpus=${summary.totalPages} pages).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
