#!/usr/bin/env node
// Stage 1b: Programmatic archive recovery for domains that returned 0 pages during polite live crawling
// (primarily WAF-blocked domains and JS-only shells). Strictly legitimate public archives — NEVER bypasses
// WAFs, CAPTCHAs, or access controls.
//
// Two built-in public archive engines (zero npm dependencies, Node 24 built-in node:sqlite + zlib):
//   1. Common Crawl (default, --common-crawl): Downloads the latest monthly cluster.idx once into gitignored
//      cache/cc-cluster.idx, binary-searches SURT keys for all 0-page domains in milliseconds, byte-range fetches
//      only the matching ~250 KB .cdx.gz blocks, scores public security/MFA/passkey URLs, and byte-range fetches
//      only the top matching HTML WARC records from https://data.commoncrawl.org/.
//   2. Wayback Machine (--wayback-top N): Polite (1 req / 3.5s) targeted fallback on still-missing Top-N domains
//      by assets, strictly freshness-gated (>= 2025-06-01) so stale historical pages are never treated as current.
//
// Stores full clean text locally ONLY in gitignored cache/policy-corpus.sqlite and updates data/policy-manifest.json
// with factual metadata only.
//
// Usage:
//   node tools/recover-from-archives.js --common-crawl [--cc-id CC-MAIN-2026-51] [--concurrency 24]
//   node tools/recover-from-archives.js --wayback-top 200
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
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

const RUN_CC = process.argv.includes('--common-crawl');
const CC_ID = argVal('--cc-id', 'CC-MAIN-2026-51');
const WAYBACK_TOP = argVal('--wayback-top', null) ? parseInt(argVal('--wayback-top', '200'), 10) : 0;
const CONCURRENCY = Math.max(1, Math.min(32, parseInt(argVal('--concurrency', '20'), 10)));
const MAX_PAGES = Math.max(1, Math.min(10, parseInt(argVal('--max-pages', '5'), 10)));
const DOMAINS_ARG = argVal('--domains', null);

const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';
const CC_BASE = 'https://data.commoncrawl.org';
const CLUSTER_IDX_PATH = path.join(ROOT, `cache/cc-${CC_ID}-cluster.idx`);

const HIGH_SIGNAL_PATH_RE = /(passkey|fido|yubikey|security[-_]?key|hardware[-_]?key|two[-_]?factor|two[-_]?step|multi[-_]?factor|\/mfa(?:\/|$|\.)|\/2fa(?:\/|$|\.)|authenticator|authentication|data[-_]?sharing|open[-_]?banking|account[-_]?linking|third[-_]?party|linked[-_]?app|control[-_]?tower|control[-_]?hub|my[-_]?controls|transfer[-_]?lock|security[-_]?code|verification[-_]?code|schwabsafe|vip[-_]?access)/i;
const MED_SIGNAL_PATH_RE = /(security[-_]?center|security[-_]?and[-_]?fraud|fraud[-_]?and[-_]?security|fraud[-_]?center|online[-_]?security|digital[-_]?security|mobile[-_]?security|security[-_]?matters|protect[-_]?yourself|how[-_]?you[-_]?can[-_]?protect|account[-_]?alert|manage[-_]?alert|security[-_]?alert|privacy[-_]?security|\/security(?:\/|$|\.)|digital[-_]?banking|online[-_]?banking|fraud[-_]?protection|account[-_]?protection|help[-_]?center)/i;
const AVOID_PATH_RE = /(\.(?:pdf|jpg|jpeg|png|gif|svg|webp|zip|mp4|mp3|doc|docx|xls|xlsx|css|js|xml|ico|json)(?:$|\?)|\/(?:careers|investor|press|newsroom|mortgage|auto[-_]?loan|credit[-_]?card[-_]?apply|locations|branches|atm|espanol|es|fr|de|ca|uk|en-ca|fr-ca|en-gb|zh|ja|it|pt|login|signin|sign-in|logon|enroll|apply|commercial|business|treasury|corporate|wholesale|wealth-management|private-bank)\b)/i;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function scoreUrl(urlStr) {
  if (AVOID_PATH_RE.test(urlStr)) return -10;
  let score = 0;
  if (HIGH_SIGNAL_PATH_RE.test(urlStr)) score += 20;
  else if (MED_SIGNAL_PATH_RE.test(urlStr)) score += 8;
  else return 0;
  try {
    const u = new URL(urlStr);
    if (u.search) score -= 3;
    const depth = u.pathname.split('/').filter(Boolean).length;
    if (depth <= 4) score += 2;
    if (/blog|news|story|stories|article|press/i.test(u.pathname) && !HIGH_SIGNAL_PATH_RE.test(u.pathname)) score -= 5;
  } catch { return -10; }
  return score;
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
    .replace(/&#39;|&apos;|&#x27;|&#8217;/gi, "'")
    .replace(/&rsquo;|&lsquo;/gi, "'")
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

function domainToSurtBase(domain) {
  return domain.toLowerCase().split('.').reverse().join(',');
}

async function ensureClusterIdx() {
  if (fs.existsSync(CLUSTER_IDX_PATH) && fs.statSync(CLUSTER_IDX_PATH).size > 50_000_000) {
    console.log(`Using cached ${CLUSTER_IDX_PATH} (${(fs.statSync(CLUSTER_IDX_PATH).size / 1e6).toFixed(1)} MB)`);
    return;
  }
  const url = `${CC_BASE}/cc-index/collections/${CC_ID}/indexes/cluster.idx`;
  console.log(`Downloading ${url} -> ${CLUSTER_IDX_PATH} ...`);
  const t0 = Date.now();
  const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(120000) });
  if (!res.ok) throw new Error(`Failed to fetch cluster.idx: HTTP ${res.status}`);
  const out = fs.createWriteStream(CLUSTER_IDX_PATH + '.tmp');
  const reader = res.body.getReader();
  let bytes = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (!out.write(value)) await new Promise((r) => out.once('drain', r));
  }
  await new Promise((r) => out.end(r));
  fs.renameSync(CLUSTER_IDX_PATH + '.tmp', CLUSTER_IDX_PATH);
  console.log(`Downloaded ${(bytes / 1e6).toFixed(1)} MB in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
}

function loadClusterIndex() {
  const raw = fs.readFileSync(CLUSTER_IDX_PATH, 'utf8');
  const lines = raw.split('\n');
  const entries = [];
  for (const line of lines) {
    if (!line) continue;
    const parts = line.split('\t');
    if (parts.length < 4) continue;
    const key = parts[0].split(' ')[0];
    entries.push({
      key,
      file: parts[1],
      offset: parseInt(parts[2], 10),
      length: parseInt(parts[3], 10)
    });
  }
  console.log(`Loaded ${entries.length} cluster.idx entries in RAM`);
  return entries;
}

// Binary search for the first block that could contain SURT prefix `prefix`
function findBlocksForPrefix(entries, prefix, maxBlocks = 8) {
  let lo = 0;
  let hi = entries.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (entries[mid].key < prefix) lo = mid + 1;
    else hi = mid - 1;
  }
  // The block BEFORE `lo` may still contain keys starting with `prefix`
  const start = Math.max(0, lo - 1);
  const out = [];
  for (let i = start; i < entries.length && out.length < maxBlocks; i++) {
    const k = entries[i].key;
    if (i > start && !k.startsWith(prefix) && k > prefix + '\uffff') break;
    // Stop once next block's start key is strictly past prefix
    if (i > start && !k.startsWith(prefix)) break;
    out.push(entries[i]);
  }
  return out;
}

async function fetchRange(url, offset, length, timeout = 15000) {
  const end = offset + length - 1;
  const res = await fetch(url, {
    headers: { 'User-Agent': UA, Range: `bytes=${offset}-${end}` },
    signal: AbortSignal.timeout(timeout)
  });
  if (res.status !== 206 && res.status !== 200) return null;
  return Buffer.from(await res.arrayBuffer());
}

function extractHtmlFromWarc(buf) {
  let raw;
  try {
    raw = zlib.gunzipSync(buf);
  } catch {
    return null;
  }
  const str = raw.toString('utf8');
  // WARC record has: WARC headers \r\n\r\n HTTP headers \r\n\r\n HTML body
  const firstSplit = str.indexOf('\r\n\r\n');
  if (firstSplit < 0) return null;
  const afterWarc = str.slice(firstSplit + 4);
  const secondSplit = afterWarc.indexOf('\r\n\r\n');
  if (secondSplit < 0) return null;
  const httpHead = afterWarc.slice(0, secondSplit);
  if (!/^HTTP\/\d(?:\.\d)?\s+200\b/i.test(httpHead)) return null;
  return afterWarc.slice(secondSplit + 4);
}

async function recoverDomainFromCC(domain, isTop200, entries, stmts) {
  const surtBase = domainToSurtBase(domain);
  // Look up apex + www + help/support/security SURT prefixes
  const prefixes = [`${surtBase})/`];
  if (isTop200) {
    prefixes.push(`${surtBase},www)/`, `${surtBase},help)/`, `${surtBase},support)/`, `${surtBase},security)/`, `${surtBase},web)/`);
  }
  const blockMap = new Map();
  for (const p of prefixes) {
    const blks = findBlocksForPrefix(entries, p, isTop200 ? 6 : 3);
    for (const b of blks) {
      blockMap.set(`${b.file}:${b.offset}`, b);
    }
  }
  // If apex+www found nothing, also try general subdomain prefix
  if (blockMap.size <= 1) {
    for (const b of findBlocksForPrefix(entries, `${surtBase},`, isTop200 ? 4 : 2)) {
      blockMap.set(`${b.file}:${b.offset}`, b);
    }
  }

  const candidates = new Map(); // url -> { score, rec }
  for (const blk of blockMap.values()) {
    const cdxUrl = `${CC_BASE}/cc-index/collections/${CC_ID}/indexes/${blk.file}`;
    const gzBuf = await fetchRange(cdxUrl, blk.offset, blk.length, 15000);
    if (!gzBuf) continue;
    let text;
    try { text = zlib.gunzipSync(gzBuf).toString('utf8'); } catch { continue; }
    for (const line of text.split('\n')) {
      if (!line.startsWith(surtBase + ')') && !line.startsWith(surtBase + ',')) continue;
      const braceIdx = line.indexOf('{');
      if (braceIdx < 0) continue;
      let rec;
      try { rec = JSON.parse(line.slice(braceIdx)); } catch { continue; }
      if (rec.status !== '200') continue;
      if (rec.mime && !/html|xhtml/i.test(rec.mime)) continue;
      if (!rec.url || !rec.filename || rec.offset == null || rec.length == null) continue;
      const sc = scoreUrl(rec.url);
      if (sc <= 0) continue;
      const prev = candidates.get(rec.url);
      if (!prev || sc > prev.score || (sc === prev.score && (rec.timestamp || '') > (prev.rec.timestamp || ''))) {
        candidates.set(rec.url, { score: sc, rec });
      }
    }
  }

  if (!candidates.size) return { domain, saved: 0, candidates: 0 };

  const top = [...candidates.values()]
    .sort((a, b) => b.score - a.score || a.rec.url.length - b.rec.url.length)
    .slice(0, MAX_PAGES);

  let saved = 0;
  for (const { rec } of top) {
    const warcLen = parseInt(rec.length, 10);
    if (!warcLen || warcLen > 2_000_000) continue;
    const warcBuf = await fetchRange(`${CC_BASE}/${rec.filename}`, parseInt(rec.offset, 10), warcLen, 15000);
    if (!warcBuf) continue;
    const html = extractHtmlFromWarc(warcBuf);
    if (!html || html.length < 200) continue;
    const { title, text } = htmlToCleanText(html);
    if (text.length < 120) continue;
    // Reject Cloudflare / Akamai challenge pages that sometimes get captured with 200
    if (/^(?:access denied|just a moment|attention required|pardon our interruption)/i.test(title)) continue;
    const sha = crypto.createHash('sha256').update(text).digest('hex');
    const ts = String(rec.timestamp || '');
    const captureDate = ts.length >= 8 ? `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}T00:00:00.000Z` : new Date().toISOString();
    stmts.upsertPage.run(
      rec.url,
      domain,
      rec.url,
      200,
      'text/html',
      `archive:${CC_ID}`,
      ts,
      sha,
      title,
      null,
      text,
      text.length,
      captureDate
    );
    saved++;
  }
  if (saved > 0) {
    stmts.updateDomainSaved.run(saved, domain);
  }
  return { domain, saved, candidates: candidates.size };
}

async function recoverDomainFromWayback(domain, feedUrls, stmts) {
  const probeUrls = [
    ...feedUrls,
    `https://www.${domain}/security`,
    `https://www.${domain}/security-center`,
    `https://www.${domain}/online-security`,
    `https://www.${domain}/personal/security`,
    `https://www.${domain}/two-factor-authentication`,
    `https://www.${domain}/passkeys`,
    `https://www.${domain}/schwabsafe`
  ];
  const uniqueProbes = [...new Set(probeUrls)].slice(0, 6);
  let saved = 0;
  for (const targetUrl of uniqueProbes) {
    if (saved >= 2) break;
    let snap = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetch(`https://archive.org/wayback/available?url=${encodeURIComponent(targetUrl)}`, {
          headers: { 'User-Agent': UA },
          signal: AbortSignal.timeout(10000)
        });
        if (res.status === 429 || res.status === 503) {
          await sleep(6000);
          continue;
        }
        if (res.ok) {
          const j = await res.json();
          snap = j.archived_snapshots?.closest || null;
        }
        break;
      } catch {
        await sleep(3000);
      }
    }
    await sleep(3500);
    if (!snap || snap.status !== '200' || !snap.timestamp || snap.timestamp < '20250601') continue;

    const rawUrl = `https://web.archive.org/web/${snap.timestamp}id_/${targetUrl}`;
    try {
      const r = await fetch(rawUrl, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(15000) });
      if (r.status === 429 || r.status === 503) {
        await sleep(8000);
        continue;
      }
      if (!r.ok) continue;
      const html = await r.text();
      const { title, text } = htmlToCleanText(html);
      if (text.length < 200 || /^(?:access denied|just a moment|attention required|404|page not found)/i.test(title)) continue;
      const sha = crypto.createHash('sha256').update(text).digest('hex');
      const ts = snap.timestamp;
      const captureDate = `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}T00:00:00.000Z`;
      stmts.upsertPage.run(
        targetUrl,
        domain,
        targetUrl,
        200,
        'text/html',
        `archive:wayback-${ts}`,
        ts,
        sha,
        title,
        null,
        text,
        text.length,
        captureDate
      );
      saved++;
    } catch { /* ignore */ }
    await sleep(3500);
  }
  if (saved > 0) {
    stmts.updateDomainSaved.run(saved, domain);
  }
  return { domain, saved };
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
  if (!RUN_CC && !WAYBACK_TOP) {
    console.error('Pass --common-crawl and/or --wayback-top <N>');
    process.exit(1);
  }
  const db = new DatabaseSync(DB_PATH);
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));

  // Rank all unique domains by max assets
  const byDomain = new Map();
  const feedDocsByDomain = new Map();
  for (const inst of roster.banks) {
    const f = (feeds.banks && feeds.banks[inst.id]) || {};
    const assets = (f.fdic || f.ncua || {}).assetsThousands || 0;
    const prev = byDomain.get(inst.domain);
    if (!prev || assets > prev.assets) byDomain.set(inst.domain, { domain: inst.domain, assets, brand: inst.brand });
    const docs = [f.twoFa?.documentation, f.passkeys?.documentation, f.dashlane?.documentation].filter(Boolean);
    if (docs.length) {
      const set = feedDocsByDomain.get(inst.domain) || new Set();
      for (const u of docs) set.add(u);
      feedDocsByDomain.set(inst.domain, set);
    }
  }
  const sortedDomains = [...byDomain.values()].sort((a, b) => b.assets - a.assets || a.domain.localeCompare(b.domain));
  const top200Set = new Set(sortedDomains.slice(0, 200).map((x) => x.domain));

  const stmts = {
    upsertPage: db.prepare(`
      INSERT INTO pages(url, domain, final_url, status, content_type, etag, last_modified, content_sha256, title, raw_html, clean_text, text_len, fetched_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(url) DO UPDATE SET
        final_url=excluded.final_url, status=excluded.status, content_type=excluded.content_type,
        etag=excluded.etag, last_modified=excluded.last_modified, content_sha256=excluded.content_sha256,
        title=excluded.title, raw_html=excluded.raw_html, clean_text=excluded.clean_text,
        text_len=excluded.text_len, fetched_at=excluded.fetched_at
    `),
    updateDomainSaved: db.prepare('UPDATE domains SET pages_saved = (SELECT COUNT(*) FROM pages WHERE domain = ?2) WHERE domain = ?2 AND ?1 >= 0')
  };

  const getZeroDomains = () => {
    const havePages = new Set(db.prepare('SELECT DISTINCT domain FROM pages').all().map((r) => r.domain));
    let list = sortedDomains.map((x) => x.domain).filter((d) => !havePages.has(d));
    if (DOMAINS_ARG) {
      const filt = new Set(DOMAINS_ARG.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
      list = list.filter((d) => filt.has(d));
    }
    return list;
  };

  if (RUN_CC) {
    const zeroList = getZeroDomains();
    console.log(`=== Common Crawl (${CC_ID}) recovery for ${zeroList.length} zero-page domains ===`);
    await ensureClusterIdx();
    const entries = loadClusterIndex();
    let idx = 0;
    let done = 0;
    let domainsRecovered = 0;
    let pagesRecovered = 0;
    const t0 = Date.now();

    async function worker() {
      while (idx < zeroList.length) {
        const d = zeroList[idx++];
        try {
          const r = await recoverDomainFromCC(d, top200Set.has(d), entries, stmts);
          if (r.saved > 0) {
            domainsRecovered++;
            pagesRecovered += r.saved;
          }
        } catch { /* ignore individual domain failure */ }
        done++;
        if (done % 50 === 0 || done === zeroList.length) {
          console.log(`  [CC ${done}/${zeroList.length}] ${((Date.now() - t0) / 1000).toFixed(1)}s | domains recovered=${domainsRecovered} | pages=${pagesRecovered}`);
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, Math.max(1, zeroList.length)) }, () => worker()));
    console.log(`Common Crawl finished: recovered ${pagesRecovered} pages across ${domainsRecovered} domains.`);
  }

  if (WAYBACK_TOP > 0) {
    const topTargetSet = new Set(sortedDomains.slice(0, WAYBACK_TOP).map((x) => x.domain));
    const stillZeroTop = getZeroDomains().filter((d) => topTargetSet.has(d));
    console.log(`\n=== Polite Wayback Machine fallback for ${stillZeroTop.length} still-missing Top-${WAYBACK_TOP} domains ===`);
    let wbDom = 0;
    let wbPages = 0;
    for (let i = 0; i < stillZeroTop.length; i++) {
      const d = stillZeroTop[i];
      const feedUrls = [...(feedDocsByDomain.get(d) || [])];
      const r = await recoverDomainFromWayback(d, feedUrls, stmts);
      if (r.saved > 0) {
        wbDom++;
        wbPages += r.saved;
        console.log(`  [WB ${i + 1}/${stillZeroTop.length}] +${r.saved} pages for ${d}`);
      } else if ((i + 1) % 5 === 0 || i + 1 === stillZeroTop.length) {
        console.log(`  [WB ${i + 1}/${stillZeroTop.length}] domains recovered=${wbDom} | pages=${wbPages}`);
      }
    }
  }

  const summary = exportManifest(db);
  db.close();
  console.log(`\nUpdated ${MANIFEST_PATH}: ${summary.domainsCrawled} domains, ${summary.totalPages} total pages (${summary.archivedPages} from public archives, ${summary.totalWafBlocked} still WAF-blocked with 0 pages)`);
}

main().catch((e) => { console.error(e); process.exit(1); });
