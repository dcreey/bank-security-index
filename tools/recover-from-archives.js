#!/usr/bin/env node
// Stage 1b: Public archive recovery (Common Crawl WARC + Wayback Machine) for zero-page domains into cache/policy-corpus.sqlite.
// Usage: node tools/recover-from-archives.js --common-crawl [--cc-id CC-MAIN-2026-51] [--wayback-top 200]
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { DatabaseSync } = require('node:sqlite');
const {
  ROOT, DB_PATH, ROSTER_PATH, FEEDS_PATH, MANIFEST_PATH, UA,
  UPSERT_PAGE_SQL, UPDATE_DOMAIN_PAGES_SQL,
  argVal, sleep, runPool, htmlToCleanText, rankDomainsByAssets, exportManifest
} = require('./policy-corpus');

const RUN_CC = process.argv.includes('--common-crawl');
const CC_ID = argVal('--cc-id', 'CC-MAIN-2026-51');
const WAYBACK_TOP = argVal('--wayback-top', null) ? parseInt(argVal('--wayback-top', '200'), 10) : 0;
const CONCURRENCY = Math.max(1, Math.min(32, parseInt(argVal('--concurrency', '20'), 10)));
const MAX_PAGES = Math.max(1, Math.min(10, parseInt(argVal('--max-pages', '5'), 10)));
const DOMAINS_ARG = argVal('--domains', null);

const CC_BASE = 'https://data.commoncrawl.org';
const CLUSTER_IDX_PATH = path.join(ROOT, `cache/cc-${CC_ID}-cluster.idx`);

const HIGH_SIGNAL_PATH_RE = /(passkey|fido|yubikey|security[-_]?key|hardware[-_]?key|two[-_]?factor|two[-_]?step|multi[-_]?factor|\/mfa(?:\/|$|\.)|\/2fa(?:\/|$|\.)|authenticator|authentication|data[-_]?sharing|open[-_]?banking|account[-_]?linking|third[-_]?party|linked[-_]?app|control[-_]?tower|control[-_]?hub|my[-_]?controls|transfer[-_]?lock|security[-_]?code|verification[-_]?code|schwabsafe|vip[-_]?access)/i;
const MED_SIGNAL_PATH_RE = /(security[-_]?center|security[-_]?and[-_]?fraud|fraud[-_]?and[-_]?security|fraud[-_]?center|online[-_]?security|digital[-_]?security|mobile[-_]?security|security[-_]?matters|protect[-_]?yourself|how[-_]?you[-_]?can[-_]?protect|account[-_]?alert|manage[-_]?alert|security[-_]?alert|privacy[-_]?security|\/security(?:\/|$|\.)|digital[-_]?banking|online[-_]?banking|fraud[-_]?protection|account[-_]?protection|help[-_]?center)/i;
const AVOID_PATH_RE = /(\.(?:pdf|jpg|jpeg|png|gif|svg|webp|zip|mp4|mp3|doc|docx|xls|xlsx|css|js|xml|ico|json)(?:$|\?)|\/(?:careers|investor|press|newsroom|mortgage|auto[-_]?loan|credit[-_]?card[-_]?apply|locations|branches|atm|espanol|es|fr|de|ca|uk|en-ca|fr-ca|en-gb|zh|ja|it|pt|login|signin|sign-in|logon|enroll|apply|commercial|business|treasury|corporate|wholesale|wealth-management|private-bank)\b)/i;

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

function captureDateIso(ts) {
  const s = String(ts || '');
  return s.length >= 8 ? `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T00:00:00.000Z` : new Date().toISOString();
}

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
    // Stop once next block's start key is strictly past prefix
    if (i > start && !entries[i].key.startsWith(prefix)) break;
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
    stmts.upsertPage.run(
      rec.url, domain, rec.url, 200, 'text/html', `archive:${CC_ID}`, ts, sha, title, null, text, text.length, captureDateIso(ts)
    );
    saved++;
  }
  if (saved > 0) {
    stmts.updateDomainSaved.run(domain, domain);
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
      stmts.upsertPage.run(
        targetUrl, domain, targetUrl, 200, 'text/html', `archive:wayback-${ts}`, ts, sha, title, null, text, text.length, captureDateIso(ts)
      );
      saved++;
    } catch { /* ignore */ }
    await sleep(3500);
  }
  if (saved > 0) {
    stmts.updateDomainSaved.run(domain, domain);
  }
  return { domain, saved };
}

async function main() {
  if (!RUN_CC && !WAYBACK_TOP) {
    console.error('Pass --common-crawl and/or --wayback-top <N>');
    process.exit(1);
  }
  const db = new DatabaseSync(DB_PATH);
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));

  const sortedDomains = rankDomainsByAssets(roster, feeds);
  const feedDocsByDomain = new Map();
  for (const inst of roster.banks) {
    const f = (feeds.banks && feeds.banks[inst.id]) || {};
    const docs = [f.twofaDirectory?.documentation, f.passkeysDirectory?.documentation].filter(Boolean);
    if (docs.length) {
      const set = feedDocsByDomain.get(inst.domain) || new Set();
      for (const u of docs) set.add(u);
      feedDocsByDomain.set(inst.domain, set);
    }
  }
  const top200Set = new Set(sortedDomains.slice(0, 200).map((x) => x.domain));

  const stmts = {
    upsertPage: db.prepare(UPSERT_PAGE_SQL),
    updateDomainSaved: db.prepare(UPDATE_DOMAIN_PAGES_SQL)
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
    let done = 0;
    let domainsRecovered = 0;
    let pagesRecovered = 0;
    const t0 = Date.now();
    await runPool(zeroList, CONCURRENCY, async (d) => {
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
    });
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
