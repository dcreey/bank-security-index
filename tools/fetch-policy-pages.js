#!/usr/bin/env node
// Stage 1: Polite robots-respecting security-policy crawler into gitignored cache/policy-corpus.sqlite + data/policy-manifest.json.
// Usage: node tools/fetch-policy-pages.js [--top 200 | --all | --domains a.com,b.com]
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { DatabaseSync } = require('node:sqlite');
const {
  DB_PATH, ROSTER_PATH, FEEDS_PATH, MANIFEST_PATH, UA,
  UPSERT_PAGE_SQL, argVal, sleep, runPool, registrableDomain, sameSite,
  htmlToCleanText, readResponseBuffer, rankDomainsByAssets, exportManifest
} = require('./policy-corpus');

const MAX_HTML_BYTES = 1_500_000;
const MAX_SITEMAP_BYTES = 3_000_000;

const TOP_N = argVal('--top', null) ? parseInt(argVal('--top', '200'), 10) : null;
const ALL_MODE = process.argv.includes('--all');
const DOMAINS_ARG = argVal('--domains', null);
const MAX_PAGES = Math.max(1, Math.min(15, parseInt(argVal('--max-pages', '5'), 10)));
const CONCURRENCY = Math.max(1, Math.min(48, parseInt(argVal('--concurrency', '36'), 10)));
const REFRESH = process.argv.includes('--refresh');
const ONLY_MISSING = process.argv.includes('--only-missing');
const STORE_HTML = process.argv.includes('--store-html');

function openDb() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const db = new DatabaseSync(DB_PATH);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS domains (
      domain TEXT PRIMARY KEY,
      fetched_date TEXT,
      robots_status INTEGER,
      sitemap_urls_found INTEGER,
      homepage_links_found INTEGER,
      pages_saved INTEGER,
      waf_blocked INTEGER,
      error TEXT
    );
    CREATE TABLE IF NOT EXISTS pages (
      url TEXT PRIMARY KEY,
      domain TEXT NOT NULL,
      final_url TEXT,
      status INTEGER,
      content_type TEXT,
      etag TEXT,
      last_modified TEXT,
      content_sha256 TEXT,
      title TEXT,
      raw_html TEXT,
      clean_text TEXT,
      text_len INTEGER,
      fetched_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_pages_domain ON pages(domain);
  `);
  return db;
}

function parseRobots(txt) {
  const disallows = [];
  const sitemaps = [];
  let inRelevantGroup = false;
  let matchedSpecific = false;
  const lines = String(txt || '').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = /^([a-z-]+)\s*:\s*(.*)$/i.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();
    if (key === 'sitemap' && /^https?:\/\//i.test(val)) {
      sitemaps.push(val);
    } else if (key === 'user-agent') {
      const uaLow = val.toLowerCase();
      if (uaLow.includes('usefulailab')) {
        inRelevantGroup = true;
        matchedSpecific = true;
      } else if (uaLow === '*' && !matchedSpecific) {
        inRelevantGroup = true;
      } else {
        inRelevantGroup = false;
      }
    } else if (key === 'disallow' && inRelevantGroup && val) {
      disallows.push(val);
    }
  }
  return { disallows, sitemaps };
}

function isAllowedByRobots(urlStr, disallows) {
  if (!disallows || !disallows.length) return true;
  try {
    const p = new URL(urlStr).pathname || '/';
    for (const rule of disallows) {
      if (rule === '/') return false;
      if (rule.includes('*')) {
        const re = new RegExp('^' + rule.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*'));
        if (re.test(p)) return false;
      } else if (p.startsWith(rule)) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

const HIGH_SIGNAL_PATH_RE = /(passkey|fido|yubikey|security[-_]?key|hardware[-_]?key|two[-_]?factor|two[-_]?step|multi[-_]?factor|\/mfa(?:\/|$|\.)|\/2fa(?:\/|$|\.)|authenticator|authentication|data[-_]?sharing|open[-_]?banking|account[-_]?linking|third[-_]?party|linked[-_]?app|control[-_]?tower|control[-_]?hub|my[-_]?controls|transfer[-_]?lock|security[-_]?code|verification[-_]?code|schwabsafe)/i;
const MED_SIGNAL_PATH_RE = /(security[-_]?center|security[-_]?and[-_]?fraud|fraud[-_]?and[-_]?security|fraud[-_]?center|online[-_]?security|digital[-_]?security|mobile[-_]?security|security[-_]?matters|protect[-_]?yourself|how[-_]?you[-_]?can[-_]?protect|account[-_]?alert|manage[-_]?alert|security[-_]?alert|privacy[-_]?security|\/security(?:\/|$|\.)|digital[-_]?banking|online[-_]?banking|fraud[-_]?protection|account[-_]?protection|help[-_]?center|\/faq(?:s)?(?:\/|$|\.)|\/support(?:\/|$|\.))/i;
const AVOID_PATH_RE = /(\.(?:pdf|jpg|jpeg|png|gif|svg|webp|zip|mp4|mp3|doc|docx|xls|xlsx|css|js|xml|ico)(?:$|\?)|\/(?:careers|investor|press|newsroom|mortgage|auto[-_]?loan|credit[-_]?card[-_]?apply|locations|branches|atm|espanol|\/es\/|\/fr\/|\/ca\/|\/uk\/|login|signin|sign-in|logon|enroll|apply)\b)/i;

function scoreCandidateUrl(urlStr, anchorText = '') {
  if (AVOID_PATH_RE.test(urlStr)) return -10;
  let score = 0;
  if (HIGH_SIGNAL_PATH_RE.test(urlStr)) score += 20;
  else if (MED_SIGNAL_PATH_RE.test(urlStr)) score += 8;
  if (anchorText) {
    if (HIGH_SIGNAL_PATH_RE.test(anchorText)) score += 14;
    else if (MED_SIGNAL_PATH_RE.test(anchorText)) score += 5;
  }
  // Prefer shallower help/security pages over deeply nested articles
  try {
    const u = new URL(urlStr);
    if (u.search) score -= 2;
    const depth = u.pathname.split('/').filter(Boolean).length;
    if (depth <= 4) score += 2;
    if (/blog|news|story|stories|article|press/i.test(u.pathname) && !HIGH_SIGNAL_PATH_RE.test(u.pathname)) score -= 5;
  } catch { return -10; }
  return score;
}

function extractLinksFromHtml(html, baseUrl, domain, extraAllowedDomains = null) {
  const found = [];
  const re = /<a\b[^>]*href\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const rawHref = (m[1] || m[2] || '').trim();
    if (!rawHref || rawHref.startsWith('#') || /^(?:javascript|mailto|tel):/i.test(rawHref)) continue;
    try {
      const abs = new URL(rawHref, baseUrl);
      abs.hash = '';
      const urlStr = abs.toString();
      const okSite = sameSite(urlStr, domain) || (extraAllowedDomains && [...extraAllowedDomains].some((d) => sameSite(urlStr, d)));
      if (!okSite) continue;
      const anchor = m[3].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
      found.push({ url: urlStr, anchor });
    } catch { /* ignore bad href */ }
  }
  return found;
}

function extractUrlsFromSitemap(xml, domain, extraAllowedDomains = null) {
  const locs = [];
  const re = /<loc>\s*([^<]+?)\s*<\/loc>/gi;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const u = m[1].trim().replace(/&amp;/g, '&');
    if (sameSite(u, domain) || (extraAllowedDomains && [...extraAllowedDomains].some((d) => sameSite(u, d)))) locs.push(u);
  }
  return locs;
}

async function fetchSafe(url, opts = {}) {
  const timeout = opts.timeout || 10000;
  const maxBytes = opts.maxBytes || MAX_HTML_BYTES;
  const headers = {
    'User-Agent': UA,
    'Accept': opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.8,*/*;q=0.5'
  };
  if (opts.etag) headers['If-None-Match'] = opts.etag;
  if (opts.lastModified) headers['If-Modified-Since'] = opts.lastModified;
  try {
    const res = await fetch(url, { redirect: 'follow', headers, signal: AbortSignal.timeout(timeout) });
    const ct = (res.headers.get('content-type') || '').toLowerCase();
    const etag = res.headers.get('etag') || null;
    const lastModified = res.headers.get('last-modified') || null;
    if (res.status === 304) return { status: 304, finalUrl: res.url, contentType: ct, etag, lastModified, body: '' };
    if (!res.ok) return { status: res.status, finalUrl: res.url, contentType: ct, etag, lastModified, body: '' };
    // Avoid pulling huge binary files
    if (opts.htmlOnly && !/(?:text\/html|application\/xhtml|text\/plain)/i.test(ct)) {
      return { status: res.status, finalUrl: res.url, contentType: ct, etag, lastModified, body: '', skippedBinary: true };
    }
    let buf = await readResponseBuffer(res, maxBytes, { truncate: true });
    if (!buf) return { status: res.status, finalUrl: res.url, contentType: ct, etag, lastModified, body: '' };
    if (opts.allowGzip && (url.toLowerCase().endsWith('.gz') || ct.includes('gzip')) && buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
      try { buf = zlib.gunzipSync(buf); } catch { /* fall back to raw */ }
    }
    const body = buf.toString('utf8');
    return { status: res.status, finalUrl: res.url, contentType: ct, etag, lastModified, body };
  } catch (err) {
    return { status: 0, finalUrl: url, error: err.message, body: '' };
  }
}

async function crawlDomain(domain, db, stmts, fetchedDate) {
  const candidates = new Map(); // url -> { score, anchor }
  const addCandidate = (url, anchor = '') => {
    const sc = scoreCandidateUrl(url, anchor);
    if (sc <= 0) return;
    const prev = candidates.get(url);
    if (!prev || sc > prev.score) candidates.set(url, { score: sc, anchor });
  };

  // 1. Fetch robots.txt
  let robots = await fetchSafe(`https://www.${domain}/robots.txt`, { timeout: 6000, maxBytes: 200_000, accept: 'text/plain,*/*;q=0.5' });
  let baseOrigin = `https://www.${domain}`;
  if (robots.status === 0) {
    robots = await fetchSafe(`https://${domain}/robots.txt`, { timeout: 6000, maxBytes: 200_000, accept: 'text/plain,*/*;q=0.5' });
    baseOrigin = `https://${domain}`;
  }
  const { disallows, sitemaps } = robots.status === 200 ? parseRobots(robots.body) : { disallows: [], sitemaps: [] };

  // 2. Discover candidate URLs from sitemap.xml (including .xml.gz and cross-brand sitemaps declared in robots.txt)
  let sitemapUrlsFound = 0;
  const extraAllowedDomains = new Set();
  for (const smUrl of sitemaps) {
    try {
      const h = new URL(smUrl).hostname.toLowerCase();
      if (!sameSite(smUrl, domain)) extraAllowedDomains.add(registrableDomain(h));
    } catch { /* ignore */ }
  }
  const sitemapSeeds = sitemaps.length ? sitemaps.slice(0, 3) : [`${baseOrigin}/sitemap.xml`, `${baseOrigin}/sitemap_index.xml`];
  const childSitemaps = [];
  const fetchSitemap = async (smUrl) => {
    if (sameSite(smUrl, domain) && !isAllowedByRobots(smUrl, disallows)) return null;
    const smRes = await fetchSafe(smUrl, { timeout: 8000, maxBytes: MAX_SITEMAP_BYTES, allowGzip: true, accept: 'application/xml,text/xml,application/gzip,*/*;q=0.5' });
    if (smRes.status !== 200 || !smRes.body.includes('<loc>')) return null;
    return { body: smRes.body, locs: extractUrlsFromSitemap(smRes.body, domain, extraAllowedDomains) };
  };
  for (const smUrl of sitemapSeeds) {
    const res = await fetchSitemap(smUrl);
    if (!res) continue;
    if (/<sitemapindex/i.test(res.body)) {
      const scoreSm = (u) => /(help|support|security|faq|personal|digital|page|post)/i.test(u) ? 1 : 0;
      childSitemaps.push(...res.locs.sort((a, b) => scoreSm(b) - scoreSm(a)).slice(0, 4));
    } else {
      sitemapUrlsFound += res.locs.length;
      for (const u of res.locs) addCandidate(u);
    }
  }
  for (const csm of childSitemaps.slice(0, 4)) {
    const res = await fetchSitemap(csm);
    if (!res) continue;
    sitemapUrlsFound += res.locs.length;
    for (const u of res.locs) addCandidate(u);
  }

  // 3. Fetch homepage to discover security/help links (essential for banks without sitemaps)
  let wafBlocked = 0;
  let homepageLinksFound = 0;
  if (isAllowedByRobots(`${baseOrigin}/`, disallows)) {
    const home = await fetchSafe(`${baseOrigin}/`, { timeout: 9000, htmlOnly: true });
    if (home.status === 403 || home.status === 429) {
      wafBlocked = 1;
    } else if (home.status === 200 && home.body) {
      const links = extractLinksFromHtml(home.body, home.finalUrl || `${baseOrigin}/`, domain, extraAllowedDomains);
      homepageLinksFound = links.length;
      for (const l of links) addCandidate(l.url, l.anchor);
    }
  }

  // 3b. If main site yielded no candidates (e.g., WAF-blocked or JS-only), politely check standard Help Center subdomains
  if (candidates.size === 0) {
    for (const sub of ['support', 'help', 'security']) {
      const subOrigin = `https://${sub}.${domain}`;
      const subRob = await fetchSafe(`${subOrigin}/robots.txt`, { timeout: 4000, maxBytes: 100_000, accept: 'text/plain,*/*;q=0.5' });
      const subDis = subRob.status === 200 ? parseRobots(subRob.body).disallows : [];
      if (!isAllowedByRobots(`${subOrigin}/`, subDis)) continue;
      const subHome = await fetchSafe(`${subOrigin}/`, { timeout: 5000, htmlOnly: true });
      if (subHome.status === 200 && subHome.body) {
        const subFinal = subHome.finalUrl || `${subOrigin}/`;
        if (sameSite(subFinal, domain)) {
          addCandidate(subFinal, `${sub} center`);
          const subLinks = extractLinksFromHtml(subHome.body, subFinal, domain);
          homepageLinksFound += subLinks.length;
          for (const l of subLinks) addCandidate(l.url, l.anchor);
          if (candidates.size > 0) break;
        }
      }
    }
  }

  // 4. Rank top candidate URLs honoring robots.txt and fetch them politely (sequentially per host)
  const ranked = [...candidates.entries()]
    .filter(([u]) => isAllowedByRobots(u, disallows))
    .sort((a, b) => b[1].score - a[1].score || a[0].length - b[0].length)
    .slice(0, MAX_PAGES)
    .map(([u]) => u);

  // Also do a quick 1-hop link expansion if we found a Security Center hub page and still have page budget
  let pagesSaved = 0;
  const visited = new Set();
  const queue = [...ranked];

  while (queue.length > 0 && pagesSaved < MAX_PAGES) {
    const url = queue.shift();
    if (visited.has(url)) continue;
    visited.add(url);

    const existing = stmts.getPage.get(url);
    const res = await fetchSafe(url, {
      timeout: 10000,
      htmlOnly: true,
      etag: !REFRESH && existing ? existing.etag : null,
      lastModified: !REFRESH && existing ? existing.last_modified : null
    });

    const nowIso = new Date().toISOString();
    if (res.status === 304 && existing) {
      stmts.touchPage.run(nowIso, url);
      pagesSaved++;
    } else if (res.status === 403 || res.status === 429) {
      wafBlocked = 1;
    } else if (res.status === 200 && res.body && !res.skippedBinary) {
      const { title, text } = htmlToCleanText(res.body);
      if (text.length >= 100) {
        const sha = crypto.createHash('sha256').update(text).digest('hex');
        stmts.upsertPage.run(
          url,
          domain,
          res.finalUrl || url,
          res.status,
          res.contentType || '',
          res.etag,
          res.lastModified,
          sha,
          title,
          STORE_HTML ? res.body : null,
          text,
          text.length,
          nowIso
        );
        pagesSaved++;

        // If this looks like a Security Center hub page, discover high-signal child pages (passkeys/MFA/data-sharing)
        if (pagesSaved < MAX_PAGES && /(?:security|privacy|fraud|help|digital|support|faq)/i.test(url)) {
          const childLinks = extractLinksFromHtml(res.body, res.finalUrl || url, domain, extraAllowedDomains);
          const childHigh = childLinks
            .map((l) => ({ url: l.url, sc: scoreCandidateUrl(l.url, l.anchor) }))
            .filter((x) => x.sc >= 14 && !visited.has(x.url) && isAllowedByRobots(x.url, disallows))
            .sort((a, b) => b.sc - a.sc)
            .slice(0, 3);
          for (const ch of childHigh) queue.unshift(ch.url);
        }
      }
    }
    if (queue.length > 0 && pagesSaved < MAX_PAGES) await sleep(150);
  }

  stmts.upsertDomain.run(domain, fetchedDate, robots.status || 0, sitemapUrlsFound, homepageLinksFound, pagesSaved, wafBlocked, null);
  return { domain, pagesSaved, wafBlocked, candidates: candidates.size };
}

function selectTargetDomains() {
  if (DOMAINS_ARG) {
    return DOMAINS_ARG.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  }
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));
  const sorted = rankDomainsByAssets(roster, feeds);
  return (ALL_MODE ? sorted : sorted.slice(0, TOP_N || 200)).map((x) => x.domain);
}

async function main() {
  const targets = selectTargetDomains();
  const db = openDb();
  const fetchedDate = new Date().toISOString().slice(0, 10);

  const stmts = {
    getDomain: db.prepare('SELECT domain, fetched_date, pages_saved FROM domains WHERE domain = ?'),
    upsertDomain: db.prepare(`
      INSERT INTO domains(domain, fetched_date, robots_status, sitemap_urls_found, homepage_links_found, pages_saved, waf_blocked, error)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(domain) DO UPDATE SET
        fetched_date=excluded.fetched_date, robots_status=excluded.robots_status,
        sitemap_urls_found=excluded.sitemap_urls_found, homepage_links_found=excluded.homepage_links_found,
        pages_saved=excluded.pages_saved, waf_blocked=excluded.waf_blocked, error=excluded.error
    `),
    getPage: db.prepare('SELECT url, etag, last_modified, content_sha256 FROM pages WHERE url = ?'),
    touchPage: db.prepare('UPDATE pages SET fetched_at = ? WHERE url = ?'),
    upsertPage: db.prepare(UPSERT_PAGE_SQL)
  };

  const todo = targets.filter((d) => {
    const row = stmts.getDomain.get(d);
    if (ONLY_MISSING) return !row || (row.pages_saved || 0) === 0;
    if (REFRESH) return true;
    if (!row || !row.fetched_date) return true;
    const ageDays = (Date.now() - Date.parse(row.fetched_date + 'T00:00:00Z')) / (86400 * 1000);
    return ageDays >= 7;
  });

  console.log(`Policy corpus crawl: ${todo.length} domains to fetch (${targets.length - todo.length} cached <7d, maxPages=${MAX_PAGES}, concurrency=${CONCURRENCY})`);
  const startMs = Date.now();
  let done = 0;
  let savedSum = 0;
  let wafSum = 0;
  await runPool(todo, CONCURRENCY, async (dom) => {
    try {
      const r = await crawlDomain(dom, db, stmts, fetchedDate);
      savedSum += r.pagesSaved;
      if (r.wafBlocked) wafSum++;
    } catch (err) {
      stmts.upsertDomain.run(dom, fetchedDate, 0, 0, 0, 0, 0, err.message);
    }
    done++;
    if (done % 25 === 0 || done === todo.length) {
      console.log(`  [${done}/${todo.length}] ${((Date.now() - startMs) / 1000).toFixed(1)}s | pages saved=${savedSum} | waf-blocked=${wafSum}`);
    }
  });

  const summary = exportManifest(db, { fetchedDate });
  db.close();
  console.log(`Exported ${MANIFEST_PATH}: ${summary.domainsCrawled} domains, ${summary.totalPages} pages saved (${summary.totalWafBlocked} WAF-blocked)`);
}

main().catch((e) => { console.error(e); process.exit(1); });
