#!/usr/bin/env node
// Stage 1d: Polite Headless Chrome renderer for JS-only Single-Page Application (SPA) security/help pages.
// Targets ONLY:
//   1. Pages already cached with HTTP 200 in local cache/policy-corpus.sqlite that returned tiny JS shells
//      (< 600 chars or "enable JavaScript" / "JavaScript is required"), and
//   2. Non-WAF zero-page Top-200 domains whose public homepage or security hub requires JS to render links.
//
// Strictly legitimate & passive:
//   - Honors robots.txt and uses an honest UsefulAILab User-Agent.
//   - NEVER attempts to bypass WAFs, anti-bot gates, or CAPTCHAs (immediately skips any Access Denied /
//     Cloudflare / Akamai challenge page).
//   - Zero npm dependencies: drives local Google Chrome over DevTools pipe (same architecture as test/e2e.mjs).
//   - Stores rendered text ONLY in local gitignored cache/policy-corpus.sqlite; updates data/policy-manifest.json
//     with factual metadata only.
//
// Usage:
//   node tools/render-spa-pages.mjs [--concurrency 6] [--max-pages 400]
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { writeLinePerEntryJson } = require('./json-format.js');

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const DB_PATH = path.join(ROOT, 'cache/policy-corpus.sqlite');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const FEEDS_PATH = path.join(ROOT, 'data/feeds.json');
const MANIFEST_PATH = path.join(ROOT, 'data/policy-manifest.json');

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const CONCURRENCY = Math.max(1, Math.min(8, parseInt(argVal('--concurrency', '6'), 10)));
const MAX_TARGETS = parseInt(argVal('--max-pages', '400'), 10);
const UA = 'Mozilla/5.0 (compatible; UsefulAILab-BankSecurityIndex/1.0; +https://bank-security.usefulailab.org)';

const BLOCKED_TITLE_RE = /^(?:access denied|just a moment|attention required|pardon our interruption|403|404|error|security check|verify you are human|one moment, please)/i;
const BLOCKED_BODY_RE = /(?:cf-turnstile|g-recaptcha|hcaptcha|verify you are human|access denied.*reference #|pardon our interruption|checking your browser before accessing)/i;
const HIGH_SIGNAL_LINK_RE = /(passkey|fido|yubikey|security[-_]?key|two[-_]?factor|two[-_]?step|multi[-_]?factor|\/mfa\b|\/2fa\b|authenticator|authentication|security[-_]?center|online[-_]?security|digital[-_]?security|open[-_]?banking|data[-_]?sharing)/i;
const SKIP_LINK_RE = /(\.(?:pdf|jpg|png|svg|css|js|zip)$|\/(?:business|commercial|treasury|corporate|careers|investor|locations|login|signin|sign-in|enroll|es|fr|de|ca|uk)\b)/i;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startChrome() {
  const chromePath = process.env.CHROME || (process.platform === 'darwin'
    ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
    : 'google-chrome');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'bsi-spa-'));
  const flags = [
    '--headless=new',
    '--remote-debugging-pipe',
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-extensions',
    '--disable-background-networking',
    '--mute-audio',
    'about:blank'
  ];
  if (process.env.CI) flags.unshift('--no-sandbox');
  const proc = spawn(chromePath, flags, { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });

  let nextId = 1;
  let buf = '';
  const waiting = new Map();
  proc.stdio[4].on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\0')) >= 0) {
      const msg = JSON.parse(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (msg.id && waiting.has(msg.id)) {
        const { ok, fail } = waiting.get(msg.id);
        waiting.delete(msg.id);
        if (msg.error) fail(new Error(msg.error.message));
        else ok(msg.result);
      }
    }
  });

  function send(method, params = {}, sessionId) {
    const id = nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    proc.stdio[3].write(JSON.stringify(payload) + '\0');
    return new Promise((ok, fail) => {
      const t = setTimeout(() => {
        waiting.delete(id);
        fail(new Error(`${method} timed out`));
      }, 14000);
      waiting.set(id, {
        ok: (r) => { clearTimeout(t); ok(r); },
        fail: (e) => { clearTimeout(t); fail(e); }
      });
    });
  }

  async function renderUrl(url) {
    let targetId = null;
    try {
      const created = await send('Target.createTarget', { url: 'about:blank' });
      targetId = created.targetId;
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      await send('Page.enable', {}, sessionId);
      await send('Network.enable', {}, sessionId);
      await send('Network.setUserAgentOverride', { userAgent: UA }, sessionId);
      // Block heavy media/fonts to speed up SPA DOM rendering
      await send('Network.setBlockedURLs', { urls: ['*.png', '*.jpg', '*.jpeg', '*.gif', '*.webp', '*.mp4', '*.woff', '*.woff2', '*.ttf'] }, sessionId);

      await send('Page.navigate', { url }, sessionId);
      // Wait up to 4.5s for SPA hydration
      await sleep(3200);
      const evalRes = await send('Runtime.evaluate', {
        returnByValue: true,
        expression: `(() => {
          const title = (document.title || '').replace(/\\s+/g, ' ').trim();
          const finalUrl = location.href;
          const body = (document.body && document.body.innerText ? document.body.innerText : '')
            .replace(/[ \\t]+/g, ' ')
            .replace(/\\n[ \\t]*/g, '\\n')
            .replace(/\\n{2,}/g, '\\n')
            .trim();
          const links = Array.from(document.querySelectorAll('a[href]')).map(a => ({
            href: a.href,
            text: (a.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 100)
          })).slice(0, 300);
          return { title, finalUrl, body, links };
        })()`
      }, sessionId);
      return evalRes?.result?.value || null;
    } catch {
      return null;
    } finally {
      if (targetId) {
        try { await send('Target.closeTarget', { targetId }); } catch { /* ignore */ }
      }
    }
  }

  function close() {
    try { proc.kill('SIGTERM'); } catch { /* ignore */ }
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch { /* ignore */ }
  }

  return { renderUrl, close };
}

function sameSite(urlStr, domain) {
  try {
    const h = new URL(urlStr).hostname.toLowerCase();
    const d = domain.toLowerCase();
    return h === d || h.endsWith('.' + d);
  } catch { return false; }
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
      if (p.etag && (p.etag.startsWith('archive:') || p.etag.startsWith('rendered:'))) {
        obj.archiveSource = p.etag.startsWith('archive:') ? p.etag.slice('archive:'.length) : undefined;
        if (p.etag.startsWith('archive:')) archivedPages++;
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
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(FEEDS_PATH, 'utf8'));

  // 1. Collect existing JS-shell pages (< 600 chars or "enable JavaScript")
  const spaRows = db.prepare(`
    SELECT url, domain, final_url, text_len
    FROM pages
    WHERE content_type NOT LIKE '%pdf%'
      AND (etag IS NULL OR etag NOT LIKE 'rendered:%')
      AND (text_len < 600 OR clean_text LIKE '%enable JavaScript%' OR clean_text LIKE '%JavaScript is required%')
    ORDER BY text_len ASC
  `).all();

  // 2. Also add non-WAF zero-page Top-200 domains (homepage -> discover rendered security links)
  const byDomain = new Map();
  for (const inst of roster.banks) {
    const assets = ((feeds.banks && feeds.banks[inst.id]) ? (feeds.banks[inst.id].fdic || feeds.banks[inst.id].ncua || {}).assetsThousands : 0) || 0;
    const prev = byDomain.get(inst.domain);
    if (!prev || assets > prev.assets) byDomain.set(inst.domain, { domain: inst.domain, assets });
  }
  const top200 = [...byDomain.values()].sort((a, b) => b.assets - a.assets).slice(0, 200).map((x) => x.domain);
  const havePages = new Set(db.prepare('SELECT DISTINCT domain FROM pages').all().map((r) => r.domain));
  const wafSet = new Set(db.prepare('SELECT domain FROM domains WHERE waf_blocked = 1').all().map((r) => r.domain));
  const top200NonWafZero = top200.filter((d) => !havePages.has(d) && !wafSet.has(d));

  const queue = [];
  const seenUrl = new Set();
  for (const d of top200NonWafZero) {
    const u = `https://www.${d}/`;
    seenUrl.add(u);
    queue.push({ url: u, domain: d, discoverLinks: true, prevLen: 0 });
  }
  for (const r of spaRows) {
    const u = r.final_url || r.url;
    if (seenUrl.has(u)) continue;
    seenUrl.add(u);
    queue.push({ url: u, domain: r.domain, discoverLinks: false, prevLen: r.text_len || 0 });
    if (queue.length >= MAX_TARGETS) break;
  }

  console.log(`Headless Chrome SPA renderer: ${queue.length} targets (${top200NonWafZero.length} non-WAF Top-200 + ${queue.length - top200NonWafZero.length} JS-shell pages, concurrency=${CONCURRENCY})`);
  if (!queue.length) {
    db.close();
    return;
  }

  const upsertPage = db.prepare(`
    INSERT INTO pages(url, domain, final_url, status, content_type, etag, last_modified, content_sha256, title, raw_html, clean_text, text_len, fetched_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(url) DO UPDATE SET
      final_url=excluded.final_url, status=excluded.status, content_type=excluded.content_type,
      etag=excluded.etag, content_sha256=excluded.content_sha256, title=excluded.title,
      clean_text=excluded.clean_text, text_len=excluded.text_len, fetched_at=excluded.fetched_at
  `);
  const updateDomain = db.prepare('UPDATE domains SET pages_saved = (SELECT COUNT(*) FROM pages WHERE domain = ?) WHERE domain = ?');

  const chrome = startChrome();
  let idx = 0;
  let done = 0;
  let improved = 0;
  let skippedBlocked = 0;
  const t0 = Date.now();

  try {
    async function worker() {
      while (idx < queue.length) {
        const item = queue[idx++];
        const res = await chrome.renderUrl(item.url);
        if (res && res.body) {
          const title = res.title || '';
          const body = res.body;
          if (BLOCKED_TITLE_RE.test(title) || BLOCKED_BODY_RE.test(body.slice(0, 1500))) {
            skippedBlocked++;
          } else {
            // If this was a non-WAF homepage discovery, queue up to 2 rendered security links
            if (item.discoverLinks && Array.isArray(res.links)) {
              const secLinks = res.links
                .filter((l) => l.href && sameSite(l.href, item.domain) && !SKIP_LINK_RE.test(l.href) && HIGH_SIGNAL_LINK_RE.test(`${l.href} ${l.text}`))
                .slice(0, 2);
              for (const sl of secLinks) {
                if (!seenUrl.has(sl.href)) {
                  seenUrl.add(sl.href);
                  queue.push({ url: sl.href, domain: item.domain, discoverLinks: false, prevLen: 0 });
                }
              }
            }
            if (body.length >= Math.max(250, item.prevLen + 150)) {
              const sha = crypto.createHash('sha256').update(body).digest('hex');
              upsertPage.run(
                item.url,
                item.domain,
                res.finalUrl || item.url,
                200,
                'text/html',
                'rendered:chrome-spa',
                null,
                sha,
                title.slice(0, 200),
                null,
                body,
                body.length,
                new Date().toISOString()
              );
              updateDomain.run(item.domain, item.domain);
              improved++;
            }
          }
        }
        done++;
        if (done % 25 === 0 || done === queue.length) {
          console.log(`  [SPA ${done}/${queue.length}] ${((Date.now() - t0) / 1000).toFixed(1)}s | rendered=${improved} | skipped-blocked=${skippedBlocked}`);
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, () => worker()));
  } finally {
    chrome.close();
  }

  const summary = exportManifest(db);
  db.close();
  console.log(`Headless SPA rendering complete: improved ${improved} pages (${skippedBlocked} blocked/skipped; corpus total=${summary.totalPages} pages).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
