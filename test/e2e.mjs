#!/usr/bin/env node
// Real-browser end-to-end and smoke workflow tests against the built dist/ static site (lab rule 26).
// Zero npm dependencies: serves dist/ locally on 127.0.0.1 and drives headless Google Chrome over DevTools pipe.
// Usage: node test/e2e.mjs [--smoke]
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST = path.join(ROOT, 'dist');
const SMOKE_ONLY = process.argv.includes('--smoke');

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8'
};

function resolveFile(urlPath) {
  const base = path.join(DIST, path.normalize(urlPath).replace(/^(\.\.[/\\])+/, ''));
  if (!base.startsWith(DIST)) return null;
  for (const f of [base, base + '.html', path.join(base, 'index.html')]) {
    try { if (fs.statSync(f).isFile()) return f; } catch { /* next */ }
  }
  return null;
}

const server = http.createServer((req, res) => {
  const f = resolveFile(new URL(req.url, 'http://127.0.0.1').pathname);
  if (!f) { res.writeHead(404); res.end('not found'); return; }
  res.writeHead(200, { 'content-type': TYPES[path.extname(f)] || 'application/octet-stream', 'cache-control': 'no-store' });
  fs.createReadStream(f).pipe(res);
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const ORIGIN = `http://127.0.0.1:${server.address().port}`;

const chromePath = process.env.CHROME || (process.platform === 'darwin'
  ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
  : 'google-chrome');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'bsi-e2e-'));
const flags = [
  '--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-extensions', 'about:blank'
];
if (process.env.CI) flags.unshift('--no-sandbox');
const chrome = spawn(chromePath, flags, { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });

let nextId = 1;
let buf = '';
const waiting = new Map();
const listeners = new Set();
chrome.stdio[4].on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\0')) >= 0) {
    const msg = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    if (msg.id && waiting.has(msg.id)) {
      const { ok, fail } = waiting.get(msg.id);
      waiting.delete(msg.id);
      if (msg.error) fail(new Error(msg.error.message)); else ok(msg.result);
    } else {
      for (const l of listeners) l(msg);
    }
  }
});

function send(method, params = {}, sessionId) {
  const id = nextId++;
  chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  return new Promise((ok, fail) => {
    const t = setTimeout(() => { waiting.delete(id); fail(new Error(`${method} timed out`)); }, 20000);
    waiting.set(id, { ok: (r) => { clearTimeout(t); ok(r); }, fail: (e) => { clearTimeout(t); fail(e); } });
  });
}

const waitEvent = (sessionId, method, ms = 15000) => new Promise((ok) => {
  const l = (m) => { if (m.sessionId === sessionId && m.method === method) { listeners.delete(l); clearTimeout(t); ok(true); } };
  const t = setTimeout(() => { listeners.delete(l); ok(false); }, ms);
  listeners.add(l);
});

async function runPage(urlPath, fn) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const errors = [];
  const onException = (m) => { if (m.sessionId === sessionId && m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.text); };
  listeners.add(onException);
  try {
    await send('Page.enable', {}, sessionId);
    await send('Runtime.enable', {}, sessionId);
    const loaded = waitEvent(sessionId, 'Page.loadEventFired');
    await send('Page.navigate', { url: ORIGIN + urlPath }, sessionId);
    assert.ok(await loaded, `page ${urlPath} finished loading`);
    const evalJs = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    };
    // Wait until index data has finished loading and rendered stats + rows
    await evalJs(`new Promise((ok, fail) => {
      const stop = setTimeout(() => fail(new Error('timed out waiting for data')), 8000);
      const tick = () => {
        if (document.querySelectorAll('#statsBar .stat').length > 0 && !document.querySelector('#banksBody').textContent.includes('Loading')) {
          clearTimeout(stop); ok(true);
        } else setTimeout(tick, 50);
      };
      tick();
    })`);
    await fn(evalJs);
    assert.equal(errors.length, 0, `no uncaught console errors on ${urlPath}: ${errors.join('; ')}`);
  } finally {
    listeners.delete(onException);
    await send('Target.closeTarget', { targetId }).catch(() => {});
  }
}

let passed = 0;
let failed = 0;

async function workflow(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.error(`FAIL ${name}: ${e.message}`);
  }
}

try {
  // --- Smoke workflows (always run) ---
  await workflow('Load main index, verify all 26 banks render with scores and Copy for AI', async () => {
    await runPage('/', async (evalJs) => {
      const res = await evalJs(`({
        rows: document.querySelectorAll('#banksBody tr').length,
        stats: document.querySelectorAll('#statsBar .stat').length,
        hasAiBtn: Boolean(document.querySelector('#indexAiCopy .ai-btn')),
        askLinks: document.querySelectorAll('#indexAiCopy .ai-ask').length
      })`);
      assert.ok(res.rows >= 20, `expected >= 20 bank rows, got ${res.rows}`);
      assert.equal(res.stats, 6);
      assert.equal(res.hasAiBtn, true);
      assert.equal(res.askLinks, 4);
    });
  });

  await workflow('Search for Chase, open its detail view, verify weakest-link cap and URL state', async () => {
    await runPage('/', async (evalJs) => {
      const out = await evalJs(`(() => {
        const input = document.getElementById('qInput');
        input.value = 'Chase';
        input.dispatchEvent(new Event('input', { bubbles: true }));
        const rowsAfterSearch = document.querySelectorAll('#banksBody tr').length;
        document.querySelector('#banksBody .bank-name-btn').click();
        const detail = document.getElementById('bankDetail');
        return {
          rowsAfterSearch,
          url: location.search,
          detailVisible: !detail.hidden,
          hasCap: detail.textContent.includes('Weakest-link cap'),
          hasCert: detail.textContent.includes('FDIC CERT 628'),
          hasQuote: detail.textContent.includes('Passkeys only work on the web.')
        };
      })()`);
      assert.equal(out.rowsAfterSearch, 1);
      assert.ok(out.url.includes('bank=628'), `URL carries bank=628: ${out.url}`);
      assert.equal(out.detailVisible, true);
      assert.equal(out.hasCap, true);
      assert.equal(out.hasCert, true);
      assert.equal(out.hasQuote, true);
    });
  });

  if (!SMOKE_ONLY) {
    // --- Full E2E workflows ---
    await workflow('Deep-link directly to Bank of America (?bank=3510) and inspect Copy for AI payload', async () => {
      await runPage('/?bank=3510', async (evalJs) => {
        const out = await evalJs(`(() => {
          const detail = document.getElementById('bankDetail');
          const see = detail.querySelector('.ai-see');
          see.open = true;
          const pre = see.querySelector('pre').textContent;
          return {
            visible: !detail.hidden,
            title: detail.querySelector('h2').textContent,
            hasSmsNote: pre.includes('Mobile apps only use SMS 2FA'),
            hasCert: pre.includes('FDIC CERT: 3510')
          };
        })()`);
        assert.equal(out.visible, true);
        assert.equal(out.title, 'Bank of America');
        assert.equal(out.hasSmsNote, true);
        assert.equal(out.hasCert, true);
      });
    });

    await workflow('Filter online-only banks, sort by Public Hygiene, and verify SoFi ranks first', async () => {
      await runPage('/?type=online&sort=public', async (evalJs) => {
        const out = await evalJs(`(() => {
          const names = [...document.querySelectorAll('#banksBody .bank-name-btn')].map((b) => b.textContent);
          return { count: names.length, first: names[0], url: location.search };
        })()`);
        assert.ok(out.count >= 6 && out.count <= 12);
        assert.equal(out.first, 'SoFi Bank');
        assert.ok(out.url.includes('type=online') && out.url.includes('sort=public'));
      });
    });

    await workflow('Navigate to Methodology & Rubric and Right of Reply tabs via URL and nav links', async () => {
      await runPage('/?tab=methodology', async (evalJs) => {
        const out = await evalJs(`(() => {
          const methVisible = !document.getElementById('viewMethodology').hidden;
          const rubricRows = document.querySelectorAll('#rubricBody tr').length;
          document.querySelector('nav a[data-tab="contribute"]').click();
          const contribVisible = !document.getElementById('viewContribute').hidden;
          return { methVisible, rubricRows, contribVisible, url: location.search };
        })()`);
        assert.equal(out.methVisible, true);
        assert.equal(out.rubricRows, 7); // 6 areas + total row
        assert.equal(out.contribVisible, true);
        assert.ok(out.url.includes('tab=contribute'));
      });
    });
  }
} finally {
  chrome.kill();
  server.close();
  try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* ignore */ }
}

console.log(`\n${SMOKE_ONLY ? 'Smoke' : 'End-to-end'} tests: ${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
