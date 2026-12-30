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

// Enforce production _headers CSP during E2E tests so CSP regressions are caught in CI.
const CSP_HEADER = (() => {
  const hdrPath = path.join(DIST, '_headers');
  if (!fs.existsSync(hdrPath)) return null;
  const m = /Content-Security-Policy:\s*(.+)/i.exec(fs.readFileSync(hdrPath, 'utf8'));
  return m ? m[1].trim() : null;
})();

const server = http.createServer((req, res) => {
  const f = resolveFile(new URL(req.url, 'http://127.0.0.1').pathname);
  if (!f) { res.writeHead(404); res.end('not found'); return; }
  const headers = { 'content-type': TYPES[path.extname(f)] || 'application/octet-stream', 'cache-control': 'no-store' };
  if (CSP_HEADER && path.extname(f) === '.html') headers['content-security-policy'] = CSP_HEADER;
  res.writeHead(200, headers);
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

async function runPage(urlPath, fn, screen) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const errors = [];
  const onException = (m) => { if (m.sessionId === sessionId && m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.text); };
  listeners.add(onException);
  try {
    await send('Page.enable', {}, sessionId);
    await send('Runtime.enable', {}, sessionId);
    if (screen) await send('Emulation.setDeviceMetricsOverride', screen, sessionId);
    const loaded = waitEvent(sessionId, 'Page.loadEventFired');
    await send('Page.navigate', { url: ORIGIN + urlPath }, sessionId);
    assert.ok(await loaded, `page ${urlPath} finished loading`);
    const evalJs = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    };
    await evalJs(`new Promise((ok, fail) => {
      const stop = setTimeout(() => fail(new Error('timed out waiting for data')), 10000);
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
  await workflow('Load main index, verify nationwide FDIC+NCUA dataset paginates to 50 rows with stats and Copy for AI', async () => {
    await runPage('/', async (evalJs) => {
      const res = await evalJs(`({
        rows: document.querySelectorAll('#banksBody tr:not(.group-row)').length,
        firstGroup: document.querySelector('#banksBody tr').textContent,
        unknownOnFirstPage: document.querySelector('#banksBody').textContent.includes("We don't know yet"),
        stats: document.querySelectorAll('#statsBar .stat').length,
        meta: document.getElementById('resultMeta').textContent,
        hasAiBtn: Boolean(document.querySelector('#indexAiCopy .ai-btn')),
        askLinks: document.querySelectorAll('#indexAiCopy .ai-ask').length,
        findings: document.getElementById('keyFindings').textContent,
        undated: [...document.querySelectorAll('#banksBody tr:not(.group-row)')].filter((r) => {
          const d = r.querySelector('.entry-dates');
          return !d || !d.getClientRects().length || !/Website and email: (Checked|Last tried) \\w{3} \\d+, \\d{4}/.test(d.textContent);
        }).length
      })`);
      assert.equal(res.undated, 0, 'every row shows its own date without opening it');
      assert.equal(res.rows, 50);
      assert.match(res.findings, /2 let you turn off text codes.*Consumers Credit Union.*Citadel Credit Union/);
      assert.match(res.firstGroup, /^Passkey or security key/);
      assert.equal(res.unknownOnFirstPage, false, 'a bank with an unknown login is never listed first');
      assert.equal(res.stats, 6);
      assert.ok(/[78],\d{3} total/.test(res.meta), `expected >7,000 FDIC+NCUA institutions in meta: ${res.meta}`);
      assert.equal(res.hasAiBtn, true);
      assert.equal(res.askLinks, 4);
    });
  });

  await workflow('Search for Chase (CERT 628), load its detail shard, verify passkey quote and URL state', async () => {
    await runPage('/', async (evalJs) => {
      const out = await evalJs(`(async () => {
        const input = document.getElementById('qInput');
        input.value = '628';
        input.dispatchEvent(new Event('input', { bubbles: true }));
        const btn = [...document.querySelectorAll('#banksBody .bank-name-btn')].find((b) => b.textContent === 'Chase');
        btn.click();
        await new Promise((ok, fail) => {
          const stop = setTimeout(() => fail(new Error('timed out waiting for shard detail')), 6000);
          const tick = () => {
            const d = document.getElementById('bankDetail');
            if (!d.hidden && d.querySelector('h2')) { clearTimeout(stop); ok(true); }
            else setTimeout(tick, 40);
          };
          tick();
        });
        const detail = document.getElementById('bankDetail');
        return {
          url: location.search,
          title: detail.querySelector('h2').textContent,
          hasCert: detail.textContent.includes('FDIC CERT 628'),
          hasQuote: detail.textContent.includes('Passkeys make signing in faster and more secure')
        };
      })()`);
      assert.ok(out.url.includes('bank=628'), `URL carries bank=628: ${out.url}`);
      assert.equal(out.title, 'Chase');
      assert.equal(out.hasCert, true);
      assert.equal(out.hasQuote, true);
    });
  });

  await workflow('An institution we could not reach (Riverstone Bank) shows as not scanned, without a score', async () => {
    await runPage('/?bank=10641&q=10641&sort=score', async (evalJs) => {
      const out = await evalJs(`(async () => {
        await new Promise((ok, fail) => {
          const stop = setTimeout(() => fail(new Error('timed out waiting for Riverstone shard')), 6000);
          const tick = () => { if (document.querySelector('#bankDetail .detail-kpis')) { clearTimeout(stop); ok(true); } else setTimeout(tick, 40); };
          tick();
        });
        const see = document.querySelector('#bankDetail .ai-see');
        see.open = true;
        return { row: document.querySelector('#banksBody tr').textContent, detail: document.getElementById('bankDetail').textContent, copy: see.querySelector('pre').textContent };
      })()`);
      assert.ok(out.row.includes('Not scanned'), out.row);
      for (const text of [out.detail, out.copy]) {
        assert.ok(text.includes("couldn't reach the address on record"));
        assert.match(text, /We don’t know yet how this bank protects sign-ins/);
      }
      for (const text of [out.row, out.detail, out.copy]) assert.doesNotMatch(text, /null|undefined|NaN|\b0 ?\/ ?\d|No strong MFA cap|\/100/);
    });
  });

  if (!SMOKE_ONLY) {
    await workflow('Deep-link directly to Bank of America (?bank=3510) shard and inspect Copy for AI payload', async () => {
      await runPage('/?bank=3510', async (evalJs) => {
        const out = await evalJs(`(async () => {
          await new Promise((ok, fail) => {
            const stop = setTimeout(() => fail(new Error('timed out waiting for Bank of America shard')), 6000);
            const tick = () => {
              const d = document.getElementById('bankDetail');
              if (!d.hidden && d.querySelector('h2')) { clearTimeout(stop); ok(true); }
              else setTimeout(tick, 40);
            };
            tick();
          });
          const detail = document.getElementById('bankDetail');
          const see = detail.querySelector('.ai-see');
          see.open = true;
          const pre = see.querySelector('pre').textContent;
          return {
            title: detail.querySelector('h2').textContent,
            hasCap: detail.textContent.includes('Weakest-link cap'),
            leads: detail.querySelector('.login-answer').textContent,
            fallbackUnknown: detail.textContent.includes('We don’t know yet whether you can turn off weaker ways in') && pre.includes('Can text codes be turned off? We don’t know yet'),
            hasCert: pre.includes('FDIC CERT 3510')
          };
        })()`);
        assert.equal(out.title, 'Bank of America');
        assert.equal(out.hasCap, false);
        assert.match(out.leads, /^Signing inPasskey or security key/);
        assert.equal(out.fallbackUnknown, true);
        assert.equal(out.hasCert, true);
      });
    });

    await workflow('A bank with an unknown login (Vantage Bank Texas) leads with that, has no text-code warning, and old sort links still open', async () => {
      await runPage('/?bank=3405&q=Vantage%20Bank%20Texas&sort=public', async (evalJs) => {
        const out = await evalJs(`(async () => {
          await new Promise((ok, fail) => {
            const stop = setTimeout(() => fail(new Error('timed out waiting for Vantage shard')), 6000);
            const tick = () => { if (document.querySelector('#bankDetail .login-answer')) { clearTimeout(stop); ok(true); } else setTimeout(tick, 40); };
            tick();
          });
          const detail = document.getElementById('bankDetail');
          return {
            title: detail.querySelector('h2').textContent,
            leads: detail.querySelector('.login-answer').textContent,
            advice: detail.querySelector('.what-to-do').textContent,
            red: detail.querySelectorAll('.login-answer .bad, .detail-kpis .bad').length,
            sort: document.getElementById('sortSelect').value,
            row: document.querySelector('#banksBody tr').textContent
          };
        })()`);
        assert.equal(out.title, 'Vantage Bank Texas');
        assert.match(out.leads, /We don’t know yet how this bank protects sign-ins/);
        assert.equal(out.red, 0);
        assert.match(out.advice, /security settings.*still better than only a password.*number on your card.*cybersecurity agency.*Checked Dec/s);
        assert.equal(out.sort, 'setup');
        assert.doesNotMatch(out.row, /text codes/i);
      });
    });

    await workflow('On a phone, search is near the top and every bank shows its answers without scrolling sideways', async () => {
      await runPage('/', async (evalJs) => {
        const out = await evalJs(`(() => {
          const row = document.querySelector('#banksBody tr:not(.group-row)');
          const right = Math.max(...[...document.querySelectorAll('#banksBody *')].map((e) => e.getBoundingClientRect().right));
          return { width: innerWidth, page: document.documentElement.scrollWidth, right, search: document.getElementById('qInput').getBoundingClientRect().bottom + scrollY,
            label: getComputedStyle(row.children[1], '::before').content, answer: row.children[1].getClientRects().length };
        })()`);
        assert.equal(out.width, 375);
        assert.ok(out.page <= 375 && out.right <= 375, `sticks out: page ${out.page}, table ${out.right}`);
        assert.ok(out.search < 812, `search box ends at ${out.search}px, below the first screen`);
        assert.match(out.label, /How you can sign in/);
        assert.equal(out.answer, 1);
      }, { width: 375, height: 812, deviceScaleFactor: 1, mobile: true });
    });

    await workflow('Reset clears the filters, the order and the link', async () => {
      await runPage('/?state=TX&sort=name&q=first', async (evalJs) => {
        const out = await evalJs(`(() => {
          document.getElementById('resetBtn').click();
          return { url: location.search, state: document.getElementById('stateSelect').value, sort: document.getElementById('sortSelect').value, q: document.getElementById('qInput').value };
        })()`);
        assert.deepEqual(out, { url: '', state: 'all', sort: 'login', q: '' });
      });
    });

    await workflow('Search by short name: BofA and Citi come first, and Chime is explained as an app', async () => {
      await runPage('/?q=BofA', async (evalJs) => {
        const type = (q) => evalJs(`(() => {
          const i = document.getElementById('qInput');
          if (${JSON.stringify(q)}) { i.value = ${JSON.stringify(q)}; i.dispatchEvent(new Event('input', { bubbles: true })); }
          const n = document.getElementById('notBank');
          return { first: document.querySelector('#banksBody .bank-name-btn')?.textContent, note: n.hidden ? '' : n.textContent };
        })()`);
        assert.equal((await type('')).first, 'Bank of America');
        assert.equal((await type('Citi')).first, 'Citibank');
        const chime = await type('Chime');
        assert.match(chime.note, /isn't a bank.*The Bancorp Bank.*Stride Bank.*Checked \w+ \d+, \d{4}/);
        assert.equal((await type('Chase')).note, '');
      });
    });

    await workflow('Filter Texas banks (?state=TX) and paginate to page 2', async () => {
      await runPage('/?state=TX', async (evalJs) => {
        const out = await evalJs(`(() => {
          const stateVal = document.getElementById('stateSelect').value;
          const meta1 = document.getElementById('resultMeta').textContent;
          const nextBtn = document.querySelectorAll('#pagerTop button')[1];
          nextBtn.click();
          return {
            stateVal,
            meta1,
            meta2: document.getElementById('resultMeta').textContent,
            url: location.search
          };
        })()`);
        assert.equal(out.stateVal, 'TX');
        assert.ok(out.meta1.includes('Showing 1–50'));
        assert.ok(out.meta2.includes('Showing 51–100'));
        assert.ok(out.url.includes('state=TX') && out.url.includes('page=2'));
      });
    });

    await workflow('Filter NCUA credit unions (?inst=credit-union) and open Consumers Credit Union (?bank=ncua-68588)', async () => {
      await runPage('/?inst=credit-union&bank=ncua-68588', async (evalJs) => {
        const out = await evalJs(`(async () => {
          await new Promise((ok, fail) => {
            const stop = setTimeout(() => fail(new Error('timed out waiting for Consumers CU shard')), 6000);
            const tick = () => {
              const d = document.getElementById('bankDetail');
              if (!d.hidden && d.querySelector('h2')) { clearTimeout(stop); ok(true); }
              else setTimeout(tick, 40);
            };
            tick();
          });
          const detail = document.getElementById('bankDetail');
          return {
            instVal: document.getElementById('instSelect').value,
            title: detail.querySelector('h2').textContent,
            hasCharter: detail.textContent.includes('NCUA Charter 68588'),
            hasBadGap: detail.textContent.includes('We don’t know yet how this'),
            canTurnOff: detail.textContent.includes('Yes, if you choose to'),
            hasVerifyBox: Boolean(detail.querySelector('.verify-box'))
          };
        })()`);
        assert.equal(out.instVal, 'credit-union');
        assert.equal(out.title, 'Consumers Credit Union');
        assert.equal(out.hasCharter, true);
        assert.equal(out.hasBadGap, false);
        assert.equal(out.canTurnOff, true);
        assert.equal(out.hasVerifyBox, true);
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
        assert.equal(out.rubricRows, 6);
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
