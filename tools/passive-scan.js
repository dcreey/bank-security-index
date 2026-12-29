#!/usr/bin/env node
// Strictly passive public technical scanner for ALL U.S. banks in data/roster.json (~4,100 active FDIC institutions).
// Deduplicates by unique consumer domain so shared domains are scanned once.
// Inspects ONLY:
// - Public DNS (SPF, DMARC, BIMI, MTA-STS, CAA, DNSSEC AD flag)
// - Passive port-443 TLS handshake via Node 24 OpenSSL 3.5 (TLS protocol, cipher, and post-quantum X25519MLKEM768)
// - Passive HTTP -> HTTPS redirect and public homepage security headers
// - Standard RFC /.well-known/ files (security.txt, change-password, passkey-endpoints)
// NEVER probes login forms, credentials, or private portals. Zero npm dependencies (Node 22+).
'use strict';
const dns = require('dns').promises;
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const {
  parseSpf,
  parseDmarc,
  parseBimi,
  parseMtaSts,
  parseSecurityHeaders,
  parseSecurityTxt
} = require('../lib/parsers');

const ROOT = path.join(__dirname, '..');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const OUT_PATH = path.join(ROOT, 'data/passive-scans.json');
const CHECKPOINT_PATH = path.join(ROOT, 'cache/scan-checkpoint.json');
const UA = 'UsefulAILab-BankSecurityIndex-PassiveCheck/1.0 (+https://bank-security.usefulailab.org)';

const CONCURRENCY = Number(process.env.SCAN_CONCURRENCY || 48);
const DOH_CONCURRENCY = 12;

// Simple semaphore for Cloudflare DoH so we stay polite and avoid throttling
let dohActive = 0;
const dohQueue = [];
function withDohSlot(fn) {
  return new Promise((resolve, reject) => {
    const run = async () => {
      dohActive++;
      try { resolve(await fn()); } catch (e) { reject(e); } finally {
        dohActive--;
        if (dohQueue.length) dohQueue.shift()();
      }
    };
    if (dohActive < DOH_CONCURRENCY) run();
    else dohQueue.push(run);
  });
}

async function resolveTxtSafe(host) {
  try {
    const rows = await Promise.race([
      dns.resolveTxt(host),
      new Promise((_, rej) => setTimeout(() => rej(new Error('dns timeout')), 4500))
    ]);
    return rows.map((parts) => parts.join(''));
  } catch {
    return [];
  }
}

async function resolveCaaSafe(host) {
  try {
    return await Promise.race([
      dns.resolveCaa(host),
      new Promise((_, rej) => setTimeout(() => rej(new Error('dns timeout')), 4500))
    ]);
  } catch {
    return [];
  }
}

async function checkDnssec(domain) {
  return withDohSlot(async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A&do=1`, {
          headers: { Accept: 'application/dns-json', 'User-Agent': UA },
          signal: AbortSignal.timeout(5000)
        });
        if (res.status === 429 && attempt === 0) {
          await new Promise((r) => setTimeout(r, 400));
          continue;
        }
        if (!res.ok) return { validated: null };
        const j = await res.json();
        return { validated: Boolean(j.AD) };
      } catch {
        if (attempt === 1) return { validated: null };
      }
    }
    return { validated: null };
  });
}

async function fetchQuiet(url, opts = {}) {
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      redirect: opts.redirect || 'follow',
      headers: { 'User-Agent': UA, Accept: opts.accept || '*/*' },
      signal: AbortSignal.timeout(opts.timeout || 6000)
    });
    const headers = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const body = opts.readBody ? (await res.text()).slice(0, opts.maxBytes || 8192) : null;
    return { ok: res.ok, status: res.status, url: res.url, headers, body };
  } catch {
    return { ok: false, status: null, url, headers: {}, body: null };
  }
}

function tlsConnectOnce(host, extraOpts = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => { if (!settled) { settled = true; resolve(val); } };
    let sock;
    try {
      sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: true, ...extraOpts }, () => {
        const protocol = sock.getProtocol ? sock.getProtocol() : null;
        const cipherObj = sock.getCipher ? sock.getCipher() : null;
        const eph = sock.getEphemeralKeyInfo ? sock.getEphemeralKeyInfo() : null;
        const keyExchange = eph && eph.name ? `${eph.type || ''} ${eph.name}`.trim() : null;
        sock.end();
        done({ ok: true, protocol, cipher: cipherObj ? cipherObj.name : null, keyExchange });
      });
    } catch {
      done({ ok: false });
      return;
    }
    sock.setTimeout(5000, () => { sock.destroy(); done({ ok: false }); });
    sock.on('error', () => { done({ ok: false }); });
  });
}

async function probeTls(domain) {
  for (const host of [`www.${domain}`, domain]) {
    const base = await tlsConnectOnce(host);
    if (base.ok && base.protocol) {
      let postQuantum = false;
      let keyExchange = base.keyExchange;
      let pqChecked = false;
      if (base.protocol === 'TLSv1.3') {
        pqChecked = true;
        const pq = await tlsConnectOnce(host, { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' });
        if (pq.ok && pq.protocol === 'TLSv1.3') {
          postQuantum = true;
          keyExchange = 'X25519MLKEM768';
        }
      } else {
        pqChecked = true;
      }
      return {
        protocol: base.protocol,
        cipher: base.cipher,
        keyExchange,
        postQuantum,
        pqChecked,
        method: 'node-tls-pq',
        host
      };
    }
  }
  return { protocol: null, cipher: null, keyExchange: null, postQuantum: false, pqChecked: false, method: 'failed', host: null };
}

async function scanDomain(domain, scannedDate) {
  // 1. Passive DNS
  const [rootTxt, dmarcTxt, bimiTxt, mtaStsTxt, caaRecs, dnssec] = await Promise.all([
    resolveTxtSafe(domain),
    resolveTxtSafe(`_dmarc.${domain}`),
    resolveTxtSafe(`default._bimi.${domain}`),
    resolveTxtSafe(`_mta-sts.${domain}`),
    resolveCaaSafe(domain),
    checkDnssec(domain)
  ]);

  let mtaStsPolicy = null;
  if (mtaStsTxt.length) {
    const r = await fetchQuiet(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { readBody: true, timeout: 5000 });
    if (r.ok && r.body) mtaStsPolicy = r.body;
  }

  const spf = parseSpf(rootTxt);
  const dmarc = parseDmarc(dmarcTxt);
  const bimi = parseBimi(bimiTxt);
  const mtaSts = parseMtaSts(mtaStsTxt, mtaStsPolicy);
  const caa = {
    present: caaRecs.length > 0,
    issuers: [...new Set(caaRecs.map((c) => c.issue || c.issuewild).filter(Boolean))].slice(0, 4)
  };

  // 2. Passive HTTP->HTTPS redirect, public homepage headers, and TLS handshake
  const [httpCheck, httpsWww, tlsInfo] = await Promise.all([
    fetchQuiet(`http://${domain}/`, { redirect: 'manual', timeout: 5500 }),
    fetchQuiet(`https://www.${domain}/`, { timeout: 6500 }),
    probeTls(domain)
  ]);

  // Only try apex https://<domain>/ if www failed or had no HSTS
  let primaryHttps = httpsWww;
  if (!httpsWww.status || !httpsWww.headers['strict-transport-security']) {
    const httpsRoot = await fetchQuiet(`https://${domain}/`, { timeout: 5500 });
    const scoreResp = (r) => (r.status ? 1 : 0) + (r.headers['strict-transport-security'] ? 4 : 0) + (r.ok ? 2 : 0);
    if (scoreResp(httpsRoot) > scoreResp(httpsWww)) primaryHttps = httpsRoot;
  }

  const loc = httpCheck.headers.location || '';
  const httpRedirectsToHttps = httpCheck.status
    ? Boolean(httpCheck.status >= 300 && httpCheck.status < 400 && /^https:\/\//i.test(loc))
    : null;
  const headers = parseSecurityHeaders(primaryHttps.headers);
  const headersObserved = Boolean(primaryHttps.status && primaryHttps.status >= 200 && primaryHttps.status < 400);

  // 3. Strictly passive /.well-known/ checks (only if TLS connected — skips unreachable hosts cleanly)
  let secChosen = { present: false, valid: false, expired: false, malformedExpires: false, contacts: [], expires: null, policy: null, url: null };
  let changePasswordPresent = false;
  let changePasswordStatus = null;
  let passkeyEndpointsPresent = false;
  let passkeyEndpointsStatus = null;

  if (tlsInfo.protocol) {
    const host = tlsInfo.host || `www.${domain}`;
    const [secTxtRes, chgPwd, pkEndp] = await Promise.all([
      fetchQuiet(`https://${host}/.well-known/security.txt`, { readBody: true, timeout: 5000 }),
      fetchQuiet(`https://${host}/.well-known/change-password`, { redirect: 'manual', timeout: 4500 }),
      fetchQuiet(`https://${host}/.well-known/passkey-endpoints`, { readBody: true, timeout: 4500 })
    ]);

    let parsedSec = secTxtRes.ok ? parseSecurityTxt(secTxtRes.body, scannedDate) : null;
    if (parsedSec && parsedSec.present) {
      secChosen = { ...parsedSec, url: `https://${host}/.well-known/security.txt` };
    } else if (host !== domain) {
      const secApex = await fetchQuiet(`https://${domain}/.well-known/security.txt`, { readBody: true, timeout: 4500 });
      parsedSec = secApex.ok ? parseSecurityTxt(secApex.body, scannedDate) : null;
      if (parsedSec && parsedSec.present) {
        secChosen = { ...parsedSec, url: `https://${domain}/.well-known/security.txt` };
      }
    }

    changePasswordStatus = chgPwd.status;
    changePasswordPresent = Boolean(
      chgPwd.status && ((chgPwd.status >= 200 && chgPwd.status < 300) || (chgPwd.status >= 300 && chgPwd.status < 400 && chgPwd.headers.location && !/404|not-found|error/i.test(chgPwd.headers.location)))
    );

    passkeyEndpointsStatus = pkEndp.status;
    if (pkEndp.ok && pkEndp.body) {
      try {
        const parsed = JSON.parse(pkEndp.body);
        if (parsed && typeof parsed === 'object' && (parsed.enroll || parsed.manage)) passkeyEndpointsPresent = true;
      } catch { /* not JSON */ }
    }
  }

  return {
    domain,
    scannedDate,
    dns: {
      spf: { present: spf.present, mechanism: spf.mechanism, record: spf.record ? spf.record.slice(0, 300) : null },
      dmarc: { present: dmarc.present, policy: dmarc.policy, subdomainPolicy: dmarc.subdomainPolicy, pct: dmarc.pct, record: dmarc.record ? dmarc.record.slice(0, 300) : null },
      bimi: { present: bimi.present, hasLogo: bimi.hasLogo, hasAuthority: bimi.hasAuthority, record: bimi.record ? bimi.record.slice(0, 300) : null },
      mtaSts: { present: mtaSts.present, mode: mtaSts.mode, record: mtaSts.record ? mtaSts.record.slice(0, 150) : null },
      caa,
      dnssec
    },
    web: {
      httpStatus: httpCheck.status,
      httpRedirectsToHttps,
      httpsStatus: primaryHttps.status,
      httpsUrl: primaryHttps.url,
      headersObserved,
      tls: tlsInfo,
      headers: {
        hsts: headers.hsts,
        hasCsp: headers.hasCsp,
        hasFrameProtection: headers.hasFrameProtection,
        hasNosniff: headers.hasNosniff,
        hasReferrerPolicy: headers.hasReferrerPolicy
      }
    },
    wellKnown: {
      securityTxt: secChosen,
      changePassword: { present: changePasswordPresent, status: changePasswordStatus },
      passkeyEndpoints: { present: passkeyEndpointsPresent, status: passkeyEndpointsStatus }
    }
  };
}

async function main() {
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const resume = process.argv.includes('--resume');
  const scannedAt = new Date().toISOString();
  const scannedDate = scannedAt.slice(0, 10);

  const uniqueDomains = [...new Set(roster.banks.map((b) => b.domain))];
  let results = {};
  if (resume && fs.existsSync(CHECKPOINT_PATH)) {
    try {
      results = JSON.parse(fs.readFileSync(CHECKPOINT_PATH, 'utf8')).domains || {};
      console.log(`Resuming from checkpoint with ${Object.keys(results).length} completed domains...`);
    } catch { results = {}; }
  }

  const todo = uniqueDomains.filter((d) => !results[d]);
  console.log(`Running strictly passive public scans for ${todo.length} unique domains (${roster.banks.length} FDIC banks, concurrency=${CONCURRENCY})...`);

  const startMs = Date.now();
  let doneCount = Object.keys(results).length;
  const total = uniqueDomains.length;
  fs.mkdirSync(path.dirname(CHECKPOINT_PATH), { recursive: true });

  let idx = 0;
  const workers = Array.from({ length: Math.min(CONCURRENCY, todo.length || 1) }, async () => {
    while (idx < todo.length) {
      const domain = todo[idx++];
      results[domain] = await scanDomain(domain, scannedDate);
      doneCount++;
      if (doneCount % 250 === 0 || doneCount === total) {
        const secs = Math.round((Date.now() - startMs) / 1000);
        const rate = secs > 0 ? Math.round((doneCount / secs) * 10) / 10 : doneCount;
        console.log(`  Scanned ${doneCount} / ${total} domains (${secs}s, ~${rate} domains/s)`);
        fs.writeFileSync(CHECKPOINT_PATH, JSON.stringify({ scannedDate, domains: results }));
      }
    }
  });
  await Promise.all(workers);

  const out = {
    schemaVersion: '2.0.0',
    scannedAt,
    scannedDate,
    domainCount: Object.keys(results).length,
    methodologyNote: 'Strictly passive public checks only: public DNS records, passive TLS handshake on port 443, public homepage HTTPS redirect and response headers, and RFC /.well-known/ files. Never probes login forms, credentials, or private portals.',
    domains: results
  };
  fs.writeFileSync(OUT_PATH, JSON.stringify(out) + '\n');
  try { fs.unlinkSync(CHECKPOINT_PATH); } catch { /* ignore */ }
  const mb = (fs.statSync(OUT_PATH).size / (1024 * 1024)).toFixed(2);
  console.log(`Wrote ${OUT_PATH} (${out.domainCount} domains, ${mb} MB) in ${Math.round((Date.now() - startMs) / 1000)}s`);
}

main().catch((e) => { console.error(e); process.exit(1); });
