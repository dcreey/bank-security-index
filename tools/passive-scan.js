#!/usr/bin/env node
// Strictly passive public technical scanner for ALL U.S. banks in data/roster.json (~4,100 active FDIC institutions).
// Deduplicates by unique (domain, emailDomain) pair so shared domains are scanned once.
// Inspects ONLY:
// - Public DNS on the registrable emailDomain (SPF, DMARC, BIMI, MTA-STS, CAA, DNSSEC AD flag)
// - Passive port-443 TLS handshake via Node 24 OpenSSL 3.5 (TLS protocol, cipher, post-quantum X25519MLKEM768, exact TLS cert errors)
// - Multi-hop passive HTTP -> HTTPS redirect (up to 4 hops) and public homepage security headers
// - Standard RFC /.well-known/ files (RFC 9116 security.txt, W3C change-password redirect, passkey-endpoints)
// Includes an automatic low-concurrency 2nd-pass retry for transient timeouts.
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
  parseSecurityTxt,
  isValidChangePasswordRedirect
} = require('../lib/parsers');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const OUT_PATH = path.join(ROOT, 'data/passive-scans.json');
const CHECKPOINT_PATH = path.join(ROOT, 'cache/scan-checkpoint.json');
const UA = 'UsefulAILab-BankSecurityIndex-PassiveCheck/1.0 (+https://bank-security.usefulailab.org)';

const CONCURRENCY = Number(process.env.SCAN_CONCURRENCY || 48);
const DOH_CONCURRENCY = 12;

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

async function resolveTxtSafe(host, timeoutMs = 4500) {
  try {
    const rows = await Promise.race([
      dns.resolveTxt(host),
      new Promise((_, rej) => setTimeout(() => rej(new Error('dns timeout')), timeoutMs))
    ]);
    return rows.map((parts) => parts.join(''));
  } catch {
    return [];
  }
}

async function resolveCaaSafe(host, timeoutMs = 4500) {
  try {
    return await Promise.race([
      dns.resolveCaa(host),
      new Promise((_, rej) => setTimeout(() => rej(new Error('dns timeout')), timeoutMs))
    ]);
  } catch {
    return [];
  }
}

async function checkDnssec(domain, timeoutMs = 5000) {
  return withDohSlot(async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A&do=1`, {
          headers: { Accept: 'application/dns-json', 'User-Agent': UA },
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (res.status === 429 && attempt === 0) {
          await new Promise((r) => setTimeout(r, 450));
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

/** Follows up to 4 passive HTTP hops starting from http://<domain>/ to detect multi-hop HTTP -> HTTPS redirects accurately.
 *  Returns { status, redirectsToHttps: true | false | null, finalUrl }.
 *  - true: redirect chain cleanly transitions to https://
 *  - false: server answered 2xx over unencrypted HTTP without redirecting to HTTPS
 *  - null: WAF block (403/429), 5xx, 404, or network timeout (unverified, not penalized as unencrypted HTTP) */
async function checkHttpRedirect(domain, timeoutMs = 5500) {
  let url = `http://${domain}/`;
  let firstStatus = null;
  for (let hop = 0; hop < 4; hop++) {
    const r = await fetchQuiet(url, { redirect: 'manual', timeout: timeoutMs });
    if (hop === 0) firstStatus = r.status;
    if (!r.status) return { status: firstStatus, redirectsToHttps: null, finalUrl: url };
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      let next;
      try { next = new URL(r.headers.location, url); } catch { return { status: firstStatus, redirectsToHttps: null, finalUrl: url }; }
      if (next.protocol === 'https:') {
        return { status: firstStatus, redirectsToHttps: true, finalUrl: next.href };
      }
      if (next.href === url) return { status: firstStatus, redirectsToHttps: null, finalUrl: url };
      url = next.href;
      continue;
    }
    if (r.status >= 200 && r.status < 300) {
      return { status: firstStatus, redirectsToHttps: false, finalUrl: url };
    }
    // 403/429/404/5xx on port 80 -> WAF or error, cannot confirm unencrypted site serving
    return { status: firstStatus, redirectsToHttps: null, finalUrl: url };
  }
  return { status: firstStatus, redirectsToHttps: null, finalUrl: url };
}

function tlsConnectOnce(host, extraOpts = {}, timeoutMs = 5000) {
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
        done({ ok: true, protocol, cipher: cipherObj ? cipherObj.name : null, keyExchange, error: null });
      });
    } catch (e) {
      done({ ok: false, error: e.code || e.message || 'TLS_ERROR' });
      return;
    }
    sock.setTimeout(timeoutMs, () => { sock.destroy(); done({ ok: false, error: 'TIMEOUT' }); });
    sock.on('error', (e) => { done({ ok: false, error: e.code || e.message || 'TLS_ERROR' }); });
  });
}

async function probeTls(domain, timeoutMs = 5000) {
  const errors = [];
  const hosts = domain.split('.').length > 2 ? [domain, `www.${domain}`] : [`www.${domain}`, domain];
  for (const host of hosts) {
    let base = await tlsConnectOnce(host, {}, timeoutMs);
    // Retry over IPv4 explicitly when default dual-stack connect times out or has no route (avoids broken AAAA routes)
    if (!base.ok && /^(?:TIMEOUT|ENETUNREACH|EHOSTUNREACH)$/.test(base.error)) {
      base = await tlsConnectOnce(host, { family: 4 }, timeoutMs + 2500);
    }
    if (base.ok && base.protocol) {
      let postQuantum = false;
      let keyExchange = base.keyExchange;
      const pqChecked = true;
      if (base.protocol === 'TLSv1.3') {
        const pq = await tlsConnectOnce(host, { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' }, timeoutMs);
        if (pq.ok && pq.protocol === 'TLSv1.3') {
          postQuantum = true;
          keyExchange = 'X25519MLKEM768';
        }
      }
      return {
        protocol: base.protocol,
        cipher: base.cipher,
        tlsGroup: keyExchange,
        postQuantum,
        pqChecked,
        error: null,
        method: 'node-tls-pq',
        host
      };
    }
    if (base.error) errors.push(base.error);
  }
  // Prefer concrete cert error over ENOTFOUND on www.
  const certErr = errors.find((e) => /CERT|UNABLE_TO_VERIFY|SELF_SIGNED|HOSTNAME|ALTNAME/i.test(e));
  return {
    protocol: null,
    cipher: null,
    tlsGroup: null,
    postQuantum: false,
    pqChecked: false,
    error: certErr || errors[errors.length - 1] || 'FAILED',
    method: 'failed',
    host: null
  };
}

async function scanTarget(target, scannedDate, opts = {}) {
  const domain = target.domain;
  const emailDomain = target.emailDomain || domain;
  const dnsTimeout = opts.dnsTimeout || 4500;
  const httpTimeout = opts.httpTimeout || 6000;
  const tlsTimeout = opts.tlsTimeout || 5000;

  // 1. Passive DNS on the registrable emailDomain (apex)
  const [rootTxt, dmarcTxt, bimiTxt, mtaStsTxt, caaRecs, dnssec] = await Promise.all([
    resolveTxtSafe(emailDomain, dnsTimeout),
    resolveTxtSafe(`_dmarc.${emailDomain}`, dnsTimeout),
    resolveTxtSafe(`default._bimi.${emailDomain}`, dnsTimeout),
    resolveTxtSafe(`_mta-sts.${emailDomain}`, dnsTimeout),
    resolveCaaSafe(emailDomain, dnsTimeout),
    checkDnssec(emailDomain, dnsTimeout + 500)
  ]);

  let mtaStsPolicy = null;
  if (mtaStsTxt.length) {
    const r = await fetchQuiet(`https://mta-sts.${emailDomain}/.well-known/mta-sts.txt`, { readBody: true, timeout: httpTimeout });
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

  // 2. Passive multi-hop HTTP -> HTTPS redirect, public homepage headers, and TLS handshake
  const firstHttpsHost = domain.split('.').length > 2 ? domain : `www.${domain}`;
  const altHttpsHost = firstHttpsHost === domain ? `www.${domain}` : domain;

  const [httpRes, httpsPrimaryTry, tlsInfo] = await Promise.all([
    checkHttpRedirect(domain, httpTimeout),
    fetchQuiet(`https://${firstHttpsHost}/`, { timeout: httpTimeout }),
    probeTls(domain, tlsTimeout)
  ]);

  let primaryHttps = httpsPrimaryTry;
  if (!httpsPrimaryTry.status || !httpsPrimaryTry.headers['strict-transport-security']) {
    const httpsAlt = await fetchQuiet(`https://${altHttpsHost}/`, { timeout: httpTimeout });
    const scoreResp = (r) => (r.status ? 1 : 0) + (r.headers['strict-transport-security'] ? 4 : 0) + (r.ok ? 2 : 0);
    if (scoreResp(httpsAlt) > scoreResp(httpsPrimaryTry)) primaryHttps = httpsAlt;
  }

  let headers = parseSecurityHeaders(primaryHttps.headers);
  let headersObserved = Boolean(primaryHttps.status && primaryHttps.status >= 200 && primaryHttps.status < 400);
  // Polite passive fallback when homepage WAF returns 403/429: check /robots.txt (explicitly intended for bots)
  // to observe site-wide HSTS and browser security headers without spoofing a browser or bypassing bot checks.
  if (!headersObserved && tlsInfo.protocol && (!primaryHttps.status || primaryHttps.status === 403 || primaryHttps.status === 429)) {
    const robotsHost = tlsInfo.host || firstHttpsHost;
    const rob = await fetchQuiet(`https://${robotsHost}/robots.txt`, { timeout: 4500 });
    if (rob.status && rob.status >= 200 && rob.status < 400) {
      const robHeaders = parseSecurityHeaders(rob.headers);
      if (robHeaders.hsts.present || robHeaders.hasNosniff || robHeaders.hasFrameProtection || robHeaders.hasCsp) {
        primaryHttps = { ...primaryHttps, status: rob.status, url: rob.url, headers: rob.headers };
        headers = robHeaders;
        headersObserved = true;
      }
    }
  }

  // 3. Strictly passive /.well-known/ checks (only when TLS connected cleanly)
  let secChosen = { present: false, valid: false, expired: false, malformedExpires: false, invalidContactScheme: false, contacts: [], expires: null, policy: null, url: null };
  let changePasswordPresent = false;
  let changePasswordStatus = null;
  let changePasswordLocation = null;
  let passkeyEndpointsPresent = false;
  let passkeyEndpointsStatus = null;

  if (tlsInfo.protocol) {
    const host = tlsInfo.host || firstHttpsHost;
    const chgUrl = `https://${host}/.well-known/change-password`;
    const [secTxtRes, chgPwd, pkEndp] = await Promise.all([
      fetchQuiet(`https://${host}/.well-known/security.txt`, { readBody: true, timeout: 5000 }),
      fetchQuiet(chgUrl, { redirect: 'manual', timeout: 4500 }),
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
    changePasswordLocation = chgPwd.headers.location || null;
    changePasswordPresent = isValidChangePasswordRedirect(chgPwd.status, changePasswordLocation, chgUrl);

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
    emailDomain,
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
      httpStatus: httpRes.status,
      httpRedirectsToHttps: httpRes.redirectsToHttps,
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
      changePassword: { present: changePasswordPresent, status: changePasswordStatus, location: changePasswordPresent ? changePasswordLocation : null },
      passkeyEndpoints: { present: passkeyEndpointsPresent, status: passkeyEndpointsStatus }
    }
  };
}

function needsRetry(res) {
  if (!res) return true;
  if (res.dns && res.dns.dnssec && res.dns.dnssec.validated === null) return true;
  if (res.web && res.web.tls && !res.web.tls.protocol && /TIMEOUT|ECONNRESET|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH/i.test(res.web.tls.error || '')) return true;
  if (res.web && res.web.tls && res.web.tls.protocol && res.web.httpsStatus === null) return true;
  return false;
}

async function main() {
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const resume = process.argv.includes('--resume');
  const onlyMissing = process.argv.includes('--only-missing');
  const retryTimeouts = process.argv.includes('--retry-timeouts');
  // --domains a.com,b.com: scan just these (still in the roster), keeping every other saved scan as it is.
  const domainsArg = process.argv.indexOf('--domains');
  const onlyDomains = domainsArg >= 0 ? new Set(String(process.argv[domainsArg + 1] || '').split(',').filter(Boolean)) : null;
  const scannedAt = new Date().toISOString();
  const scannedDate = scannedAt.slice(0, 10);

  const targetsByDomain = new Map();
  for (const b of roster.banks) {
    if (!targetsByDomain.has(b.domain)) {
      targetsByDomain.set(b.domain, { domain: b.domain, emailDomain: b.emailDomain || b.domain });
    }
  }
  const allTargets = [...targetsByDomain.values()];

  let results = {};
  let saved = null;
  if ((onlyMissing || retryTimeouts || onlyDomains) && fs.existsSync(OUT_PATH)) {
    try {
      saved = JSON.parse(fs.readFileSync(OUT_PATH, 'utf8'));
      const existing = saved.domains || {};
      // Keep only domains still in the active roster
      for (const t of allTargets) {
        if (existing[t.domain]) {
          if (onlyDomains && onlyDomains.has(t.domain)) continue;
          if (retryTimeouts && needsRetry(existing[t.domain])) continue;
          results[t.domain] = existing[t.domain];
        }
      }
      console.log(`Reusing ${Object.keys(results).length} existing domain scans (${onlyDomains ? '--domains' : retryTimeouts ? '--retry-timeouts' : '--only-missing'})...`);
    } catch { results = {}; }
  }
  if (resume && fs.existsSync(CHECKPOINT_PATH)) {
    try {
      const cp = JSON.parse(fs.readFileSync(CHECKPOINT_PATH, 'utf8')).domains || {};
      Object.assign(results, cp);
      console.log(`Resuming from checkpoint with ${Object.keys(results).length} completed domains...`);
    } catch { /* ignore */ }
  }

  const todo = allTargets.filter((t) => (onlyDomains ? onlyDomains.has(t.domain) : !results[t.domain]));
  console.log(`Running strictly passive public scans for ${todo.length} unique domains (${roster.banks.length} FDIC banks, concurrency=${CONCURRENCY})...`);

  const startMs = Date.now();
  let doneCount = Object.keys(results).length;
  const total = allTargets.length;
  fs.mkdirSync(path.dirname(CHECKPOINT_PATH), { recursive: true });

  let idx = 0;
  const workers = Array.from({ length: Math.min(CONCURRENCY, todo.length || 1) }, async () => {
    while (idx < todo.length) {
      const target = todo[idx++];
      results[target.domain] = await scanTarget(target, scannedDate);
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

  // Automatic 2nd-pass retry for transient timeouts at lower concurrency and longer timeouts
  const retryTargets = (onlyDomains ? todo : allTargets).filter((t) => needsRetry(results[t.domain]));
  if (retryTargets.length > 0 && retryTargets.length <= 500) {
    console.log(`Retrying ${retryTargets.length} domains with transient timeouts (concurrency=12, timeout=8.5s)...`);
    let rIdx = 0;
    const retryWorkers = Array.from({ length: Math.min(12, retryTargets.length) }, async () => {
      while (rIdx < retryTargets.length) {
        const target = retryTargets[rIdx++];
        const retried = await scanTarget(target, scannedDate, { dnsTimeout: 7500, httpTimeout: 8500, tlsTimeout: 8500 });
        const prev = results[target.domain];
        // Keep whichever pass observed more concrete signal
        const scoreObs = (r) => (r.web.tls.protocol ? 4 : 0) + (r.web.httpsStatus ? 2 : 0) + (r.dns.dnssec.validated !== null ? 1 : 0) + (r.dns.spf.present ? 1 : 0);
        if (scoreObs(retried) >= scoreObs(prev)) results[target.domain] = retried;
      }
    });
    await Promise.all(retryWorkers);
  }

  const out = {
    schemaVersion: '2.1.0',
    scannedAt: onlyDomains && saved ? saved.scannedAt : scannedAt,
    scannedDate: onlyDomains && saved ? saved.scannedDate : scannedDate,
    domainCount: Object.keys(results).length,
    methodologyNote: 'Strictly passive public checks only: public DNS records on the registrable email domain, passive TLS handshake on port 443, multi-hop public homepage HTTPS redirect and response headers, and RFC /.well-known/ files. Never probes login forms, credentials, or private portals.',
    domains: results
  };
  writeLinePerEntryJson(OUT_PATH, out);
  try { fs.unlinkSync(CHECKPOINT_PATH); } catch { /* ignore */ }
  const mb = (fs.statSync(OUT_PATH).size / (1024 * 1024)).toFixed(2);
  console.log(`Wrote ${OUT_PATH} (${out.domainCount} domains, ${mb} MB) in ${Math.round((Date.now() - startMs) / 1000)}s`);
}

main().catch((e) => { console.error(e); process.exit(1); });
