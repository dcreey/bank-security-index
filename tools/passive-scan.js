#!/usr/bin/env node
// Strictly passive public technical scanner for U.S. banks in data/roster.json.
// Inspects ONLY public DNS records (SPF, DMARC, BIMI, MTA-STS, CAA, DNSSEC), passive TLS handshake on port 443,
// public homepage HTTPS redirect & security headers, and standard RFC /.well-known/ files (security.txt,
// change-password, passkey-endpoints). NEVER probes login forms, credentials, or private portals.
// Zero npm dependencies (Node 22+); optionally uses local `openssl` if present to inspect TLS 1.3 key exchange groups
// (including post-quantum X25519MLKEM768), falling back cleanly to Node's built-in `tls.connect`.
'use strict';
const { execFile } = require('child_process');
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
  parseOpensslTls
} = require('../lib/parsers');

const ROOT = path.join(__dirname, '..');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const OUT_PATH = path.join(ROOT, 'data/passive-scans.json');
const UA = 'UsefulAILab-BankSecurityIndex-PassiveCheck/1.0 (+https://bank-security.usefulailab.org)';

async function resolveTxtSafe(host) {
  try {
    const rows = await dns.resolveTxt(host);
    return rows.map((parts) => parts.join(''));
  } catch {
    return [];
  }
}

async function resolveCaaSafe(host) {
  try {
    return await dns.resolveCaa(host);
  } catch {
    return [];
  }
}

async function checkDnssec(domain) {
  // Standard passive DNS-over-HTTPS query checking the DNSSEC Authenticated Data (AD) flag
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A&do=1`, {
      headers: { Accept: 'application/dns-json', 'User-Agent': UA },
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) return { validated: null, error: `HTTP ${res.status}` };
    const j = await res.json();
    return { validated: Boolean(j.AD), status: j.Status };
  } catch (e) {
    return { validated: null, error: e.message };
  }
}

async function fetchQuiet(url, opts = {}) {
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      redirect: opts.redirect || 'follow',
      headers: { 'User-Agent': UA, Accept: opts.accept || '*/*' },
      signal: AbortSignal.timeout(opts.timeout || 10000)
    });
    const headers = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const body = opts.readBody ? (await res.text()).slice(0, opts.maxBytes || 16384) : null;
    return { ok: res.ok, status: res.status, url: res.url, headers, body, error: null };
  } catch (e) {
    return { ok: false, status: null, url, headers: {}, body: null, error: e.message };
  }
}

function runOpenssl(host, extraArgs) {
  return new Promise((resolve) => {
    const child = execFile(
      'openssl',
      ['s_client', '-connect', `${host}:443`, '-servername', host, ...extraArgs, '-brief'],
      { timeout: 10000, maxBuffer: 256 * 1024 },
      (err, stdout, stderr) => {
        const combined = `${stdout || ''}\n${stderr || ''}`;
        const parsed = parseOpensslTls(combined);
        if (parsed.protocol) resolve({ ...parsed, method: 'openssl', host });
        else resolve(null);
      }
    );
    try { child.stdin.end(); } catch { /* ignore */ }
  });
}

async function probeTlsOpenssl(host) {
  const pq = await runOpenssl(host, ['-groups', 'X25519MLKEM768:X25519:prime256v1']);
  if (pq && pq.protocol) return pq;
  return runOpenssl(host, []);
}

function probeTlsNode(host) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => { if (!settled) { settled = true; resolve(val); } };
    const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: true }, () => {
      const protocol = sock.getProtocol ? sock.getProtocol() : null;
      const cipherObj = sock.getCipher ? sock.getCipher() : null;
      const eph = sock.getEphemeralKeyInfo ? sock.getEphemeralKeyInfo() : null;
      const keyExchange = eph && eph.name ? `${eph.type || ''} ${eph.name}`.trim() : null;
      sock.end();
      done({
        protocol,
        cipher: cipherObj ? cipherObj.name : null,
        keyExchange,
        postQuantum: Boolean(keyExchange && /MLKEM|KYBER/i.test(keyExchange)),
        method: 'node-tls',
        host
      });
    });
    sock.setTimeout(9000, () => { sock.destroy(); done(null); });
    sock.on('error', () => { done(null); });
  });
}

async function probeTls(domain) {
  for (const host of [`www.${domain}`, domain]) {
    const o = await probeTlsOpenssl(host);
    if (o && o.protocol) return o;
    const n = await probeTlsNode(host);
    if (n && n.protocol) return n;
  }
  return { protocol: null, cipher: null, keyExchange: null, postQuantum: false, method: 'failed', host: null };
}

async function scanBank(bank, scannedDate) {
  const domain = bank.domain;

  // 1. Passive DNS checks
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
    const r = await fetchQuiet(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { readBody: true, timeout: 8000 });
    if (r.ok && r.body) mtaStsPolicy = r.body;
  }

  const spf = parseSpf(rootTxt);
  const dmarc = parseDmarc(dmarcTxt);
  const bimi = parseBimi(bimiTxt);
  const mtaSts = parseMtaSts(mtaStsTxt, mtaStsPolicy);
  const caa = {
    present: caaRecs.length > 0,
    issuers: [...new Set(caaRecs.map((c) => c.issue || c.issuewild).filter(Boolean))].slice(0, 6)
  };

  // 2. Passive HTTP -> HTTPS redirect & public homepage security headers + TLS handshake
  const [httpCheck, httpsWww, httpsRoot, tlsInfo] = await Promise.all([
    fetchQuiet(`http://${domain}/`, { redirect: 'manual', timeout: 8000 }),
    fetchQuiet(`https://www.${domain}/`, { timeout: 10000 }),
    fetchQuiet(`https://${domain}/`, { timeout: 10000 }),
    probeTls(domain)
  ]);

  const loc = httpCheck.headers.location || '';
  const httpRedirectsToHttps = Boolean(
    httpCheck.status && httpCheck.status >= 300 && httpCheck.status < 400 && /^https:\/\//i.test(loc)
  );
  // Prefer the response that returned 200 or HSTS (some banks serve Akamai 403 to non-browser UAs on root but still send HSTS/security headers!)
  const pickHttps = (a, b) => {
    const scoreResp = (r) => (r.status ? 1 : 0) + (r.headers['strict-transport-security'] ? 4 : 0) + (r.ok ? 2 : 0);
    return scoreResp(a) >= scoreResp(b) ? a : b;
  };
  const primaryHttps = pickHttps(httpsWww, httpsRoot);
  const headers = parseSecurityHeaders(primaryHttps.headers);
  const headersObserved = Boolean(primaryHttps.status && primaryHttps.status >= 200 && primaryHttps.status < 400);

  // 3. Strictly passive /.well-known/ checks (RFC 9116 security.txt, W3C change-password, passkey-endpoints)
  const [secTxtWww, secTxtRoot, chgPwd, pkEndpoints] = await Promise.all([
    fetchQuiet(`https://www.${domain}/.well-known/security.txt`, { readBody: true, timeout: 8000 }),
    fetchQuiet(`https://${domain}/.well-known/security.txt`, { readBody: true, timeout: 8000 }),
    fetchQuiet(`https://www.${domain}/.well-known/change-password`, { redirect: 'manual', timeout: 8000 }),
    fetchQuiet(`https://www.${domain}/.well-known/passkey-endpoints`, { readBody: true, timeout: 8000 })
  ]);

  const parsedSecWww = secTxtWww.ok ? parseSecurityTxt(secTxtWww.body, scannedDate) : null;
  const parsedSecRoot = secTxtRoot.ok ? parseSecurityTxt(secTxtRoot.body, scannedDate) : null;
  const secChosen = (parsedSecWww && parsedSecWww.present)
    ? { ...parsedSecWww, url: `https://www.${domain}/.well-known/security.txt` }
    : (parsedSecRoot && parsedSecRoot.present)
      ? { ...parsedSecRoot, url: `https://${domain}/.well-known/security.txt` }
      : { present: false, valid: false, expired: false, contacts: [], expires: null, policy: null, canonical: null, hasEncryption: false, url: null };

  const changePasswordPresent = Boolean(
    chgPwd.status && ((chgPwd.status >= 200 && chgPwd.status < 300) || (chgPwd.status >= 300 && chgPwd.status < 400 && chgPwd.headers.location && !/404|not-found|error/i.test(chgPwd.headers.location)))
  );

  let passkeyEndpointsPresent = false;
  if (pkEndpoints.ok && pkEndpoints.body) {
    try {
      const parsed = JSON.parse(pkEndpoints.body);
      if (parsed && typeof parsed === 'object' && (parsed.enroll || parsed.manage)) passkeyEndpointsPresent = true;
    } catch { /* not valid passkey-endpoints JSON */ }
  }

  return {
    cert: bank.cert,
    domain,
    scannedDate,
    dns: { spf, dmarc, bimi, mtaSts, caa, dnssec },
    web: {
      httpStatus: httpCheck.status,
      httpRedirectsToHttps: httpCheck.status ? httpRedirectsToHttps : null,
      httpsStatus: primaryHttps.status,
      httpsUrl: primaryHttps.url,
      headersObserved,
      tls: tlsInfo,
      headers
    },
    wellKnown: {
      securityTxt: secChosen,
      changePassword: { present: changePasswordPresent, status: chgPwd.status, location: chgPwd.headers.location || null },
      passkeyEndpoints: { present: passkeyEndpointsPresent, status: pkEndpoints.status }
    }
  };
}

async function main() {
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const scannedAt = new Date().toISOString();
  const scannedDate = scannedAt.slice(0, 10);
  console.log(`Running strictly passive public scans for ${roster.banks.length} banks...`);

  // Bounded concurrency (4 at a time) so scans stay polite and fast
  const results = {};
  const queue = [...roster.banks];
  const workers = Array.from({ length: 4 }, async () => {
    while (queue.length) {
      const bank = queue.shift();
      const res = await scanBank(bank, scannedDate);
      results[String(bank.cert)] = res;
      const d = res.dns;
      const w = res.web;
      const st = res.wellKnown.securityTxt;
      console.log(
        `  ${bank.brand.padEnd(28)} DMARC:${d.dmarc.policy.padEnd(10)} SPF:${d.spf.mechanism.padEnd(8)} ` +
        `BIMI:${d.bimi.hasAuthority ? 'VMC' : d.bimi.present ? 'yes' : '-  '} ` +
        `TLS:${(w.tls.protocol || '?').padEnd(7)} PQ:${w.tls.postQuantum ? 'YES' : 'no '} ` +
        `HSTS:${w.headers.hsts.present ? 'yes' : 'no '} sec.txt:${st.valid ? 'valid' : st.present ? 'exp' : 'no'}`
      );
    }
  });
  await Promise.all(workers);

  const out = {
    schemaVersion: '1.0.0',
    scannedAt,
    scannedDate,
    methodologyNote: 'Strictly passive public checks only: public DNS records, passive TLS handshake on port 443, public homepage HTTPS redirect and response headers, and RFC /.well-known/ files. Never probes login forms, credentials, or private portals.',
    banks: results
  };
  fs.writeFileSync(OUT_PATH, JSON.stringify(out, null, 2) + '\n');
  console.log(`Wrote ${OUT_PATH}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
