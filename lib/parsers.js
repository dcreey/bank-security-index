// Pure parsers for passive DNS, TLS, HTTP headers, and /.well-known/ records.
'use strict';

function matchTxt(txtRecords, re) {
  return (txtRecords || []).map((r) => String(r).trim()).filter((r) => re.test(r));
}

const SPF_MECHS = [
  [/(?:^|\s)-all(?:\s|$)/i, 'hardfail'],
  [/(?:^|\s)~all(?:\s|$)/i, 'softfail'],
  [/(?:^|\s)\?all(?:\s|$)/i, 'neutral'],
  [/(?:^|\s)\+?all(?:\s|$)/i, 'passall'],
  [/(?:^|\s)redirect=/i, 'redirect']
];

function parseSpf(txtRecords) {
  const recs = matchTxt(txtRecords, /^v=spf1(\s|$)/i);
  if (!recs.length) return { present: false, record: null, mechanism: 'missing' };
  const record = recs[0];
  const hit = SPF_MECHS.find(([re]) => re.test(record));
  return { present: true, record, mechanism: hit ? hit[1] : 'other', duplicateCount: recs.length };
}

function parseTagList(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const m = /^\s*([a-zA-Z]+)\s*=\s*(.*?)\s*$/.exec(part);
    if (m) tags[m[1].toLowerCase()] = m[2].trim();
  }
  return tags;
}

function parseDmarc(txtRecords) {
  const recs = matchTxt(txtRecords, /^v=DMARC1\s*;/i);
  if (!recs.length) return { present: false, record: null, policy: 'missing', subdomainPolicy: null, pct: null, hasRua: false };
  const record = recs[0];
  const tags = parseTagList(record);
  const policy = (tags.p || 'missing').toLowerCase();
  const pctRaw = tags.pct ? parseInt(tags.pct, 10) : 100;
  return {
    present: true,
    record,
    policy: ['reject', 'quarantine', 'none'].includes(policy) ? policy : 'invalid',
    subdomainPolicy: tags.sp ? tags.sp.toLowerCase() : null,
    pct: Number.isFinite(pctRaw) ? Math.max(0, Math.min(100, pctRaw)) : 100,
    hasRua: Boolean(tags.rua)
  };
}

function parseBimi(txtRecords) {
  const recs = matchTxt(txtRecords, /^v=BIMI1\s*;/i);
  if (!recs.length) return { present: false, record: null, hasLogo: false, hasAuthority: false };
  const tags = parseTagList(recs[0]);
  return {
    present: true,
    record: recs[0],
    hasLogo: Boolean(tags.l && /^https:\/\//i.test(tags.l)),
    hasAuthority: Boolean(tags.a && /^https:\/\//i.test(tags.a))
  };
}

function parseMtaSts(txtRecords, policyText) {
  const recs = matchTxt(txtRecords, /^v=STSv1\s*;/i);
  const dnsPresent = recs.length > 0;
  if (!dnsPresent && !policyText) return { present: false, dnsPresent: false, mode: 'missing', maxAge: null, record: null };
  const modeMatch = policyText && /^\s*mode:\s*(enforce|testing|none)\s*$/im.exec(policyText);
  const ageMatch = policyText && /^\s*max_age:\s*(\d+)\s*$/im.exec(policyText);
  const mode = modeMatch ? modeMatch[1].toLowerCase() : 'missing';
  return {
    present: dnsPresent && (mode === 'enforce' || mode === 'testing'),
    dnsPresent,
    mode,
    maxAge: ageMatch ? parseInt(ageMatch[1], 10) : null,
    record: recs[0] || null
  };
}

function parseHsts(headerValue) {
  if (!headerValue) return { present: false, maxAge: 0, includeSubDomains: false, preload: false, raw: null };
  const raw = String(headerValue).trim();
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(raw);
  const maxAge = m ? parseInt(m[1], 10) : 0;
  const includeSubDomains = /(?:^|;)\s*includeSubDomains\b/i.test(raw);
  const preload = /(?:^|;)\s*preload\b/i.test(raw);
  return { present: maxAge > 0, maxAge, includeSubDomains, preload, raw };
}

function parseSecurityHeaders(headers) {
  const norm = {};
  for (const [k, v] of Object.entries(headers || {})) {
    norm[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  const get = (name) => (Object.prototype.hasOwnProperty.call(norm, name) ? norm[name] : null);
  const hsts = parseHsts(get('strict-transport-security'));
  const csp = get('content-security-policy');
  const xfo = get('x-frame-options');
  const xcto = get('x-content-type-options');
  const referrerPolicy = get('referrer-policy');
  const hasCsp = Boolean(csp && csp.trim().length > 0);
  const hasFrameProtection = Boolean(
    (xfo && /^(deny|sameorigin)/i.test(xfo.trim())) ||
    (csp && /frame-ancestors\s+[^;]+/i.test(csp))
  );
  const hasNosniff = Boolean(xcto && /nosniff/i.test(xcto));
  const hasReferrerPolicy = Boolean(referrerPolicy && referrerPolicy.trim().length > 0);
  return {
    hsts,
    hasCsp,
    hasFrameProtection,
    hasNosniff,
    hasReferrerPolicy,
    xFrameOptions: xfo || null,
    xContentTypeOptions: xcto || null,
    referrerPolicy: referrerPolicy || null,
    cspPresent: hasCsp
  };
}

function parseSecurityTxt(body, nowDate) {
  if (!body || typeof body !== 'string' || /<html[\s>]|<!doctype\s+html/i.test(body)) {
    return {
      present: false, valid: false, expired: false, malformedExpires: false, invalidContactScheme: false,
      contacts: [], expires: null, policy: null, canonical: null, hasEncryption: false
    };
  }
  const contacts = [];
  let expires = null;
  let policy = null;
  let canonical = null;
  let hasEncryption = false;
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([A-Za-z-]+):\s*(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();
    if (key === 'contact') contacts.push(val);
    else if (key === 'expires' && !expires) expires = val;
    else if (key === 'policy' && !policy) policy = val;
    else if (key === 'canonical' && !canonical) canonical = val;
    else if (key === 'encryption') hasEncryption = true;
  }
  const validContacts = contacts.filter((v) => /^(?:mailto:|https:\/\/|tel:)/i.test(v));
  const present = contacts.length > 0;
  let expired = false;
  let validExpires = false;
  let malformedExpires = false;
  if (expires) {
    // RFC 9116 requires RFC 3339 format (YYYY-MM-DDTHH:MM:SSZ or offset)
    const isoLike = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(expires);
    const ts = isoLike ? Date.parse(expires) : NaN;
    if (Number.isFinite(ts)) {
      validExpires = true;
      expired = ts < (nowDate ? new Date(nowDate).getTime() : Date.now());
    } else {
      malformedExpires = true;
    }
  }
  return {
    present,
    valid: validContacts.length > 0 && validExpires && !expired,
    expired,
    malformedExpires,
    invalidContactScheme: present && validContacts.length === 0,
    contacts: contacts.slice(0, 5),
    expires,
    policy,
    canonical,
    hasEncryption
  };
}

// Validates W3C /.well-known/change-password 3xx redirects, rejecting soft-404s, CMS admin paths, and catch-alls.
function isValidChangePasswordRedirect(status, location, baseUrl) {
  if (!status || status < 300 || status >= 400 || !location) return false;
  let target;
  try { target = new URL(location, baseUrl || 'https://example.com/.well-known/change-password'); } catch { return false; }
  if (target.protocol !== 'https:' || target.hostname.toLowerCase().includes('.well-known')) return false;
  const p = target.pathname.toLowerCase();
  if (!p || p === '/' || /^\/index\.[a-z0-9]+$/i.test(p) || p.includes('.well-known')) return false;
  if (/\/(?:wp-admin|wp-login|wp-content|wp-includes)(?:\/|$)/i.test(p)) return false;
  if (/(?:^|\/|-)404(?:\/|$|-|\.)|error|not-?found|maintenance/i.test(p)) return false;
  if (/\.(?:png|jpe?g|gif|webp|svg|pdf|css|js|ico)$/i.test(p)) return false;
  return /(?:passw|pwd|credential|security|account|profile|setting|login|signin|sign-in|logon|auth|reset|recover|forgot)/i.test(p);
}

function parseOpensslTls(stdout) {
  if (!stdout || typeof stdout !== 'string') return { protocol: null, cipher: null, keyExchange: null, postQuantum: false };
  const protoMatch = /Protocol(?:\s+version)?\s*:\s*(TLSv[\d.]+)/i.exec(stdout) || /New,\s*(TLSv[\d.]+),/i.exec(stdout);
  const cipherMatch = /Cipher(?:suite)?\s*:\s*([A-Za-z0-9_-]+)/i.exec(stdout) || /Cipher is\s+([A-Za-z0-9_-]+)/i.exec(stdout);
  const groupMatch = /(?:Server Temp Key|Peer Temp Key|Negotiated TLS1\.3 group)\s*:\s*([^\r\n]+)/i.exec(stdout);
  const keyExchange = groupMatch ? groupMatch[1].trim() : null;
  return {
    protocol: protoMatch ? protoMatch[1] : null,
    cipher: cipherMatch && cipherMatch[1] !== '0000' ? cipherMatch[1] : null,
    keyExchange,
    postQuantum: Boolean(keyExchange && /MLKEM|KYBER/i.test(keyExchange))
  };
}

function parseChromiumHstsPreload(rawText) {
  const json = JSON.parse(String(rawText || '').replace(/^\s*\/\/.*$/gm, ''));
  const byName = new Map();
  for (const e of json.entries || []) {
    if (e.mode !== 'force-https' || !e.name) continue;
    const name = String(e.name).toLowerCase();
    byName.set(name, { name, includeSubDomains: Boolean(e.include_subdomains), policy: e.policy || null });
  }
  const hit = (entry, scope) => ({
    preloaded: true, matchedName: entry.name, scope, includeSubDomains: entry.includeSubDomains, policy: entry.policy
  });
  return {
    totalForceHttps: byName.size,
    lookup(domain) {
      if (!domain) return null;
      const host = String(domain).toLowerCase().replace(/^www\./, '');
      const direct = byName.get(host) || byName.get(`www.${host}`);
      if (direct) return hit(direct, 'domain');
      const parts = host.split('.');
      for (let i = 1; i < parts.length; i++) {
        const parent = byName.get(parts.slice(i).join('.'));
        if (parent && parent.includeSubDomains) return hit(parent, i === parts.length - 1 ? 'tld' : 'domain');
      }
      return null;
    }
  };
}

module.exports = {
  parseSpf,
  parseDmarc,
  parseBimi,
  parseMtaSts,
  parseHsts,
  parseSecurityHeaders,
  parseSecurityTxt,
  isValidChangePasswordRedirect,
  parseOpensslTls,
  parseChromiumHstsPreload
};
