// Pure, deterministic parsers for strictly passive public technical records (DNS, TLS, HTTP headers, /.well-known/).
// Zero network calls so unit tests can exercise every RFC edge case offline.
'use strict';

function parseSpf(txtRecords) {
  const recs = (txtRecords || []).map((r) => String(r).trim()).filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (!recs.length) return { present: false, record: null, mechanism: 'missing' };
  const record = recs[0];
  let mechanism = 'other';
  if (/(?:^|\s)-all(?:\s|$)/i.test(record)) mechanism = 'hardfail';
  else if (/(?:^|\s)~all(?:\s|$)/i.test(record)) mechanism = 'softfail';
  else if (/(?:^|\s)\?all(?:\s|$)/i.test(record)) mechanism = 'neutral';
  else if (/(?:^|\s)\+?all(?:\s|$)/i.test(record)) mechanism = 'passall';
  else if (/(?:^|\s)redirect=/i.test(record)) mechanism = 'redirect';
  return { present: true, record, mechanism, duplicateCount: recs.length };
}

function parseDmarc(txtRecords) {
  const recs = (txtRecords || []).map((r) => String(r).trim()).filter((r) => /^v=DMARC1\s*;/i.test(r));
  if (!recs.length) return { present: false, record: null, policy: 'missing', subdomainPolicy: null, pct: null, hasRua: false };
  const record = recs[0];
  const tags = {};
  for (const part of record.split(';')) {
    const m = /^\s*([a-zA-Z]+)\s*=\s*(.+?)\s*$/.exec(part);
    if (m) tags[m[1].toLowerCase()] = m[2].trim();
  }
  const policy = (tags.p || 'missing').toLowerCase();
  const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
  const pctRaw = tags.pct !== undefined ? parseInt(tags.pct, 10) : 100;
  const pct = Number.isFinite(pctRaw) ? Math.max(0, Math.min(100, pctRaw)) : 100;
  return {
    present: true,
    record,
    policy: ['reject', 'quarantine', 'none'].includes(policy) ? policy : 'invalid',
    subdomainPolicy,
    pct,
    hasRua: Boolean(tags.rua)
  };
}

function parseBimi(txtRecords) {
  const recs = (txtRecords || []).map((r) => String(r).trim()).filter((r) => /^v=BIMI1\s*;/i.test(r));
  if (!recs.length) return { present: false, record: null, hasLogo: false, hasAuthority: false };
  const record = recs[0];
  const tags = {};
  for (const part of record.split(';')) {
    const m = /^\s*([a-zA-Z]+)\s*=\s*(.*?)\s*$/.exec(part);
    if (m) tags[m[1].toLowerCase()] = m[2].trim();
  }
  return {
    present: true,
    record,
    hasLogo: Boolean(tags.l && /^https:\/\//i.test(tags.l)),
    hasAuthority: Boolean(tags.a && /^https:\/\//i.test(tags.a))
  };
}

function parseMtaSts(txtRecords, policyText) {
  const recs = (txtRecords || []).map((r) => String(r).trim()).filter((r) => /^v=STSv1\s*;/i.test(r));
  const dnsPresent = recs.length > 0;
  if (!dnsPresent && !policyText) return { present: false, dnsPresent: false, mode: 'missing', maxAge: null, record: null };
  let mode = 'missing';
  let maxAge = null;
  if (policyText) {
    const modeMatch = /^\s*mode:\s*(enforce|testing|none)\s*$/im.exec(policyText);
    if (modeMatch) mode = modeMatch[1].toLowerCase();
    const ageMatch = /^\s*max_age:\s*(\d+)\s*$/im.exec(policyText);
    if (ageMatch) maxAge = parseInt(ageMatch[1], 10);
  }
  return {
    present: dnsPresent && (mode === 'enforce' || mode === 'testing'),
    dnsPresent,
    mode,
    maxAge,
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
  const get = (name) => {
    if (!headers) return null;
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === name.toLowerCase()) return Array.isArray(v) ? v.join(', ') : String(v);
    }
    return null;
  };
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
  if (!body || typeof body !== 'string') return { present: false, valid: false, expired: false, contacts: [], expires: null, policy: null, canonical: null, hasEncryption: false };
  // Reject HTML error pages mistakenly served with 200 OK
  if (/<html[\s>]|<!doctype\s+html/i.test(body)) {
    return { present: false, valid: false, expired: false, contacts: [], expires: null, policy: null, canonical: null, hasEncryption: false };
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
  const validContactUri = (v) => /^(?:mailto:|https:\/\/|tel:)/i.test(v);
  const validContacts = contacts.filter(validContactUri);
  const present = contacts.length > 0;
  let expired = false;
  let validExpires = false;
  let malformedExpires = false;
  if (expires) {
    // RFC 9116 requires RFC 3339 / ISO 8601 format (YYYY-MM-DDTHH:MM:SSZ or offset)
    const isoLike = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(expires);
    const ts = isoLike ? Date.parse(expires) : NaN;
    const ref = nowDate ? new Date(nowDate).getTime() : Date.now();
    if (Number.isFinite(ts)) {
      validExpires = true;
      expired = ts < ref;
    } else {
      malformedExpires = true;
    }
  }
  // RFC 9116 requires at least one valid URI Contact field and a valid non-expired RFC 3339 Expires field
  const invalidContactScheme = present && validContacts.length === 0;
  const valid = validContacts.length > 0 && validExpires && !expired;
  return {
    present,
    valid,
    expired,
    malformedExpires,
    invalidContactScheme,
    contacts: contacts.slice(0, 5),
    expires,
    policy,
    canonical,
    hasEncryption
  };
}

/** Validates a /.well-known/change-password response per W3C spec (strictly a 3xx redirect to a real consumer
 *  password/account/security path, rejecting soft-404s, CMS admin redirects like WordPress /wp-admin/profile.php,
 *  static files, broken missing-slash hostnames, and catch-all homepage redirects). */
function isValidChangePasswordRedirect(status, location, baseUrl) {
  if (!status || status < 300 || status >= 400 || !location) return false;
  let target;
  try {
    target = new URL(location, baseUrl || 'https://example.com/.well-known/change-password');
  } catch {
    return false;
  }
  if (target.protocol !== 'https:') return false;
  if (target.hostname.toLowerCase().includes('.well-known')) return false;
  const p = target.pathname.toLowerCase();
  if (!p || p === '/' || /^\/index\.[a-z0-9]+$/i.test(p)) return false;
  if (p.includes('.well-known')) return false;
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
  const protocol = protoMatch ? protoMatch[1] : null;
  const cipher = cipherMatch && cipherMatch[1] !== '0000' ? cipherMatch[1] : null;
  const keyExchange = groupMatch ? groupMatch[1].trim() : null;
  const postQuantum = Boolean(keyExchange && /MLKEM|KYBER/i.test(keyExchange));
  return { protocol, cipher, keyExchange, postQuantum };
}

/** Parses Chromium's transport_security_state_static.json (which contains full-line // comments) and returns a lookup
 *  helper returning { preloaded, matchedName, scope: 'domain'|'tld', includeSubDomains, policy } for any hostname. */
function parseChromiumHstsPreload(rawText) {
  const cleaned = String(rawText || '').replace(/^\s*\/\/.*$/gm, '');
  const json = JSON.parse(cleaned);
  const byName = new Map();
  for (const e of json.entries || []) {
    if (e.mode !== 'force-https' || !e.name) continue;
    byName.set(String(e.name).toLowerCase(), {
      name: String(e.name).toLowerCase(),
      includeSubDomains: Boolean(e.include_subdomains),
      policy: e.policy || null
    });
  }
  return {
    totalForceHttps: byName.size,
    lookup(domain) {
      if (!domain) return null;
      const host = String(domain).toLowerCase().replace(/^www\./, '');
      // 1. Exact domain or www.<domain> match
      const direct = byName.get(host) || byName.get(`www.${host}`);
      if (direct) {
        return {
          preloaded: true,
          matchedName: direct.name,
          scope: 'domain',
          includeSubDomains: direct.includeSubDomains,
          policy: direct.policy
        };
      }
      // 2. Walk parent labels (including preloaded public-suffix TLDs such as .bank, .app, .dev)
      const parts = host.split('.');
      for (let i = 1; i < parts.length; i++) {
        const suffix = parts.slice(i).join('.');
        const parent = byName.get(suffix);
        if (parent && parent.includeSubDomains) {
          return {
            preloaded: true,
            matchedName: parent.name,
            scope: i === parts.length - 1 ? 'tld' : 'domain',
            includeSubDomains: true,
            policy: parent.policy
          };
        }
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
