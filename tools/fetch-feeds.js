#!/usr/bin/env node
// Fetches ALL active FDIC-insured U.S. banks (FDIC BankFind Suite API) AND ALL active federally insured U.S. credit
// unions (NCUA Quarterly Call Report ZIP), merges curated consumer-domain overrides (data/overrides.json), and
// matches license-clean open security datasets:
// - FDIC BankFind Suite API (Public Domain — U.S. Government)
// - NCUA 5300 Call Report Quarterly Data (Public Domain — U.S. Government)
// - 2FA Directory v4 (CC-BY-4.0 — https://2fa.directory)
// - Passkeys Directory / 2FA Directory Passkeys API (CC-BY-4.0 — https://passkeys.2fa.directory)
// - Dashlane Passkeys Resources (MIT — https://github.com/Dashlane/passkeys-resources)
// - disclose.io DIODB (CC0-1.0 — https://disclose.io)
// - bounty-targets-data (MIT — https://github.com/arkadiyt/bounty-targets-data)
// - Chromium HSTS Preload List (BSD-3-Clause — https://hstspreload.org)
// Writes data/roster.json and data/feeds.json. Zero npm dependencies (Node 22+).
'use strict';
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { parseChromiumHstsPreload } = require('../lib/parsers');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const OVERRIDES_PATH = path.join(ROOT, 'data/overrides.json');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const FEEDS_PATH = path.join(ROOT, 'data/feeds.json');
const NCUA_ZIP_PATH = path.join(ROOT, 'cache/ncua.zip');

const SOURCES = {
  fdic: {
    name: 'FDIC BankFind Suite API',
    license: 'Public Domain (U.S. Government)',
    url: 'https://banks.data.fdic.gov'
  },
  ncua: {
    name: 'NCUA Quarterly Call Report Data',
    license: 'Public Domain (U.S. Government)',
    url: 'https://ncua.gov/analysis/credit-union-corporate-call-report-data/quarterly-data'
  },
  twofaDirectory: {
    name: '2FA Directory (API v4)',
    license: 'CC-BY-4.0',
    url: 'https://2fa.directory',
    feedUrl: 'https://api.2fa.directory/v4/all.json'
  },
  passkeysDirectory: {
    name: 'Passkeys Directory (2FA Directory API v1)',
    license: 'CC-BY-4.0',
    url: 'https://passkeys.2fa.directory',
    feedUrl: 'https://passkeys-api.2fa.directory/v1/all.json'
  },
  dashlanePasskeys: {
    name: 'Dashlane Passkeys Resources',
    license: 'MIT',
    url: 'https://github.com/Dashlane/passkeys-resources',
    feedUrl: 'https://raw.githubusercontent.com/Dashlane/passkeys-resources/main/resources/compatible-domains.json'
  },
  discloseIo: {
    name: 'disclose.io DIODB',
    license: 'CC0-1.0',
    url: 'https://disclose.io',
    feedUrl: 'https://raw.githubusercontent.com/disclose/diodb/master/program-list.json'
  },
  bountyTargets: {
    name: 'bounty-targets-data (HackerOne & Bugcrowd)',
    license: 'MIT',
    url: 'https://github.com/arkadiyt/bounty-targets-data',
    hackeroneUrl: 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json',
    bugcrowdUrl: 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json'
  },
  hstsPreload: {
    name: 'Chromium HSTS Preload List',
    license: 'BSD-3-Clause',
    url: 'https://hstspreload.org',
    feedUrl: 'https://raw.githubusercontent.com/chromium/chromium/main/net/http/transport_security_state_static.json'
  }
};

const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';

async function fetchJson(url) {
  const res = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json' }, signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.json();
}

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(35000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.text();
}

const SHARED_THIRD_PARTY_HOSTS = new Set([
  'facebook.com', 'fb.com', 'instagram.com', 'linkedin.com', 'twitter.com', 'x.com', 'youtube.com',
  'google.com', 'sites.google.com', 'wixsite.com', 'wix.com', 'wordpress.com', 'weebly.com',
  'squarespace.com', 'blogspot.com', 'godaddysites.com', 'myshopify.com', 'linktr.ee',
  // Multi-tenant banking/CU hosting & login portals and unrelated parent/sponsor zones
  'virtualcu.net', 'itsme247.com', 'onlinecu.com', 'unifi-digitalbanking.com', 'amimembernet.com',
  'cu.net', 'gsa.gov', 'orem.org'
]);

// Valid IANA TLDs used by U.S. banks/CUs and their corporate domains (rejects NCUA 35-char truncated TLDs like .or, .vir, .cusolu, .vccuonlin).
const VALID_TLDS = new Set([
  'com', 'org', 'net', 'bank', 'us', 'coop', 'biz', 'info', 'io', 'co', 'me', 'ai', 'app', 'pro',
  'creditunion', 'financial', 'money', 'credit', 'finance', 'loans', 'mortgage', 'trust', 'online',
  'site', 'xyz', 'pr', 'vi', 'gu', 'fm', 'uk', 'ca', 'mx', 'br', 'au', 'jp', 'ch', 'de', 'es'
]);

function cleanDomain(raw, opts = {}) {
  if (!raw) return '';
  // Split multi-URL strings (e.g. "http://www.cu1.org and http://www.m", "www.a.org, www.b.org") on whitespace/comma/semicolon.
  const firstToken = String(raw).trim().split(/[\s,;]+/)[0] || '';
  let s = firstToken.toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/\.+$/, '')
    .replace(/^w{2,4}\./, ''); // fixes FDIC/NCUA typos like wwww.colobank.com
  if (!s || !s.includes('.') || /[^a-z0-9.-]/.test(s) || s.startsWith('-') || s.startsWith('.')) return '';
  const parts = s.split('.');
  const tld = parts[parts.length - 1];
  if (parts.some((p) => !p.length) || tld.length < 2) return '';
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) return '';
  // Block federal/school/military sponsor domains (.gov, .mil, .edu, .k12.*.us) so CUs don't inherit sponsor DNS/VDP.
  if (tld === 'gov' || tld === 'mil' || tld === 'edu' || /\.k12\.[a-z]{2}\.us$/.test(s)) return '';
  if (!VALID_TLDS.has(tld)) return '';
  // Guard against NCUA FS220D.txt 35-character field truncation slicing .com -> .co or .net -> .ne.
  if (opts.ncuaTruncatedGuard && String(raw).trim().length >= 35 && (tld === 'co' || tld === 'ne')) return '';
  const reg = registrableDomain(s);
  if (SHARED_THIRD_PARTY_HOSTS.has(s) || SHARED_THIRD_PARTY_HOSTS.has(reg)) return '';
  return s;
}

const MULTI_PART_TLDS = new Set(['com.pr', 'co.uk', 'org.uk', 'com.mx', 'com.br', 'com.au', 'co.jp', 'us.com']);

function registrableDomain(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  // Handle U.S. state-level public suffixes (e.g. *.k12.la.us, *.state.tx.us, *.<st>.us)
  if (parts[parts.length - 1] === 'us' && parts[parts.length - 2].length === 2) {
    if (parts.length >= 4 && (parts[parts.length - 3] === 'k12' || parts[parts.length - 3] === 'state' || parts[parts.length - 3] === 'lib' || parts[parts.length - 3] === 'cc')) {
      return parts.slice(-4).join('.');
    }
    return parts.slice(-3).join('.');
  }
  const last2 = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
  return last2;
}

function extractHost(urlStr) {
  if (!urlStr) return '';
  try {
    return cleanDomain(new URL(urlStr.startsWith('http') ? urlStr : `https://${urlStr}`).hostname);
  } catch {
    return '';
  }
}

const ACRONYMS = new Set(['FCU', 'CU', 'USA', 'US', 'IBM', 'MIT', 'NASA', 'SECU', 'BECU', 'RBFCU', 'LMCU', 'ICCU', 'MACU', 'GTE', 'GE', 'AT&T', 'IBEW', 'USPS', 'NY', 'LA', 'TX', 'CA', 'NC', 'VA', 'OH', 'PA', 'IL', 'MI', 'FL', 'WI', 'MN', 'WA', 'OR', 'CO', 'UT', 'AZ', 'NJ', 'MA', 'CT', 'MD', 'DC', 'GA', 'AL', 'TN', 'KY', 'IN', 'MO', 'KS', 'IA', 'NE', 'OK', 'AR', 'MS', 'SC', 'WV', 'ME', 'NH', 'VT', 'RI', 'DE', 'SD', 'ND', 'MT', 'ID', 'WY', 'NV', 'NM', 'AK', 'HI', 'PR', 'VI']);
const SMALL_WORDS = new Set(['of', 'and', 'the', 'for', 'in', 'at', 'by', 'on', 'to']);

function titleCaseCuName(raw) {
  const s = String(raw || '').trim().replace(/\s+/g, ' ');
  if (!s) return '';
  const words = s.split(' ');
  const out = words.map((w, idx) => {
    const bare = w.replace(/[^A-Za-z0-9&]/g, '').toUpperCase();
    if (ACRONYMS.has(bare)) return w.toUpperCase();
    const low = w.toLowerCase();
    if (idx > 0 && SMALL_WORDS.has(low)) return low;
    return low
      .replace(/(^|[-/(])([a-z])/g, (_, pre, ch) => pre + ch.toUpperCase())
      .replace(/([a-z])'([a-z]{2,})/g, (_, a, b) => a + "'" + b[0].toUpperCase() + b.slice(1));
  }).join(' ');
  // Append "Credit Union" if the official NCUA short name omits it (e.g. "SCHOOLSFIRST", "THE GOLDEN 1")
  if (!/\b(credit union|fcu|cu)\b/i.test(out)) return `${out} Credit Union`;
  return out;
}

function parseCsv(text) {
  const lines = text.split(/\r?\n/).filter(Boolean);
  if (!lines.length) return [];
  const parseLine = (l) => {
    const out = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < l.length; i++) {
      const ch = l[i];
      if (ch === '"') {
        if (inQ && l[i + 1] === '"') { cur += '"'; i++; }
        else inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        out.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  };
  const head = parseLine(lines[0]).map((h) => h.trim().toUpperCase());
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const vals = parseLine(lines[i]);
    const obj = {};
    for (let j = 0; j < head.length; j++) obj[head[j]] = vals[j] || '';
    rows.push(obj);
  }
  return rows;
}

async function fetchAllActiveFdic() {
  const rows = [];
  let indexTimestamp = null;
  const fields = 'CERT,FED_RSSD,NAME,CITY,STALP,ASSET,DEP,WEBADDR,BKCLASS,REGAGNT,ACTIVE,OFFDOM,REPDTE';
  for (let offset = 0; ; offset += 1000) {
    const url = `https://api.fdic.gov/banks/institutions?filters=ACTIVE%3A1&fields=${fields}&sort_by=ASSET&sort_order=DESC&limit=1000&offset=${offset}`;
    const data = await fetchJson(url);
    if (!indexTimestamp && data.meta && data.meta.index) indexTimestamp = data.meta.index.createTimestamp;
    if (!data.data || !data.data.length) break;
    for (const item of data.data) rows.push(item.data);
    if (data.data.length < 1000) break;
  }
  return { rows, indexTimestamp };
}

async function fetchAllActiveNcua() {
  // Discover latest quarterly Call Report ZIP URL directly from NCUA's quarterly-data page
  const pageHtml = await fetchText(SOURCES.ncua.url);
  const matches = [...pageHtml.matchAll(/href="(\/files\/publications\/analysis\/call-report-data-(\d{4}-\d{2})\.zip)"/gi)];
  matches.sort((a, b) => b[2].localeCompare(a[2]));
  const latestRel = matches.length ? matches[0][1] : '/files/publications/analysis/call-report-data-2026-09.zip';
  const latestQuarter = matches.length ? matches[0][2] : '2026-09';
  const zipUrl = `https://ncua.gov${latestRel}`;

  fs.mkdirSync(path.dirname(NCUA_ZIP_PATH), { recursive: true });
  // Reuse cached ZIP if downloaded within the last 12 hours unless --refresh is passed
  const freshCache = !process.argv.includes('--refresh') && fs.existsSync(NCUA_ZIP_PATH) && (Date.now() - fs.statSync(NCUA_ZIP_PATH).mtimeMs < 12 * 3600 * 1000);
  if (!freshCache) {
    const res = await fetch(zipUrl, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(60000) });
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${zipUrl}`);
    const buf = Buffer.from(await res.arrayBuffer());
    fs.writeFileSync(NCUA_ZIP_PATH, buf);
  }

  const readZipFile = (name) => execFileSync('unzip', ['-p', NCUA_ZIP_PATH, name], { encoding: 'utf8', maxBuffer: 40 * 1024 * 1024 });
  const foicu = parseCsv(readZipFile('FOICU.txt'));
  const fs220d = parseCsv(readZipFile('FS220D.txt'));
  const fs220 = parseCsv(readZipFile('FS220.txt'));
  const fs220s = parseCsv(readZipFile('FS220S.txt'));

  const webByCu = new Map(fs220d.map((r) => [r.CU_NUMBER, r.ACCT_891 || '']));
  const assetByCu = new Map(fs220.map((r) => [r.CU_NUMBER, Number(r.ACCT_010 || 0)]));
  const depByCu = new Map(fs220.map((r) => [r.CU_NUMBER, Number(r.ACCT_018 || 0)]));
  const virtualByCu = new Map(fs220s.map((r) => [r.CU_NUMBER, String(r.ACCT_PL0001 || '').trim() === '1' || /^true$/i.test(String(r.ACCT_PL0001 || '').trim())]));

  const rows = foicu.map((r) => ({
    cuNumber: Number(r.CU_NUMBER),
    fedRssd: String(r.RSSD || '').trim(),
    legalName: String(r.CU_NAME || '').trim(),
    city: String(r.CITY || '').trim() || null,
    state: String(r.STATE || '').trim().toUpperCase() || null,
    assetsDollars: assetByCu.get(r.CU_NUMBER) || 0,
    depositsDollars: depByCu.get(r.CU_NUMBER) || 0,
    webaddr: (webByCu.get(r.CU_NUMBER) || '').trim(),
    virtualOnly: Boolean(virtualByCu.get(r.CU_NUMBER)),
    cycleDate: r.CYCLE_DATE || null
  }));
  return { rows, quarter: latestQuarter, zipUrl };
}

function buildDiscloseIndex(programs) {
  const byDomain = new Map();
  for (const p of programs) {
    if (p.policy_url_status && /dead|broken|404|410/i.test(String(p.policy_url_status))) continue;
    const hosts = [extractHost(p.policy_url), extractHost(p.contact_url), extractHost(p.securitytxt_url)];
    const emailDom = p.contact_email && p.contact_email.includes('@') ? cleanDomain(p.contact_email.split('@')[1]) : '';
    if (emailDom) hosts.push(emailDom);
    const rec = {
      programName: p.program_name || null,
      policyUrl: p.policy_url || null,
      contactUrl: p.contact_url || null,
      contactEmail: p.contact_email || null,
      offersBounty: p.offers_bounty || null,
      safeHarbor: p.safe_harbor || null,
      securitytxtUrl: p.securitytxt_url || null,
      policyUrlStatus: p.policy_url_status || null
    };
    for (const h of hosts) {
      if (!h) continue;
      if (!byDomain.has(h)) byDomain.set(h, rec);
      const reg = registrableDomain(h);
      if (reg && !/\.(?:gov|mil|edu)$/.test(reg) && !byDomain.has(reg)) byDomain.set(reg, rec);
    }
  }
  return byDomain;
}

// Index structured HackerOne + Bugcrowd programs from bounty-targets-data.
// Skips multi-client banking SaaS vendor programs (>200 targets, e.g. Fiserv with 12,429 client domains).
// Matches exact apex/www/wildcard scopes AND single-org subdomain-only scopes (e.g. Truist's 14 *.truist.com targets).
function buildBountyIndex(h1Programs, bcPrograms) {
  const byApex = new Map();
  const ingest = (programs, platform) => {
    for (const p of programs || []) {
      const inScope = (p.targets && Array.isArray(p.targets.in_scope)) ? p.targets.in_scope : [];
      if (!inScope.length || inScope.length > 200) continue; // skip multi-client vendor programs like Fiserv
      const progName = p.name || p.handle || platform;
      const progUrl = p.url || SOURCES.bountyTargets.url;
      const offersBounty = Boolean(p.offers_bounties || p.max_payout > 0);
      const parsedTargets = [];
      for (const t of inScope) {
        const raw = String(t.asset_identifier || t.target || '').trim().toLowerCase();
        if (!raw || /\s/.test(raw)) continue;
        const clean = cleanDomain(raw.replace(/^\*\./, ''));
        if (!clean) continue;
        parsedTargets.push({ raw, clean, reg: registrableDomain(clean) });
      }
      const uniqueRegs = new Set(parsedTargets.map((x) => x.reg));
      const singleOrgSubdomainScope = uniqueRegs.size === 1 && parsedTargets.length >= 2;
      for (const { raw, clean, reg } of parsedTargets) {
        if (clean !== reg && !singleOrgSubdomainScope) continue;
        if (!byApex.has(reg)) {
          byApex.set(reg, {
            programName: progName,
            platform,
            programUrl: progUrl,
            offersBounty,
            matchedDomains: [raw]
          });
        } else {
          const cur = byApex.get(reg);
          if (cur.matchedDomains.length < 5 && !cur.matchedDomains.includes(raw)) cur.matchedDomains.push(raw);
        }
      }
    }
  };
  ingest(h1Programs, 'HackerOne');
  ingest(bcPrograms, 'Bugcrowd');
  return byApex;
}

// Strict domain list for login/MFA feeds: never expands regional subdomains (us.cibc.com, us.hsbc.com)
// to foreign parent apexes or unrelated corporate altDomains (e.g. morganstanley.com on etrade.com).
function authDomainsFor(inst) {
  const out = [];
  for (const d of [inst.domain, ...(inst.authAltDomains || [])]) {
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

function vdpDomainsFor(inst) {
  const raw = [inst.domain, ...(inst.altDomains || [])].filter(Boolean);
  const out = [];
  for (const d of raw) {
    if (!out.includes(d)) out.push(d);
    const reg = registrableDomain(d);
    if (reg && !out.includes(reg)) out.push(reg);
  }
  return out;
}

// Reject 2FA Directory entries whose documentation explicitly points to a non-U.S. country portal.
const NON_US_DOC_RE = /\/(?:en-ca|fr-ca|ch\/en|uk|en-gb|au|de|es)\/|td\.com\/privacy-and-security\/.*\/2fa\.jsp/i;

function matchTwofa(obj, domains) {
  if (!obj) return null;
  for (const d of domains) {
    const entry = obj[d];
    if (!entry || !Array.isArray(entry.methods) || entry.methods.length === 0) continue;
    if (entry.documentation && NON_US_DOC_RE.test(entry.documentation)) continue;
    return { matchedDomain: d, entry };
  }
  return null;
}

function matchPasskeys(obj, domains) {
  if (!obj) return null;
  for (const d of domains) {
    const entry = obj[d];
    if (!entry) continue;
    const active = (entry.passwordless && entry.passwordless !== 'unsupported') || (entry.mfa && entry.mfa !== 'unsupported');
    if (!active) continue;
    return { matchedDomain: d, entry };
  }
  return null;
}

async function main() {
  const overrides = JSON.parse(fs.readFileSync(OVERRIDES_PATH, 'utf8')).overrides || {};
  const fetchedAt = new Date().toISOString();
  const fetchedDate = fetchedAt.slice(0, 10);

  console.log('Fetching ALL active FDIC banks, ALL active NCUA credit unions, and open security feeds...');
  const [fdicRes, ncuaRes, twofaRes, passkeysRes, dashlaneRes, discloseRes, h1Res, bcRes, hstsPreloadText] = await Promise.all([
    fetchAllActiveFdic(),
    fetchAllActiveNcua(),
    fetchJson(SOURCES.twofaDirectory.feedUrl),
    fetchJson(SOURCES.passkeysDirectory.feedUrl),
    fetchJson(SOURCES.dashlanePasskeys.feedUrl),
    fetchJson(SOURCES.discloseIo.feedUrl),
    fetchJson(SOURCES.bountyTargets.hackeroneUrl),
    fetchJson(SOURCES.bountyTargets.bugcrowdUrl),
    fetchText(SOURCES.hstsPreload.feedUrl)
  ]);

  const dashlaneSet = new Set((Array.isArray(dashlaneRes) ? dashlaneRes : []).map((d) => String(d).toLowerCase()));
  const discloseIdx = buildDiscloseIndex(Array.isArray(discloseRes) ? discloseRes : []);
  const bountyIdx = buildBountyIndex(Array.isArray(h1Res) ? h1Res : [], Array.isArray(bcRes) ? bcRes : []);
  const hstsPreloadIdx = parseChromiumHstsPreload(hstsPreloadText);

  const rosterBanks = [];
  const feedBanks = {};
  let fdicIncluded = 0;
  let fdicSkippedNoDomain = 0;
  let ncuaIncluded = 0;
  let ncuaSkippedNoDomain = 0;
  let twofaCount = 0;
  let passkeyCount = 0;
  let vdpCount = 0;
  let hstsPreloadDomainCount = 0;
  let hstsPreloadTldCount = 0;

  function attachFeeds(instEntry, baseFeed) {
    const authDoms = authDomainsFor(instEntry);
    const vdpDoms = vdpDomainsFor(instEntry);
    const twofa = matchTwofa(twofaRes, authDoms);
    const passkeys = matchPasskeys(passkeysRes, authDoms);
    const dashlaneMatch = authDoms.find((x) => dashlaneSet.has(x)) || null;
    let disclose = null;
    for (const x of vdpDoms) {
      if (discloseIdx.has(x)) { disclose = discloseIdx.get(x); break; }
    }
    let bountyHit = null;
    for (const x of vdpDoms) {
      if (bountyIdx.has(x)) { bountyHit = bountyIdx.get(x); break; }
    }

    if (twofa) twofaCount++;
    if (passkeys && passkeys.entry.documentation) passkeyCount++;
    if (disclose || bountyHit) vdpCount++;

    const rec = { ...baseFeed };
    if (twofa) {
      rec.twofaDirectory = {
        matchedDomain: twofa.matchedDomain,
        methods: twofa.entry.methods || [],
        customSoftware: twofa.entry['custom-software'] || [],
        customHardware: twofa.entry['custom-hardware'] || [],
        documentation: twofa.entry.documentation || null,
        notes: twofa.entry.notes || null,
        sourceUrl: `https://2fa.directory/us/#${twofa.matchedDomain}`,
        fetchedDate
      };
    }
    if (passkeys) {
      rec.passkeysDirectory = {
        matchedDomain: passkeys.matchedDomain,
        mfa: passkeys.entry.mfa || null,
        passwordless: passkeys.entry.passwordless || null,
        documentation: passkeys.entry.documentation || null,
        notes: passkeys.entry.notes || null,
        sourceUrl: 'https://passkeys.2fa.directory/',
        fetchedDate
      };
    }
    if (dashlaneMatch) {
      rec.dashlanePasskeys = {
        matchedDomain: dashlaneMatch,
        listed: true,
        sourceUrl: SOURCES.dashlanePasskeys.url,
        fetchedDate
      };
    }
    if (disclose) {
      rec.discloseIo = { ...disclose, sourceUrl: SOURCES.discloseIo.url, fetchedDate };
    }
    if (bountyHit) {
      rec.bountyTargets = {
        ...bountyHit,
        listed: true,
        sourceUrl: bountyHit.programUrl || SOURCES.bountyTargets.url,
        fetchedDate
      };
    }
    const hstsPreload = hstsPreloadIdx.lookup(instEntry.domain);
    if (hstsPreload) {
      if (hstsPreload.scope === 'domain') hstsPreloadDomainCount++;
      else hstsPreloadTldCount++;
      rec.hstsPreload = {
        ...hstsPreload,
        sourceUrl: SOURCES.hstsPreload.url,
        fetchedDate
      };
    }
    feedBanks[instEntry.id] = rec;
  }

  // 1. All active FDIC-insured banks
  for (const d of fdicRes.rows) {
    const cert = Number(d.CERT);
    if (!Number.isInteger(cert) || cert <= 0) continue;
    const id = `fdic-${cert}`;
    const ov = overrides[id] || overrides[String(cert)] || {};
    const fdicDomain = cleanDomain(d.WEBADDR);
    const domain = ov.domain || fdicDomain;
    if (!domain) {
      fdicSkippedNoDomain++;
      continue;
    }
    const altDomains = [...new Set([...(ov.altDomains || []), ...(fdicDomain && fdicDomain !== domain ? [fdicDomain] : [])])];
    const authAltDomains = Array.isArray(ov.authAltDomains) ? ov.authAltDomains : [];
    const type = ov.type || 'retail';
    const brand = ov.brand || String(d.NAME || '').trim();
    const emailDomain = ov.emailDomain || registrableDomain(domain);

    const instEntry = {
      id,
      institutionType: 'bank',
      registry: 'FDIC',
      cert,
      ncuaCharter: null,
      fedRssd: String(d.FED_RSSD || ''),
      brand,
      type,
      domain,
      emailDomain,
      altDomains,
      ...(authAltDomains.length ? { authAltDomains } : {})
    };
    rosterBanks.push(instEntry);
    fdicIncluded++;

    attachFeeds(instEntry, {
      fdic: {
        cert,
        fedRssd: String(d.FED_RSSD || ''),
        legalName: d.NAME || null,
        city: d.CITY || null,
        state: d.STALP || null,
        assetsThousands: d.ASSET != null ? Number(d.ASSET) : null,
        depositsThousands: d.DEP != null ? Number(d.DEP) : null,
        fdicWebaddr: d.WEBADDR || null,
        charterClass: d.BKCLASS || null,
        regulator: d.REGAGNT || null,
        offices: d.OFFDOM != null ? Number(d.OFFDOM) : null,
        reportDate: d.REPDTE || null
      }
    });
  }

  // 2. All active federally insured NCUA credit unions
  for (const cu of ncuaRes.rows) {
    if (!Number.isInteger(cu.cuNumber) || cu.cuNumber <= 0) continue;
    const id = `ncua-${cu.cuNumber}`;
    const ov = overrides[id] || {};
    const ncuaDomain = cleanDomain(cu.webaddr, { ncuaTruncatedGuard: true });
    const domain = ov.domain || ncuaDomain;
    if (!domain) {
      ncuaSkippedNoDomain++;
      continue;
    }
    const altDomains = [...new Set([...(ov.altDomains || []), ...(ncuaDomain && ncuaDomain !== domain ? [ncuaDomain] : [])])];
    const authAltDomains = Array.isArray(ov.authAltDomains) ? ov.authAltDomains : [];
    const type = ov.type || 'retail';
    const brand = ov.brand || titleCaseCuName(cu.legalName);
    const emailDomain = ov.emailDomain || registrableDomain(domain);

    const instEntry = {
      id,
      institutionType: 'credit-union',
      registry: 'NCUA',
      cert: null,
      ncuaCharter: cu.cuNumber,
      fedRssd: cu.fedRssd || '',
      brand,
      type,
      domain,
      emailDomain,
      altDomains,
      ...(authAltDomains.length ? { authAltDomains } : {})
    };
    rosterBanks.push(instEntry);
    ncuaIncluded++;

    attachFeeds(instEntry, {
      ncua: {
        charterNumber: cu.cuNumber,
        fedRssd: cu.fedRssd || '',
        legalName: titleCaseCuName(cu.legalName),
        city: cu.city,
        state: cu.state,
        assetsThousands: Math.round((cu.assetsDollars || 0) / 1000),
        depositsThousands: Math.round((cu.depositsDollars || 0) / 1000),
        ncuaWebaddr: cu.webaddr || null,
        regulator: 'NCUA',
        reportDate: ncuaRes.quarter
      }
    });
  }

  const uniqueDomains = new Set(rosterBanks.map((b) => b.domain)).size;

  writeLinePerEntryJson(ROSTER_PATH, {
    schemaVersion: '2.0.0',
    fetchedDate,
    totalActiveFdic: fdicRes.rows.length,
    fdicIncluded,
    fdicSkippedNoDomain,
    totalActiveNcua: ncuaRes.rows.length,
    ncuaIncluded,
    ncuaSkippedNoDomain,
    ncuaQuarter: ncuaRes.quarter,
    includedCount: rosterBanks.length,
    uniqueDomains,
    banks: rosterBanks
  });

  writeLinePerEntryJson(FEEDS_PATH, {
    schemaVersion: '2.0.0',
    fetchedAt,
    fetchedDate,
    fdicIndexTimestamp: fdicRes.indexTimestamp,
    ncuaQuarter: ncuaRes.quarter,
    sources: SOURCES,
    banks: feedBanks
  });

  console.log(`FDIC Banks: ${fdicIncluded}/${fdicRes.rows.length} | NCUA Credit Unions: ${ncuaIncluded}/${ncuaRes.rows.length} (Q ${ncuaRes.quarter})`);
  console.log(`Total institutions: ${rosterBanks.length} (${uniqueDomains} unique domains)`);
  console.log(`Open-feed matches: 2FA Directory=${twofaCount}, Passkeys=${passkeyCount}, VDP/Bounty=${vdpCount}, HSTS Preload=${hstsPreloadDomainCount} domain + ${hstsPreloadTldCount} TLD`);
}

main().catch((e) => { console.error(e); process.exit(1); });
