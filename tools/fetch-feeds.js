#!/usr/bin/env node
// Fetches ALL active FDIC-insured U.S. banks with a valid public website from the official FDIC BankFind Suite API
// (Public Domain), merges curated consumer-domain overrides (data/overrides.json), and matches license-clean open
// datasets:
// - 2FA Directory v4 (CC-BY-4.0 — https://2fa.directory)
// - Passkeys Directory / 2FA Directory Passkeys API (CC-BY-4.0 — https://passkeys.2fa.directory)
// - Dashlane Passkeys Resources (MIT — https://github.com/Dashlane/passkeys-resources)
// - disclose.io DIODB (CC0-1.0 — https://disclose.io)
// - bounty-targets-data (MIT — https://github.com/arkadiyt/bounty-targets-data)
// Writes data/roster.json and data/feeds.json. Zero npm dependencies (Node 22+).
'use strict';
const fs = require('fs');
const path = require('path');
const { parseChromiumHstsPreload } = require('../lib/parsers');

const ROOT = path.join(__dirname, '..');
const OVERRIDES_PATH = path.join(ROOT, 'data/overrides.json');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const FEEDS_PATH = path.join(ROOT, 'data/feeds.json');

const SOURCES = {
  fdic: {
    name: 'FDIC BankFind Suite API',
    license: 'Public Domain (U.S. Government)',
    url: 'https://banks.data.fdic.gov'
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
    name: 'bounty-targets-data',
    license: 'MIT',
    url: 'https://github.com/arkadiyt/bounty-targets-data',
    feedUrl: 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt'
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
  const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.text();
}

function cleanDomain(raw) {
  if (!raw) return '';
  let s = String(raw).trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/\.+$/, '')
    .replace(/^w{2,4}\./, ''); // fixes FDIC typos like wwww.colobank.com & wwww.queenstownbank.com
  if (!s || !s.includes('.') || /[^a-z0-9.-]/.test(s) || s.startsWith('-') || s.startsWith('.')) return '';
  const parts = s.split('.');
  if (parts.some((p) => !p.length) || parts[parts.length - 1].length < 2) return '';
  return s;
}

const MULTI_PART_TLDS = new Set(['com.pr', 'co.uk', 'org.uk', 'com.mx', 'com.br', 'com.au', 'co.jp', 'us.com']);

function registrableDomain(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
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

async function fetchAllActiveFdic() {
  const rows = [];
  let indexTimestamp = null;
  const fields = 'CERT,FED_RSSD,NAME,CITY,STALP,ASSET,DEP,WEBADDR,BKCLASS,REGAGNT,ACTIVE,OFFDOM,REPDTE';
  for (let offset = 0; offset < 10000; offset += 1000) {
    const url = `https://api.fdic.gov/banks/institutions?filters=ACTIVE%3A1&fields=${fields}&sort_by=ASSET&sort_order=DESC&limit=1000&offset=${offset}`;
    const data = await fetchJson(url);
    if (!indexTimestamp && data.meta && data.meta.index) indexTimestamp = data.meta.index.createTimestamp;
    if (!data.data || !data.data.length) break;
    for (const item of data.data) rows.push(item.data);
    if (data.data.length < 1000) break;
  }
  return { rows, indexTimestamp };
}

function buildDiscloseIndex(programs) {
  const byDomain = new Map();
  for (const p of programs) {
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
      if (reg && !byDomain.has(reg)) byDomain.set(reg, rec);
    }
  }
  return byDomain;
}

// Only match bank-wide bounty scope entries (exact apex domain, www.<domain>, or wildcard *.<domain>).
// Rejects white-labeled SaaS vendor subdomains like newaccounts-admin.<bank>.com or billpay.<bank>.com
// that belong to a third-party banking vendor's bounty program rather than the bank itself.
function buildBountyIndex(lines) {
  const byApex = new Map();
  for (const rawLine of lines) {
    const line = rawLine.trim().toLowerCase();
    if (!line) continue;
    const isWild = line.startsWith('*.');
    const clean = cleanDomain(isWild ? line.slice(2) : line);
    if (!clean) continue;
    const reg = registrableDomain(clean);
    // Must be the registrable domain itself (either apex, www.<apex>, or *.<apex>)
    if (clean !== reg) continue;
    if (!byApex.has(reg)) byApex.set(reg, []);
    const arr = byApex.get(reg);
    if (arr.length < 5 && !arr.includes(rawLine.trim())) arr.push(rawLine.trim());
  }
  return byApex;
}

function domainsFor(bank) {
  const raw = [bank.domain, ...(bank.altDomains || [])].filter(Boolean);
  const out = [];
  for (const d of raw) {
    if (!out.includes(d)) out.push(d);
    const reg = registrableDomain(d);
    if (reg && !out.includes(reg)) out.push(reg);
  }
  return out;
}

function matchObj(obj, domains) {
  if (!obj) return null;
  for (const d of domains) {
    if (obj[d]) return { matchedDomain: d, entry: obj[d] };
  }
  return null;
}

async function main() {
  const overrides = JSON.parse(fs.readFileSync(OVERRIDES_PATH, 'utf8')).overrides || {};
  const fetchedAt = new Date().toISOString();
  const fetchedDate = fetchedAt.slice(0, 10);

  console.log('Fetching ALL active FDIC institutions and open security feeds...');
  const [fdicRes, twofaRes, passkeysRes, dashlaneRes, discloseRes, bountyText, hstsPreloadText] = await Promise.all([
    fetchAllActiveFdic(),
    fetchJson(SOURCES.twofaDirectory.feedUrl),
    fetchJson(SOURCES.passkeysDirectory.feedUrl),
    fetchJson(SOURCES.dashlanePasskeys.feedUrl),
    fetchJson(SOURCES.discloseIo.feedUrl),
    fetchText(SOURCES.bountyTargets.feedUrl),
    fetchText(SOURCES.hstsPreload.feedUrl)
  ]);

  const dashlaneSet = new Set((Array.isArray(dashlaneRes) ? dashlaneRes : []).map((d) => String(d).toLowerCase()));
  const discloseIdx = buildDiscloseIndex(Array.isArray(discloseRes) ? discloseRes : []);
  const bountyIdx = buildBountyIndex(bountyText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean));
  const hstsPreloadIdx = parseChromiumHstsPreload(hstsPreloadText);

  const rosterBanks = [];
  const feedBanks = {};
  let skippedNoDomain = 0;
  let twofaCount = 0;
  let passkeyCount = 0;
  let vdpCount = 0;
  let hstsPreloadDomainCount = 0;
  let hstsPreloadTldCount = 0;

  for (const d of fdicRes.rows) {
    const cert = Number(d.CERT);
    if (!Number.isInteger(cert) || cert <= 0) continue;
    const ov = overrides[String(cert)] || {};
    const fdicDomain = cleanDomain(d.WEBADDR);
    const domain = ov.domain || fdicDomain;
    if (!domain) {
      skippedNoDomain++;
      continue;
    }
    const altDomains = [...new Set([...(ov.altDomains || []), ...(fdicDomain && fdicDomain !== domain ? [fdicDomain] : [])])];
    const type = ov.type || (d.OFFDOM === 0 ? 'online' : 'retail');
    const brand = ov.brand || String(d.NAME || '').trim();

    const emailDomain = ov.emailDomain || registrableDomain(domain);
    const bankEntry = {
      cert,
      fedRssd: String(d.FED_RSSD || ''),
      brand,
      type,
      domain,
      emailDomain,
      altDomains
    };
    rosterBanks.push(bankEntry);

    const doms = domainsFor(bankEntry);
    const twofa = matchObj(twofaRes, doms);
    const passkeys = matchObj(passkeysRes, doms);
    const dashlaneMatch = doms.find((x) => dashlaneSet.has(x)) || null;
    let disclose = null;
    for (const x of doms) {
      if (discloseIdx.has(x)) { disclose = discloseIdx.get(x); break; }
    }
    let bountyHits = [];
    for (const x of doms) {
      if (bountyIdx.has(x)) { bountyHits = bountyIdx.get(x); break; }
    }

    if (twofa) twofaCount++;
    if ((passkeys && ((passkeys.entry.passwordless && passkeys.entry.passwordless !== 'unsupported') || (passkeys.entry.mfa && passkeys.entry.mfa !== 'unsupported'))) || dashlaneMatch) {
      passkeyCount++;
    }
    if (disclose || bountyHits.length) vdpCount++;

    const rec = {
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
    };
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
    if (bountyHits.length) {
      rec.bountyTargets = { matchedDomains: bountyHits, listed: true, sourceUrl: SOURCES.bountyTargets.url, fetchedDate };
    }
    const hstsPreload = hstsPreloadIdx.lookup(domain);
    if (hstsPreload) {
      if (hstsPreload.scope === 'domain') hstsPreloadDomainCount++;
      else hstsPreloadTldCount++;
      rec.hstsPreload = {
        ...hstsPreload,
        sourceUrl: SOURCES.hstsPreload.url,
        fetchedDate
      };
    }
    feedBanks[String(cert)] = rec;
  }

  const uniqueDomains = new Set(rosterBanks.map((b) => b.domain)).size;

  fs.writeFileSync(ROSTER_PATH, JSON.stringify({
    schemaVersion: '1.0.0',
    fetchedDate,
    totalActiveFdic: fdicRes.rows.length,
    includedCount: rosterBanks.length,
    skippedNoDomain,
    uniqueDomains,
    banks: rosterBanks
  }) + '\n');

  fs.writeFileSync(FEEDS_PATH, JSON.stringify({
    schemaVersion: '1.0.0',
    fetchedAt,
    fetchedDate,
    fdicIndexTimestamp: fdicRes.indexTimestamp,
    sources: SOURCES,
    banks: feedBanks
  }) + '\n');

  console.log(`Active FDIC banks: ${fdicRes.rows.length} | Included (with website): ${rosterBanks.length} (${uniqueDomains} unique domains, ${skippedNoDomain} without website)`);
  console.log(`Open-feed matches: 2FA Directory=${twofaCount}, Passkeys=${passkeyCount}, VDP/Bounty=${vdpCount}, HSTS Preload=${hstsPreloadDomainCount} domain + ${hstsPreloadTldCount} .bank TLD`);
}

main().catch((e) => { console.error(e); process.exit(1); });
