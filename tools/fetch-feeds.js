#!/usr/bin/env node
// Fetches official FDIC BankFind Suite metadata and license-clean open datasets for every bank in data/roster.json:
// - FDIC BankFind Suite API (Public Domain — U.S. Government)
// - 2FA Directory v4 (CC-BY-4.0 — https://2fa.directory)
// - Passkeys Directory / 2FA Directory Passkeys API (CC-BY-4.0 — https://passkeys.2fa.directory)
// - Dashlane Passkeys Resources (MIT — https://github.com/Dashlane/passkeys-resources)
// - disclose.io DIODB (CC0-1.0 — https://disclose.io)
// - bounty-targets-data (MIT — https://github.com/arkadiyt/bounty-targets-data)
// Writes data/feeds.json with full source attribution and fetch dates. Zero npm dependencies (Node 22+).
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const ROSTER_PATH = path.join(ROOT, 'data/roster.json');
const OUT_PATH = path.join(ROOT, 'data/feeds.json');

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
  }
};

const UA = 'UsefulAILab-BankSecurityIndex/1.0 (+https://bank-security.usefulailab.org)';

async function fetchJson(url) {
  const res = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json' }, signal: AbortSignal.timeout(25000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.json();
}

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(25000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.text();
}

function domainsFor(bank) {
  return [bank.domain, ...(bank.altDomains || [])].map((d) => d.toLowerCase().replace(/^www\./, ''));
}

function matchDomainObject(obj, domains) {
  if (!obj) return null;
  for (const d of domains) {
    if (obj[d]) return { matchedDomain: d, entry: obj[d] };
  }
  return null;
}

function extractHost(urlStr) {
  if (!urlStr) return '';
  try {
    return new URL(urlStr.startsWith('http') ? urlStr : `https://${urlStr}`).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

function matchDisclose(programs, bank) {
  const domains = domainsFor(bank);
  for (const p of programs) {
    const hosts = [extractHost(p.policy_url), extractHost(p.contact_url), extractHost(p.securitytxt_url)];
    const emailDom = p.contact_email && p.contact_email.includes('@') ? p.contact_email.split('@')[1].toLowerCase() : '';
    if (emailDom) hosts.push(emailDom);
    for (const d of domains) {
      if (hosts.some((h) => h === d || h.endsWith('.' + d))) {
        return {
          programName: p.program_name || null,
          policyUrl: p.policy_url || null,
          contactUrl: p.contact_url || null,
          contactEmail: p.contact_email || null,
          offersBounty: p.offers_bounty || null,
          safeHarbor: p.safe_harbor || null,
          securitytxtUrl: p.securitytxt_url || null,
          policyUrlStatus: p.policy_url_status || null
        };
      }
    }
  }
  return null;
}

function matchBountyDomains(domainSet, bank) {
  const domains = domainsFor(bank);
  const hits = [];
  for (const entry of domainSet) {
    const clean = entry.toLowerCase().replace(/^\*\./, '');
    if (domains.some((d) => clean === d || clean.endsWith('.' + d))) hits.push(entry);
  }
  return hits.slice(0, 10);
}

async function fetchFdic(certs) {
  const filter = certs.map((c) => `CERT:${c}`).join(' OR ');
  const fields = 'CERT,FED_RSSD,NAME,CITY,STALP,ASSET,DEP,WEBADDR,BKCLASS,REGAGNT,ACTIVE,REPDTE';
  const url = `https://api.fdic.gov/banks/institutions?filters=${encodeURIComponent(filter)}&fields=${fields}&limit=100`;
  const data = await fetchJson(url);
  const byCert = {};
  for (const row of data.data || []) {
    const d = row.data || {};
    byCert[Number(d.CERT)] = {
      cert: Number(d.CERT),
      fedRssd: String(d.FED_RSSD || ''),
      legalName: d.NAME || null,
      city: d.CITY || null,
      state: d.STALP || null,
      assetsThousands: d.ASSET != null ? Number(d.ASSET) : null,
      depositsThousands: d.DEP != null ? Number(d.DEP) : null,
      fdicWebaddr: d.WEBADDR || null,
      charterClass: d.BKCLASS || null,
      regulator: d.REGAGNT || null,
      active: d.ACTIVE === 1 || d.ACTIVE === '1',
      reportDate: d.REPDTE || null
    };
  }
  return { byCert, indexTimestamp: data.meta && data.meta.index ? data.meta.index.createTimestamp : null };
}

async function main() {
  const roster = JSON.parse(fs.readFileSync(ROSTER_PATH, 'utf8'));
  const certs = roster.banks.map((b) => b.cert);
  const fetchedAt = new Date().toISOString();
  const fetchedDate = fetchedAt.slice(0, 10);

  console.log(`Fetching open feeds for ${certs.length} banks...`);
  const [fdicRes, twofaRes, passkeysRes, dashlaneRes, discloseRes, bountyText] = await Promise.all([
    fetchFdic(certs),
    fetchJson(SOURCES.twofaDirectory.feedUrl),
    fetchJson(SOURCES.passkeysDirectory.feedUrl),
    fetchJson(SOURCES.dashlanePasskeys.feedUrl),
    fetchJson(SOURCES.discloseIo.feedUrl),
    fetchText(SOURCES.bountyTargets.feedUrl)
  ]);

  const dashlaneSet = new Set((Array.isArray(dashlaneRes) ? dashlaneRes : []).map((d) => String(d).toLowerCase()));
  const bountyLines = bountyText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);

  const banks = {};
  for (const bank of roster.banks) {
    const domains = domainsFor(bank);
    const twofa = matchDomainObject(twofaRes, domains);
    const passkeys = matchDomainObject(passkeysRes, domains);
    const dashlaneMatch = domains.find((d) => dashlaneSet.has(d)) || null;
    const disclose = matchDisclose(Array.isArray(discloseRes) ? discloseRes : [], bank);
    const bountyHits = matchBountyDomains(bountyLines, bank);

    banks[String(bank.cert)] = {
      cert: bank.cert,
      fdic: fdicRes.byCert[bank.cert] || null,
      twofaDirectory: twofa ? {
        matchedDomain: twofa.matchedDomain,
        methods: twofa.entry.methods || [],
        customSoftware: twofa.entry['custom-software'] || [],
        customHardware: twofa.entry['custom-hardware'] || [],
        documentation: twofa.entry.documentation || null,
        notes: twofa.entry.notes || null,
        sourceUrl: `https://2fa.directory/us/#${twofa.matchedDomain}`,
        fetchedDate
      } : null,
      passkeysDirectory: passkeys ? {
        matchedDomain: passkeys.matchedDomain,
        mfa: passkeys.entry.mfa || null,
        passwordless: passkeys.entry.passwordless || null,
        documentation: passkeys.entry.documentation || null,
        notes: passkeys.entry.notes || null,
        sourceUrl: 'https://passkeys.2fa.directory/',
        fetchedDate
      } : null,
      dashlanePasskeys: dashlaneMatch ? {
        matchedDomain: dashlaneMatch,
        listed: true,
        sourceUrl: SOURCES.dashlanePasskeys.url,
        fetchedDate
      } : null,
      discloseIo: disclose ? {
        ...disclose,
        sourceUrl: SOURCES.discloseIo.url,
        fetchedDate
      } : null,
      bountyTargets: bountyHits.length ? {
        matchedDomains: bountyHits,
        listed: true,
        sourceUrl: SOURCES.bountyTargets.url,
        fetchedDate
      } : null
    };
  }

  const out = {
    schemaVersion: '1.0.0',
    fetchedAt,
    fetchedDate,
    fdicIndexTimestamp: fdicRes.indexTimestamp,
    sources: SOURCES,
    banks
  };
  fs.writeFileSync(OUT_PATH, JSON.stringify(out, null, 2) + '\n');
  console.log(`Wrote ${OUT_PATH}`);
  for (const bank of roster.banks) {
    const b = banks[String(bank.cert)];
    const m = b.twofaDirectory ? b.twofaDirectory.methods.join(',') : 'none';
    const pk = b.passkeysDirectory ? `pk-dir(${b.passkeysDirectory.passwordless || b.passkeysDirectory.mfa})` : (b.dashlanePasskeys ? 'dashlane' : '-');
    const vdp = b.discloseIo ? `disclose(${b.discloseIo.offersBounty || 'vdp'})` : (b.bountyTargets ? 'bounty-targets' : '-');
    console.log(`  ${String(bank.cert).padEnd(6)} ${bank.brand.padEnd(28)} 2FA:[${m}] PK:[${pk}] VDP:[${vdp}]`);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
