#!/usr/bin/env node
// Deterministic build pipeline: merges roster/feeds/passive-scans/policies into data/index.json + 64 detail shards.
'use strict';
const fs = require('fs');
const path = require('path');
const { RUBRIC_VERSION, AREAS, scoreBank } = require('../lib/scoring');
const Login = require('../lib/login');
const { writeLinePerEntryJson } = require('./json-format');

const ROOT = path.join(__dirname, '..');
const SHARD_COUNT = 64;

function numericIdOf(item) {
  if (typeof item === 'number') return item;
  if (item && item.cert != null) return Number(item.cert);
  if (item && item.ncuaCharter != null) return Number(item.ncuaCharter);
  const m = /(\d+)$/.exec(String(item && item.id ? item.id : item));
  return m ? Number(m[1]) : 0;
}

function shardId(item) {
  return String(Math.abs(numericIdOf(item)) % SHARD_COUNT).padStart(2, '0');
}

function sizeTierOf(assetsBillions) {
  if (assetsBillions == null || !Number.isFinite(assetsBillions)) return null;
  if (assetsBillions >= 100) return 'mega';
  if (assetsBillions >= 10) return 'large';
  if (assetsBillions >= 1) return 'midsize';
  return 'community';
}

function validatePolicies(policies) {
  const errors = [];
  const validTiers = new Set(['tier2_policy', 'tier3_customer']);
  const checkGroup = (prefix, map) => {
    for (const [id, entry] of Object.entries(map || {})) {
      for (const [field, claim] of Object.entries(entry.claims || {})) {
        if (!claim || claim.value === null || claim.value === undefined) continue;
        if (!validTiers.has(claim.tier)) errors.push(`${prefix} ${id}.${field}: invalid tier "${claim.tier}"`);
        if (!claim.sourceUrl || !/^https:\/\//.test(claim.sourceUrl)) errors.push(`${prefix} ${id}.${field}: missing https sourceUrl`);
        if (!claim.quote || String(claim.quote).trim().length < 5) errors.push(`${prefix} ${id}.${field}: missing verbatim quote`);
        if (!claim.verifiedDate || !/^\d{4}-\d{2}-\d{2}$/.test(claim.verifiedDate)) errors.push(`${prefix} ${id}.${field}: invalid verifiedDate`);
      }
      const n = entry.readNote;
      if (n && !(n.text && /^https:\/\//.test(n.sourceUrl || '') && String(n.quote || '').trim().length >= 5 && /^\d{4}-\d{2}-\d{2}$/.test(n.verifiedDate || ''))) errors.push(`${prefix} ${id}.readNote: needs text, https sourceUrl, quote and verifiedDate`);
    }
  };
  checkGroup('Domain', policies.byDomain);
  checkGroup('Institution', policies.banks);
  return errors;
}

// Words that say what kind of institution it is, not which one.
const GENERIC_NAME_WORDS = new Set(['bank', 'banking', 'national', 'association', 'na', 'ssb', 'fsb', 'the', 'of', 'and', 'credit', 'union', 'federal', 'trust', 'company', 'co', 'inc']);

function nameWords(name) {
  return String(name || '').toLowerCase()
    .replace(/[.'’]/g, '')
    .split(/[^a-z0-9]+/)
    .map((w) => w.replace(/(.)bank$/, '$1'))
    .filter((w) => w && !GENERIC_NAME_WORDS.has(w));
}

/** Overrides whose brand isn't the institution the registry has under that number (e.g. a mistyped FDIC cert).
 *  Every identifying word of the brand must be in the registry's legal name, city or state, or the override must carry a
 *  nameException with the exact legal name it was checked against and the reason. */
function validateOverrideNames(overrides, feedBanks) {
  const errors = [];
  for (const [id, ov] of Object.entries(overrides || {})) {
    if (!ov.brand) continue;
    const feed = (feedBanks && feedBanks[id]) || {};
    const reg = feed.fdic || feed.ncua || {};
    const legalName = reg.legalName;
    if (!legalName) { errors.push(`${id}: no registry name to compare "${ov.brand}" with`); continue; }
    const ex = ov.nameException;
    if (ex) {
      if (ex.legalName !== legalName || !String(ex.reason || '').trim()) errors.push(`${id}: nameException for "${ov.brand}" needs a reason and the registry's current name, "${legalName}"`);
      continue;
    }
    const legalWords = new Set(nameWords(legalName));
    const known = new Set([...legalWords, ...nameWords(reg.city), ...nameWords(reg.state)]);
    const brandWords = nameWords(ov.brand);
    if (!brandWords.some((w) => legalWords.has(w)) || brandWords.some((w) => !known.has(w))) errors.push(`${id}: brand "${ov.brand}" doesn't match the registry's legal name "${legalName}"`);
  }
  return errors;
}

function mergePolicy(policies, inst) {
  const rawDomEntry = (policies.byDomain && policies.byDomain[inst.domain]) || null;
  // Honor optional charter allowlist on byDomain entries so 1-office commercial/sweep sister charters
  // do not inherit consumer retail policies automatically.
  const domEntry = rawDomEntry && (!Array.isArray(rawDomEntry.charters) || rawDomEntry.charters.includes(inst.id))
    ? rawDomEntry
    : null;
  const idEntry = (policies.banks && (policies.banks[inst.id] || (inst.cert != null && policies.banks[String(inst.cert)]))) || null;
  if (!domEntry && !idEntry) return {};
  return {
    readNote: (idEntry && idEntry.readNote) || (domEntry && domEntry.readNote) || null,
    claims: {
      ...(domEntry && domEntry.claims ? domEntry.claims : {}),
      ...(idEntry && idEntry.claims ? idEntry.claims : {})
    }
  };
}

/** Why banks that share a website can show different answers: what we found about signing in is counted only for the
 *  charters it was found for (policies.json 'charters'). Null for every other bank. */
function sharedSiteNote(policies, inst, nameOf) {
  const entry = policies.byDomain && policies.byDomain[inst.domain];
  if (!entry || !Array.isArray(entry.charters) || entry.charters.includes(inst.id)) return null;
  const main = entry.charters.map((id) => nameOf.get(id) || id).join(' and ');
  return `Shares the website ${inst.domain} with ${main}. What we found about signing in there is counted only for ${main}, because nothing says it covers this bank too. So the two can show different answers.`;
}

function toSummary(full) {
  // When the login answer was found, or when a page that didn't settle it was read. Null: not checked yet.
  const login = full.areas.login.checks[0].verifiedDate ? full.areas.login.checks[0] : full.readNote ? { verifiedDate: full.readNote.verifiedDate, dateKind: 'Checked' } : null;
  return {
    id: full.id,
    institutionType: full.institutionType,
    registry: full.registry,
    cert: full.cert,
    ncuaCharter: full.ncuaCharter,
    fedRssd: full.fedRssd,
    brand: full.brand,
    legalName: full.legalName,
    type: full.type,
    sizeTier: sizeTierOf(full.assetsBillions),
    domain: full.domain,
    city: full.city,
    state: full.state,
    regulator: full.regulator,
    assetsBillions: full.assetsBillions,
    scannedDate: full.scannedDate || null,
    loginDate: login ? login.verifiedDate : null,
    ...(login ? { loginDateKind: login.dateKind } : {}),
    ...(full.notScanned ? { notScanned: full.notScanned } : {}),
    score: full.score,
    uncappedScore: full.uncappedScore,
    publicHygieneScore: full.publicHygieneScore,
    coveragePct: full.coveragePct,
    bestFactor: full.bestFactor,
    bestFactorShort: full.bestFactorShort,
    strictestEnforceablePolicy: full.strictestEnforceablePolicy,
    strictestEnforceableStatus: full.strictestEnforceableStatus,
    caps: full.capsApplied.map((c) => c.id),
    capLabel: full.capsApplied.length ? full.capsApplied[0].label : null,
    areaScores: {
      login: full.areas.login.score,
      recovery: full.areas.recovery.score,
      email: full.areas.email.score,
      web: full.areas.web.score,
      openBanking: full.areas.openBanking.score,
      disclosure: full.areas.disclosure.score
    },
    dmarcReject: full.areas.email.checks[0].points >= 8,
    tls13: full.areas.web.checks[0].points === 4,
    postQuantum: full.areas.web.checks[1].points === 2,
    validSecTxt: full.areas.disclosure.checks[0].points === 3,
    hardwareKey: Boolean(full.u2fListed),
    hasCitedPolicy: Boolean(full.hasCitedPolicy)
  };
}

function readJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function computeStats(summaries, roster, policies) {
  const stats = {
    bankCount: summaries.length, scannedCount: 0, notScannedCount: 0,
    fdicBankCount: 0, ncuaCreditUnionCount: 0, totalActiveFdic: 0, totalActiveNcua: 0, uniqueDomains: 0,
    retailCount: 0, onlineCount: 0, megaCount: 0, largeCount: 0, midsizeCount: 0, communityCount: 0,
    phishingResistantCount: 0, hardwareKeyCount: 0, knownLoginCount: 0, appOrTokenCount: 0, smsOnlyCount: 0,
    strongEnforceableCount: 0, phishingResistantNoWeakFallbackCount: 0, weakFallbackConfirmedCount: 0,
    citedPolicyInstitutionsCount: 0, citedPolicyDomainsCount: 0,
    dmarcRejectCount: 0, tls13Count: 0, postQuantumTlsCount: 0, validSecurityTxtCount: 0,
    avgScore: 0, medianScore: 0, avgPublicHygiene: 0, avgCoveragePct: 0
  };
  let scoreSum = 0, hygieneSum = 0, coverageSum = 0;
  const scannedScores = [];
  const domains = new Set();
  const stateCounts = {};
  for (const b of summaries) {
    domains.add(b.domain);
    if (b.state) stateCounts[b.state] = (stateCounts[b.state] || 0) + 1;
    if (b.institutionType === 'bank') stats.fdicBankCount++;
    else if (b.institutionType === 'credit-union') stats.ncuaCreditUnionCount++;
    if (b.type === 'retail') stats.retailCount++;
    else if (b.type === 'online') stats.onlineCount++;
    const tierKey = b.sizeTier && `${b.sizeTier}Count`;
    if (tierKey && Object.prototype.hasOwnProperty.call(stats, tierKey)) stats[tierKey]++;
    if (b.bestFactor !== 'none-documented') stats.knownLoginCount++;
    if (b.bestFactor === 'phishing-resistant') stats.phishingResistantCount++;
    else if (b.bestFactor === 'app-or-token') stats.appOrTokenCount++;
    else if (b.bestFactor === 'sms-voice-email') stats.smsOnlyCount++;
    if (b.hardwareKey) stats.hardwareKeyCount++;
    if (b.strictestEnforceableStatus === 'strong') {
      stats.strongEnforceableCount++;
      if (b.bestFactor === 'phishing-resistant') stats.phishingResistantNoWeakFallbackCount++;
    }
    if (b.caps.includes('weak-fallback-cap')) stats.weakFallbackConfirmedCount++;
    if (b.hasCitedPolicy) stats.citedPolicyInstitutionsCount++;
    if (b.dmarcReject) stats.dmarcRejectCount++;
    if (b.tls13) stats.tls13Count++;
    if (b.postQuantum) stats.postQuantumTlsCount++;
    if (b.validSecTxt) stats.validSecurityTxtCount++;
    if (!b.notScanned) {
      stats.scannedCount++;
      scoreSum += b.score;
      hygieneSum += b.publicHygieneScore;
      coverageSum += b.coveragePct;
      scannedScores.push(b.score);
    }
  }
  scannedScores.sort((a, b) => a - b);
  const mid = scannedScores.length >> 1;
  const n = stats.scannedCount;
  stats.notScannedCount = summaries.length - n;
  stats.totalActiveFdic = roster.totalActiveFdic || stats.fdicBankCount;
  stats.totalActiveNcua = roster.totalActiveNcua || stats.ncuaCreditUnionCount;
  stats.uniqueDomains = roster.uniqueDomains || domains.size;
  stats.citedPolicyDomainsCount = Object.values(policies.byDomain || {}).filter((e) => Object.values(e.claims || {}).some((c) => c && c.value != null)).length;
  stats.avgScore = n ? Math.round(scoreSum / n) : 0;
  stats.medianScore = !n ? 0 : n % 2 ? scannedScores[mid] : (scannedScores[mid - 1] + scannedScores[mid]) / 2;
  stats.avgPublicHygiene = n ? Math.round(hygieneSum / n) : 0;
  stats.avgCoveragePct = n ? Math.round(coverageSum / n) : 0;
  return { stateCounts, stats };
}

function buildAll() {
  const roster = readJson('data/roster.json');
  const feeds = readJson('data/feeds.json');
  const scans = readJson('data/passive-scans.json');
  const policies = readJson('data/policies.json');

  const policyErrors = validatePolicies(policies);
  if (policyErrors.length) {
    throw new Error('Policy citation validation failed:\n  ' + policyErrors.join('\n  '));
  }

  const overrides = readJson('data/overrides.json').overrides;
  const overrideErrors = validateOverrideNames(overrides, feeds.banks);
  if (overrideErrors.length) {
    throw new Error('Override name check failed:\n  ' + overrideErrors.join('\n  '));
  }

  const scanByDomain = scans.domains || {};
  const scanByCert = scans.banks || {};

  const nameOf = new Map(roster.banks.map((b) => [b.id, b.brand]));
  const fullBanks = roster.banks.map((inst) => {
    const key = inst.id || String(inst.cert);
    const scan = scanByDomain[inst.domain] || scanByCert[key] || {};
    const feedEntry = (feeds.banks && (feeds.banks[key] || (inst.cert != null && feeds.banks[String(inst.cert)]))) || {};
    const mergedPolicy = mergePolicy(policies, inst);
    const siteNote = sharedSiteNote(policies, inst, nameOf);
    const full = scoreBank({
      bank: inst,
      // The login directories list a website, so they get the same limit as its help pages.
      feeds: siteNote ? { ...feedEntry, twofaDirectory: undefined, passkeysDirectory: undefined } : feedEntry,
      scan,
      policy: mergedPolicy
    });
    full.sizeTier = sizeTierOf(full.assetsBillions);
    full.readNote = mergedPolicy.readNote || null;
    full.sharedSiteNote = siteNote;
    full.hasCitedPolicy = Boolean(mergedPolicy.claims && Object.keys(mergedPolicy.claims).length > 0);
    return full;
  });

  // Deterministic order: the strongest sign-in method we found, then biggest first; unknown sign-ins last, not compared.
  fullBanks.sort(Login.compare);

  const summaries = fullBanks.map(toSummary);
  const { stats, stateCounts } = computeStats(summaries, roster, policies);

  const shards = {};
  for (let i = 0; i < SHARD_COUNT; i++) shards[String(i).padStart(2, '0')] = {};
  for (const full of fullBanks) {
    shards[shardId(full)][full.id] = full;
  }

  const index = {
    schemaVersion: '3.0.0',
    rubricVersion: RUBRIC_VERSION,
    shardCount: SHARD_COUNT,
    builtDate: scans.scannedDate || feeds.fetchedDate || new Date().toISOString().slice(0, 10),
    scannedDate: scans.scannedDate,
    feedsFetchedDate: feeds.fetchedDate,
    policiesAuditedDate: policies.audited,
    fdicIndexTimestamp: feeds.fdicIndexTimestamp || null,
    ncuaQuarter: feeds.ncuaQuarter || null,
    sources: feeds.sources,
    areas: AREAS,
    states: Object.keys(stateCounts).sort().map((code) => ({ code, count: stateCounts[code] })),
    stats,
    banks: summaries
  };

  return { index, shards };
}

if (require.main === module) {
  const { index, shards } = buildAll();
  const args = process.argv.slice(2);
  const idxFlag = args.indexOf('--shards-out');
  const shardsDir = idxFlag >= 0 && args[idxFlag + 1]
    ? path.resolve(args[idxFlag + 1])
    : path.join(ROOT, 'data/shards');
  const shardsOnly = args.includes('--shards-only');
  const outPath = path.join(ROOT, 'data/index.json');

  fs.rmSync(shardsDir, { recursive: true, force: true });
  fs.mkdirSync(shardsDir, { recursive: true });

  if (!shardsOnly) writeLinePerEntryJson(outPath, index);
  for (const [id, obj] of Object.entries(shards)) {
    fs.writeFileSync(path.join(shardsDir, `${id}.json`), JSON.stringify(obj) + '\n');
  }

  const s = index.stats;
  if (!shardsOnly) {
    const idxMb = (fs.statSync(outPath).size / (1024 * 1024)).toFixed(2);
    console.log(`Built ${outPath} (${idxMb} MB) + ${SHARD_COUNT} detail shards in ${path.relative(ROOT, shardsDir)}/`);
    console.log(`  Institutions: ${s.bankCount} (${s.fdicBankCount} FDIC banks + ${s.ncuaCreditUnionCount} NCUA credit unions); ${s.notScannedCount} not scanned`);
    console.log(`  Avg Score: ${s.avgScore}/100 | Median: ${s.medianScore} | Avg Public Hygiene: ${s.avgPublicHygiene}% | Avg Coverage: ${s.avgCoveragePct}%`);
    console.log(`  DMARC p=reject: ${s.dmarcRejectCount}/${s.bankCount} | TLS 1.3: ${s.tls13Count}/${s.bankCount} | PQ ML-KEM: ${s.postQuantumTlsCount}/${s.bankCount} | Valid security.txt: ${s.validSecurityTxtCount}/${s.bankCount}`);
    console.log(`  Passkeys/Security Key: ${s.phishingResistantCount} | App/Token: ${s.appOrTokenCount} | SMS-only: ${s.smsOnlyCount}`);
  } else {
    console.log(`Built ${SHARD_COUNT} detail shards in ${path.relative(ROOT, shardsDir)}/ (${s.bankCount} institutions)`);
  }
}

module.exports = { buildAll, validatePolicies, validateOverrideNames, shardId, sizeTierOf, SHARD_COUNT };
