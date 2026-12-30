#!/usr/bin/env node
// Deterministic build pipeline for ALL active FDIC-insured U.S. banks AND NCUA-insured U.S. credit unions (~7,900+).
// Merges data/roster.json, data/feeds.json, data/passive-scans.json, and data/policies.json,
// validates strict Tier 2/3 policy citations, runs lib/scoring.js, and writes:
//   - data/index.json: compact summary table + national stats + rubric metadata (fast initial load)
//   - 64 deterministic detail shards (00.json .. 63.json, keyed by numeric FDIC CERT or NCUA charter % 64)
//     holding full 6-area evidence checks, raw DNS/TLS observations, verbatim quotes, and gap summaries.
// Never uses AI to score or fill in missing policies. Zero npm dependencies (Node 22+).
'use strict';
const fs = require('fs');
const path = require('path');
const { RUBRIC_VERSION, AREAS, scoreBank } = require('../lib/scoring');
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
  if (assetsBillions == null) return 'community';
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

/** Why banks that share a website can show different answers: its help pages are counted only for the charters they were
 *  read for (policies.json 'charters'). Null for every other bank. */
function sharedSiteNote(policies, inst, nameOf) {
  const entry = policies.byDomain && policies.byDomain[inst.domain];
  if (!entry || !Array.isArray(entry.charters) || entry.charters.includes(inst.id)) return null;
  const main = entry.charters.map((id) => nameOf.get(id) || id).join(' and ');
  return `Shares the website ${inst.domain} with ${main}. The help pages we read there are counted only for ${main}, because they don't say whether they cover this bank too. So the two can show different answers.`;
}

function toSummary(full) {
  // When the login answer was found, or when a page that didn't settle it was read. Absent: not checked yet.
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
    ...(full.scannedDate ? { scannedDate: full.scannedDate } : {}),
    ...(login ? { loginDate: login.verifiedDate, loginDateKind: login.dateKind } : {}),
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

function buildAll() {
  const roster = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/roster.json'), 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/feeds.json'), 'utf8'));
  const scans = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/passive-scans.json'), 'utf8'));
  const policies = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/policies.json'), 'utf8'));

  const policyErrors = validatePolicies(policies);
  if (policyErrors.length) {
    throw new Error('Policy citation validation failed:\n  ' + policyErrors.join('\n  '));
  }

  const overrides = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/overrides.json'), 'utf8')).overrides;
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
    const full = scoreBank({
      bank: inst,
      feeds: feedEntry,
      scan,
      policy: mergedPolicy
    });
    full.sizeTier = sizeTierOf(full.assetsBillions);
    full.readNote = mergedPolicy.readNote || null;
    full.sharedSiteNote = sharedSiteNote(policies, inst, nameOf);
    full.hasCitedPolicy = Boolean(mergedPolicy.claims && Object.keys(mergedPolicy.claims).length > 0);
    return full;
  });

  // Deterministic ordering: highest public hygiene (apples-to-apples nationwide), then overall score, then largest assets.
  // Institutions we couldn't scan have no score and come last.
  fullBanks.sort((a, b) =>
    (Boolean(a.notScanned) - Boolean(b.notScanned)) ||
    (b.publicHygieneScore - a.publicHygieneScore) ||
    (b.score - a.score) ||
    ((b.assetsBillions || 0) - (a.assetsBillions || 0)) ||
    a.brand.localeCompare(b.brand) ||
    a.id.localeCompare(b.id)
  );

  const summaries = fullBanks.map(toSummary);

  const stateCounts = {};
  for (const b of summaries) {
    if (b.state) stateCounts[b.state] = (stateCounts[b.state] || 0) + 1;
  }

  const count = summaries.length;
  const scanned = summaries.filter((b) => !b.notScanned);
  const mean = (field) => (scanned.length ? Math.round(scanned.reduce((s, b) => s + b[field], 0) / scanned.length) : 0);
  const scoresAsc = scanned.map((b) => b.score).sort((a, b) => a - b);
  const mid = scoresAsc.length >> 1;
  const medianScore = !scoresAsc.length ? 0 : scoresAsc.length % 2 ? scoresAsc[mid] : (scoresAsc[mid - 1] + scoresAsc[mid]) / 2;
  const fdicCount = summaries.filter((b) => b.institutionType === 'bank').length;
  const ncuaCount = summaries.filter((b) => b.institutionType === 'credit-union').length;
  const stats = {
    bankCount: count,
    scannedCount: scanned.length,
    notScannedCount: count - scanned.length,
    fdicBankCount: fdicCount,
    ncuaCreditUnionCount: ncuaCount,
    totalActiveFdic: roster.totalActiveFdic || fdicCount,
    totalActiveNcua: roster.totalActiveNcua || ncuaCount,
    uniqueDomains: roster.uniqueDomains || new Set(summaries.map((b) => b.domain)).size,
    retailCount: summaries.filter((b) => b.type === 'retail').length,
    onlineCount: summaries.filter((b) => b.type === 'online').length,
    megaCount: summaries.filter((b) => b.sizeTier === 'mega').length,
    largeCount: summaries.filter((b) => b.sizeTier === 'large').length,
    midsizeCount: summaries.filter((b) => b.sizeTier === 'midsize').length,
    communityCount: summaries.filter((b) => b.sizeTier === 'community').length,
    phishingResistantCount: summaries.filter((b) => b.bestFactor === 'phishing-resistant').length,
    hardwareKeyCount: summaries.filter((b) => b.hardwareKey).length,
    knownLoginCount: summaries.filter((b) => b.bestFactor !== 'none-documented').length,
    appOrTokenCount: summaries.filter((b) => b.bestFactor === 'app-or-token').length,
    smsOnlyCount: summaries.filter((b) => b.bestFactor === 'sms-voice-email').length,
    strongEnforceableCount: summaries.filter((b) => b.strictestEnforceableStatus === 'strong').length,
    phishingResistantNoWeakFallbackCount: summaries.filter((b) => b.bestFactor === 'phishing-resistant' && b.strictestEnforceableStatus === 'strong').length,
    weakFallbackConfirmedCount: summaries.filter((b) => b.caps.includes('weak-fallback-cap')).length,
    citedPolicyInstitutionsCount: summaries.filter((b) => b.hasCitedPolicy).length,
    citedPolicyDomainsCount: Object.values(policies.byDomain || {}).filter((e) => Object.values(e.claims || {}).some((c) => c && c.value != null)).length,
    dmarcRejectCount: summaries.filter((b) => b.dmarcReject).length,
    tls13Count: summaries.filter((b) => b.tls13).length,
    postQuantumTlsCount: summaries.filter((b) => b.postQuantum).length,
    validSecurityTxtCount: summaries.filter((b) => b.validSecTxt).length,
    avgScore: mean('score'),
    medianScore,
    avgPublicHygiene: mean('publicHygieneScore'),
    avgCoveragePct: mean('coveragePct')
  };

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
