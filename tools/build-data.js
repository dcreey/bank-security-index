#!/usr/bin/env node
// Deterministic build pipeline: merges data/roster.json, data/feeds.json, data/passive-scans.json, and data/policies.json,
// enforces strict evidence-citation rules on data/policies.json, runs lib/scoring.js, and writes data/index.json.
// Never uses AI to score or fill in missing policies. Zero npm dependencies (Node 22+).
'use strict';
const fs = require('fs');
const path = require('path');
const { RUBRIC_VERSION, AREAS, scoreBank } = require('../lib/scoring');

const ROOT = path.join(__dirname, '..');

function validatePolicies(policies) {
  const errors = [];
  const validTiers = new Set(['tier2_policy', 'tier3_customer']);
  for (const [cert, entry] of Object.entries(policies.banks || {})) {
    for (const [field, claim] of Object.entries(entry.claims || {})) {
      if (!claim || claim.value === null || claim.value === undefined) continue;
      if (!validTiers.has(claim.tier)) errors.push(`CERT ${cert}.${field}: invalid tier "${claim.tier}"`);
      if (!claim.sourceUrl || !/^https:\/\//.test(claim.sourceUrl)) errors.push(`CERT ${cert}.${field}: missing https sourceUrl`);
      if (!claim.quote || String(claim.quote).trim().length < 5) errors.push(`CERT ${cert}.${field}: missing verbatim quote`);
      if (!claim.verifiedDate || !/^\d{4}-\d{2}-\d{2}$/.test(claim.verifiedDate)) errors.push(`CERT ${cert}.${field}: invalid verifiedDate`);
    }
  }
  return errors;
}

function buildIndex() {
  const roster = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/roster.json'), 'utf8'));
  const feeds = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/feeds.json'), 'utf8'));
  const scans = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/passive-scans.json'), 'utf8'));
  const policies = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/policies.json'), 'utf8'));

  const policyErrors = validatePolicies(policies);
  if (policyErrors.length) {
    throw new Error('Policy citation validation failed:\n  ' + policyErrors.join('\n  '));
  }

  const scoredBanks = roster.banks.map((bank) => {
    const key = String(bank.cert);
    return scoreBank({
      bank,
      feeds: (feeds.banks && feeds.banks[key]) || {},
      scan: (scans.banks && scans.banks[key]) || {},
      policy: (policies.banks && policies.banks[key]) || {}
    });
  });

  // Sort deterministically: highest score, then highest public hygiene score, then largest assets, then brand name
  scoredBanks.sort((a, b) =>
    (b.score - a.score) ||
    (b.publicHygieneScore - a.publicHygieneScore) ||
    ((b.assetsBillions || 0) - (a.assetsBillions || 0)) ||
    a.brand.localeCompare(b.brand)
  );

  const count = scoredBanks.length;
  const stats = {
    bankCount: count,
    retailCount: scoredBanks.filter((b) => b.type === 'retail').length,
    onlineCount: scoredBanks.filter((b) => b.type === 'online').length,
    phishingResistantCount: scoredBanks.filter((b) => b.bestFactor === 'phishing-resistant').length,
    weakFallbackConfirmedCount: scoredBanks.filter((b) => b.capsApplied.some((c) => c.id === 'weak-fallback-cap')).length,
    smsOnlyCount: scoredBanks.filter((b) => b.bestFactor === 'sms-voice-email').length,
    dmarcRejectCount: scoredBanks.filter((b) => b.areas.email.checks[0].points >= 8).length,
    tls13Count: scoredBanks.filter((b) => b.areas.web.checks[0].points === 4).length,
    postQuantumTlsCount: scoredBanks.filter((b) => b.areas.web.checks[1].points === 2).length,
    validSecurityTxtCount: scoredBanks.filter((b) => b.areas.disclosure.checks[0].points === 3).length,
    avgScore: count ? Math.round(scoredBanks.reduce((s, b) => s + b.score, 0) / count) : 0,
    avgPublicHygiene: count ? Math.round(scoredBanks.reduce((s, b) => s + b.publicHygieneScore, 0) / count) : 0,
    avgCoveragePct: count ? Math.round(scoredBanks.reduce((s, b) => s + b.coveragePct, 0) / count) : 0
  };

  return {
    schemaVersion: '1.0.0',
    rubricVersion: RUBRIC_VERSION,
    builtDate: scans.scannedDate || feeds.fetchedDate || new Date().toISOString().slice(0, 10),
    scannedDate: scans.scannedDate,
    feedsFetchedDate: feeds.fetchedDate,
    policiesAuditedDate: policies.audited,
    fdicIndexTimestamp: feeds.fdicIndexTimestamp || null,
    sources: feeds.sources,
    areas: AREAS,
    stats,
    banks: scoredBanks
  };
}

if (require.main === module) {
  const index = buildIndex();
  const outPath = path.join(ROOT, 'data/index.json');
  fs.writeFileSync(outPath, JSON.stringify(index, null, 2) + '\n');
  console.log(`Built ${outPath} (${index.stats.bankCount} banks, avg score ${index.stats.avgScore}/100, avg public hygiene ${index.stats.avgPublicHygiene}%)`);
  for (const b of index.banks) {
    const cap = b.capsApplied.length ? ` [${b.capsApplied.map((c) => c.id).join(',')}]` : '';
    console.log(
      `  ${String(b.score).padStart(3)}/100 (pub ${String(b.publicHygieneScore).padStart(3)}%, cov ${String(b.coveragePct).padStart(2)}%) ` +
      `${b.brand.padEnd(28)} ${b.bestFactorShort.padEnd(24)} | ${b.strictestEnforceablePolicy}${cap}`
    );
  }
}

module.exports = { buildIndex, validatePolicies };
