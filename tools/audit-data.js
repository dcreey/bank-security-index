#!/usr/bin/env node
// Automated data quality & pipeline health audit for the U.S. Bank Cybersecurity Readiness Index.
// Run after `npm run fetch && npm run scan && npm run build-data` (and in CI / weekly refresh PRs) to catch:
// - Network/DNS/DoH outages during a scan run (guards against publishing broken weekly refreshes)
// - Malformed FDIC domains (e.g., wwww. typos, whitespace, missing TLDs)
// - Uncited Tier 2/3 policy claims
// - Vendor-subdomain false positives in bounty-targets-data
// - Catch-all inflation on /.well-known/change-password
// - Charter inconsistencies where sister banks on the same consumer domain have conflicting scores
// Exits 1 on any hard failure; prints a Markdown summary suitable for GitHub Actions PR descriptions with --md.
'use strict';
const fs = require('fs');
const path = require('path');
const { validatePolicies } = require('./build-data');

const ROOT = path.join(__dirname, '..');
const MD = process.argv.includes('--md');

function runAudit() {
  const roster = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/roster.json'), 'utf8'));
  const overrides = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/overrides.json'), 'utf8')).overrides || {};
  const feeds = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/feeds.json'), 'utf8'));
  const scans = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/passive-scans.json'), 'utf8'));
  const policies = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/policies.json'), 'utf8'));
  const index = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/index.json'), 'utf8'));

  const failures = [];
  const warnings = [];
  const fail = (msg) => failures.push(msg);
  const warn = (msg) => warnings.push(msg);

  const banks = index.banks;
  const doms = Object.values(scans.domains || {});
  const nDoms = doms.length;

  // 1. Roster completeness, domain hygiene & override integrity
  if (banks.length < 7000) fail(`Institution count dropped below 7,000 (${banks.length}); possible FDIC or NCUA fetch outage`);
  if ((index.stats.fdicBankCount || 0) < 3500) fail(`FDIC bank count dropped below 3,500 (${index.stats.fdicBankCount})`);
  if ((index.stats.ncuaCreditUnionCount || 0) < 3000) fail(`NCUA credit union count dropped below 3,000 (${index.stats.ncuaCreditUnionCount})`);
  const badDomains = roster.banks.filter((b) => /^w{2,4}\./i.test(b.domain) || !b.domain.includes('.') || /\s/.test(b.domain));
  if (badDomains.length) fail(`${badDomains.length} malformed domains in roster: ${badDomains.slice(0, 5).map((b) => b.domain).join(', ')}`);
  const rosterIds = new Set(roster.banks.map((b) => b.id));
  const orphanOverrides = Object.keys(overrides).filter((id) => !rosterIds.has(id));
  if (orphanOverrides.length) fail(`${orphanOverrides.length} orphaned key(s) in data/overrides.json not in roster: ${orphanOverrides.join(', ')}`);

  // 2. Policy citation integrity
  const policyErrs = validatePolicies(policies);
  for (const e of policyErrs) fail(`Policy citation error: ${e}`);

  // 3. Passive scan network-health gates (catches runner DNS/TLS/DoH outages)
  const pct = (n, d) => (d ? Math.round((n / d) * 1000) / 10 : 0);
  const tlsConnected = doms.filter((d) => d.web && d.web.tls && d.web.tls.protocol).length;
  const tlsCertErrs = doms.filter((d) => d.web && d.web.tls && !d.web.tls.protocol && /CERT|UNABLE_TO_VERIFY|SELF_SIGNED|HOSTNAME|ALTNAME/i.test(d.web.tls.error || '')).length;
  const tlsTimeouts = doms.filter((d) => d.web && d.web.tls && !d.web.tls.protocol && /TIMEOUT/i.test(d.web.tls.error || '')).length;
  const spfPresent = doms.filter((d) => d.dns && d.dns.spf && d.dns.spf.present).length;
  const dnssecAnswered = doms.filter((d) => d.dns && d.dns.dnssec && d.dns.dnssec.validated !== null).length;
  const headersObserved = doms.filter((d) => d.web && d.web.headersObserved).length;
  const chgPwdCount = doms.filter((d) => d.wellKnown && d.wellKnown.changePassword && d.wellKnown.changePassword.present).length;
  const secTxtValid = doms.filter((d) => d.wellKnown && d.wellKnown.securityTxt && d.wellKnown.securityTxt.valid).length;

  if (pct(tlsConnected, nDoms) < 95) fail(`TLS success rate too low: ${tlsConnected}/${nDoms} (${pct(tlsConnected, nDoms)}%)`);
  if (pct(spfPresent, nDoms) < 90) fail(`SPF DNS observation rate too low: ${spfPresent}/${nDoms} (${pct(spfPresent, nDoms)}%)`);
  if (pct(dnssecAnswered, nDoms) < 95) fail(`DNSSEC DoH response rate too low: ${dnssecAnswered}/${nDoms} (${pct(dnssecAnswered, nDoms)}%)`);
  if (pct(headersObserved, nDoms) < 70) warn(`HTTPS 2xx/3xx homepage observation rate is ${pct(headersObserved, nDoms)}% (${nDoms - headersObserved} domains returned WAF 403 or errored)`);
  if (pct(chgPwdCount, nDoms) > 5) fail(`/.well-known/change-password matched ${chgPwdCount}/${nDoms} (${pct(chgPwdCount, nDoms)}%) — likely catch-all redirect false positives`);

  // 4. Open-feed floor & sanity checks (guard against silent upstream API breakage or vendor-subdomain matches)
  const feedVals = Object.values(feeds.banks || {});
  const twofaMatched = feedVals.filter((fb) => fb.twofaDirectory && Array.isArray(fb.twofaDirectory.methods) && fb.twofaDirectory.methods.length).length;
  const discloseMatched = feedVals.filter((fb) => fb.discloseIo).length;
  const preloadMatched = feedVals.filter((fb) => fb.hstsPreload && fb.hstsPreload.preloaded).length;
  if (twofaMatched < 30) fail(`2FA Directory match count dropped unexpectedly low (${twofaMatched})`);
  if (discloseMatched < 10) fail(`disclose.io match count dropped unexpectedly low (${discloseMatched})`);
  if (preloadMatched < 500) fail(`Chromium HSTS Preload match count dropped unexpectedly low (${preloadMatched})`);

  let vendorBountySubdomains = 0;
  for (const fb of feedVals) {
    if (fb.bountyTargets && Array.isArray(fb.bountyTargets.matchedDomains)) {
      for (const m of fb.bountyTargets.matchedDomains) {
        const clean = m.toLowerCase().replace(/^https?:\/\//, '').split(/[/?#]/)[0].replace(/^\*\./, '').replace(/^www\./, '');
        if (clean.split('.').length > 2 && !/\.(?:com\.pr|co\.uk|us\.com)$/.test(clean) && !fb.bountyTargets.programName) vendorBountySubdomains++;
      }
    }
  }
  if (vendorBountySubdomains > 0) fail(`Detected ${vendorBountySubdomains} unattributed non-apex vendor subdomains in bounty-targets-data matches`);

  // 5. Shared-domain score consistency (ignore intentional charter-scoped policies.json allowlists)
  const byDom = new Map();
  for (const b of banks) {
    if (!byDom.has(b.domain)) byDom.set(b.domain, []);
    byDom.get(b.domain).push(b);
  }
  let sharedDivergences = 0;
  for (const [dom, list] of byDom) {
    if (list.length < 2) continue;
    const polEntry = policies.byDomain && policies.byDomain[dom];
    if (polEntry && Array.isArray(polEntry.charters)) continue; // intentional charter-specific retail policy scoping
    const scores = new Set(list.map((b) => b.score));
    if (scores.size > 1) {
      sharedDivergences++;
      warn(`Shared domain ${dom} has differing charter scores: ${list.map((b) => `${b.id}=${b.score}`).join(', ')}`);
    }
  }

  // 6. Cross-source reconciliation & disagreement checks across open repos and passive scans
  const reconciliation = {
    hstsPreloadDomain: 0,
    hstsPreloadTld: 0,
    hstsPreloadRescuedWaf: 0,
    hstsPreloadMissingLiveHeader: [],
    passkeysDashlaneOnly: [],
    passkeysDirOnly: [],
    secTxtVdpMissingDisclose: [],
    twofaU2fWithoutPasskeys: []
  };
  const seenDomains = new Set();
  for (const b of roster.banks) {
    const fb = feeds.banks[b.id] || feeds.banks[String(b.cert)] || {};
    const sc = (scans.domains && scans.domains[b.domain]) || null;
    if (fb.hstsPreload && fb.hstsPreload.preloaded) {
      if (fb.hstsPreload.scope === 'domain') reconciliation.hstsPreloadDomain++;
      else reconciliation.hstsPreloadTld++;
      if (sc && sc.web && sc.web.tls && sc.web.tls.protocol && !sc.web.headersObserved && !sc.web.headers.hsts.present) reconciliation.hstsPreloadRescuedWaf++;
    }
    if (seenDomains.has(b.domain)) continue;
    seenDomains.add(b.domain);

    // Explicit domain preload vs live 200 omitting HSTS
    if (fb.hstsPreload && fb.hstsPreload.scope === 'domain' && sc && sc.web.headersObserved && !sc.web.headers.hsts.present) {
      reconciliation.hstsPreloadMissingLiveHeader.push(`${b.brand} (${b.domain})`);
    }
    // Passkeys Directory vs Dashlane Passkeys Resources
    const pkDir = fb.passkeysDirectory;
    const pkDirYes = Boolean(pkDir && ((pkDir.passwordless && pkDir.passwordless !== 'unsupported') || (pkDir.mfa && pkDir.mfa !== 'unsupported')));
    const dashYes = Boolean(fb.dashlanePasskeys && fb.dashlanePasskeys.listed);
    if (dashYes && !pkDirYes) reconciliation.passkeysDashlaneOnly.push(`${b.brand} (${b.domain})`);
    if (pkDirYes && !dashYes) reconciliation.passkeysDirOnly.push(`${b.brand} (${b.domain})`);

    // 2FA Directory u2f vs Passkeys Directory
    const hasU2f = Boolean(fb.twofaDirectory && Array.isArray(fb.twofaDirectory.methods) && fb.twofaDirectory.methods.includes('u2f'));
    if (hasU2f && !pkDirYes) reconciliation.twofaU2fWithoutPasskeys.push(`${b.brand} (${b.domain})`);

    // security.txt with Policy or bounty platform contact missing from disclose.io
    const st = sc && sc.wellKnown && sc.wellKnown.securityTxt;
    const hasSecTxtVdp = Boolean(st && st.present && (st.policy || (st.contacts || []).some((c) => /hackerone|bugcrowd|responsibledisclosure|bugbounty/i.test(c))));
    if (hasSecTxtVdp && !fb.discloseIo) {
      reconciliation.secTxtVdpMissingDisclose.push(`${b.brand} (${b.domain})`);
    }
  }

  return {
    failures,
    warnings,
    reconciliation,
    metrics: {
      bankCount: banks.length,
      uniqueDomains: nDoms,
      scannedDate: scans.scannedDate,
      feedsFetchedDate: feeds.fetchedDate,
      tlsConnected,
      tlsConnectedPct: pct(tlsConnected, nDoms),
      tlsCertErrs,
      tlsTimeouts,
      spfPresent,
      spfPresentPct: pct(spfPresent, nDoms),
      dnssecAnswered,
      dnssecAnsweredPct: pct(dnssecAnswered, nDoms),
      headersObserved,
      headersObservedPct: pct(headersObserved, nDoms),
      chgPwdCount,
      secTxtValid,
      sharedDivergences,
      stats: index.stats
    }
  };
}

if (require.main === module) {
  const r = runAudit();
  const m = r.metrics;
  const s = m.stats;
  const rec = r.reconciliation;
  const sample = (arr) => arr.length ? ` (${arr.slice(0, 6).join(', ')}${arr.length > 6 ? `, +${arr.length - 6} more` : ''})` : '';
  if (MD) {
    const lines = [
      `## Weekly passive refresh (${m.scannedDate})`,
      '',
      `- **Active FDIC banks & NCUA credit unions:** ${m.bankCount.toLocaleString('en-US')} (${s.fdicBankCount.toLocaleString('en-US')} FDIC + ${s.ncuaCreditUnionCount.toLocaleString('en-US')} NCUA; ${m.uniqueDomains.toLocaleString('en-US')} unique domains)`,
      `- **Passive scan health:** TLS connected ${m.tlsConnected}/${m.uniqueDomains} (${m.tlsConnectedPct}%, ${m.tlsCertErrs} cert errors, ${m.tlsTimeouts} timeouts) · SPF observed ${m.spfPresent}/${m.uniqueDomains} (${m.spfPresentPct}%) · DNSSEC answered ${m.dnssecAnswered}/${m.uniqueDomains} (${m.dnssecAnsweredPct}%) · HTTPS headers observed ${m.headersObserved}/${m.uniqueDomains} (${m.headersObservedPct}%)`,
      `- **Key national metrics:** DMARC \`p=reject\` ${s.dmarcRejectCount}/${m.bankCount} · TLS 1.3 ${s.tls13Count}/${m.bankCount} · Post-quantum ML-KEM ${s.postQuantumTlsCount}/${m.bankCount} · Valid RFC 9116 \`security.txt\` ${s.validSecurityTxtCount}/${m.bankCount} · Valid \`change-password\` ${m.chgPwdCount}/${m.uniqueDomains}`,
      `- **Open feeds:** Passkeys/Security Key ${s.phishingResistantCount} · App/Token ${s.appOrTokenCount} · SMS-only ${s.smsOnlyCount} · Chromium HSTS Preload ${rec.hstsPreloadDomain} domain + ${rec.hstsPreloadTld} \`.bank\` TLD (${rec.hstsPreloadRescuedWaf} rescued from WAF 403)`,
      `- **Audit result:** ${r.failures.length ? `FAIL (${r.failures.length} failures)` : 'PASS'}${r.warnings.length ? ` (${r.warnings.length} warnings)` : ''}`,
      '',
      '### Cross-source reconciliation',
      `- Passkeys in Dashlane only (not Passkeys Directory): **${rec.passkeysDashlaneOnly.length}**${sample(rec.passkeysDashlaneOnly)}`,
      `- Passkeys in Passkeys Directory only (not Dashlane): **${rec.passkeysDirOnly.length}**${sample(rec.passkeysDirOnly)}`,
      `- 2FA Directory \`u2f\` without Passkeys Directory entry: **${rec.twofaU2fWithoutPasskeys.length}**${sample(rec.twofaU2fWithoutPasskeys)}`,
      `- \`security.txt\` VDP/bounty link not listed in disclose.io: **${rec.secTxtVdpMissingDisclose.length}**${sample(rec.secTxtVdpMissingDisclose)}`,
      `- Explicit Chromium HSTS Preload missing live homepage HSTS header: **${rec.hstsPreloadMissingLiveHeader.length}**${sample(rec.hstsPreloadMissingLiveHeader)}`
    ];
    if (r.warnings.length) {
      lines.push('', '### Warnings', ...r.warnings.map((w) => `- ${w}`));
    }
    if (r.failures.length) {
      lines.push('', '### Failures', ...r.failures.map((f) => `- ${f}`));
    }
    console.log(lines.join('\n'));
  } else {
    console.log(`Data & pipeline audit (${m.bankCount} institutions: ${s.fdicBankCount} FDIC + ${s.ncuaCreditUnionCount} NCUA, ${m.uniqueDomains} unique domains, scanned ${m.scannedDate}):`);
    console.log(`  TLS connected: ${m.tlsConnected}/${m.uniqueDomains} (${m.tlsConnectedPct}%) [cert errors: ${m.tlsCertErrs}, timeouts: ${m.tlsTimeouts}]`);
    console.log(`  SPF observed: ${m.spfPresent}/${m.uniqueDomains} (${m.spfPresentPct}%) | DNSSEC answered: ${m.dnssecAnswered}/${m.uniqueDomains} (${m.dnssecAnsweredPct}%)`);
    console.log(`  HTTPS headers observed: ${m.headersObserved}/${m.uniqueDomains} (${m.headersObservedPct}%)`);
    console.log(`  Chromium HSTS Preload: ${rec.hstsPreloadDomain} explicit domain + ${rec.hstsPreloadTld} .bank TLD (rescued ${rec.hstsPreloadRescuedWaf} WAF-blocked HSTS checks)`);
    console.log(`  Valid security.txt: ${m.secTxtValid} | Valid change-password: ${m.chgPwdCount} | Shared-domain divergences: ${m.sharedDivergences}`);
    console.log('Cross-source reconciliation:');
    console.log(`  Dashlane-only passkeys (not in Passkeys Directory): ${rec.passkeysDashlaneOnly.length}${sample(rec.passkeysDashlaneOnly)}`);
    console.log(`  Passkeys-Directory-only (not in Dashlane): ${rec.passkeysDirOnly.length}${sample(rec.passkeysDirOnly)}`);
    console.log(`  2FA Directory u2f without Passkeys Directory: ${rec.twofaU2fWithoutPasskeys.length}${sample(rec.twofaU2fWithoutPasskeys)}`);
    console.log(`  security.txt VDP missing from disclose.io: ${rec.secTxtVdpMissingDisclose.length}${sample(rec.secTxtVdpMissingDisclose)}`);
    console.log(`  Explicit HSTS Preload missing live header: ${rec.hstsPreloadMissingLiveHeader.length}${sample(rec.hstsPreloadMissingLiveHeader)}`);
    for (const w of r.warnings) console.log(`  WARN: ${w}`);
    for (const f of r.failures) console.log(`  FAIL: ${f}`);
    console.log(r.failures.length ? `\nAudit FAILED (${r.failures.length} failure${r.failures.length === 1 ? '' : 's'}).` : '\nData audit PASSED.');
  }
  process.exit(r.failures.length ? 1 : 0);
}

module.exports = { runAudit };
