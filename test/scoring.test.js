'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const parsers = require('../lib/parsers');
const scoring = require('../lib/scoring');
const AiCopy = require('../lib/ai-copy');
const UrlState = require('../lib/url-state');
const Dates = require('../lib/dates');
const Search = require('../lib/search');
const Login = require('../lib/login');
const Plain = require('../lib/plain');
const { buildAll, validatePolicies, validateOverrideNames, shardId, SHARD_COUNT } = require('../tools/build-data');

const ROOT = path.join(__dirname, '..');

// --- 1. Passive record parsers ---
test('parseSpf classifies hardfail, softfail, neutral, passall, redirect, and missing', () => {
  assert.equal(parsers.parseSpf(['v=spf1 include:_spf.example.com -all']).mechanism, 'hardfail');
  assert.equal(parsers.parseSpf(['v=spf1 include:_spf.example.com ~all']).mechanism, 'softfail');
  assert.equal(parsers.parseSpf(['v=spf1 ?all']).mechanism, 'neutral');
  assert.equal(parsers.parseSpf(['v=spf1 +all']).mechanism, 'passall');
  assert.equal(parsers.parseSpf(['v=spf1 redirect=_spf.citi.com']).mechanism, 'redirect');
  assert.equal(parsers.parseSpf(['google-site-verification=abc']).present, false);
});

test('parseDmarc extracts policy, pct, subdomain policy, and rua', () => {
  const r = parsers.parseDmarc(['v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:dmarc@bank.example']);
  assert.equal(r.present, true);
  assert.equal(r.policy, 'reject');
  assert.equal(r.subdomainPolicy, 'quarantine');
  assert.equal(r.pct, 50);
  assert.equal(r.hasRua, true);

  const def = parsers.parseDmarc(['v=DMARC1; p=reject']);
  assert.equal(def.pct, 100);
  assert.equal(parsers.parseDmarc([]).policy, 'missing');
});

test('parseBimi distinguishes VMC authority vs logo-only vs missing', () => {
  const vmc = parsers.parseBimi(['v=BIMI1; l=https://bank.example/logo.svg; a=https://bank.example/vmc.pem']);
  assert.equal(vmc.present, true);
  assert.equal(vmc.hasLogo, true);
  assert.equal(vmc.hasAuthority, true);

  const noAuth = parsers.parseBimi(['v=BIMI1; l=https://bank.example/logo.svg; a=;']);
  assert.equal(noAuth.present, true);
  assert.equal(noAuth.hasAuthority, false);
});

test('parseMtaSts parses enforce and testing modes', () => {
  const enf = parsers.parseMtaSts(['v=STSv1; id=20261201'], 'version: STSv1\nmode: enforce\nmx: *.bank.example\nmax_age: 604800\n');
  assert.equal(enf.present, true);
  assert.equal(enf.mode, 'enforce');
  assert.equal(enf.maxAge, 604800);

  const miss = parsers.parseMtaSts([], null);
  assert.equal(miss.present, false);
  assert.equal(miss.mode, 'missing');
});

test('parseHsts and parseSecurityHeaders extract HSTS flags and headers case-insensitively', () => {
  const h = parsers.parseSecurityHeaders({
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  assert.equal(h.hsts.present, true);
  assert.equal(h.hsts.maxAge, 31536000);
  assert.equal(h.hsts.includeSubDomains, true);
  assert.equal(h.hsts.preload, true);
  assert.equal(h.hasCsp, true);
  assert.equal(h.hasFrameProtection, true);
  assert.equal(h.hasNosniff, true);
});

test('parseSecurityTxt validates RFC 9116 contacts, future RFC 3339 Expires, malformed dates, expired dates, and HTML pages', () => {
  const good = parsers.parseSecurityTxt('Contact: mailto:sec@bank.example\nExpires: 2028-01-01T00:00:00Z\nPolicy: https://bank.example/vdp\n', '2026-12-29');
  assert.equal(good.present, true);
  assert.equal(good.valid, true);
  assert.equal(good.expired, false);
  assert.equal(good.malformedExpires, false);

  const malformed = parsers.parseSecurityTxt('Contact: mailto:sec@pnc.example\nExpires: 12-31-2027T17:00:00.000Z\n', '2026-12-29');
  assert.equal(malformed.present, true);
  assert.equal(malformed.valid, false);
  assert.equal(malformed.malformedExpires, true);

  const expired = parsers.parseSecurityTxt('Contact: mailto:sec@bank.example\nExpires: 2025-01-01T00:00:00Z\n', '2026-12-29');
  assert.equal(expired.present, true);
  assert.equal(expired.valid, false);
  assert.equal(expired.expired, true);

  const bareEmail = parsers.parseSecurityTxt('Contact: security@bank.example\nExpires: 2028-01-01T00:00:00Z\n', '2026-12-29');
  assert.equal(bareEmail.present, true);
  assert.equal(bareEmail.valid, false);
  assert.equal(bareEmail.invalidContactScheme, true);

  const html = parsers.parseSecurityTxt('<!DOCTYPE html><html><body>Not found</body></html>', '2026-12-29');
  assert.equal(html.present, false);
});

test('isValidChangePasswordRedirect accepts real password redirects and rejects soft-404s and catch-alls', () => {
  assert.equal(parsers.isValidChangePasswordRedirect(302, 'https://www.bank.example/account/security/change-password', 'https://www.bank.example/.well-known/change-password'), true);
  assert.equal(parsers.isValidChangePasswordRedirect(301, '/settings/password', 'https://www.bank.example/.well-known/change-password'), true);
  assert.equal(parsers.isValidChangePasswordRedirect(200, null, 'https://www.bank.example/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, '/', 'https://www.bank.example/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, '/index.html.well-known/change-password', 'https://www.53.com/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, 'https://cards.barclaycardus.com/.well-known/change-password', 'https://www.barclaysus.com/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, 'https://www.prosperitybankusa.com/wp-admin/profile.php', 'https://www.prosperitybankusa.com/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, '/error-404?initialRequestUrl=https%3a%2f%2fwww.firstbankmidwest.com%2f.well-known%2fchange-password', 'https://www.firstbankmidwest.com/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, 'https://ctbconnect.com/wp-content/uploads/2024/10/Change-password.png', 'https://ctbconnect.com/.well-known/change-password'), false);
  assert.equal(parsers.isValidChangePasswordRedirect(302, 'https://firstsavingsmebane.com.well-known/change-password', 'https://firstsandl.net/.well-known/change-password'), false);
});

test('parseOpensslTls handles OpenSSL 3.x and 4.x output including post-quantum X25519MLKEM768', () => {
  const out4 = [
    'CONNECTION ESTABLISHED',
    'Protocol version: TLSv1.3',
    'Ciphersuite: TLS_AES_256_GCM_SHA384',
    'Negotiated TLS1.3 group: X25519MLKEM768',
    'DONE'
  ].join('\n');
  const p = parsers.parseOpensslTls(out4);
  assert.equal(p.protocol, 'TLSv1.3');
  assert.equal(p.cipher, 'TLS_AES_256_GCM_SHA384');
  assert.equal(p.keyExchange, 'X25519MLKEM768');
  assert.equal(p.postQuantum, true);

  const outClassical = 'Protocol: TLSv1.2\nCipher: ECDHE-RSA-AES128-GCM-SHA256\nServer Temp Key: X25519, 253 bits\n';
  const c = parsers.parseOpensslTls(outClassical);
  assert.equal(c.protocol, 'TLSv1.2');
  assert.equal(c.postQuantum, false);
});

// --- 2. Scoring rubric & weakest-link caps ---
test('Rubric area max points sum exactly to 100', () => {
  const sum = scoring.AREAS.reduce((s, a) => s + a.maxPoints, 0);
  assert.equal(sum, 100);
});

function perfectInput() {
  const claim = (val) => ({
    value: val,
    tier: 'tier2_policy',
    source: 'Official Security Guide',
    sourceUrl: 'https://examplebank.test/security',
    quote: 'Verbatim documented policy statement.',
    verifiedDate: '2026-12-29'
  });
  return {
    bank: { cert: 99999, fedRssd: '123456', brand: 'Gold Standard Bank', type: 'online', domain: 'examplebank.test' },
    feeds: {
      fdic: { cert: 99999, fedRssd: '123456', legalName: 'Gold Standard Bank, N.A.', assetsThousands: 50000000, depositsThousands: 40000000, city: 'Austin', state: 'TX', regulator: 'OCC' },
      passkeysDirectory: { matchedDomain: 'examplebank.test', passwordless: 'allowed', documentation: 'https://examplebank.test/passkeys', fetchedDate: '2026-12-29' },
      discloseIo: { programName: 'Gold Standard Bank', policyUrl: 'https://examplebank.test/vdp', offersBounty: 'yes', safeHarbor: 'full', fetchedDate: '2026-12-29' }
    },
    scan: {
      scannedDate: '2026-12-29',
      dns: {
        spf: { present: true, mechanism: 'hardfail', record: 'v=spf1 -all' },
        dmarc: { present: true, policy: 'reject', pct: 100, record: 'v=DMARC1; p=reject' },
        bimi: { present: true, hasLogo: true, hasAuthority: true, record: 'v=BIMI1; l=https://a/b.svg; a=https://a/v.pem' },
        mtaSts: { present: true, mode: 'enforce', record: 'v=STSv1; id=1' },
        caa: { present: true, issuers: ['digicert.com'] },
        dnssec: { validated: true }
      },
      web: {
        httpStatus: 301,
        httpRedirectsToHttps: true,
        httpsStatus: 200,
        headersObserved: true,
        tls: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519MLKEM768', postQuantum: true, method: 'openssl', host: 'www.examplebank.test' },
        headers: { hsts: { present: true, maxAge: 31536000, includeSubDomains: true, preload: true }, hasCsp: true, hasFrameProtection: true, hasNosniff: true }
      },
      wellKnown: {
        securityTxt: { present: true, valid: true, expired: false, contacts: ['mailto:sec@examplebank.test'], expires: '2028-01-01T00:00:00Z', url: 'https://www.examplebank.test/.well-known/security.txt' },
        changePassword: { present: true, status: 302 },
        passkeyEndpoints: { present: true, status: 200 }
      }
    },
    policy: {
      claims: {
        canDisableSmsFallback: claim(true),
        supportsMultipleStrongKeys: claim(true),
        noWeakKbaRecovery: claim(true),
        transferLockdown: claim(true),
        securityAlerts: claim(true),
        cardFreezeAndSessionRevoke: claim(true),
        oauthOpenBanking: claim(true),
        appRevocationPortal: claim(true)
      }
    }
  };
}

test('Perfect bank scores 100/100 with 100% coverage and zero caps', () => {
  const res = scoring.scoreBank(perfectInput());
  assert.equal(res.score, 100);
  assert.equal(res.uncappedScore, 100);
  assert.equal(res.coveragePct, 100);
  assert.equal(res.publicHygieneScore, 100);
  assert.equal(res.capsApplied.length, 0);
  assert.equal(res.strictestEnforceableStatus, 'strong');
});

test('Weakest-link cap limits phishing-resistant bank with non-disableable SMS fallback to 15/30 login and 75/100 total', () => {
  const input = perfectInput();
  input.policy.claims.canDisableSmsFallback.value = false;
  const res = scoring.scoreBank(input);
  assert.equal(res.areas.login.score, 15);
  assert.equal(res.areas.login.rawScore, 20);
  assert.equal(res.uncappedScore, 90); // 20 loginRaw + 20 rec + 18 email + 16 web + 8 ob + 8 disc = 90
  assert.equal(res.score, 75);
  assert.ok(res.capsApplied.some((c) => c.id === 'weak-fallback-cap'));
  assert.equal(res.strictestEnforceableStatus, 'weak');
});

test('Verified phishing-resistant bank with weak fallback disabled has no MFA gap text and unpaid VDPs do not earn bounty credit', () => {
  const input = perfectInput();
  input.feeds.discloseIo = null;
  input.feeds.bountyTargets = { programName: 'Unpaid VDP', offersBounty: false, sourceUrl: 'https://hackerone.com/test', fetchedDate: '2026-12-29' };
  const res = scoring.scoreBank(input);
  assert.equal(res.gapSummary.includes('No strong MFA methods are documented yet'), false);
  assert.equal(res.areas.disclosure.checks[1].points, 3); // VDP listed
  assert.equal(res.areas.disclosure.checks[2].points, 0); // unpaid VDP gets 0 bounty/safe-harbor pts
  assert.equal(res.areas.disclosure.checks[2].status, 'unverified');
});

test('Placeholder user@example.com security.txt gets 0 pts and Passkeys Directory requires documentation URL', () => {
  const input = perfectInput();
  input.feeds.discloseIo = null;
  input.feeds.passkeysDirectory.documentation = null;
  input.scan.wellKnown.securityTxt = { present: true, valid: false, contacts: ['user@example.com'], policy: 'https://examplebank.test/sec' };
  const res = scoring.scoreBank(input);
  assert.equal(res.bestFactor, 'none-documented');
  assert.equal(res.areas.disclosure.checks[0].points, 0);
  assert.equal(res.areas.disclosure.checks[1].points, 0);
});

test('SMS-only bank is capped at 70/100 even with perfect recovery, email, web, open banking, and disclosure', () => {
  const input = perfectInput();
  input.feeds.passkeysDirectory = null;
  input.feeds.twofaDirectory = { methods: ['sms', 'call'], fetchedDate: '2026-12-29' };
  delete input.policy.claims.canDisableSmsFallback;
  const res = scoring.scoreBank(input);
  assert.equal(res.bestFactor, 'sms-voice-email');
  assert.ok(res.uncappedScore > 70);
  assert.equal(res.score, 70);
  assert.ok(res.capsApplied.some((c) => c.id === 'no-strong-mfa-cap'));
});

test('Passkeys Directory empty entry (no passwordless/mfa) is NOT counted as passkey support', () => {
  const f = scoring.deriveBestFactor({
    passkeysDirectory: { matchedDomain: 'regions.com', mfa: null, passwordless: null, fetchedDate: '2026-12-29' },
    twofaDirectory: { methods: [], fetchedDate: '2026-12-29' }
  }, {});
  assert.equal(f.factor, 'none-documented');
  assert.equal(f.passkeysListed, false);
});

test('Tier 2 authenticatorAppSupported and hardwareKeySupported prioritize strongest cited quote over weaker open feeds', () => {
  const appOnly = scoring.deriveBestFactor(
    { twofaDirectory: { methods: ['sms'], fetchedDate: '2026-12-29' } },
    {
      claims: {
        authenticatorAppSupported: {
          value: true,
          tier: 'tier2_policy',
          source: 'Official Security Guide',
          sourceUrl: 'https://examplebank.test/mfa',
          quote: 'Use Google Authenticator or Microsoft Authenticator.',
          verifiedDate: '2026-12-29'
        }
      }
    }
  );
  assert.equal(appOnly.factor, 'app-or-token');
  assert.equal(appOnly.evidence[0].quote, 'Use Google Authenticator or Microsoft Authenticator.');

  const hw = scoring.deriveBestFactor(
    { twofaDirectory: { methods: ['sms'], fetchedDate: '2026-12-29' } },
    {
      claims: {
        hardwareKeySupported: {
          value: true,
          tier: 'tier2_policy',
          source: 'Official MFA Guide',
          sourceUrl: 'https://examplebank.test/mfa',
          quote: 'Hardware keys like YubiKey or Google Titan',
          verifiedDate: '2026-12-29'
        }
      }
    }
  );
  assert.equal(hw.factor, 'phishing-resistant');
  assert.equal(hw.u2fListed, true);
  assert.equal(hw.evidence[0].quote, 'Hardware keys like YubiKey or Google Titan');
});

test('Unverified behind-the-login policies stay unverified rather than guessed', () => {
  const input = perfectInput();
  input.policy = { claims: {} };
  const res = scoring.scoreBank(input);
  assert.equal(res.strictestEnforceableStatus, 'unknown');
  assert.ok(res.tierCounts.unverified > 0);
  assert.ok(res.coveragePct < 100);
});

test('TLS certificate validation errors score as fail (Tier 1) while transient timeouts remain unverified', () => {
  const expiredInput = perfectInput();
  expiredInput.scan.web.tls = { protocol: null, cipher: null, keyExchange: null, postQuantum: false, pqChecked: false, error: 'CERT_HAS_EXPIRED', method: 'failed', host: null };
  const expiredRes = scoring.scoreBank(expiredInput);
  const tlsCheckExp = expiredRes.areas.web.checks[0];
  assert.equal(tlsCheckExp.status, 'fail');
  assert.equal(tlsCheckExp.tier, 'tier1_passive');
  assert.ok(tlsCheckExp.summary.includes('CERT_HAS_EXPIRED'));

  const timeoutInput = perfectInput();
  timeoutInput.scan.web.tls = { protocol: null, cipher: null, keyExchange: null, postQuantum: false, pqChecked: false, error: 'TIMEOUT', method: 'failed', host: null };
  const timeoutRes = scoring.scoreBank(timeoutInput);
  const tlsCheckTo = timeoutRes.areas.web.checks[0];
  assert.equal(tlsCheckTo.status, 'unverified');
  assert.equal(tlsCheckTo.tier, 'unverified');
});

test('parseChromiumHstsPreload strips comments and matches exact domains and preloaded .bank TLD', () => {
  const sample = [
    '// Chromium HSTS Preload comment',
    '{',
    '  "entries": [',
    '    // public suffix TLD',
    '    { "name": "bank", "policy": "public-suffix", "mode": "force-https", "include_subdomains": true },',
    '    { "name": "usaa.com", "policy": "bulk-legacy", "mode": "force-https", "include_subdomains": false },',
    '    { "name": "pinonly.example", "policy": "custom", "include_subdomains": true }',
    '  ]',
    '}'
  ].join('\n');
  const idx = parsers.parseChromiumHstsPreload(sample);
  assert.equal(idx.totalForceHttps, 2);
  const tldHit = idx.lookup('vantage.bank');
  assert.equal(tldHit.preloaded, true);
  assert.equal(tldHit.scope, 'tld');
  assert.equal(tldHit.includeSubDomains, true);
  const domHit = idx.lookup('usaa.com');
  assert.equal(domHit.preloaded, true);
  assert.equal(domHit.scope, 'domain');
  assert.equal(domHit.includeSubDomains, false);
  assert.equal(idx.lookup('pinonly.example'), null);
});

test('Chromium HSTS Preload rescues WAF-blocked HSTS checks accurately (4 pts with includeSubDomains, 2 pts without)', () => {
  const input = perfectInput();
  input.scan.web.headersObserved = false;
  input.scan.web.httpsStatus = 403;
  input.scan.web.headers.hsts = { present: false, maxAge: 0, includeSubDomains: false, preload: false };
  input.feeds.hstsPreload = { preloaded: true, matchedName: 'bank', scope: 'tld', includeSubDomains: true, sourceUrl: 'https://hstspreload.org', fetchedDate: '2026-12-29' };
  const resTld = scoring.scoreBank(input);
  assert.equal(resTld.areas.web.checks[2].points, 4);
  assert.equal(resTld.areas.web.checks[2].status, 'pass');

  input.feeds.hstsPreload = { preloaded: true, matchedName: 'usaa.com', scope: 'domain', includeSubDomains: false, sourceUrl: 'https://hstspreload.org', fetchedDate: '2026-12-29' };
  const resNoSub = scoring.scoreBank(input);
  assert.equal(resNoSub.areas.web.checks[2].points, 2);
  assert.equal(resNoSub.areas.web.checks[2].status, 'partial');
});

test('An institution whose address nobody answers at is not scanned: no score and no failing marks', () => {
  const input = perfectInput();
  const noDns = { spf: { present: false, mechanism: 'missing' }, dmarc: { present: false, policy: 'missing' }, bimi: {}, mtaSts: {}, caa: {}, dnssec: { validated: false } };
  const tls = (error) => ({ protocol: null, error, method: 'failed', host: null });
  for (const error of ['ENOTFOUND', 'TIMEOUT', 'ENETUNREACH']) {
    const res = scoring.scoreBank({
      bank: input.bank,
      feeds: { fdic: input.feeds.fdic },
      scan: { scannedDate: '2026-12-30', dns: noDns, web: { httpStatus: null, httpRedirectsToHttps: null, httpsStatus: null, headersObserved: false, tls: tls(error), headers: {} } }
    });
    assert.equal(res.notScanned, "Not scanned: we couldn't reach the address on record");
    for (const f of ['score', 'uncappedScore', 'publicHygieneScore', 'coveragePct']) assert.equal(res[f], null, f);
    const checks = Object.values(res.areas).flatMap((a) => a.checks);
    assert.deepEqual(checks.filter((c) => c.status !== 'unverified').map((c) => c.id), []);
    assert.ok(Object.values(res.areas).every((a) => a.score === null));
    assert.equal(res.capsApplied.length, 0);
    assert.doesNotMatch(res.gapSummary, /DMARC|MTA-STS|TLS/);
  }
  // A server that answers, even with an expired certificate, was reached.
  const expired = perfectInput();
  expired.scan.web = { ...expired.scan.web, httpStatus: null, httpsStatus: null, tls: tls('CERT_HAS_EXPIRED') };
  const res = scoring.scoreBank(expired);
  assert.equal(res.notScanned, null);
  assert.equal(typeof res.score, 'number');
});

test('An unknown login method says so, without the no-strong-MFA cap or an SMS warning', () => {
  const input = perfectInput();
  input.feeds.passkeysDirectory = null;
  input.policy = {};
  const bank = scoring.scoreBank(input);
  assert.equal(bank.bestFactor, 'none-documented');
  assert.deepEqual(bank.capsApplied, []);
  assert.equal(bank.strictestEnforceablePolicy, 'Unknown');
  assert.ok(bank.gapSummary.includes("We don't know how this bank protects logins"));
  assert.doesNotMatch(bank.gapSummary, /SMS|MFA/);
  input.bank.institutionType = 'credit-union';
  assert.equal(scoring.scoreBank(input).bestFactorLabel, "We don't know how this credit union protects logins");
});

test('An SMS lock a customer can choose is not described as enforced', () => {
  const res = scoring.scoreBank(perfectInput());
  assert.doesNotMatch(res.strictestEnforceablePolicy, /enforced/);
  assert.match(res.strictestEnforceablePolicy, /optional/);
});

test('DMARC scoring ignores the removed pct tag and counts t=y as one level lower (RFC 9989)', () => {
  const dmarcOf = (record) => {
    const input = perfectInput();
    input.scan.dns.dmarc = parsers.parseDmarc([record]);
    return scoring.scoreBank(input).areas.email.checks[0];
  };
  assert.equal(dmarcOf('v=DMARC1; p=reject; pct=25').points, 8);
  assert.equal(dmarcOf('v=DMARC1; p=quarantine; pct=10').points, 5);
  assert.equal(dmarcOf('v=DMARC1; p=reject; t=y; rua=mailto:a@b.example').points, 5);
  assert.equal(dmarcOf('v=DMARC1; p=quarantine; t=y').points, 1);
  assert.equal(dmarcOf('v=DMARC1; p=reject; t=n').points, 8);
});

// --- 3. Committed dataset integrity & policy citation rules ---
test('validatePolicies rejects uncited non-null claims', () => {
  const bad = {
    banks: {
      '628': {
        claims: {
          transferLockdown: { value: true, tier: 'tier2_policy', sourceUrl: '', quote: '', verifiedDate: '2026-12-29' }
        }
      }
    }
  };
  const errs = validatePolicies(bad);
  assert.ok(errs.length >= 2);
});

test('An override under the wrong registry number fails the build unless it is listed with a reason', () => {
  const feed = { 'fdic-1': { fdic: { legalName: 'ServisFirst Bank' } }, 'fdic-2': { fdic: { legalName: 'The Huntington National Bank' } }, 'fdic-3': { fdic: { legalName: 'Manufacturers and Traders Trust Company' } } };
  assert.equal(validateOverrideNames({ 'fdic-1': { brand: 'Charles Schwab Premier Bank' } }, feed).length, 1);
  assert.equal(validateOverrideNames({ 'fdic-2': { brand: 'Huntington Bank' } }, feed).length, 0);
  assert.equal(validateOverrideNames({ 'fdic-3': { brand: 'M&T Bank' } }, feed).length, 1);
  // A wrong name in brackets, or two same-named banks swapped, is caught too.
  assert.equal(validateOverrideNames({ 'fdic-1': { brand: 'ServisFirst Bank (Schwab)' } }, feed).length, 1);
  const twins = { 'fdic-4': { fdic: { legalName: 'Union Savings Bank', city: 'Freeport', state: 'IL' } }, 'fdic-5': { fdic: { legalName: 'Union Savings Bank', city: 'Cincinnati', state: 'OH' } } };
  assert.equal(validateOverrideNames({ 'fdic-4': { brand: 'Union Savings Bank (Freeport, IL)' }, 'fdic-5': { brand: 'Union Savings Bank (Cincinnati, OH)' } }, twins).length, 0);
  assert.equal(validateOverrideNames({ 'fdic-5': { brand: 'Union Savings Bank (Freeport, IL)' }, 'fdic-4': { brand: 'Union Savings Bank (Cincinnati, OH)' } }, twins).length, 2);
  const ex = (legalName, reason) => validateOverrideNames({ 'fdic-3': { brand: 'M&T Bank', nameException: { legalName, reason } } }, feed);
  assert.equal(ex('Manufacturers and Traders Trust Company', 'Consumer name').length, 0);
  assert.equal(ex('Manufacturers and Traders Trust Company', '').length, 1);
  assert.equal(ex('Some Other Bank', 'Consumer name').length, 1);
  assert.equal(validateOverrideNames({ 'fdic-9': { brand: 'Nobody Bank' } }, feed).length, 1);
});

test('ServisFirst and Preferred Bank carry their own facts, not Schwab’s or LendingClub’s', () => {
  const { index, shards } = buildAll();
  const full = (id) => shards[shardId(id)][id];
  assert.equal(full('fdic-57993').brand, 'ServisFirst Bank');
  assert.equal(full('fdic-57993').domain, 'servisfirstbank.com');
  assert.doesNotMatch(JSON.stringify(full('fdic-57993')), /schwab/i);
  assert.equal(full('fdic-33539').brand, 'Preferred Bank');
  assert.equal(full('fdic-33539').domain, 'preferredbank.com');
  assert.doesNotMatch(JSON.stringify(full('fdic-33539')), /lendingclub/i);
  assert.equal(full('fdic-33497').domain, 'schwab.com');
  // Bank of America: a directory note about its apps doesn't show that text codes can't be turned off.
  for (const id of ['fdic-3510', 'fdic-25178']) {
    assert.equal(full(id).strictestEnforceableStatus, 'unknown');
    assert.deepEqual(full(id).capsApplied, []);
  }
  // Unscanned institutions come last and stay out of the headline figures.
  const { stats, banks } = index;
  assert.equal(stats.scannedCount + stats.notScannedCount, stats.bankCount);
  assert.ok(stats.notScannedCount > 0 && [...banks].sort(Login.compareSetup).slice(-stats.notScannedCount).every((b) => b.notScanned));
  assert.ok(banks.filter((b) => b.notScanned).every((b) => !b.dmarcReject && !b.tls13));
});

test('Every claim about turning off text codes quotes an official page, not a third-party directory', () => {
  const policies = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/policies.json'), 'utf8'));
  for (const [domain, entry] of Object.entries(policies.byDomain)) {
    const c = entry.claims && entry.claims.canDisableSmsFallback;
    if (c && c.value !== null) assert.doesNotMatch(c.sourceUrl, /2fa\.directory/, domain);
  }
});

test('Committed data/index.json and 64 detail shards are reproducible, valid, and cover all active FDIC banks & NCUA credit unions', () => {
  const committed = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/index.json'), 'utf8'));
  const { index: rebuilt, shards } = buildAll();
  assert.deepEqual(committed, rebuilt);
  assert.ok(committed.banks.length >= 7000, `expected nationwide FDIC + NCUA coverage (>=7000), got ${committed.banks.length}`);
  assert.ok(committed.stats.fdicBankCount >= 3500);
  assert.ok(committed.stats.ncuaCreditUnionCount >= 3000);
  assert.equal(committed.shardCount, SHARD_COUNT);
  for (const b of committed.banks) {
    assert.ok(typeof b.id === 'string' && /^(?:fdic|ncua)-\d+$/.test(b.id), `valid id for ${b.brand}`);
    assert.ok((b.cert != null && b.cert > 0) || (b.ncuaCharter != null && b.ncuaCharter > 0), `valid registry id for ${b.brand}`);
    for (const f of ['score', 'uncappedScore', 'publicHygieneScore', 'coveragePct']) {
      if (b.notScanned) assert.equal(b[f], null, `${b.id} wasn't scanned, so it has no ${f}`);
      else assert.ok(Number.isInteger(b[f]) && b[f] >= 0 && b[f] <= 100, `${b.id} ${f} is 0-100`);
    }
  }
  // Verify deterministic shards contain complete 6-area breakdowns for key FDIC & NCUA institutions
  assert.equal(Object.keys(shards).length, SHARD_COUNT);
  for (const instId of ['fdic-628', 'fdic-3510', 'fdic-26881', 'ncua-5536']) {
    const sk = shardId(instId);
    const full = shards[sk][instId];
    assert.ok(full && full.id === instId, `shard ${sk} contains ${instId}`);
    assert.equal(Object.keys(full.areas).length, 6);
  }
});

// --- 4. Vendored kit integrity (lab rules 21 & 22) ---
test('Vendored lab kit files in lib/ match their sha256 headers and work cleanly', () => {
  const headerRe = /^\/\/ Vendored from github\.com\/dcreey\/useful-ai-lab kit\/(\S+) at ([0-9a-f]{40}) \(sha256 ([0-9a-f]{64}) of the lines below\)\.[^\n]*\n/;
  for (const file of ['ai-copy.js', 'url-state.js']) {
    const text = fs.readFileSync(path.join(ROOT, 'lib', file), 'utf8');
    const m = headerRe.exec(text);
    assert.ok(m, `${file} has vendored kit header`);
    const actual = crypto.createHash('sha256').update(text.slice(m[0].length)).digest('hex');
    assert.equal(actual, m[3], `${file} was not edited after vendoring`);
  }

  const fields = {
    q: { type: 'string' },
    sort: { type: 'enum', values: ['score', 'public', 'name'], default: 'score' },
    bank: { type: 'int', min: 1 }
  };
  const v = UrlState.read(fields, '?q=chase&sort=public&bank=628');
  assert.deepEqual(v, { q: 'chase', sort: 'public', bank: 628 });
  assert.equal(UrlState.query(fields, { q: '', sort: 'score', bank: null }), '');

  const txt = AiCopy.build({
    intro: 'U.S. Bank Cybersecurity Readiness Index',
    url: 'https://bank-security.usefulailab.org/?bank=628',
    blocks: [{ heading: 'Chase', lines: ['Score: 52/100'] }],
    sources: ['FDIC BankFind, 2026-12-29'],
    question: 'What are Chase’s biggest gaps?'
  });
  assert.ok(txt.includes('Chase'));
  assert.ok(txt.includes('FDIC BankFind'));
});

// --- 4. Claims say only what their source says ---
test('Examples, step-up prompts and generic articles are not counted as login methods or alerts', () => {
  const { index, shards } = buildAll();
  const full = (id) => shards[shardId(id)][id];
  const row = (id) => index.banks.find((b) => b.id === id);
  for (const id of ['fdic-58595', 'fdic-1105', 'fdic-27471']) { // Chain Bridge, First Interstate, American Express
    assert.equal(row(id).bestFactor, 'none-documented', id);
    assert.equal(row(id).hasCitedPolicy, false, id);
    assert.match(full(id).readNote.sourceUrl, /^https:\/\//);
    assert.match(full(id).readNote.verifiedDate, /^\d{4}-\d{2}-\d{2}$/);
  }
  for (const id of ['fdic-26881', 'fdic-58303']) { // SoFi, Ameriprise
    assert.equal(full(id).areas.recovery.checks.find((c) => c.id === 'recovery.securityAlerts').status, 'unverified', id);
  }
  const policies = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/policies.json'), 'utf8'));
  assert.equal(index.stats.citedPolicyDomainsCount, Object.values(policies.byDomain).filter((e) => Object.keys(e.claims).length).length);
  assert.equal(validatePolicies({ byDomain: { 'x.com': { claims: {}, readNote: { text: 'Says so', quote: 'Says so', sourceUrl: '', verifiedDate: '2026-12-30' } } } }).length, 1);
});

test('BIMI needs pct=100 only under p=quarantine, as its draft says', () => {
  const pts = (policy, pct) => {
    const f = scoring.scoreBank({ bank: { id: 'fdic-1', cert: 1, brand: 'B', type: 'retail', domain: 'b.example' }, scan: { scannedDate: '2026-12-29', dns: { dmarc: { present: true, policy, pct, record: 'v=DMARC1; p=' + policy }, bimi: { present: true, hasLogo: true, hasAuthority: true } }, web: { tls: { protocol: 'TLSv1.3' } } } });
    return f.areas.email.checks.find((c) => c.id === 'email.bimi').points;
  };
  assert.equal(pts('reject', 10), 3);
  assert.equal(pts('quarantine', 10), 0);
  assert.equal(pts('quarantine', 100), 3);
});

// --- 5. Dates (lab rule 38) ---
test('every entry shows its date', () => {
  const { index, shards } = buildAll();
  const scans = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/passive-scans.json'), 'utf8')).domains;
  const dated = /^(Checked|Updated|Last tried) [A-Z][a-z]{2} \d{1,2}, \d{4}$/;
  const datedOrNot = (s) => dated.test(s) || s === 'Not checked yet';
  // Every row in the list and in index.json: its own scan date, and a login date only where something was read.
  for (const b of index.banks) {
    assert.equal(b.scannedDate, scans[b.domain] && scans[b.domain].scannedDate, b.id);
    const d = Dates.entry(b);
    assert.ok(datedOrNot(d.scan) && datedOrNot(d.login), `${b.id}: ${d.scan} / ${d.login}`);
    assert.equal(d.scan === 'Not checked yet', !b.scannedDate, b.id);
    if (b.bestFactor !== 'none-documented') assert.match(d.login, dated, b.id);
    if (b.notScanned) assert.match(d.scan, /^(Last tried|Not checked yet)/);
  }
  assert.notEqual(Dates.entry({ scannedDate: '2026-12-29' }).scan, Dates.entry({ scannedDate: '2026-12-30' }).scan);
  // Every check on every bank's page: a fact always has its date, and a copied dataset is "Updated", not "Checked".
  for (const shard of Object.values(shards)) for (const full of Object.values(shard)) for (const area of Object.values(full.areas)) for (const c of area.checks) {
    if (c.status !== 'unverified') assert.match(Dates.check(c), dated, `${full.id} ${c.id}`);
    else assert.ok(datedOrNot(Dates.check(c)) && !/^(Checked|Updated)/.test(Dates.check(c)), `${full.id} ${c.id}`);
    if (/Directory|^disclose\.io|^bounty-targets|^Chromium HSTS/.test(c.source || '')) assert.match(Dates.check(c), /^Updated /, `${full.id} ${c.id}`);
  }
  // No date, or an unreadable one, never becomes today's.
  for (const bad of [undefined, null, '', '2026-13-40', 'soon']) {
    assert.deepEqual(Dates.entry({ scannedDate: bad, loginDate: bad }), { login: 'Not checked yet', scan: 'Not checked yet' });
    assert.equal(Dates.check({ verifiedDate: bad, dateKind: 'Checked' }), 'Not checked yet');
  }
  // The page, Copy for AI and the downloads use them.
  const app = fs.readFileSync(path.join(ROOT, 'site/app.js'), 'utf8');
  assert.ok((app.match(/Dates\.entry\(b\)\.(login|scan)/g) || []).length >= 5);
  assert.ok((app.match(/Dates\.check\(c\)/g) || []).length >= 2);
});

// --- 6. Addresses and shared websites ---
test('Wings and Comenity use their current addresses', () => {
  const roster = new Map(JSON.parse(fs.readFileSync(path.join(ROOT, 'data/roster.json'), 'utf8')).banks.map((b) => [b.id, b]));
  assert.equal(roster.get('ncua-68671').domain, 'wingscu.com');
  assert.equal(roster.get('fdic-57570').domain, 'breadfinancial.com');
});

test('Banks sharing a website but not its help pages say why their answers differ, and take no login answer from it', () => {
  const { shards } = buildAll();
  const full = (id) => shards[shardId(id)][id];
  assert.match(full('fdic-25178').sharedSiteNote, /^Shares the website bankofamerica\.com with Bank of America\./);
  for (const id of ['fdic-27389', 'fdic-5146']) assert.match(full(id).sharedSiteNote, /with Wells Fargo\./);
  for (const id of ['fdic-25178', 'fdic-27389', 'fdic-5146']) assert.equal(full(id).bestFactor, 'none-documented', id);
  for (const id of ['fdic-3510', 'fdic-3511', 'fdic-57993']) assert.equal(full(id).sharedSiteNote, null);
});

// --- 7. Search ---
test('Common short names find the bank people mean first', () => {
  const banks = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/index.json'), 'utf8')).banks;
  const find = (text) => {
    const q = Search.norm(text);
    return banks.map((b) => [Search.rank(b, q), b]).filter(([r]) => r !== null).sort((x, y) => x[0] - y[0] || (y[1].assetsBillions || 0) - (x[1].assetsBillions || 0)).map(([, b]) => b.id);
  };
  const first = { BofA: 'fdic-3510', Citi: 'fdic-7213', chase: 'fdic-628', 'jp morgan': 'fdic-628', 'us bank': 'fdic-6548', 'U.S. Bank': 'fdic-6548', amex: 'fdic-27471', 'M&T': 'fdic-588', 'Navy Fed': 'ncua-5536', etrade: 'fdic-34221', '5/3': 'fdic-6672', wells: 'fdic-3511', 'capital one': 'fdic-4297', 'sofi.com': 'fdic-26881', 628: 'fdic-628', regions: 'fdic-12368' };
  for (const [text, id] of Object.entries(first)) assert.equal(find(text)[0], id, text);
  assert.ok(find('raleigh first citizens').includes('fdic-11063'), 'words in any order');
  assert.equal(find('zzzz').length, 0);
  const ids = new Set(banks.map((b) => b.id));
  for (const id of Object.keys(Search.ALIASES)) assert.ok(ids.has(id), id);
});

test('Chime is explained as an app, with the two banks its own page names', () => {
  const n = Search.notABank('chime');
  assert.deepEqual(n.banks, ['fdic-35444', 'fdic-4091']);
  assert.match(n.sourceUrl, /^https:\/\/help\.chime\.com\//);
  assert.match(Dates.label('Checked', n.verifiedDate), /^Checked \w+ \d+, \d{4}$/);
  assert.ok(Search.notABank('Chime Bank'));
  assert.equal(Search.notABank('chi'), null);
  assert.equal(Search.notABank('chase'), null);
  assert.equal(Search.notABank(''), null);
});

// --- 8. Login answers lead; website setup and unknowns never rank a bank ---
test('The list goes by the sign-in method found; unknown ones come last and website setup never counts', () => {
  const { index } = buildAll();
  const banks = index.banks;
  const at = (id) => banks.findIndex((b) => b.id === id);
  assert.notEqual(banks[0].bestFactor, 'none-documented');
  const firstUnknown = banks.findIndex((b) => b.bestFactor === 'none-documented');
  assert.equal(firstUnknown, index.stats.knownLoginCount);
  assert.ok(banks.slice(firstUnknown).every((b) => b.bestFactor === 'none-documented'));
  assert.equal(at('ncua-68588'), 0, 'Consumers Credit Union: keys, and text codes can be turned off');
  assert.ok(at('fdic-32992') < at('fdic-11063'), 'Morgan Stanley (security keys) before First Citizens (unknown)');
  const known = banks[0];
  const low = { ...known, publicHygieneScore: 0, score: 0 }, high = { ...known, publicHygieneScore: 100, score: 100 };
  assert.equal(Login.compare(low, high), 0);
  assert.equal(Login.group({ bestFactor: undefined }), Login.UNKNOWN);
  assert.equal(Login.group({ bestFactor: 'something new' }), Login.UNKNOWN);
});

test('An unknown sign-in is said plainly, without a text-code warning', () => {
  for (const t of ['bank', 'credit-union']) {
    const b = { institutionType: t, bestFactor: 'none-documented', strictestEnforceableStatus: 'unknown' };
    assert.match(Login.answer(b), /^We don’t know yet how this (bank|credit union) protects sign-ins/);
    assert.doesNotMatch(Login.answer(b), /text/);
    assert.equal(Login.textCodes(b), null);
  }
  assert.equal(scoring.FACTOR_SHORT['none-documented'], "We don't know yet");
  assert.match(Login.answer({ bestFactor: 'phishing-resistant', strictestEnforceableStatus: 'unknown' }), /We don’t know yet whether you can turn off/);
  assert.equal(Login.textCodes({ bestFactor: 'phishing-resistant', strictestEnforceableStatus: 'strong' }), 'Yes, if you choose to');
});

test('The page shows no combined score', () => {
  const app = fs.readFileSync(path.join(ROOT, 'site/app.js'), 'utf8');
  assert.doesNotMatch(app, /\b(b|full|summary)\.(score|uncappedScore|coveragePct|capsApplied|gapSummary)\b/);
  assert.doesNotMatch(app + fs.readFileSync(path.join(ROOT, 'site/index.html'), 'utf8'), /\/100|0–100|Verified Score/);
});

test('What to do follows what is known, and never claims an unknown bank offers something', () => {
  const steps = (bestFactor, strictestEnforceableStatus = 'unknown') => Login.advice({ bestFactor, strictestEnforceableStatus, domain: 'b.example' }).steps.join(' ');
  assert.match(steps('phishing-resistant', 'strong'), /^Turn on the passkey or security key.*turn off text codes.*lock yourself out/);
  assert.match(steps('phishing-resistant'), /look in your security settings/);
  assert.match(steps('app-or-token'), /^Turn on codes from an app or device/);
  assert.match(steps('sms-voice-email'), /^Keep text codes on.*still better/);
  assert.match(steps(undefined), /^Look in your account’s security settings\. If you see/);
  assert.doesNotMatch(steps('none-documented'), /Turn on the|the passkey/);
  const a = Login.advice({ bestFactor: 'none-documented', notScanned: 'x', domain: 'dead.example' });
  assert.doesNotMatch(a.fake.join(' '), /dead\.example/, 'never sends people to an address from the registry, which can have typos');
  for (const s of a.sources) assert.ok(/^https:\/\/www\.(cisa|consumerfinance)\.gov\//.test(s.url) && s.quote && Dates.format(s.verifiedDate));
});

test('Every check has a plain question and reason, and technical words are explained', () => {
  const full = scoring.scoreBank({ bank: { id: 'fdic-1', cert: 1, brand: 'B', type: 'retail', domain: 'b.example' } });
  const ids = Object.values(full.areas).flatMap((a) => a.checks.map((c) => c.id));
  assert.deepEqual(Object.keys(Plain.CHECKS).sort(), ids.sort());
  for (const [q, why] of Object.values(Plain.CHECKS)) assert.ok(q && /\.$/.test(why));
  const terms = Plain.TERMS.map(([t]) => t);
  for (const t of ['DMARC', 'FIDO2', 'ML-KEM', 'HSTS']) assert.ok(terms.includes(t), t);
});
