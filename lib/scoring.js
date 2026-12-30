// Deterministic, standards-backed scoring engine for the U.S. Bank Cybersecurity Readiness Index.
// Computes 0-100 scores, per-area breakdowns, weakest-link caps, verified data coverage, public-hygiene scores,
// and plain-English gap summaries directly from tiered evidence (Tier 1 passive scans, Tier 2 cited public policies &
// open feeds, Tier 3 reviewer-checked customer reports). Never uses AI to score or guess unknown policies.
// UMD module: works in Node (require) and browser (window.BankSecurityScoring).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BankSecurityScoring = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var RUBRIC_VERSION = '1.0.0';

  var AREAS = [
    {
      id: 'login',
      name: 'Login Strength & Enforceable Policy',
      shortName: 'Login & MFA',
      maxPoints: 30,
      standards: ['NIST SP 800-63B-4', 'OWASP ASVS 5.0 (V6)'],
      description: 'Best available authentication factor, whether weak SMS/voice/email fallbacks can be disabled, multi-key support, and standard password/passkey discovery endpoints.'
    },
    {
      id: 'recovery',
      name: 'Account Recovery & Transfer Lockdowns',
      shortName: 'Recovery & Transfers',
      maxPoints: 20,
      standards: ['NIST SP 800-63B-4', 'OWASP ASVS 5.0 (V6.4)'],
      description: 'Phishing-resistant recovery without guessable security questions, outbound wire/ACH/Zelle lockdowns, real-time security alerts, and card/session freeze controls.'
    },
    {
      id: 'email',
      name: 'Email Anti-Phishing Hygiene',
      shortName: 'Email Hygiene',
      maxPoints: 18,
      standards: ['RFC 9989 / DMARC', 'RFC 7208 (SPF)', 'BIMI', 'RFC 8461 (MTA-STS)'],
      description: 'Strictly passive DNS checks measuring how hard it is for attackers to spoof emails from the bank domain.'
    },
    {
      id: 'web',
      name: 'Web & Encryption Hygiene',
      shortName: 'Web & TLS',
      maxPoints: 16,
      standards: ['OWASP ASVS 5.0 (V3, V12)', 'RFC 8446 (TLS 1.3)', 'NIST FIPS 203 (ML-KEM)'],
      description: 'Strictly passive public checks for TLS 1.3, post-quantum hybrid key exchange, HSTS, HTTPS redirect, browser security headers, CAA, and DNSSEC.'
    },
    {
      id: 'openBanking',
      name: 'Tokenized Open Banking',
      shortName: 'Open Banking',
      maxPoints: 8,
      standards: ['FDX API', 'OAuth 2.0 / CFPB 1033'],
      description: 'Whether customers can connect financial apps using revocable OAuth tokens instead of sharing banking passwords.'
    },
    {
      id: 'disclosure',
      name: 'Public Vulnerability Disclosure',
      shortName: 'Vuln Disclosure',
      maxPoints: 8,
      standards: ['RFC 9116 (security.txt)', 'ISO/IEC 29147', 'disclose.io'],
      description: 'Whether security researchers have a clear, RFC-compliant channel and safe harbor to report flaws.'
    }
  ];

  var FACTOR_LABELS = {
    'phishing-resistant': 'Passkeys / Hardware Security Key (FIDO2)',
    'app-or-token': 'Authenticator App / Bank Push / Hardware Token',
    'sms-voice-email': 'SMS / Voice / Email OTP only',
    'none-documented': "We don't know how this bank protects logins"
  };

  var FACTOR_SHORT = {
    'phishing-resistant': 'Passkey or security key',
    'app-or-token': 'App or device codes',
    'sms-voice-email': 'Text, call or email codes',
    'none-documented': "We don't know yet"
  };

  // Errors that mean nothing answered at the address, as opposed to a server that answered with a bad certificate or TLS alert.
  var NO_ANSWER = /^(?:ENOTFOUND|EAI_AGAIN|TIMEOUT|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|ECONNREFUSED|ECONNRESET|FAILED)$/;

  /** Why an institution has no scan results, or null when its website answered. */
  function notScannedReason(scan) {
    if (!scan.web) return 'Not scanned yet';
    var tls = scan.web.tls || {};
    if (tls.protocol || scan.web.httpStatus || scan.web.httpsStatus || !NO_ANSWER.test(tls.error || 'FAILED')) return null;
    return "Not scanned: we couldn't reach the address on record";
  }

  // The checks that come from the passive scan.
  var PASSIVE_HYGIENE_IDS = {
    'email.dmarc': 1, 'email.spf': 1, 'email.bimi': 1, 'email.mtaSts': 1,
    'web.tlsProtocol': 1, 'web.postQuantumTls': 1, 'web.hsts': 1, 'web.httpRedirect': 1,
    'web.securityHeaders': 1, 'web.dnsCertDefense': 1,
    'login.wellKnownDiscovery': 1, 'disclosure.securityTxt': 1
  };

  /** Picks a cited policy claim if present and non-null, returning normalized claim metadata. */
  function claimOf(policy, field) {
    if (!policy || !policy.claims || !policy.claims[field]) return null;
    var c = policy.claims[field];
    if (c.value === null || c.value === undefined) return null;
    return c;
  }

  /** Determines the best documented authentication factor from Tier 2 feeds and cited policies. */
  function deriveBestFactor(feeds, policy) {
    var pkDir = feeds && feeds.passkeysDirectory;
    // Require non-null documentation URL on Passkeys Directory so uncited community stubs do not earn +15 pts.
    var pkSupported = Boolean(
      pkDir && pkDir.documentation && (
        (pkDir.passwordless && pkDir.passwordless !== 'unsupported') ||
        (pkDir.mfa && pkDir.mfa !== 'unsupported')
      )
    );
    var twofa = feeds && feeds.twofaDirectory;
    var methods = (twofa && Array.isArray(twofa.methods)) ? twofa.methods : [];
    var hasU2f = methods.indexOf('u2f') >= 0;
    var hasTotp = methods.indexOf('totp') >= 0;
    var hasCustomSw = methods.indexOf('custom-software') >= 0;
    var hasCustomHw = methods.indexOf('custom-hardware') >= 0;
    var hasWeak = methods.indexOf('sms') >= 0 || methods.indexOf('call') >= 0 || methods.indexOf('email') >= 0;

    var policyPasskey = claimOf(policy, 'passkeysSupported');
    var policyFido = claimOf(policy, 'hardwareKeySupported');
    var policyAuthApp = claimOf(policy, 'authenticatorAppSupported');

    // Cited Tier 2/3 policy refutations (value === false) override unverified community feed claims.
    var passkeyRefuted = Boolean(policyPasskey && policyPasskey.value === false);
    var fidoRefuted = Boolean(policyFido && policyFido.value === false);
    if (passkeyRefuted) pkSupported = false;
    if (fidoRefuted) hasU2f = false;

    // Order evidence strongest-first so firstEv cites the factor that earned the score (with verbatim quote when available).
    var evidence = [];
    if (policyFido && policyFido.value === true) {
      evidence.push({
        tier: policyFido.tier || 'tier2_policy',
        source: policyFido.source || 'Bank public policy',
        sourceUrl: policyFido.sourceUrl,
        quote: policyFido.quote || null,
        detail: 'Public policy confirms FIDO2 / U2F hardware security key support',
        verifiedDate: policyFido.verifiedDate
      });
    }
    if (policyPasskey && policyPasskey.value === true) {
      evidence.push({
        tier: policyPasskey.tier || 'tier2_policy',
        source: policyPasskey.source || 'Bank public policy',
        sourceUrl: policyPasskey.sourceUrl,
        quote: policyPasskey.quote || null,
        detail: 'Public policy confirms passkey support',
        verifiedDate: policyPasskey.verifiedDate
      });
    }
    if (pkSupported) {
      evidence.push({
        tier: 'tier2_policy',
        source: 'Passkeys Directory (CC-BY-4.0)',
        sourceUrl: pkDir.documentation || pkDir.sourceUrl,
        detail: 'Passkeys listed (' + (pkDir.passwordless ? 'passwordless: ' + pkDir.passwordless : 'mfa: ' + pkDir.mfa) + ')' + (pkDir.notes ? ' — ' + pkDir.notes : ''),
        dateKind: 'Updated',
        verifiedDate: pkDir.fetchedDate
      });
    }
    var twofaEntry = null;
    if (twofa && methods.length) {
      var extra = [];
      if (twofa.customSoftware && twofa.customSoftware.length) extra.push('app: ' + twofa.customSoftware.join(', '));
      if (twofa.customHardware && twofa.customHardware.length) extra.push('hardware: ' + twofa.customHardware.join(', '));
      twofaEntry = {
        tier: 'tier2_policy',
        source: '2FA Directory (CC-BY-4.0)',
        sourceUrl: twofa.documentation || twofa.sourceUrl,
        detail: 'Methods: ' + methods.join(', ') + (extra.length ? ' (' + extra.join('; ') + ')' : '') + (twofa.notes ? ' — Note: ' + twofa.notes : ''),
        dateKind: 'Updated',
        verifiedDate: twofa.fetchedDate
      };
    }
    if (twofaEntry && hasU2f) evidence.push(twofaEntry);
    if (policyAuthApp && policyAuthApp.value === true) {
      evidence.push({
        tier: policyAuthApp.tier || 'tier2_policy',
        source: policyAuthApp.source || 'Bank public policy',
        sourceUrl: policyAuthApp.sourceUrl,
        quote: policyAuthApp.quote || null,
        detail: 'Public policy confirms authenticator app (TOTP) support',
        verifiedDate: policyAuthApp.verifiedDate
      });
    }
    if (twofaEntry && !hasU2f) evidence.push(twofaEntry);

    var factor = 'none-documented';
    if (pkSupported || hasU2f || (policyPasskey && policyPasskey.value === true) || (policyFido && policyFido.value === true)) {
      factor = 'phishing-resistant';
    } else if (hasTotp || hasCustomSw || hasCustomHw || (policyAuthApp && policyAuthApp.value === true)) {
      factor = 'app-or-token';
    } else if (hasWeak) {
      factor = 'sms-voice-email';
    }

    return {
      factor: factor,
      label: FACTOR_LABELS[factor],
      shortLabel: FACTOR_SHORT[factor],
      methods: methods,
      passkeysListed: pkSupported || Boolean(policyPasskey && policyPasskey.value === true),
      u2fListed: hasU2f || Boolean(policyFido && policyFido.value === true),
      evidence: evidence,
      twofaNotes: twofa && twofa.notes ? twofa.notes : null,
      passkeysNotes: pkDir && pkDir.notes ? pkDir.notes : null
    };
  }

  /** Helper to create a normalized check entry. */
  function check(obj) {
    return {
      id: obj.id,
      label: obj.label,
      points: obj.points,
      maxPoints: obj.maxPoints,
      status: obj.status, // 'pass' | 'partial' | 'fail' | 'unverified'
      tier: obj.tier,     // 'tier1_passive' | 'tier2_policy' | 'tier3_customer' | 'unverified'
      summary: obj.summary,
      raw: obj.raw || null,
      source: obj.source || null,
      sourceUrl: obj.sourceUrl || null,
      quote: obj.quote || null,
      verifiedDate: obj.verifiedDate || null,
      // 'Updated' = a script copied it from an open dataset; 'Checked' = something opened the source and found it there.
      dateKind: !obj.verifiedDate ? null : obj.status === 'unverified' ? 'Last tried' : (obj.dateKind || 'Checked')
    };
  }

  function scoreBooleanClaim(opts) {
    var c = claimOf(opts.policy, opts.field);
    if (!c) {
      return check({
        id: opts.id,
        label: opts.label,
        points: 0,
        maxPoints: opts.maxPoints,
        status: 'unverified',
        tier: 'unverified',
        summary: opts.unknownText || 'Not yet verified (unknown — left blank rather than guessed)'
      });
    }
    var ok = c.value === true;
    return check({
      id: opts.id,
      label: opts.label,
      points: ok ? opts.maxPoints : 0,
      maxPoints: opts.maxPoints,
      status: ok ? 'pass' : 'fail',
      tier: c.tier || 'tier2_policy',
      summary: ok ? opts.passText : opts.failText,
      source: c.source || null,
      sourceUrl: c.sourceUrl || null,
      quote: c.quote || null,
      verifiedDate: c.verifiedDate || null
    });
  }

  /** Scores a single bank deterministically from its roster metadata, open feeds, passive scan, and cited policies. */
  function scoreBank(input) {
    var bank = input.bank;
    var feeds = input.feeds || {};
    var scan = input.scan || {};
    var policy = input.policy || {};
    var scannedDate = scan.scannedDate || null;
    var notScanned = notScannedReason(scan);
    var instType = bank.institutionType || (feeds.ncua ? 'credit-union' : 'bank');

    // --- 1. LOGIN STRENGTH & ENFORCEABLE POLICY (30 pts) ---
    var best = deriveBestFactor(feeds, policy);
    if (best.factor === 'none-documented' && instType === 'credit-union') best.label = best.label.replace('this bank', 'this credit union');
    var bestPoints = best.factor === 'phishing-resistant' ? 15 : best.factor === 'app-or-token' ? 8 : best.factor === 'sms-voice-email' ? 3 : 0;
    var bestStatus = best.factor === 'phishing-resistant' ? 'pass' : best.factor === 'app-or-token' ? 'partial' : best.factor === 'sms-voice-email' ? 'fail' : (best.evidence.length ? 'fail' : 'unverified');
    var firstEv = best.evidence[0] || {};
    var loginBestCheck = check({
      id: 'login.bestFactor',
      label: 'Best documented login factor',
      points: bestPoints,
      maxPoints: 15,
      status: bestStatus,
      tier: best.evidence.length ? firstEv.tier : 'unverified',
      summary: best.evidence.length ? best.label + (best.passkeysNotes ? ' (' + best.passkeysNotes + ')' : '') : best.label,
      raw: best.methods.length ? '2FA Directory methods: ' + best.methods.join(', ') : null,
      source: firstEv.source || null,
      sourceUrl: firstEv.sourceUrl || null,
      quote: firstEv.quote || (best.twofaNotes || best.passkeysNotes || null),
      dateKind: firstEv.dateKind,
      verifiedDate: firstEv.verifiedDate || null
    });

    // Can disable weak SMS / voice / email fallback?
    // Checked strictly from explicit Tier 2/3 policy claim (never synthesized from crowd-sourced SMS-only listings).
    var disableFallbackClaim = claimOf(policy, 'canDisableSmsFallback');
    var fallbackValue = null;
    var fallbackCheck;
    if (disableFallbackClaim) {
      fallbackValue = Boolean(disableFallbackClaim.value);
      fallbackCheck = check({
        id: 'login.canDisableWeakFallback',
        label: 'Can disable weak SMS / voice fallback',
        points: fallbackValue ? 10 : 0,
        maxPoints: 10,
        status: fallbackValue ? 'pass' : 'fail',
        tier: disableFallbackClaim.tier || 'tier2_policy',
        summary: fallbackValue ? 'Confirmed: weak SMS/voice MFA challenges can be disabled' : 'Confirmed gap: weak SMS/voice fallback remains active',
        source: disableFallbackClaim.source || null,
        sourceUrl: disableFallbackClaim.sourceUrl || null,
        quote: disableFallbackClaim.quote || null,
        verifiedDate: disableFallbackClaim.verifiedDate || null
      });
    } else {
      fallbackCheck = check({
        id: 'login.canDisableWeakFallback',
        label: 'Can disable weak SMS / voice fallback',
        points: 0,
        maxPoints: 10,
        status: 'unverified',
        tier: 'unverified',
        summary: best.factor === 'sms-voice-email'
          ? 'Only SMS, voice, or email OTP is documented in open feeds — stronger fallback-free options not yet verified'
          : 'Not yet verified whether weak SMS/voice fallbacks can be turned off behind the login'
      });
    }

    var multiKeyCheck = scoreBooleanClaim({
      policy: policy,
      field: 'supportsMultipleStrongKeys',
      id: 'login.multipleStrongKeys',
      label: 'Multiple passkeys / hardware keys supported',
      maxPoints: 3,
      passText: 'Supports registering multiple phishing-resistant credentials',
      failText: 'Limited to a single strong credential or requires weak backup',
      unknownText: 'Not yet verified whether multiple passkeys or hardware keys can be registered'
    });

    var web = scan.web || {};
    var tls = web.tls || {};
    var tlsConnected = Boolean(tls.protocol);

    var wk = scan.wellKnown || {};
    var chgPwd = Boolean(wk.changePassword && wk.changePassword.present);
    var pkEndp = Boolean(wk.passkeyEndpoints && wk.passkeyEndpoints.present);
    var wkPts = tlsConnected ? ((chgPwd ? 1 : 0) + (pkEndp ? 1 : 0)) : 0;
    var wkBlocked = !tlsConnected || (wk.changePassword && (wk.changePassword.status === 403 || wk.changePassword.status === 429) && !chgPwd && !pkEndp);
    var wkCheck = check({
      id: 'login.wellKnownDiscovery',
      label: 'Standard password / passkey discovery (/.well-known/)',
      points: wkPts,
      maxPoints: 2,
      status: wkBlocked ? 'unverified' : (wkPts === 2 ? 'pass' : wkPts === 1 ? 'partial' : 'fail'),
      tier: wkBlocked ? 'unverified' : 'tier1_passive',
      summary: wkBlocked
        ? (!tlsConnected ? 'TLS handshake failed — /.well-known/ discovery not checked' : 'WAF blocked /.well-known/ probe — discovery unverified')
        : ((chgPwd ? 'change-password present' : 'no change-password') + '; ' + (pkEndp ? 'passkey-endpoints present' : 'no passkey-endpoints')),
      raw: 'change-password: ' + (wk.changePassword ? String(wk.changePassword.status) : 'n/a') + ', passkey-endpoints: ' + (wk.passkeyEndpoints ? String(wk.passkeyEndpoints.status) : 'n/a'),
      source: 'Passive /.well-known/ check',
      verifiedDate: scannedDate
    });

    var loginChecks = [loginBestCheck, fallbackCheck, multiKeyCheck, wkCheck];
    var loginRaw = loginChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- 2. ACCOUNT RECOVERY & TRANSFER LOCKDOWNS (20 pts) ---
    var recoveryChecks = [
      scoreBooleanClaim({
        policy: policy,
        field: 'noWeakKbaRecovery',
        id: 'recovery.noWeakKba',
        label: 'No guessable KBA security questions for recovery',
        maxPoints: 6,
        passText: 'Account recovery does not rely on static KBA security questions (or they can be disabled)',
        failText: 'Static security questions remain an active recovery path',
        unknownText: 'Not yet verified whether account recovery requires or allows disabling static security questions'
      }),
      scoreBooleanClaim({
        policy: policy,
        field: 'transferLockdown',
        id: 'recovery.transferLockdown',
        label: 'Outbound transfer / wire / Zelle lockdown',
        maxPoints: 6,
        passText: 'Customers can lock down or cap outbound transfers, wires, or Zelle',
        failText: 'No customer-configurable outbound transfer lockdown documented',
        unknownText: 'Not yet verified whether customers can lock down or lower limits on outbound wires, ACH, or Zelle'
      }),
      scoreBooleanClaim({
        policy: policy,
        field: 'securityAlerts',
        id: 'recovery.securityAlerts',
        label: 'Configurable account & fraud security alerts',
        maxPoints: 4,
        passText: 'Customer-configurable account, transaction, or fraud security alerts documented',
        failText: 'Configurable security alerts not available',
        unknownText: 'Not yet verified whether customizable account, transaction, or fraud alerts are offered'
      }),
      scoreBooleanClaim({
        policy: policy,
        field: 'cardFreezeAndSessionRevoke',
        id: 'recovery.freezeAndSessions',
        label: 'Card/account freeze & active session revocation',
        maxPoints: 4,
        passText: 'Supports self-service card/account freeze and signing out active sessions',
        failText: 'Self-service freeze or active session revocation not available',
        unknownText: 'Not yet verified whether customers can freeze cards and revoke all active login sessions'
      })
    ];
    var recoveryPts = recoveryChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- 3. EMAIL ANTI-PHISHING HYGIENE (18 pts — Tier 1 Passive DNS) ---
    var emailDomain = bank.emailDomain || scan.emailDomain || bank.domain;
    var dns = scan.dns || {};
    var dmarc = dns.dmarc || { present: false, policy: 'missing', pct: 0 };
    var dmarcPct = dmarc.pct == null ? 100 : dmarc.pct;
    // RFC 9989 removed the pct tag (A.6), so it earns or costs nothing here. Its replacement, t=y, asks receivers to apply
    // the policy one level lower (4.7).
    var dmarcTesting = /;\s*t\s*=\s*y\s*(?:;|$)/i.test(dmarc.record || '');
    var dmarcApplied = !dmarcTesting ? dmarc.policy : dmarc.policy === 'reject' ? 'quarantine' : dmarc.policy === 'quarantine' ? 'none' : dmarc.policy;
    var dmarcRawPts = dmarcApplied === 'reject' ? 8 : dmarcApplied === 'quarantine' ? 5 : dmarcApplied === 'none' ? 1 : 0;
    // Deduct 1 point when p=reject explicitly leaves subdomains unprotected with sp=none
    var dmarcPts = (dmarcApplied === 'reject' && dmarc.subdomainPolicy === 'none') ? (dmarcRawPts - 1) : dmarcRawPts;
    var dmarcCheck = check({
      id: 'email.dmarc',
      label: 'DMARC enforcement (RFC 9989)',
      points: dmarcPts,
      maxPoints: 8,
      status: dmarcPts >= 8 ? 'pass' : dmarcPts >= 4 ? 'partial' : 'fail',
      tier: 'tier1_passive',
      summary: dmarc.present ? ('p=' + dmarc.policy + (dmarc.subdomainPolicy ? ', sp=' + dmarc.subdomainPolicy : '') + (dmarcTesting ? ' (t=y: testing, so receivers apply p=' + dmarcApplied + ')' : '')) : 'No DMARC TXT record found at _dmarc.' + emailDomain,
      raw: dmarc.record || null,
      source: 'Passive DNS TXT (_dmarc.' + emailDomain + ')',
      verifiedDate: scannedDate
    });

    var spf = dns.spf || { present: false, mechanism: 'missing' };
    var spfEnforcingDmarc = dmarcApplied === 'reject';
    var spfPts = spf.mechanism === 'hardfail' ? 4
      : spf.mechanism === 'softfail' ? (spfEnforcingDmarc ? 4 : 3)
        : spf.mechanism === 'redirect' ? 2 : 0;
    var spfCheck = check({
      id: 'email.spf',
      label: 'SPF sender policy (RFC 7208)',
      points: spfPts,
      maxPoints: 4,
      status: spfPts === 4 ? 'pass' : spfPts >= 2 ? 'partial' : 'fail',
      tier: 'tier1_passive',
      summary: spf.present ? ('SPF present (' + spf.mechanism + ')') : 'No SPF record found',
      raw: spf.record || null,
      source: 'Passive DNS TXT (' + emailDomain + ')',
      verifiedDate: scannedDate
    });

    var bimi = dns.bimi || { present: false, hasLogo: false, hasAuthority: false };
    // The BIMI draft (section 7.1) still refuses p=quarantine with pct under 100; it sets no such limit for p=reject.
    var bimiDmarcEligible = dmarcApplied === 'reject' || (dmarcApplied === 'quarantine' && dmarcPct === 100);
    var bimiPts = (bimiDmarcEligible && bimi.hasLogo) ? (bimi.hasAuthority ? 3 : 1) : 0;
    var bimiCheck = check({
      id: 'email.bimi',
      label: 'BIMI verified sender logo & certificate',
      points: bimiPts,
      maxPoints: 3,
      status: bimiPts === 3 ? 'pass' : bimiPts > 0 ? 'partial' : 'fail',
      tier: 'tier1_passive',
      summary: !bimi.present
        ? ('No BIMI record at default._bimi.' + emailDomain)
        : !bimi.hasLogo
          ? 'BIMI decline/empty record published (no logo)'
          : !bimiDmarcEligible
            ? 'BIMI published, but DMARC is not enforcing at 100% (ignored by mailbox providers)'
            : bimi.hasAuthority ? 'BIMI published with VMC/CMC authority certificate' : 'BIMI record published without VMC/CMC authority URL',
      raw: bimi.record || null,
      source: 'Passive DNS TXT (default._bimi.' + emailDomain + ')',
      verifiedDate: scannedDate
    });

    var mtaSts = dns.mtaSts || { present: false, mode: 'missing' };
    var mtaPts = mtaSts.present ? (mtaSts.mode === 'enforce' ? 3 : mtaSts.mode === 'testing' ? 1 : 0) : 0;
    var mtaCheck = check({
      id: 'email.mtaSts',
      label: 'MTA-STS encrypted mail transport (RFC 8461)',
      points: mtaPts,
      maxPoints: 3,
      status: mtaPts === 3 ? 'pass' : mtaPts > 0 ? 'partial' : 'fail',
      tier: 'tier1_passive',
      summary: (mtaSts.present && mtaSts.mode === 'enforce') ? 'MTA-STS enforcing' : (mtaSts.present && mtaSts.mode === 'testing') ? 'MTA-STS in testing mode' : 'No active MTA-STS policy found',
      raw: mtaSts.record || null,
      source: 'Passive DNS + mta-sts.' + emailDomain,
      verifiedDate: scannedDate
    });

    var emailChecks = [dmarcCheck, spfCheck, bimiCheck, mtaCheck];
    var emailPts = emailChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- 4. WEB & ENCRYPTION HYGIENE (16 pts — Tier 1 Passive TLS / HTTP / DNS on public web surface) ---
    var hdrs = web.headers || {};
    var hsts = hdrs.hsts || { present: false, maxAge: 0, includeSubDomains: false, preload: false };
    var headersObserved = Boolean(web.headersObserved);

    var tlsGroup = tls.tlsGroup || tls.keyExchange || null;
    var tlsCertError = Boolean(!tls.protocol && tls.error && /CERT|UNABLE_TO_VERIFY|SELF_SIGNED|HOSTNAME|ALTNAME/i.test(tls.error));
    var tlsPts = tls.protocol === 'TLSv1.3' ? 4 : tls.protocol === 'TLSv1.2' ? 2 : 0;
    var tlsCheck = check({
      id: 'web.tlsProtocol',
      label: 'TLS protocol version (RFC 8446)',
      points: tlsPts,
      maxPoints: 4,
      status: tlsPts === 4 ? 'pass' : tlsPts === 2 ? 'partial' : (tls.protocol || tlsCertError ? 'fail' : 'unverified'),
      tier: (tls.protocol || tlsCertError) ? 'tier1_passive' : 'unverified',
      summary: tls.protocol
        ? (tls.protocol + (tls.cipher ? ' (' + tls.cipher + ')' : ''))
        : tlsCertError
          ? ('TLS certificate validation failed (' + tls.error + ')')
          : ('TLS handshake did not complete' + (tls.error ? ' (' + tls.error + ')' : '')),
      raw: tls.protocol ? ('Host: ' + tls.host + ', Protocol: ' + tls.protocol + ', Cipher: ' + tls.cipher + (tlsGroup ? ', Group: ' + tlsGroup : '')) : (tls.error || null),
      source: 'Passive TLS handshake (port 443)',
      verifiedDate: scannedDate
    });

    var pqObserved = Boolean(tls.protocol && (tls.pqChecked === true || tls.method === 'openssl' || tls.method === 'node-tls-pq'));
    var pqPts = tls.postQuantum ? 2 : 0;
    var pqCheck = check({
      id: 'web.postQuantumTls',
      label: 'Post-quantum hybrid key exchange (ML-KEM)',
      points: pqPts,
      maxPoints: 2,
      status: tls.postQuantum ? 'pass' : (pqObserved ? 'fail' : 'unverified'),
      tier: pqObserved ? 'tier1_passive' : 'unverified',
      summary: tls.postQuantum ? ('Negotiated post-quantum hybrid group: ' + tlsGroup) : pqObserved ? ('Classical key exchange only (' + (tlsGroup || 'non-PQ') + ')') : 'Key exchange group not observed in this scan',
      raw: tlsGroup,
      source: 'Passive TLS 1.3 handshake',
      verifiedDate: scannedDate
    });

    // Gate HSTS preload credit on a working TLS connection (dead/broken-cert .bank domains never pass HSTS).
    var hstsPreload = (tlsConnected && feeds && feeds.hstsPreload && feeds.hstsPreload.preloaded) ? feeds.hstsPreload : null;
    var hstsObserved = headersObserved || hsts.present || Boolean(hstsPreload);
    var liveHstsPts = (hsts.present && hsts.maxAge >= 31536000 && hsts.includeSubDomains) ? 4 : (hsts.present && hsts.maxAge >= 86400) ? 2 : 0;
    // Cap TLD-preloaded servers that actively omit a live HSTS header on HTTP 200/3xx at 2/4 (partial).
    var preloadHstsPts = hstsPreload
      ? (hstsPreload.scope === 'tld' && headersObserved && !hsts.present ? 2 : (hstsPreload.includeSubDomains ? 4 : 2))
      : 0;
    var hstsPts = Math.max(liveHstsPts, preloadHstsPts);
    var preloadLabel = hstsPreload
      ? (hstsPreload.scope === 'tld'
        ? ('Preloaded in Chromium/Firefox/Safari via .' + hstsPreload.matchedName + ' TLD')
        : ('Preloaded in Chromium/Firefox/Safari (' + hstsPreload.matchedName + (hstsPreload.includeSubDomains ? '; includeSubDomains' : '') + ')'))
      : null;
    var hstsSummary;
    if (!hstsObserved) {
      hstsSummary = !tlsConnected
        ? 'TLS handshake did not complete — HSTS unverified'
        : ('Homepage returned HTTP ' + (web.httpsStatus || 'timeout') + ' to passive check — header unverified');
    } else if (hsts.present && preloadLabel) {
      hstsSummary = 'max-age=' + hsts.maxAge + (hsts.includeSubDomains ? '; includeSubDomains' : '') + (hsts.preload ? '; preload' : '') + ' · ' + preloadLabel;
    } else if (preloadLabel) {
      hstsSummary = preloadLabel + (headersObserved ? ' (live homepage response omitted HSTS header)' : ' (live homepage blocked passive check)');
    } else if (hsts.present) {
      hstsSummary = 'max-age=' + hsts.maxAge + (hsts.includeSubDomains ? '; includeSubDomains' : '') + (hsts.preload ? '; preload' : '');
    } else {
      hstsSummary = 'No Strict-Transport-Security header on public homepage response';
    }
    var hstsCheck = check({
      id: 'web.hsts',
      label: 'HSTS (Strict-Transport-Security)',
      points: hstsPts,
      maxPoints: 4,
      status: !hstsObserved ? 'unverified' : hstsPts === 4 ? 'pass' : hstsPts > 0 ? 'partial' : 'fail',
      tier: !hstsObserved ? 'unverified' : (hsts.present || headersObserved ? 'tier1_passive' : 'tier2_policy'),
      summary: hstsSummary,
      raw: hsts.raw || (hstsPreload ? ('Chromium HSTS Preload: ' + hstsPreload.matchedName + ' (mode=force-https, include_subdomains=' + hstsPreload.includeSubDomains + ')') : null),
      source: hstsPreload && !hsts.present
        ? 'Chromium HSTS Preload List (BSD-3-Clause)'
        : ('Passive HTTPS response (' + (web.httpsUrl || ('https://www.' + bank.domain + '/')) + ')' + (hstsPreload ? ' + Chromium HSTS Preload' : '')),
      sourceUrl: hstsPreload && !hsts.present ? hstsPreload.sourceUrl : null,
      dateKind: hstsPreload && !hsts.present ? 'Updated' : 'Checked',
      verifiedDate: hstsPreload && !hsts.present ? (hstsPreload.fetchedDate || null) : scannedDate
    });

    var redirCheck = check({
      id: 'web.httpRedirect',
      label: 'HTTP redirects to HTTPS',
      points: web.httpRedirectsToHttps === true ? 2 : 0,
      maxPoints: 2,
      status: web.httpRedirectsToHttps === true ? 'pass' : web.httpRedirectsToHttps === false ? 'fail' : 'unverified',
      tier: web.httpRedirectsToHttps !== null && web.httpRedirectsToHttps !== undefined ? 'tier1_passive' : 'unverified',
      summary: web.httpRedirectsToHttps === true ? ('HTTP ' + web.httpStatus + ' redirects to HTTPS') : web.httpRedirectsToHttps === false ? ('HTTP ' + web.httpStatus + ' did not redirect to HTTPS') : 'Port 80 timed out or blocked passive check',
      source: 'Passive HTTP check (http://' + bank.domain + '/)',
      verifiedDate: scannedDate
    });

    var secHdrPts = headersObserved ? ((hdrs.hasCsp || hdrs.hasFrameProtection ? 1 : 0) + (hdrs.hasNosniff ? 1 : 0)) : 0;
    var secHdrCheck = check({
      id: 'web.securityHeaders',
      label: 'Browser security headers (CSP / Framing / nosniff)',
      points: secHdrPts,
      maxPoints: 2,
      status: !headersObserved ? 'unverified' : secHdrPts === 2 ? 'pass' : secHdrPts === 1 ? 'partial' : 'fail',
      tier: headersObserved ? 'tier1_passive' : 'unverified',
      summary: !headersObserved
        ? ('Homepage returned HTTP ' + (web.httpsStatus || 'timeout') + ' to passive check — headers unverified')
        : ('CSP: ' + (hdrs.hasCsp ? 'yes' : 'no') + ', Frame protection: ' + (hdrs.hasFrameProtection ? 'yes' : 'no') + ', nosniff: ' + (hdrs.hasNosniff ? 'yes' : 'no')),
      source: 'Passive HTTPS response headers',
      verifiedDate: scannedDate
    });

    var caa = dns.caa || { present: false, issuers: [] };
    var caaHasIssuers = Boolean(caa.present && Array.isArray(caa.issuers) && caa.issuers.length > 0);
    var dnssec = dns.dnssec || { validated: null };
    var certDefPts = (caaHasIssuers ? 1 : 0) + (dnssec.validated === true ? 1 : 0);
    var certDefCheck = check({
      id: 'web.dnsCertDefense',
      label: 'CAA certificate restriction & DNSSEC',
      points: certDefPts,
      maxPoints: 2,
      status: certDefPts === 2 ? 'pass' : certDefPts === 1 ? 'partial' : 'fail',
      tier: 'tier1_passive',
      summary: 'CAA: ' + (caaHasIssuers ? 'present (' + (caa.issuers || []).join(', ') + ')' : (caa.present ? 'reporting-only (no issue restriction)' : 'absent')) + '; DNSSEC: ' + (dnssec.validated === true ? 'validated' : dnssec.validated === false ? 'unsigned' : 'unverified'),
      source: 'Passive DNS CAA & DNSSEC AD check',
      verifiedDate: scannedDate
    });

    var webChecks = [tlsCheck, pqCheck, hstsCheck, redirCheck, secHdrCheck, certDefCheck];
    var webPts = webChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- 5. TOKENIZED OPEN BANKING (8 pts — FDX / OAuth 2.0) ---
    var openBankingChecks = [
      scoreBooleanClaim({
        policy: policy,
        field: 'oauthOpenBanking',
        id: 'openBanking.oauth',
        label: 'Tokenized OAuth / FDX open banking API',
        maxPoints: 6,
        passText: 'Supports tokenized OAuth / FDX connections without sharing passwords',
        failText: 'No tokenized OAuth open banking documented',
        unknownText: 'Not yet verified whether bank offers tokenized FDX / OAuth 2.0 open banking'
      }),
      scoreBooleanClaim({
        policy: policy,
        field: 'appRevocationPortal',
        id: 'openBanking.revocation',
        label: 'Connected-app access revocation dashboard',
        maxPoints: 2,
        passText: 'Provides customer-facing dashboard to view and revoke third-party app access',
        failText: 'No self-service connected-app revocation portal documented',
        unknownText: 'Not yet verified whether customers have a self-service connected-app revocation portal'
      })
    ];
    var openBankingPts = openBankingChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- 6. PUBLIC VULNERABILITY DISCLOSURE (8 pts — RFC 9116 / disclose.io) ---
    var secTxt = (wk && wk.securityTxt) || { present: false, valid: false, expired: false, malformedExpires: false };
    var secTxtContacts = Array.isArray(secTxt.contacts) ? secTxt.contacts : [];
    var secTxtPlaceholder = secTxtContacts.some(function (c) { return /@example\.(?:com|org|net)\b/i.test(c); });
    var secTxtValid = Boolean(secTxt.valid && !secTxtPlaceholder);
    var secTxtPresent = Boolean(secTxt.present && !secTxtPlaceholder);
    var secTxtPts = !tlsConnected ? 0 : (secTxtValid ? 3 : secTxtPresent ? 1 : 0);
    var secTxtSummary = !tlsConnected
      ? 'TLS handshake failed — /.well-known/security.txt not checked'
      : secTxtValid
        ? ('Valid RFC 9116 security.txt (expires ' + secTxt.expires + ')')
        : secTxtPlaceholder
          ? 'security.txt contains unedited placeholder contact (example.com)'
          : secTxtPresent
            ? ('security.txt found, but ' + (secTxt.invalidContactScheme ? 'Contact lacks URI scheme (mailto:/https://)' : secTxt.expired ? 'expired (' + secTxt.expires + ')' : secTxt.malformedExpires ? 'Expires is not RFC 3339 format (' + secTxt.expires + ')' : 'missing valid Expires field'))
            : 'No /.well-known/security.txt found';
    var secTxtCheck = check({
      id: 'disclosure.securityTxt',
      label: '/.well-known/security.txt (RFC 9116)',
      points: secTxtPts,
      maxPoints: 3,
      status: !tlsConnected ? 'unverified' : (secTxtPts === 3 ? 'pass' : secTxtPts > 0 ? 'partial' : 'fail'),
      tier: !tlsConnected ? 'unverified' : 'tier1_passive',
      summary: secTxtSummary,
      raw: secTxt.present ? ('Contacts: ' + secTxtContacts.join(', ') + (secTxt.expires ? '; Expires: ' + secTxt.expires : '')) : null,
      source: 'Passive /.well-known/security.txt check',
      sourceUrl: secTxt.url || null,
      verifiedDate: scannedDate
    });

    var disclose = feeds && feeds.discloseIo;
    var bounty = feeds && feeds.bountyTargets;
    var vdpClaim = claimOf(policy, 'vdpPublished');
    var secTxtHasVdpPlatform = secTxtValid && secTxtContacts.some(function (c) { return /bugcrowd\.com|hackerone\.com|responsibledisclosure\.com/i.test(c); });
    var secTxtHasVdp = Boolean(secTxtValid && (secTxt.policy || secTxtHasVdpPlatform));
    var hasVdp = Boolean(disclose || bounty || secTxtHasVdp || (vdpClaim && vdpClaim.value === true));
    var vdpExplicitFalse = Boolean(vdpClaim && vdpClaim.value === false);
    var vdpSource = disclose ? 'disclose.io (CC0-1.0)' : bounty ? 'bounty-targets-data (MIT)' : (secTxtHasVdp ? 'Valid RFC 9116 security.txt' : (vdpClaim ? vdpClaim.source : null));
    var vdpUrl = (disclose && disclose.policyUrl) || (secTxtValid && secTxt.policy) || (vdpClaim && vdpClaim.sourceUrl) || (bounty && bounty.sourceUrl) || (secTxtHasVdp ? secTxt.url : null) || null;
    var vdpDate = (disclose && disclose.fetchedDate) || (bounty && bounty.fetchedDate) || (secTxtHasVdp ? scannedDate : null) || (vdpClaim && vdpClaim.verifiedDate) || null;
    var vdpCheck = check({
      id: 'disclosure.vdp',
      label: 'Public Vulnerability Disclosure Policy (VDP)',
      points: hasVdp ? 3 : 0,
      maxPoints: 3,
      status: hasVdp ? 'pass' : (vdpExplicitFalse ? 'fail' : 'unverified'),
      tier: hasVdp ? 'tier2_policy' : (vdpExplicitFalse ? (vdpClaim.tier || 'tier2_policy') : 'unverified'),
      summary: hasVdp
        ? ('Public VDP / disclosure channel listed' + (disclose && disclose.programName ? ' (' + disclose.programName + ')' : (bounty && bounty.programName ? ' (' + bounty.programName + ')' : '')))
        : 'Not listed in disclose.io, bounty-targets-data, or valid security.txt (unverified)',
      source: hasVdp ? vdpSource : null,
      sourceUrl: hasVdp ? vdpUrl : null,
      quote: vdpClaim && vdpClaim.quote ? vdpClaim.quote : null,
      dateKind: disclose || bounty ? 'Updated' : 'Checked',
      verifiedDate: hasVdp ? vdpDate : null
    });

    var shClaim = claimOf(policy, 'safeHarborOrBounty');
    var bountyPaid = Boolean(bounty && bounty.offersBounty === true);
    var hasSafeHarbor = Boolean(
      (disclose && (disclose.safeHarbor === 'full' || disclose.safeHarbor === 'partial' || disclose.offersBounty === 'yes')) ||
      bountyPaid ||
      (shClaim && shClaim.value === true)
    );
    var shExplicitFalse = Boolean(shClaim && shClaim.value === false);
    var shCheck = check({
      id: 'disclosure.safeHarborOrBounty',
      label: 'Safe harbor or public bug bounty program',
      points: hasSafeHarbor ? 2 : 0,
      maxPoints: 2,
      status: hasSafeHarbor ? 'pass' : (shExplicitFalse ? 'fail' : 'unverified'),
      tier: hasSafeHarbor ? 'tier2_policy' : (shExplicitFalse ? (shClaim.tier || 'tier2_policy') : 'unverified'),
      summary: hasSafeHarbor
        ? ((disclose && disclose.offersBounty === 'yes') || bountyPaid ? 'Public bug bounty program listed' : 'Safe harbor documented (' + (disclose ? disclose.safeHarbor : 'policy') + ')')
        : 'No explicit safe harbor or paid bug bounty verified in open registries (unverified)',
      source: hasSafeHarbor ? (bountyPaid ? 'bounty-targets-data (MIT)' : disclose ? 'disclose.io (CC0-1.0)' : (shClaim ? shClaim.source : null)) : null,
      sourceUrl: hasSafeHarbor ? ((disclose && disclose.policyUrl) || (bountyPaid && bounty.sourceUrl) || (shClaim && shClaim.sourceUrl) || null) : null,
      verifiedDate: hasSafeHarbor ? ((bountyPaid && bounty.fetchedDate) || (disclose && disclose.fetchedDate) || (shClaim && shClaim.verifiedDate)) : null,
      dateKind: disclose || bountyPaid ? 'Updated' : 'Checked'
    });

    var disclosureChecks = [secTxtCheck, vdpCheck, shCheck];
    var disclosurePts = disclosureChecks.reduce(function (s, c) { return s + c.points; }, 0);

    // --- WEAKEST-LINK CAPS & STRICT ENFORCEABLE POLICY ---
    var capsApplied = [];
    var loginPts = loginRaw;
    if (best.factor === 'phishing-resistant' && fallbackValue === false) {
      if (loginPts > 15) loginPts = 15;
      capsApplied.push({
        id: 'weak-fallback-cap',
        capTotal: 75,
        label: 'Weakest-link cap (max 75/100)',
        reason: 'Offers phishing-resistant login, but weak SMS/email/voice fallback remains active — attackers can still downgrade to the weakest path.'
      });
    } else if (best.factor === 'app-or-token' && fallbackValue === false) {
      capsApplied.push({
        id: 'weak-fallback-cap',
        capTotal: 75,
        label: 'Weakest-link cap (max 75/100)',
        reason: 'Offers app or token MFA, but weak SMS/email/voice fallback remains active.'
      });
    }
    if (best.factor === 'sms-voice-email') {
      capsApplied.push({
        id: 'no-strong-mfa-cap',
        capTotal: 70,
        label: 'No strong MFA cap (max 70/100)',
        reason: 'No phishing-resistant or authenticator-app MFA documented; SMS/email/voice codes remain vulnerable to phishing and SIM swaps.'
      });
    }

    // uncappedTotal uses loginRaw so login sub-caps are reflected transparently in uncappedScore vs score.
    var uncappedTotal = loginRaw + recoveryPts + emailPts + webPts + openBankingPts + disclosurePts;
    var finalTotal = loginPts + recoveryPts + emailPts + webPts + openBankingPts + disclosurePts;
    for (var i = 0; i < capsApplied.length; i++) {
      if (finalTotal > capsApplied[i].capTotal) finalTotal = capsApplied[i].capTotal;
    }

    var strictestEnforceablePolicy;
    var strictestEnforceableStatus; // 'strong' | 'weak' | 'unknown'
    if (fallbackValue === true && best.factor === 'phishing-resistant') {
      strictestEnforceablePolicy = 'Customers can turn off SMS / voice codes (optional)';
      strictestEnforceableStatus = 'strong';
    } else if (fallbackValue === true && best.factor === 'app-or-token') {
      strictestEnforceablePolicy = 'Customers can switch to app / token only (optional)';
      strictestEnforceableStatus = 'strong';
    } else if (fallbackValue === false && best.factor === 'phishing-resistant') {
      strictestEnforceablePolicy = 'Downgradable to weak fallback (SMS / email)';
      strictestEnforceableStatus = 'weak';
    } else if (fallbackValue === false && best.factor === 'app-or-token') {
      strictestEnforceablePolicy = 'Downgradable to SMS / voice / email';
      strictestEnforceableStatus = 'weak';
    } else if (best.factor === 'sms-voice-email') {
      strictestEnforceablePolicy = 'SMS / voice / email OTP only';
      strictestEnforceableStatus = 'weak';
    } else if (best.factor === 'none-documented') {
      strictestEnforceablePolicy = 'Unknown';
      strictestEnforceableStatus = 'unknown';
    } else {
      strictestEnforceablePolicy = 'Unknown (fallback lock unverified)';
      strictestEnforceableStatus = 'unknown';
    }

    var areaResults = {
      login: { score: loginPts, rawScore: loginRaw, maxPoints: 30, checks: loginChecks },
      recovery: { score: recoveryPts, rawScore: recoveryPts, maxPoints: 20, checks: recoveryChecks },
      email: { score: emailPts, rawScore: emailPts, maxPoints: 18, checks: emailChecks },
      web: { score: webPts, rawScore: webPts, maxPoints: 16, checks: webChecks },
      openBanking: { score: openBankingPts, rawScore: openBankingPts, maxPoints: 8, checks: openBankingChecks },
      disclosure: { score: disclosurePts, rawScore: disclosurePts, maxPoints: 8, checks: disclosureChecks }
    };

    var allChecks = loginChecks.concat(recoveryChecks, emailChecks, webChecks, openBankingChecks, disclosureChecks);
    if (notScanned) {
      allChecks.forEach(function (c) {
        if (!PASSIVE_HYGIENE_IDS[c.id]) return;
        c.points = 0;
        c.status = c.tier = 'unverified';
        c.summary = notScanned;
        c.raw = c.source = c.sourceUrl = c.verifiedDate = c.dateKind = null;
      });
    }
    var verifiedPointsPossible = 0;
    var tierCounts = { tier1_passive: 0, tier2_policy: 0, tier3_customer: 0, unverified: 0 };
    var policyUnverifiedCount = 0;
    for (var j = 0; j < allChecks.length; j++) {
      var ck = allChecks[j];
      tierCounts[ck.tier] = (tierCounts[ck.tier] || 0) + 1;
      if (ck.status !== 'unverified') verifiedPointsPossible += ck.maxPoints;
      else if (!PASSIVE_HYGIENE_IDS[ck.id]) policyUnverifiedCount++;
    }
    var coveragePct = Math.round((verifiedPointsPossible / 100) * 100);

    // Pure Tier 1 Passive Technical Hygiene Score locked to fixed passive check IDs (never flips VDP/HSTS tiers).
    var passiveEarned = 0;
    var passivePossible = 0;
    for (var k = 0; k < allChecks.length; k++) {
      if (PASSIVE_HYGIENE_IDS[allChecks[k].id] && allChecks[k].status !== 'unverified') {
        passiveEarned += allChecks[k].points;
        passivePossible += allChecks[k].maxPoints;
      }
    }
    var publicHygieneScore = passivePossible > 0 ? Math.round((passiveEarned / passivePossible) * 100) : 0;

    // Plain-English deterministic gap summary (strictly from verified facts & unknowns — never guessed)
    var gaps = [];
    if (notScanned) gaps.push(notScanned + (bank.domain ? ' (' + bank.domain + ').' : '.'));
    if (best.factor === 'phishing-resistant' && fallbackValue === true) {
      // Strongest verified login posture — no MFA gap to report.
    } else if (best.factor === 'phishing-resistant' && fallbackValue === false) {
      gaps.push('Supports phishing-resistant login, but weak SMS/email fallback remains active (weakest-link cap applies).');
    } else if (best.factor === 'phishing-resistant' && fallbackValue === null) {
      gaps.push('Offers passkeys or hardware keys, but whether weak SMS/voice fallbacks can be disabled is not yet verified.');
    } else if (best.factor === 'app-or-token' && fallbackValue === true) {
      gaps.push('Allows disabling SMS fallback with app/token MFA, but no phishing-resistant passkey or FIDO2 key is documented yet.');
    } else if (best.factor === 'app-or-token') {
      gaps.push('Offers app or hardware token MFA, but no phishing-resistant passkey or FIDO2 key is documented yet.');
    } else if (best.factor === 'sms-voice-email') {
      gaps.push('Only SMS, voice, or email codes are documented in open feeds — no phishing-resistant login or authenticator app.');
    } else {
      gaps.push(best.label + ': no open dataset or cited public policy says.');
    }
    var scanGapsFrom = gaps.length;
    if (dmarcApplied !== 'reject') gaps.push('DMARC is not enforcing p=reject.');
    else if (dmarc.subdomainPolicy === 'none') gaps.push('DMARC enforces p=reject on the root domain, but sp=none leaves subdomains unprotected.');
    if (!mtaSts.present || mtaSts.mode !== 'enforce') gaps.push('No enforcing MTA-STS mail encryption policy detected.');
    if (tlsCertError) gaps.push('Public site TLS certificate validation failed (' + tls.error + ').');
    else if (!tlsConnected) gaps.push('Public site TLS handshake did not complete' + (tls.error ? ' (' + tls.error + ')' : '') + '.');
    else if (tls.protocol !== 'TLSv1.3') gaps.push('Public site negotiated ' + tls.protocol + ' instead of TLS 1.3.');
    else if (pqObserved && !tls.postQuantum) gaps.push('TLS 1.3 is active, without post-quantum hybrid key exchange yet.');
    if (headersObserved && !hsts.present && hstsPts < 4) gaps.push('Public homepage response omitted an HSTS header.');
    if (tlsConnected && !secTxtValid) {
      gaps.push(secTxtPresent ? '/.well-known/security.txt is present but not RFC 9116 valid.' : 'No /.well-known/security.txt published.');
    }
    if (notScanned) {
      // Nothing observed: no scan findings, no score.
      gaps.length = scanGapsFrom;
      finalTotal = uncappedTotal = publicHygieneScore = coveragePct = null;
      capsApplied = [];
      Object.keys(areaResults).forEach(function (id) { areaResults[id].score = areaResults[id].rawScore = null; });
    }
    if (policyUnverifiedCount > 0) {
      gaps.push(policyUnverifiedCount + ' behind-the-login or policy check' + (policyUnverifiedCount === 1 ? ' remains' : 's remain') + ' unverified (left blank rather than guessed).');
    }

    var regMeta = feeds.fdic || feeds.ncua || {};
    var instId = bank.id || (bank.cert ? ('fdic-' + bank.cert) : ('ncua-' + bank.ncuaCharter));
    var registry = bank.registry || (feeds.ncua ? 'NCUA' : 'FDIC');
    var assetsThousands = regMeta.assetsThousands != null ? regMeta.assetsThousands : null;
    var depositsThousands = regMeta.depositsThousands != null ? regMeta.depositsThousands : null;

    return {
      id: instId,
      institutionType: instType,
      registry: registry,
      cert: bank.cert != null ? bank.cert : null,
      ncuaCharter: bank.ncuaCharter != null ? bank.ncuaCharter : null,
      fedRssd: regMeta.fedRssd || bank.fedRssd || '',
      brand: bank.brand,
      legalName: regMeta.legalName || bank.brand,
      type: bank.type,
      domain: bank.domain,
      emailDomain: bank.emailDomain || bank.domain,
      city: regMeta.city || null,
      state: regMeta.state || null,
      regulator: regMeta.regulator || (registry === 'NCUA' ? 'NCUA' : null),
      assetsBillions: assetsThousands != null ? Math.round(assetsThousands / 1e5) / 10 : null,
      depositsBillions: depositsThousands != null ? Math.round(depositsThousands / 1e5) / 10 : null,
      notScanned: notScanned,
      score: finalTotal,
      uncappedScore: uncappedTotal,
      publicHygieneScore: publicHygieneScore,
      verifiedPointsPossible: verifiedPointsPossible,
      coveragePct: coveragePct,
      bestFactor: best.factor,
      bestFactorLabel: best.label,
      bestFactorShort: best.shortLabel,
      passkeysListed: best.passkeysListed,
      u2fListed: best.u2fListed,
      strictestEnforceablePolicy: strictestEnforceablePolicy,
      strictestEnforceableStatus: strictestEnforceableStatus,
      capsApplied: capsApplied,
      tierCounts: tierCounts,
      areas: areaResults,
      gapSummary: gaps.join(' '),
      gaps: gaps,
      scannedDate: scannedDate
    };
  }

  return {
    RUBRIC_VERSION: RUBRIC_VERSION,
    AREAS: AREAS,
    FACTOR_LABELS: FACTOR_LABELS,
    FACTOR_SHORT: FACTOR_SHORT,
    deriveBestFactor: deriveBestFactor,
    scoreBank: scoreBank
  };
});
