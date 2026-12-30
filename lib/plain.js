// Plain words for every check and technical term, shared by the page, Copy for AI and the tests.
// UMD module: works in Node (require) and browser (window.BankPlain).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BankPlain = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // check id: [the question it answers, why it matters]
  var CHECKS = {
    'login.bestFactor': ['Strongest sign-in method found', 'A passkey or security key (the FIDO2 standard) won’t work on a fake website. App codes come next, then text codes.'],
    'login.canDisableWeakFallback': ['Can you turn off text codes?', 'If text codes still work, a thief can try those instead of your passkey.'],
    'login.multipleStrongKeys': ['Can you add more than one passkey or key?', 'A second one keeps you from being locked out if you lose the first.'],
    'login.wellKnownDiscovery': ['Does the website point password managers to the right page?', 'A standard address where password managers find the page for changing a password or adding a passkey.'],
    'recovery.noWeakKba': ['Can you get back in without security questions?', 'Answers like your mother’s maiden name are easy to look up or guess.'],
    'recovery.transferLockdown': ['Can you block or limit transfers out?', 'It limits what a thief can send by wire, bank transfer or Zelle.'],
    'recovery.securityAlerts': ['Can you set up security alerts?', 'You hear about a new sign-in or payment right away.'],
    'recovery.freezeAndSessions': ['Can you freeze cards and sign out everywhere?', 'You can stop a thief yourself, without waiting on the phone.'],
    'email.dmarc': ['Are fake emails from the bank’s address rejected? (DMARC)', 'DMARC tells email services what to do with mail that fakes the bank’s address. “Reject” is the strongest setting.'],
    'email.spf': ['Does the bank list who may send its email? (SPF)', 'SPF is a public list of the servers allowed to send email for the bank.'],
    'email.bimi': ['Does the bank’s checked logo show in email? (BIMI)', 'BIMI lets some email apps show the bank’s logo next to its real messages.'],
    'email.mtaSts': ['Must email to the bank travel encrypted? (MTA-STS)', 'MTA-STS stops others from reading email on its way to the bank.'],
    'web.tlsProtocol': ['Is the connection to the website up to date? (TLS)', 'TLS scrambles what you send to the website. Version 1.3 is the newest.'],
    'web.postQuantumTls': ['Is the connection ready for quantum computers? (ML-KEM)', 'ML-KEM is a newer way to scramble a connection, meant to hold up against future quantum computers.'],
    'web.hsts': ['Does the website insist on a secure connection? (HSTS)', 'HSTS tells your browser to always use the encrypted version of the website.'],
    'web.httpRedirect': ['Does an old-style web address switch to the secure one?', 'If you type the address without https, the website moves you to the encrypted version.'],
    'web.securityHeaders': ['Does the website turn on extra browser protections?', 'Settings that stop other websites from placing the bank’s page inside theirs, among other tricks.'],
    'web.dnsCertDefense': ['Is the web address itself protected? (CAA, DNSSEC)', 'CAA limits who can issue the website’s security certificate. DNSSEC signs its address records so they can’t be faked.'],
    'openBanking.oauth': ['Can you connect other apps without giving them your password?', 'Budget apps get a limited pass (OAuth) that you can cancel, instead of your password.'],
    'openBanking.revocation': ['Can you see and remove connected apps?', 'You can cut off an app you no longer use.'],
    'disclosure.securityTxt': ['Does the website say where to report a security flaw? (security.txt)', 'A standard file with the contact for people who find a problem.'],
    'disclosure.vdp': ['Does the bank publish rules for reporting flaws?', 'People who find a problem know how to report it.'],
    'disclosure.safeHarborOrBounty': ['Does it protect or pay people who report flaws?', 'More problems get reported when people aren’t afraid of being sued.']
  };

  var TERMS = [
    ['Passkey', 'A way to sign in with your face, fingerprint or device PIN instead of a password.'],
    ['Security key', 'A small device you plug in or tap to sign in.'],
    ['FIDO2', 'The technology behind passkeys and security keys. It checks the website’s real address, so a fake website gets nothing.'],
    ['DMARC', CHECKS['email.dmarc'][1]],
    ['HSTS', CHECKS['web.hsts'][1]],
    ['TLS', CHECKS['web.tlsProtocol'][1]],
    ['ML-KEM', CHECKS['web.postQuantumTls'][1]]
  ];

  return { CHECKS: CHECKS, TERMS: TERMS };
});
