// What we know about signing in at a bank, in plain words, and the order banks are listed in.
// Website and email setup never counts here: it says nothing about how well a login is protected.
// UMD module: works in Node (require) and browser (window.BankLogin).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BankLogin = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var UNKNOWN = 4;
  var GROUPS = [
    'Passkey or security key, and you can choose to turn off text codes',
    'Passkey or security key',
    'Codes from an app or device, or approval in the bank’s app',
    'Codes by text, call or email are the only extra step we found',
    'We don’t know yet: not compared with the banks above'
  ];

  /** 0 (strongest sign-in we found) to 3, or 4 when we don't know. */
  function group(b) {
    if (b.bestFactor === 'phishing-resistant') return b.strictestEnforceableStatus === 'strong' ? 0 : 1;
    if (b.bestFactor === 'app-or-token') return 2;
    if (b.bestFactor === 'sms-voice-email') return 3;
    return UNKNOWN;
  }

  /** List order: by sign-in group, then biggest first. Never by website setup or by a score. */
  function compare(a, b) {
    return (group(a) - group(b)) || ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || a.brand.localeCompare(b.brand) || a.id.localeCompare(b.id);
  }

  /** Website and email setup, best first; banks we couldn't scan last. */
  function compareSetup(a, b) {
    return (Boolean(a.notScanned) - Boolean(b.notScanned)) || (b.publicHygieneScore - a.publicHygieneScore) || ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || a.brand.localeCompare(b.brand) || a.id.localeCompare(b.id);
  }

  /** 'Can you turn off text codes?', or null when the question doesn't fit what we know. */
  function textCodes(b) {
    var g = group(b);
    if (g > 2) return null;
    if (b.strictestEnforceableStatus === 'strong') return 'Yes, if you choose to';
    if (b.strictestEnforceableStatus === 'weak') return 'No';
    return 'We don’t know yet';
  }

  /** One or two sentences: the answer that leads a bank's page. */
  function answer(b) {
    var it = b.institutionType === 'credit-union' ? 'This credit union' : 'This bank';
    var off = b.strictestEnforceableStatus;
    var rest = off === 'strong' ? ' You can also choose to turn off text codes.'
      : off === 'weak' ? ' But codes by text, call or email still work, so a thief could try those instead.'
        : ' We don’t know yet whether you can turn off weaker ways in, like text codes.';
    var g = group(b);
    if (g <= 1) return it + ' offers a passkey or security key.' + rest;
    if (g === 2) return it + ' offers codes from an app or a small device, or approval in its app.' + rest;
    if (g === 3) return 'The only extra sign-in step we found is a code by text, call or email.';
    return 'We don’t know yet how ' + it.toLowerCase() + ' protects sign-ins. That isn’t a bad mark: we haven’t found a page that says.';
  }

  // The official pages the advice comes from.
  var ADVICE_SOURCES = [
    { name: 'CISA (U.S. cybersecurity agency): sign-in methods from most to least secure', url: 'https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/require-multifactor-authentication', quote: 'Any MFA is better than none, but some are much stronger at keeping attackers out', verifiedDate: '2026-12-30' },
    { name: 'CISA: why this kind of sign-in stops fake websites', url: 'https://www.cisa.gov/MFA', quote: 'when a malicious cyber actor tricks a user into logging into a fake website, the FIDO protocol will block the attempt', verifiedDate: '2026-12-30' },
    { name: 'CISA: how to spot a fake message', url: 'https://www.cisa.gov/audiences/individuals-and-families/recognize-and-report-phishing', quote: 'Never click on any link or call any number in a suspicious message.', verifiedDate: '2026-12-30' },
    { name: 'CFPB (U.S. consumer finance agency): warning signs of a scam', url: 'https://www.consumerfinance.gov/ask-cfpb/what-are-some-classic-warning-signs-of-possible-fraud-and-scams-en-2094/', quote: 'Pressures you to act right away', verifiedDate: '2026-12-30' }
  ];

  /** What a customer can do, from what we know about this bank. Never says a bank offers something we haven't found. */
  function advice(b) {
    var it = b.institutionType === 'credit-union' ? 'credit union' : 'bank';
    var g = group(b);
    var steps;
    if (g <= 1) {
      steps = ['Turn on the passkey or security key. It won’t work on a fake website, so a thief can’t trick you into giving it away.'];
      steps.push(b.strictestEnforceableStatus === 'strong'
        ? 'Then you can turn off text codes in your settings. Read the ' + it + '’s own steps first, so you don’t lock yourself out.'
        : b.strictestEnforceableStatus === 'weak' ? 'Text codes still work here, so never share one, even with someone who says they’re from the ' + it + '.'
          : 'Then look in your security settings for a way to turn off text codes. If you can’t, keep them on.');
    } else if (g === 2) {
      steps = ['Turn on codes from an app or device, or approval in the ' + it + '’s app, whichever it offers. They’re harder to steal than text codes.', 'If you can’t use those, keep text codes on. They’re still better than only a password.'];
    } else if (g === 3) {
      steps = ['Keep text codes on. They’re the weakest kind, but still better than only a password.', 'Ask the ' + it + ' if it offers a passkey, a security key or an app. If it does, use that instead.'];
    } else {
      steps = ['Look in your account’s security settings. If you see a passkey or security key, use it. If not, look for an app.', 'If text codes are all you find, turn them on. They’re still better than only a password.', 'Not sure? Ask the ' + it + ' what it offers.'];
    }
    return {
      steps: steps,
      fake: [
        'Be careful if a message or call rushes you, asks for a password or sign-in code, or tells you to move money.',
        'Don’t tap its links or call its number. Type the ' + it + '’s web address yourself' + (b.notScanned || !b.domain ? '' : ' (' + b.domain + ')') + ', or call the number on your card.',
        'Never give a sign-in code to someone who contacts you.'
      ],
      sources: ADVICE_SOURCES
    };
  }

  return { advice: advice, UNKNOWN: UNKNOWN, GROUPS: GROUPS, group: group, compare: compare, compareSetup: compareSetup, textCodes: textCodes, answer: answer };
});
