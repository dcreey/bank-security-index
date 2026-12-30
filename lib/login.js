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

  return { UNKNOWN: UNKNOWN, GROUPS: GROUPS, group: group, compare: compare, compareSetup: compareSetup, textCodes: textCodes, answer: answer };
});
