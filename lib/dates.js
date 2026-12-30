// The words that say when an entry was checked (lab rule 38), shared by the page, Copy for AI and the tests.
// "Checked": something opened the source and found the fact. "Updated": a script copied it from an open dataset.
// UMD module: works in Node (require) and browser (window.BankDates).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BankDates = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  /** '2026-12-29' as 'Dec 29, 2026', or null when it isn't a date. */
  function format(iso) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || '');
    return m && MONTHS[m[2] - 1] ? MONTHS[m[2] - 1] + ' ' + Number(m[3]) + ', ' + m[1] : null;
  }

  /** 'Checked Dec 29, 2026', or 'Not checked yet'. */
  function label(kind, iso) {
    var d = format(iso);
    return d ? (kind || 'Checked') + ' ' + d : 'Not checked yet';
  }

  /** The two dates of a bank in the list: its login answer's and its website and email check's. */
  function entry(b) {
    return {
      login: label(b.loginDateKind, b.loginDate),
      scan: label(b.notScanned ? 'Last tried' : 'Checked', b.scannedDate)
    };
  }

  /** One check on a bank's page. */
  function check(c) {
    return label(c.dateKind, c.verifiedDate);
  }

  /** The dates a list of banks was scanned on: 'Dec 29, 2026' or 'Dec 29, 2026 to Dec 30, 2026'. */
  function scanRange(banks) {
    var all = banks.map(function (b) { return b.scannedDate; }).filter(format).sort();
    if (!all.length) return 'Not checked yet';
    var first = format(all[0]), last = format(all[all.length - 1]);
    return first === last ? first : first + ' to ' + last;
  }

  return { format: format, label: label, entry: entry, check: check, scanRange: scanRange };
});
