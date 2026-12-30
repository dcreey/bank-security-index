// Finds banks by what people type: short names, missing punctuation, words in any order. Best match first.
// UMD module: works in Node (require) and browser (window.BankSearch).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BankSearch = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Everyday names that aren't in the registry name or web address.
  var ALIASES = {
    'fdic-3510': ['BofA', 'BoA'],
    'fdic-7213': ['Citi'],
    'fdic-628': ['JP Morgan', 'JPM'],
    'fdic-33124': ['Goldman'],
    'fdic-27471': ['Amex'],
    'fdic-4297': ['CapOne', 'Cap One'],
    'fdic-6672': ['5/3', '53 Bank'],
    'fdic-34221': ['ETrade'],
    'ncua-5536': ['NFCU', 'Navy Fed'],
    'ncua-66310': ['NC SECU'],
    'ncua-227': ['Pentagon Federal'],
    'ncua-24692': ['MACU']
  };

  // Money apps people look for here that aren't banks, with the page that names their banks.
  var NOT_BANKS = [
    {
      name: 'Chime',
      text: "Chime isn't a bank, so it isn't in this list. It uses two banks: The Bancorp Bank and Stride Bank. The back of your Chime card says which one issued it. What we know about those banks' own logins doesn't tell you how Chime protects yours.",
      banks: ['fdic-35444', 'fdic-4091'],
      quote: 'Banking services provided by The Bancorp Bank, N.A. or Stride Bank, N.A., Members FDIC.',
      sourceUrl: 'https://help.chime.com/chime-essentials-c7cdbc60',
      verifiedDate: '2026-12-30'
    }
  ];

  /** 'U.S. Bank' and 'us bank' become the same text. */
  function norm(s) {
    return String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
      .replace(/[.'’]/g, '').replace(/[^a-z0-9]+/g, ' ').trim();
  }

  function squash(s) { return s.replace(/ /g, ''); }

  var TEXTS = new WeakMap(); // each bank's normalized text, kept so typing stays quick

  /** How well a bank matches a normalized query: 0 is its name, 4 is the text somewhere in its record, null is no match. */
  function rank(b, q) {
    if (!q) return 0;
    var t = TEXTS.get(b);
    if (!t) {
      t = { names: [b.brand, b.legalName].concat(ALIASES[b.id] || []).map(norm), ids: [b.domain, b.id, b.cert, b.ncuaCharter, b.fedRssd].map(norm), place: norm(b.city) + ' ' + norm(b.state) };
      TEXTS.set(b, t);
    }
    var names = t.names, ids = t.ids;
    var sq = squash(q);
    var same = function (n) { return n === q || squash(n) === sq || n === q + ' bank' || n === q + ' credit union'; };
    if (names.some(same) || ids.some(function (n) { return n === q; })) return 0;
    if (names.some(function (n) { return (n + ' ').indexOf(q + ' ') === 0; })) return 1;
    if (names.some(function (n) { return n.indexOf(q) === 0 || squash(n).indexOf(sq) === 0; })) return 2;
    var hay = names.concat(ids, t.place).join(' ');
    var words = hay.split(' ');
    if (q.split(' ').every(function (t) { return words.some(function (w) { return w.indexOf(t) === 0; }); })) return 3;
    return hay.indexOf(q) >= 0 ? 4 : null;
  }

  /** The note for a money app that isn't a bank, once enough of its name is typed. */
  function notABank(query) {
    var q = norm(query);
    if (q.length < 4) return null;
    return NOT_BANKS.filter(function (n) { return norm(n.name).indexOf(q) === 0 || q.split(' ').indexOf(norm(n.name)) >= 0; })[0] || null;
  }

  return { ALIASES: ALIASES, NOT_BANKS: NOT_BANKS, norm: norm, rank: rank, notABank: notABank };
});
