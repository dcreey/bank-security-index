'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { DatabaseSync } = require('node:sqlite');

const parsers = require('../lib/parsers');
const scoring = require('../lib/scoring');
const { sizeTierOf } = require('../tools/build-data');
const { cleanDomain, toFiniteNumber } = require('../tools/fetch-feeds');
const corpus = require('../tools/policy-corpus');

test('sizeTierOf leaves unknown/non-finite assets null instead of coercing to community (Rule 37)', () => {
  assert.equal(sizeTierOf(null), null);
  assert.equal(sizeTierOf(undefined), null);
  assert.equal(sizeTierOf(NaN), null);
  assert.equal(sizeTierOf(150), 'mega');
  assert.equal(sizeTierOf(25), 'large');
  assert.equal(sizeTierOf(2.5), 'midsize');
  assert.equal(sizeTierOf(0.4), 'community');
});

test('parseSecurityTxt returns consistent fields for missing and HTML responses', () => {
  for (const input of [null, '', '<!doctype html><html><body>404</body></html>']) {
    const r = parsers.parseSecurityTxt(input, '2026-12-30');
    assert.equal(r.present, false);
    assert.equal(r.valid, false);
    assert.equal(r.malformedExpires, false);
    assert.equal(r.invalidContactScheme, false);
  }
});

test('scoreBank leaves missing feeds, scans, and policies null/unverified rather than guessing (Rule 37)', () => {
  const res = scoring.scoreBank({
    bank: { id: 'fdic-1', cert: 1, brand: 'Empty Bank', type: 'retail', domain: 'emptybank.example' },
    feeds: {},
    scan: {},
    policy: {}
  });
  assert.equal(res.assetsBillions, null);
  assert.equal(res.depositsBillions, null);
  assert.equal(res.city, null);
  assert.equal(res.state, null);
  assert.equal(res.notScanned, 'Not scanned yet');
  assert.equal(res.scannedDate, null);
  assert.equal(res.score, null);
  assert.equal(res.publicHygieneScore, null);
  assert.equal(res.bestFactor, 'none-documented');
  assert.equal(res.strictestEnforceableStatus, 'unknown');
  assert.equal(res.areas.web.checks[0].status, 'unverified');
  assert.equal(res.areas.recovery.checks.every((c) => c.status === 'unverified'), true);
});

test('toFiniteNumber preserves 0 and returns null for missing, empty, or non-numeric values (Rule 37)', () => {
  assert.equal(toFiniteNumber(0), 0);
  assert.equal(toFiniteNumber('0'), 0);
  assert.equal(toFiniteNumber('12345'), 12345);
  assert.equal(toFiniteNumber(''), null);
  assert.equal(toFiniteNumber('   '), null);
  assert.equal(toFiniteNumber(null), null);
  assert.equal(toFiniteNumber(undefined), null);
  assert.equal(toFiniteNumber('N/A'), null);
});

test('cleanDomain normalizes bank URLs and rejects sponsor, third-party, and truncated NCUA domains', () => {
  assert.equal(cleanDomain('https://wwww.colobank.com/personal'), 'colobank.com');
  assert.equal(cleanDomain('http://www.cu1.org and http://www.other.org'), 'cu1.org');
  assert.equal(cleanDomain('https://www.agency.gov'), '');
  assert.equal(cleanDomain('https://www.school.k12.tx.us'), '');
  assert.equal(cleanDomain('https://www.facebook.com/mybank'), '');
  assert.equal(cleanDomain('https://www.verylongcreditunionname.co', { ncuaTruncatedGuard: true }), '');
  assert.equal(cleanDomain('https://short.co', { ncuaTruncatedGuard: true }), 'short.co');
});

test('policy-corpus helpers (registrableDomain, sameSite, htmlToCleanText, runPool) handle edge cases cleanly', async () => {
  assert.equal(corpus.registrableDomain('www.chase.com'), 'chase.com');
  assert.equal(corpus.registrableDomain('sub.bank.com.pr'), 'bank.com.pr');
  assert.equal(corpus.registrableDomain('portal.district.k12.la.us'), 'district.k12.la.us');
  assert.equal(corpus.sameSite('https://help.chase.com/passkeys', 'chase.com'), true);
  assert.equal(corpus.sameSite('mailto:sec@chase.com', 'chase.com'), false);
  assert.equal(corpus.sameSite('https://evil-chase.com/', 'chase.com'), false);

  const cleaned = corpus.htmlToCleanText('<html><head><title>  Security &amp; MFA </title><script>var x=1;</script></head><body><p>Use&nbsp;passkeys&#8212;today.</p></body></html>');
  assert.equal(cleaned.title, 'Security &amp; MFA');
  assert.ok(cleaned.text.includes('Use passkeys—today.'));
  assert.ok(!cleaned.text.includes('var x=1'));

  const seen = [];
  await corpus.runPool([1, 2, 3, 4], 2, async (n) => { seen.push(n); });
  assert.deepEqual(seen.sort((a, b) => a - b), [1, 2, 3, 4]);
});

test('policy-corpus exportManifest preserves archiveSource, App Store source, and clears wafBlocked when pages exist', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bsi-corpus-test-'));
  try {
    const db = new DatabaseSync(':memory:');
    db.exec(`
      CREATE TABLE domains (domain TEXT PRIMARY KEY, fetched_date TEXT, pages_saved INTEGER, waf_blocked INTEGER);
      CREATE TABLE pages (url TEXT PRIMARY KEY, domain TEXT, final_url TEXT, status INTEGER, etag TEXT, content_sha256 TEXT, text_len INTEGER, fetched_at TEXT);
    `);
    db.prepare('INSERT INTO domains VALUES (?, ?, ?, ?)').run('recovered.example', '2026-12-30', 2, 1);
    db.prepare('INSERT INTO domains VALUES (?, ?, ?, ?)').run('blocked.example', '2026-12-30', 0, 1);
    db.prepare('INSERT INTO pages VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
      'https://recovered.example/security', 'recovered.example', 'https://recovered.example/security', 200, 'archive:CC-MAIN-2026-51', 'abc', 500, '2026-12-20T00:00:00Z'
    );
    db.prepare('INSERT INTO pages VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
      'https://apps.apple.com/us/app/id1', 'recovered.example', 'https://apps.apple.com/us/app/id1', 200, 'source:appstore-us', 'def', 400, '2026-12-30T00:00:00Z'
    );

    const outPath = path.join(dir, 'manifest.json');
    const summary = corpus.exportManifest(db, { fetchedDate: '2026-12-30', manifestPath: outPath });
    db.close();

    assert.equal(summary.domainsCrawled, 2);
    assert.equal(summary.totalPages, 2);
    assert.equal(summary.archivedPages, 1);
    assert.equal(summary.totalWafBlocked, 1);

    const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    assert.equal(written.domains['recovered.example'].wafBlocked, false);
    assert.equal(written.domains['blocked.example'].wafBlocked, true);
    const byUrl = Object.fromEntries(written.domains['recovered.example'].pages.map((p) => [p.url, p]));
    assert.equal(byUrl['https://recovered.example/security'].archiveSource, 'CC-MAIN-2026-51');
    assert.equal(byUrl['https://apps.apple.com/us/app/id1'].source, 'appstore-us');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
