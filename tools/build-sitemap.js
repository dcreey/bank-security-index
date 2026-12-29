// Writes sitemap.xml: main index, methodology, contribute views, institution-type views, all state views,
// and top 200 largest U.S. banks & credit unions (lab rule 23).
// Run by build.sh: node tools/build-sitemap.js <output file>.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SITE = 'https://bank-security.usefulailab.org';

function build() {
  const idx = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/index.json'), 'utf8'));
  const d = idx.builtDate || new Date().toISOString().slice(0, 10);
  const topByAssets = [...idx.banks]
    .sort((a, b) => ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || a.id.localeCompare(b.id))
    .slice(0, 200);
  // Union of top 200 by assets + all policy-audited & phishing-resistant institutions so featured entries are always indexed.
  const featured = idx.banks.filter((b) => b.hasCitedPolicy || b.bestFactor === 'phishing-resistant');
  const seen = new Set();
  const bankPages = [];
  for (const b of [...featured, ...topByAssets]) {
    if (seen.has(b.id)) continue;
    seen.add(b.id);
    bankPages.push(`${SITE}/?bank=${b.cert != null ? b.cert : b.id}`);
  }
  const urls = [
    `${SITE}/`,
    `${SITE}/?inst=bank`,
    `${SITE}/?inst=credit-union`,
    `${SITE}/?cited=yes`,
    `${SITE}/?factor=phishing-resistant`,
    `${SITE}/?tab=methodology`,
    `${SITE}/?tab=contribute`,
    ...(idx.states || []).map((st) => `${SITE}/?state=${st.code}`),
    ...bankPages
  ];
  return (
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.map((u) => `  <url><loc>${u}</loc><lastmod>${d}</lastmod></url>\n`).join('') +
    '</urlset>\n'
  );
}

if (require.main === module) {
  const out = process.argv[2];
  if (!out) throw new Error('usage: node tools/build-sitemap.js <output file>');
  fs.writeFileSync(out, build());
}

module.exports = { build, SITE };
