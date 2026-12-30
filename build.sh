#!/bin/sh
# Builds the static site into dist/ (Cloudflare build command: sh build.sh, output directory: dist).
# Copies only what the site serves: HTML, CSS, client JS, shared deterministic scoring engine, vendored lab kit,
# summary index, 64 detail shards, and raw passive-scan data.
set -e
rm -rf dist
mkdir -p dist/data/shards
cp site/index.html site/app.js site/style.css llms.txt robots.txt _headers dist/
cp lib/scoring.js dist/scoring.js
cp lib/ai-copy.js dist/ai-copy.js
cp lib/url-state.js dist/url-state.js
cp lib/dates.js dist/dates.js
cp lib/search.js dist/search.js
cp lib/login.js dist/login.js
cp lib/plain.js dist/plain.js
cp data/index.json data/passive-scans.json dist/data/
node tools/build-data.js --shards-only --shards-out dist/data/shards
node tools/build-sitemap.js dist/sitemap.xml
