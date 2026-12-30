// Client application for U.S. Bank Cybersecurity Readiness Index (~7,900+ FDIC banks & NCUA credit unions).
// Pure vanilla JS, zero third-party requests, uses vendored Useful AI Lab kit (LabUrlState + LabAiCopy).
// Loads compact /data/index.json on startup and fetches individual /data/shards/<numId % 64>.json on demand.
(function () {
  'use strict';

  var UrlState = window.LabUrlState;
  var AiCopy = window.LabAiCopy;
  var Dates = window.BankDates;
  var Search = window.BankSearch;

  var PAGE_SIZE = 50;

  var FIELDS = {
    tab: { type: 'enum', values: ['index', 'methodology', 'contribute'], default: 'index' },
    q: { type: 'string', max: 120 },
    inst: { type: 'enum', values: ['all', 'bank', 'credit-union'], default: 'all' },
    state: { type: 'string', max: 4, default: 'all' },
    size: { type: 'enum', values: ['all', 'mega', 'large', 'midsize', 'community'], default: 'all' },
    type: { type: 'enum', values: ['all', 'retail', 'online'], default: 'all' },
    factor: { type: 'enum', values: ['all', 'phishing-resistant', 'app-or-token', 'sms-voice-email', 'none-documented'], default: 'all' },
    cited: { type: 'enum', values: ['all', 'yes'], default: 'all' },
    sort: { type: 'enum', values: ['public', 'score', 'assets', 'login', 'email', 'web', 'name'], default: 'public' },
    page: { type: 'int', default: 1, min: 1 },
    bank: { type: 'string', max: 32 }
  };

  var TIER_LABELS = {
    tier1_passive: { text: 'Tier 1 · Passive Scan', cls: 'tier1' },
    tier2_policy: { text: 'Tier 2 · Cited Policy / Feed', cls: 'tier2' },
    tier3_customer: { text: 'Tier 3 · Customer Report', cls: 'tier3' },
    unverified: { text: 'Unverified', cls: 'unverified' }
  };

  var DATA = null;
  var SHARD_CACHE = {};
  var ACTIVE_DETAIL_TOKEN = 0;
  var view = UrlState.read(FIELDS, location.search);
  var indexAiBox = null;

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === 'className') node.className = attrs[k];
        else if (k === 'text') node.textContent = attrs[k];
        else if (k === 'onClick') node.addEventListener('click', attrs[k]);
        else if (k === 'disabled') node.disabled = Boolean(attrs[k]);
        else if (attrs[k] != null) node.setAttribute(k, String(attrs[k]));
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach(function (c) {
        if (c == null) return;
        node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
      });
    }
    return node;
  }

  function scoreClass(score, coveragePct) {
    if (coveragePct != null && coveragePct < 55) return 'neutral';
    if (score >= 70) return 'high';
    if (score >= 40) return 'mid';
    return 'low';
  }

  function factorBadgeClass(factor) {
    if (factor === 'phishing-resistant') return 'good';
    if (factor === 'app-or-token') return 'warn';
    if (factor === 'sms-voice-email') return 'bad';
    return 'muted';
  }

  function enforceableBadgeClass(status) {
    if (status === 'strong') return 'good';
    if (status === 'weak') return 'bad';
    return 'muted';
  }

  function scoreText(b) {
    return b.notScanned ? 'Not scanned' : b.score + '/100';
  }

  function pctText(n) {
    return n == null ? '—' : n + '%';
  }

  /** 'all 7,853 institutions', or how many of them could be scanned. */
  function scannedScope() {
    var s = DATA.stats;
    if (!s.notScannedCount) return 'all ' + s.bankCount.toLocaleString('en-US') + ' institutions';
    return 'the ' + s.scannedCount.toLocaleString('en-US') + ' institutions we could scan (' + s.notScannedCount.toLocaleString('en-US') + " more aren't scored: we couldn't reach the address on record)";
  }

  function formatAssets(b) {
    if (b.assetsBillions == null) return '—';
    if (b.assetsBillions >= 1) return '$' + b.assetsBillions.toLocaleString('en-US', { maximumFractionDigits: 1 }) + 'B';
    var millions = Math.round(b.assetsBillions * 1000);
    return '$' + millions.toLocaleString('en-US') + 'M';
  }

  function regLabel(b) {
    if (b.cert != null) return 'FDIC CERT ' + b.cert;
    if (b.ncuaCharter != null) return 'NCUA Charter ' + b.ncuaCharter;
    return b.id;
  }

  function regShort(b) {
    if (b.cert != null) return 'FDIC ' + b.cert;
    if (b.ncuaCharter != null) return 'NCUA ' + b.ncuaCharter;
    return b.id;
  }

  function bankParamFor(b) {
    // Keep clean numeric ?bank=628 for FDIC banks and ?bank=ncua-5536 for NCUA credit unions
    return b.cert != null ? String(b.cert) : b.id;
  }

  function findInstitutionByParam(param) {
    if (!DATA || !param) return null;
    var p = String(param).trim();
    if (/^\d+$/.test(p)) {
      var num = parseInt(p, 10);
      return DATA.banks.find(function (x) { return x.cert === num; }) || null;
    }
    return DATA.banks.find(function (x) { return x.id === p; }) || null;
  }

  function shardKeyFor(inst) {
    var count = (DATA && DATA.shardCount) || 64;
    var num = inst.cert != null ? inst.cert : (inst.ncuaCharter != null ? inst.ncuaCharter : 0);
    var n = Math.abs(num) % count;
    return (n < 10 ? '0' : '') + String(n);
  }

  function loadInstitutionDetail(inst) {
    var sk = shardKeyFor(inst);
    if (SHARD_CACHE[sk]) return Promise.resolve(SHARD_CACHE[sk][inst.id] || null);
    return fetch('/data/shards/' + sk + '.json')
      .then(function (r) {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then(function (obj) {
        SHARD_CACHE[sk] = obj;
        return obj[inst.id] || null;
      });
  }

  function filteredBanks() {
    if (!DATA) return [];
    var q = Search.norm(view.q);
    var ranks = {};
    var st = (view.state || 'all').toUpperCase();
    var list = DATA.banks.filter(function (b) {
      if (view.inst !== 'all' && b.institutionType !== view.inst) return false;
      if (st !== 'ALL' && b.state !== st) return false;
      if (view.size !== 'all' && b.sizeTier !== view.size) return false;
      if (view.type !== 'all' && b.type !== view.type) return false;
      if (view.factor !== 'all' && b.bestFactor !== view.factor) return false;
      if (view.cited === 'yes' && !b.hasCitedPolicy) return false;
      if (q) {
        ranks[b.id] = Search.rank(b, q);
        if (ranks[b.id] === null) return false;
      }
      return true;
    });

    list.sort(function (a, b) {
      // While searching, the closest name comes first, unless the person chose another order.
      if (q && view.sort === FIELDS.sort.default && ranks[a.id] !== ranks[b.id]) return ranks[a.id] - ranks[b.id];
      // Institutions we couldn't scan have no scores: they come last in every order based on one.
      if (view.sort !== 'name' && view.sort !== 'assets' && Boolean(a.notScanned) !== Boolean(b.notScanned)) return a.notScanned ? 1 : -1;
      if (view.sort === 'score') return (b.score - a.score) || (b.publicHygieneScore - a.publicHygieneScore) || ((b.assetsBillions || 0) - (a.assetsBillions || 0));
      if (view.sort === 'assets') return ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || (b.publicHygieneScore - a.publicHygieneScore);
      if (view.sort === 'login') return (b.areaScores.login - a.areaScores.login) || (b.score - a.score);
      if (view.sort === 'email') return (b.areaScores.email - a.areaScores.email) || (b.score - a.score);
      if (view.sort === 'web') return (b.areaScores.web - a.areaScores.web) || (b.score - a.score);
      if (view.sort === 'name') return a.brand.localeCompare(b.brand);
      return (b.publicHygieneScore - a.publicHygieneScore) || (b.score - a.score) || ((b.assetsBillions || 0) - (a.assetsBillions || 0));
    });
    return list;
  }

  function populateStates() {
    var sel = document.getElementById('stateSelect');
    sel.innerHTML = '';
    sel.appendChild(el('option', { value: 'all', text: 'All states (' + DATA.stats.bankCount.toLocaleString('en-US') + ')' }));
    (DATA.states || []).forEach(function (st) {
      sel.appendChild(el('option', { value: st.code, text: st.code + ' (' + st.count.toLocaleString('en-US') + ')' }));
    });
    if (view.state && view.state !== 'all') {
      var up = view.state.toUpperCase();
      var exists = (DATA.states || []).some(function (st) { return st.code === up; });
      view.state = exists ? up : 'all';
    }
  }

  function renderStats() {
    var s = DATA.stats;
    var bar = document.getElementById('statsBar');
    bar.innerHTML = '';
    var pct = function (n) { return s.scannedCount ? Math.round((n / s.scannedCount) * 100) + '%' : '0%'; };
    var cards = [
      { num: s.bankCount.toLocaleString('en-US'), lbl: s.fdicBankCount.toLocaleString('en-US') + ' FDIC banks + ' + s.ncuaCreditUnionCount.toLocaleString('en-US') + ' NCUA credit unions' + (s.notScannedCount ? ' (' + s.notScannedCount.toLocaleString('en-US') + ' not scanned)' : '') },
      { num: s.dmarcRejectCount.toLocaleString('en-US') + ' (' + pct(s.dmarcRejectCount) + ')', lbl: 'Enforce DMARC p=reject' },
      { num: s.postQuantumTlsCount.toLocaleString('en-US') + ' (' + pct(s.postQuantumTlsCount) + ')', lbl: 'TLS 1.3 + Post-Quantum (ML-KEM)' },
      { num: s.validSecurityTxtCount.toLocaleString('en-US') + ' (' + pct(s.validSecurityTxtCount) + ')', lbl: 'Valid RFC 9116 security.txt' },
      { num: String(s.phishingResistantCount), lbl: 'Passkeys / security keys (' + (s.hardwareKeyCount || 0) + ' hardware FIDO)' },
      { num: s.avgPublicHygiene + '%', lbl: 'National avg passive public hygiene (Tier 1)' }
    ];
    cards.forEach(function (c) {
      bar.appendChild(el('div', { className: 'stat' }, [
        el('div', { className: 'num', text: c.num }),
        el('div', { className: 'lbl', text: c.lbl })
      ]));
    });
  }

  function renderKeyFindings() {
    var box = document.getElementById('keyFindings');
    if (!box || !DATA) return;
    var s = DATA.stats;
    var strongList = DATA.banks.filter(function (b) {
      return b.bestFactor === 'phishing-resistant' && b.strictestEnforceableStatus === 'strong';
    });
    var megaAll = DATA.banks.filter(function (b) { return b.sizeTier === 'mega'; });
    var megaStrong = strongList.filter(function (b) { return b.sizeTier === 'mega'; });
    var megaWeakConfirmed = megaAll.filter(function (b) { return b.caps.indexOf('weak-fallback-cap') >= 0; });

    box.innerHTML = '';
    box.hidden = false;

    box.appendChild(el('h2', { text: 'Key verified findings: Security keys, SMS fallbacks & policy coverage' }));

    var items = [];
    items.push(el('li', null, [
      el('strong', { text: megaStrong.length + ' of ' + megaAll.length + ' mega-banks ($100B+)' }),
      ' are currently verified to support FIDO2 hardware keys or passkeys and to let customers turn off weak SMS/voice codes' +
      (megaWeakConfirmed.length
        ? (' (' + megaWeakConfirmed.map(function (b) { return b.brand; }).join(', ') + ' confirmed to retain SMS fallback; remaining mega-banks unverified behind the login).')
        : ' (behind-the-login fallback lock remains unverified for most institutions).')
    ]));

    if (strongList.length > 0) {
      var names = strongList.map(function (b) { return b.brand + ' (' + b.state + ')'; }).join(', ');
      items.push(el('li', null, [
        el('strong', { text: strongList.length + ' verified U.S. exception' + (strongList.length === 1 ? '' : 's') + ' so far: ' }),
        names + ' publicly documents FIDO2 hardware security keys/passkeys and an optional setting that removes SMS/voice MFA challenges (requiring Passkey or Push Authorization).'
      ]));
    }

    items.push(el('li', null, [
      el('strong', { text: 'Nationwide vs. policy-audited scope: ' }),
      'Public Hygiene (Tier 1 DNS/TLS/HSTS/security.txt) is measured apples-to-apples across ' +
      scannedScope() + '. Behind-the-login & policy claims are verified via verbatim citations for ' +
      (s.citedPolicyDomainsCount || 0) + ' of ' + (s.uniqueDomains || s.bankCount).toLocaleString('en-US') + ' unique domains so far (' +
      s.phishingResistantCount + ' passkeys/security keys; ' + (s.hardwareKeyCount || 0) + ' FIDO hardware keys)—so the table defaults to Public Hygiene %.'
    ]));

    box.appendChild(el('ul', null, items));

    var actions = el('div', { className: 'findings-actions' });
    actions.appendChild(el('button', {
      type: 'button',
      className: 'ghost small',
      text: 'Filter: Policy-audited (' + (s.citedPolicyInstitutionsCount || 0) + ')',
      onClick: function () {
        view.tab = 'index';
        view.cited = 'yes';
        view.sort = 'score';
        view.page = 1;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      }
    }));
    actions.appendChild(el('button', {
      type: 'button',
      className: 'ghost small',
      text: 'Filter: Passkeys / Security Keys (' + s.phishingResistantCount + ')',
      onClick: function () {
        view.tab = 'index';
        view.factor = 'phishing-resistant';
        view.page = 1;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      }
    }));

    if (strongList.length > 0) {
      var firstStrong = strongList[0];
      actions.appendChild(el('button', {
        type: 'button',
        className: 'small',
        text: 'Inspect SMS-removable exception (' + firstStrong.brand + ')',
        onClick: function () {
          view.tab = 'index';
          view.bank = bankParamFor(firstStrong);
          UrlState.sync(FIELDS, view, { push: true });
          renderAll();
          var det = document.getElementById('bankDetail');
          if (det && det.scrollIntoView) det.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }));
    }

    box.appendChild(actions);
  }

  function refreshIndexAiBox() {
    var aiHost = document.getElementById('indexAiCopy');
    if (!aiHost || !DATA) return;
    aiHost.innerHTML = '';
    indexAiBox = AiCopy.box({
      site: 'U.S. Bank Cybersecurity Readiness Index',
      url: UrlState.url(FIELDS, view),
      question: 'Compare these U.S. banks and credit unions on observable technical hygiene and verified account-takeover protections, noting what remains unverified.',
      get: function () { return buildIndexCopyText(); }
    });
    aiHost.appendChild(indexAiBox);
  }

  function buildIndexCopyText() {
    var list = filteredBanks();
    var pageUrl = UrlState.url(FIELDS, view);
    var sample = list.slice(0, 60);
    var notBank = Search.notABank(view.q);
    return AiCopy.build({
      intro: 'U.S. Bank Cybersecurity Readiness Index (Useful AI Lab) — observable customer-facing account-takeover protections across ' + DATA.stats.bankCount.toLocaleString('en-US') + ' U.S. FDIC banks and NCUA credit unions.',
      url: pageUrl,
      blocks: [
        {
          heading: 'Current filtered view (' + list.length.toLocaleString('en-US') + ' matching institutions, sorted by ' + view.sort + ')',
          lines: [
            'Website and email checks: ' + Dates.scanRange(sample) + ' (each row has its own date) | Open feeds updated: ' + Dates.format(DATA.feedsFetchedDate) + ' | Rubric v' + DATA.rubricVersion,
            'National stats (' + DATA.stats.fdicBankCount.toLocaleString('en-US') + ' FDIC banks + ' + DATA.stats.ncuaCreditUnionCount.toLocaleString('en-US') + ' NCUA credit unions): ' +
            DATA.stats.dmarcRejectCount.toLocaleString('en-US') + ' DMARC p=reject; ' +
            DATA.stats.postQuantumTlsCount.toLocaleString('en-US') + ' TLS 1.3 Post-Quantum ML-KEM; ' +
            DATA.stats.validSecurityTxtCount.toLocaleString('en-US') + ' valid security.txt.'
          ].concat(notBank ? [notBank.text + ' Quote: "' + notBank.quote + '" (' + notBank.sourceUrl + ', ' + Dates.label('Checked', notBank.verifiedDate) + ')'] : []),
          table: {
            head: ['Institution', 'Registry ID', 'State', 'Assets', 'Score /100', 'Public Hygiene', 'Best Login Factor', 'Strictest Enforceable Policy', 'Coverage', 'Login info', 'Website and email'],
            rows: sample.map(function (b) {
              return [
                b.brand,
                regShort(b),
                b.state || '—',
                formatAssets(b),
                scoreText(b),
                pctText(b.publicHygieneScore),
                b.bestFactorShort,
                b.strictestEnforceablePolicy,
                pctText(b.coveragePct),
                Dates.entry(b).login,
                Dates.entry(b).scan
              ];
            }),
            total: list.length,
            noun: 'institutions'
          }
        }
      ],
      sources: [
        'FDIC BankFind Suite & NCUA Call Report Data (Public Domain), ' + DATA.feedsFetchedDate,
        '2FA Directory & Passkeys Directory (CC-BY-4.0), ' + DATA.feedsFetchedDate,
        'disclose.io (CC0-1.0), bounty-targets-data (MIT), & Chromium HSTS Preload List (BSD-3-Clause), ' + DATA.feedsFetchedDate,
        'Strictly passive public DNS/TLS/HTTPS/.well-known scans, ' + Dates.scanRange(sample)
      ],
      caveats: [
        'Measures observable customer-facing protections and public web/email technical hygiene, not internal security operations or financial safety.',
        'Public Hygiene % (Tier 1 passive DNS/TLS/HSTS/security.txt) is apples-to-apples across ' + scannedScope() + '. Only ' + (DATA.stats.citedPolicyDomainsCount || 0) + ' of ' + (DATA.stats.uniqueDomains || DATA.stats.bankCount).toLocaleString('en-US') + ' unique domains have verbatim Tier 2 policy citations so far; unverified controls score 0 and lower Coverage % rather than being guessed.'
      ],
      question: 'Which institutions in this list have the strongest verified protections, and where does low policy coverage mean a score simply reflects unverified controls?'
    });
  }

  function buildBankCopyText(b) {
    var pageUrl = UrlState.url(FIELDS, view);
    var blocks = [
      {
        heading: b.brand + ' (' + b.legalName + ')',
        lines: [
          regLabel(b) + (b.fedRssd ? ' | Federal Reserve RSSD ID: ' + b.fedRssd : '') + ' | Domain: ' + b.domain + ' | Assets: ' + formatAssets(b),
          b.notScanned ? b.notScanned + ' (' + b.domain + '), so it has no score.' : 'Overall Verified Score: ' + b.score + '/100 (Uncapped: ' + b.uncappedScore + '/100) | Passive Public Hygiene: ' + b.publicHygieneScore + '% | Data Coverage: ' + b.coveragePct + '%',
          'Best Login Factor: ' + b.bestFactorLabel,
          'Strictest Enforceable Policy: ' + b.strictestEnforceablePolicy,
          b.capsApplied.length ? ('Caps Applied: ' + b.capsApplied.map(function (c) { return c.label + ' — ' + c.reason; }).join(' ')) : 'Caps Applied: None',
          'Plain-English Gap Summary: ' + b.gapSummary
        ].concat(b.sharedSiteNote || []).concat(b.readNote ? ['Read but not counted: ' + b.readNote.text + ' Quote: "' + b.readNote.quote + '" (' + b.readNote.sourceUrl + ', checked ' + b.readNote.verifiedDate + ')'] : [])
      }
    ];
    DATA.areas.forEach(function (areaMeta) {
      var a = b.areas[areaMeta.id];
      blocks.push({
        heading: areaMeta.name + ' (' + (a.score == null ? '—' : a.score) + '/' + a.maxPoints + ')',
        table: {
          head: ['Check', 'Pts', 'Tier', 'Observation / Citation', 'Date'],
          rows: a.checks.map(function (c) {
            return [
              c.label,
              (b.notScanned ? '—' : c.points) + '/' + c.maxPoints,
              (TIER_LABELS[c.tier] || TIER_LABELS.unverified).text,
              c.summary + (c.quote ? ' | Quote: "' + c.quote + '"' : '') + (c.sourceUrl ? ' (' + c.sourceUrl + ')' : ''),
              Dates.check(c)
            ];
          })
        }
      });
    });
    return AiCopy.build({
      intro: 'U.S. Bank Cybersecurity Readiness Index — detailed evidence report for ' + b.brand + '.',
      url: pageUrl,
      blocks: blocks,
      sources: [
        (b.registry === 'NCUA' ? 'NCUA Call Report Data' : 'FDIC BankFind Suite') + ' (' + DATA.feedsFetchedDate + ')',
        'Strictly passive DNS/TLS/HTTPS/.well-known scan (' + Dates.entry(b).scan + ')',
        '2FA Directory / Passkeys Directory / disclose.io / Chromium HSTS Preload / cited public policies'
      ],
      caveats: [
        'Observable customer-facing account-takeover protections only, not internal security operations or financial solvency.',
        'Checks marked Unverified are behind the login and have not yet been independently verified.'
      ],
      question: 'Explain ' + b.brand + '\'s strongest protections, its weakest-link gaps, and what specific settings a customer should check inside their account.'
    });
  }

  function paintBankDetail(b) {
    var box = document.getElementById('bankDetail');
    box.hidden = false;
    box.innerHTML = '';

    var idText = b.brand + ' (' + regLabel(b) + ')';
    var qBank = encodeURIComponent(idText);
    var correctionUrl = 'https://github.com/dcreey/bank-security-index/issues/new?template=bank-correction.yml&title=' + encodeURIComponent('[Correction] ' + b.brand) + '&bank=' + qBank;
    var customerUrl = 'https://github.com/dcreey/bank-security-index/issues/new?template=customer-report.yml&title=' + encodeURIComponent('[Customer Report] ' + b.brand) + '&bank=' + qBank;

    var head = el('div', { className: 'detail-head' }, [
      el('div', null, [
        el('h2', { text: b.brand }),
        el('div', { className: 'note', text: b.legalName + ' · ' + regLabel(b) + (b.fedRssd ? ' · Fed RSSD ' + b.fedRssd : '') + (b.city ? ' · ' + b.city + ', ' + b.state : '') + (b.regulator ? ' · Regulator: ' + b.regulator : '') + ' · Assets: ' + formatAssets(b) }),
        el('div', { className: 'note' }, [
          'Consumer domain: ',
          el('code', { text: b.domain }),
          ' · Website and email: ' + Dates.entry(b).scan
        ])
      ]),
      el('button', {
        type: 'button',
        className: 'ghost small',
        text: 'Close details ×',
        onClick: function () {
          view.bank = '';
          UrlState.sync(FIELDS, view, { push: true });
          renderAll();
        }
      })
    ]);
    box.appendChild(head);

    var kpis = el('div', { className: 'detail-kpis' }, [
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Verified Score' }),
        el('div', { className: 'v', text: b.notScanned ? 'Not scanned' : b.score + ' / 100' }),
        el('div', { className: 's', text: b.notScanned ? "We couldn't reach the address on record" : b.uncappedScore !== b.score ? ('Uncapped: ' + b.uncappedScore + '/100') : ('Coverage: ' + b.coveragePct + '% of rubric verified') })
      ]),
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Passive Public Hygiene' }),
        el('div', { className: 'v', text: pctText(b.publicHygieneScore) }),
        el('div', { className: 's', text: 'Tier 1 DNS, TLS, headers, security.txt' })
      ]),
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Best Login Factor' }),
        el('div', { className: 'v' }, [el('span', { className: 'badge ' + factorBadgeClass(b.bestFactor), text: b.bestFactorShort })]),
        el('div', { className: 's', text: b.bestFactorLabel })
      ]),
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Strictest Enforceable Policy' }),
        el('div', { className: 'v' }, [el('span', { className: 'badge ' + enforceableBadgeClass(b.strictestEnforceableStatus), text: b.strictestEnforceablePolicy })]),
        el('div', { className: 's', text: b.strictestEnforceableStatus === 'unknown' ? 'Not verified yet' : b.strictestEnforceableStatus === 'strong' ? 'Only protects customers who switch it on' : 'Weakest path an attacker can still target' })
      ])
    ]);
    box.appendChild(kpis);

    b.capsApplied.forEach(function (cap) {
      box.appendChild(el('div', { className: 'cap-alert' }, [
        el('strong', { text: cap.label + ': ' }),
        cap.reason
      ]));
    });

    box.appendChild(el('div', { className: 'gap-box' }, [
      el('strong', { text: 'Plain-English gap summary: ' }),
      b.gapSummary
    ]));

    if (b.sharedSiteNote) box.appendChild(el('div', { className: 'gap-box' }, b.sharedSiteNote));
    if (b.readNote) {
      box.appendChild(el('div', { className: 'gap-box' }, [
        el('strong', { text: 'What we read, but don\u2019t count: ' }),
        b.readNote.text + ' ',
        el('a', { href: b.readNote.sourceUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Source ↗' }),
        ' (' + Dates.label('Checked', b.readNote.verifiedDate) + ')',
        el('blockquote', { className: 'quote', text: '“' + b.readNote.quote + '”' })
      ]));
    }

    // Targeted "Help verify" callout listing exact unverified behind-the-login / policy checks
    var unverifiedChecks = [];
    DATA.areas.forEach(function (areaMeta) {
      b.areas[areaMeta.id].checks.forEach(function (c) {
        if (c.status === 'unverified' && c.id.indexOf('web.') !== 0 && c.id.indexOf('email.') !== 0 && c.id !== 'login.wellKnownDiscovery' && c.id !== 'disclosure.securityTxt') unverifiedChecks.push(c);
      });
    });
    if (unverifiedChecks.length > 0) {
      var vBox = el('div', { className: 'verify-box' }, [
        el('strong', { text: 'Bank with ' + b.brand + '? Help verify ' + unverifiedChecks.length + ' unverified control' + (unverifiedChecks.length === 1 ? '' : 's') + ':' }),
        el('ul', null, unverifiedChecks.map(function (c) {
          return el('li', { text: c.label + ' (' + c.maxPoints + ' pts)' });
        })),
        el('div', { className: 'detail-actions' }, [
          el('a', { className: 'btn small', href: customerUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Submit redacted customer report (Tier 3) ↗' }),
          el('a', { className: 'btn ghost small', href: correctionUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Submit official public policy link (Tier 2) ↗' })
        ])
      ]);
      box.appendChild(vBox);
    }

    DATA.areas.forEach(function (areaMeta) {
      var area = b.areas[areaMeta.id];
      var pct = area.maxPoints > 0 ? Math.round((area.score / area.maxPoints) * 100) : 0;
      var det = el('details', { className: 'area-card', open: '' });
      det.appendChild(el('summary', null, [
        el('span', { text: areaMeta.name }),
        el('span', { className: 'note', text: areaMeta.standards.join(' · ') }),
        el('span', { className: 'area-score', text: (area.score == null ? '—' : area.score) + ' / ' + area.maxPoints })
      ]));
      var bar = el('div', { className: 'area-bar' });
      var fill = el('div', { className: 'area-bar-fill' });
      fill.style.width = pct + '%';
      bar.appendChild(fill);
      det.appendChild(bar);

      var list = el('div', { className: 'check-list' });
      area.checks.forEach(function (c) {
        var tierInfo = TIER_LABELS[c.tier] || TIER_LABELS.unverified;
        var row = el('div', { className: 'check-row' });
        row.appendChild(el('div', { className: 'check-top' }, [
          el('strong', { text: c.label }),
          el('span', { className: 'check-pts', text: (b.notScanned ? '—' : c.points) + ' / ' + c.maxPoints })
        ]));
        row.appendChild(el('div', null, c.summary));
        var meta = el('div', { className: 'check-meta' }, [
          el('span', { className: 'tier ' + tierInfo.cls, text: tierInfo.text })
        ]);
        if (c.source) meta.appendChild(el('span', { text: c.source }));
        if (c.sourceUrl) {
          meta.appendChild(el('a', { href: c.sourceUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Source ↗' }));
        }
        meta.appendChild(el('span', { text: Dates.check(c) }));
        row.appendChild(meta);
        if (c.quote) row.appendChild(el('blockquote', { className: 'quote', text: '“' + c.quote + '”' }));
        if (c.raw) row.appendChild(el('pre', { className: 'raw-rec', text: c.raw }));
        list.appendChild(row);
      });
      det.appendChild(list);
      box.appendChild(det);
    });

    box.appendChild(el('div', { className: 'detail-actions' }, [
      el('a', { className: 'btn ghost', href: correctionUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Submit institution correction (Tier 2) ↗' }),
      el('a', { className: 'btn ghost', href: customerUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Report behind-the-login control (Tier 3) ↗' })
    ]));

    var aiWrap = el('div', { className: 'ai-section' }, [
      el('h3', { text: 'Ask an AI about ' + b.brand })
    ]);
    var bankAiBox = AiCopy.box({
      site: 'U.S. Bank Cybersecurity Readiness Index',
      url: UrlState.url(FIELDS, view),
      question: 'What are ' + b.brand + '\'s strongest protections and biggest account-takeover gaps?',
      get: function () { return buildBankCopyText(b); }
    });
    aiWrap.appendChild(bankAiBox);
    box.appendChild(aiWrap);
  }

  function renderBankDetail() {
    var box = document.getElementById('bankDetail');
    var token = ++ACTIVE_DETAIL_TOKEN;
    if (!view.bank) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    var summary = findInstitutionByParam(view.bank);
    if (!summary) {
      box.hidden = false;
      box.innerHTML = '';
      box.appendChild(el('p', { className: 'muted', text: 'Institution "' + view.bank + '" was not found. For NCUA credit unions, use ncua-<charter> (for example, ?bank=ncua-5536).' }));
      return;
    }
    document.title = summary.brand + ' — U.S. Bank Cybersecurity Readiness Index';
    box.hidden = false;
    box.innerHTML = '';
    box.appendChild(el('p', { className: 'muted', text: 'Loading detailed evidence for ' + summary.brand + ' (' + regLabel(summary) + ')…' }));

    loadInstitutionDetail(summary)
      .then(function (full) {
        if (token !== ACTIVE_DETAIL_TOKEN) return;
        if (!full) {
          box.innerHTML = '';
          box.appendChild(el('p', { className: 'muted', text: 'Detailed evidence not found for ' + regLabel(summary) + '.' }));
          return;
        }
        paintBankDetail(full);
      })
      .catch(function (err) {
        if (token !== ACTIVE_DETAIL_TOKEN) return;
        box.innerHTML = '';
        box.appendChild(el('p', { className: 'muted', text: 'Failed to load evidence: ' + err.message }));
      });
  }

  function renderPager(host, page, totalPages) {
    host.innerHTML = '';
    if (totalPages <= 1) return;
    var go = function (nextPage) {
      view.page = nextPage;
      UrlState.sync(FIELDS, view, { push: true });
      renderTable();
      if (indexAiBox) indexAiBox.update();
    };
    host.appendChild(el('button', { type: 'button', className: 'ghost small', text: '← Prev', disabled: page <= 1, onClick: function () { go(page - 1); } }));
    host.appendChild(el('span', { text: 'Page ' + page + ' of ' + totalPages }));
    host.appendChild(el('button', { type: 'button', className: 'ghost small', text: 'Next →', disabled: page >= totalPages, onClick: function () { go(page + 1); } }));
  }

  function renderNotBank() {
    var box = document.getElementById('notBank');
    var n = Search.notABank(view.q);
    box.innerHTML = '';
    box.hidden = !n;
    if (!n) return;
    box.appendChild(el('p', { text: n.text }));
    box.appendChild(el('p', null, n.banks.map(function (id) {
      var b = findInstitutionByParam(id.replace('fdic-', ''));
      return b && el('button', { type: 'button', className: 'ghost small', text: b.brand, onClick: function () { openBank(b); } });
    })));
    box.appendChild(el('p', { className: 'note' }, [
      n.name + ' says: “' + n.quote + '” ',
      el('a', { href: n.sourceUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Source ↗' }),
      ' · ' + Dates.label('Checked', n.verifiedDate)
    ]));
  }

  function openBank(b) {
    view.tab = 'index';
    view.bank = bankParamFor(b);
    UrlState.sync(FIELDS, view, { push: true });
    renderAll();
    var det = document.getElementById('bankDetail');
    if (det && det.scrollIntoView) det.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderTable() {
    renderNotBank();
    var list = filteredBanks();
    var total = list.length;
    var totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (view.page > totalPages) view.page = totalPages;
    if (view.page < 1) view.page = 1;

    var startIdx = (view.page - 1) * PAGE_SIZE;
    var pageItems = list.slice(startIdx, startIdx + PAGE_SIZE);

    var meta = document.getElementById('resultMeta');
    if (total === 0) {
      meta.textContent = '0 of ' + DATA.banks.length.toLocaleString('en-US') + ' U.S. institutions match the current filters.';
    } else {
      meta.textContent = 'Showing ' + (startIdx + 1).toLocaleString('en-US') + '–' + (startIdx + pageItems.length).toLocaleString('en-US') +
        ' of ' + total.toLocaleString('en-US') + ' matching institutions (' + DATA.banks.length.toLocaleString('en-US') + ' total) · Click any row for full evidence.';
    }

    renderPager(document.getElementById('pagerTop'), view.page, totalPages);
    renderPager(document.getElementById('pagerBottom'), view.page, totalPages);

    var body = document.getElementById('banksBody');
    body.innerHTML = '';

    if (!pageItems.length) {
      body.appendChild(el('tr', null, el('td', { colspan: '7', className: 'muted', text: 'No institutions match the current filters.' })));
      return;
    }

    var activeInst = findInstitutionByParam(view.bank);
    pageItems.forEach(function (b) {
      var open = function () { openBank(b); };

      var isSel = activeInst && activeInst.id === b.id;
      var actuallyCapped = b.uncappedScore > b.score;
      var tr = el('tr', { className: isSel ? 'selected' : '' }, [
        el('td', null, [
          el('button', { type: 'button', className: 'bank-name-btn', text: b.brand, onClick: open }),
          el('span', { className: 'subline', text: regShort(b) + (b.state ? ' · ' + b.state : '') + ' · ' + b.domain + ' · ' + formatAssets(b) }),
          b.notScanned ? el('span', { className: 'subline', text: b.notScanned }) : null,
          el('span', { className: 'subline entry-dates', text: 'Login info: ' + Dates.entry(b).login + ' · Website and email: ' + Dates.entry(b).scan })
        ]),
        el('td', { className: 'n' }, [
          el('span', { className: 'score-pill ' + (b.notScanned ? 'neutral' : scoreClass(b.score, b.coveragePct)), text: b.notScanned ? 'Not scanned' : String(b.score) }),
          actuallyCapped ? el('span', { className: 'subline', text: 'capped from ' + b.uncappedScore }) : null
        ]),
        el('td', { className: 'n', text: pctText(b.publicHygieneScore) }),
        el('td', null, [
          el('span', { className: 'badge ' + factorBadgeClass(b.bestFactor), text: b.bestFactorShort })
        ]),
        el('td', null, [
          el('span', { className: 'badge ' + enforceableBadgeClass(b.strictestEnforceableStatus), text: b.strictestEnforceablePolicy }),
          actuallyCapped && b.capLabel ? el('span', { className: 'badge bad', text: b.capLabel }) : null
        ]),
        el('td', { className: 'n', text: pctText(b.coveragePct) }),
        el('td', null, [
          el('button', {
            type: 'button',
            className: isSel ? 'small' : 'ghost small',
            text: isSel ? 'Viewing' : 'Inspect',
            onClick: open
          })
        ])
      ]);
      body.appendChild(tr);
    });
  }

  function renderMethodology() {
    var tbody = document.getElementById('rubricBody');
    tbody.innerHTML = '';
    (DATA.areas || []).forEach(function (a) {
      tbody.appendChild(el('tr', null, [
        el('td', null, el('strong', { text: a.name })),
        el('td', { className: 'n', text: String(a.maxPoints) }),
        el('td', { text: a.standards.join(', ') }),
        el('td', { text: a.description })
      ]));
    });
    tbody.appendChild(el('tr', null, [
      el('td', null, el('strong', { text: 'Total' })),
      el('td', { className: 'n' }, el('strong', { text: '100' })),
      el('td', { text: 'Subject to weakest-link downgrade caps' }),
      el('td', { text: 'Unknown controls remain unverified (0 pts) and reduce Coverage %.' })
    ]));

    var srcDiv = document.getElementById('sourcesList');
    srcDiv.innerHTML = '';
    var ul = el('ul', { className: 'plain' });
    Object.keys(DATA.sources || {}).forEach(function (k) {
      var s = DATA.sources[k];
      ul.appendChild(el('li', null, [
        el('a', { href: s.url, target: '_blank', rel: 'noopener noreferrer', text: s.name }),
        ' — License: ' + s.license
      ]));
    });
    srcDiv.appendChild(ul);
  }

  function syncControlsFromView() {
    document.getElementById('qInput').value = view.q || '';
    document.getElementById('instSelect').value = view.inst;
    document.getElementById('stateSelect').value = view.state || 'all';
    document.getElementById('sizeSelect').value = view.size;
    document.getElementById('typeSelect').value = view.type;
    document.getElementById('factorSelect').value = view.factor;
    document.getElementById('citedSelect').value = view.cited;
    document.getElementById('sortSelect').value = view.sort;

    if (view.tab === 'methodology') document.title = 'Methodology & Rubric — U.S. Bank Cybersecurity Readiness Index';
    else if (view.tab === 'contribute') document.title = 'Right of Reply & Submit — U.S. Bank Cybersecurity Readiness Index';
    else if (!view.bank) document.title = 'U.S. Bank Cybersecurity Readiness Index — Useful AI Lab';

    document.querySelectorAll('nav .links a[data-tab]').forEach(function (a) {
      if (a.getAttribute('data-tab') === view.tab) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    document.getElementById('viewIndex').hidden = view.tab !== 'index';
    document.getElementById('viewMethodology').hidden = view.tab !== 'methodology';
    document.getElementById('viewContribute').hidden = view.tab !== 'contribute';
  }

  function renderAll() {
    if (!DATA) return;
    syncControlsFromView();
    if (view.tab === 'index') {
      renderBankDetail();
      renderTable();
      refreshIndexAiBox();
    }
  }

  function wireEvents() {
    document.querySelectorAll('nav .links a[data-tab]').forEach(function (a) {
      a.addEventListener('click', function (ev) {
        ev.preventDefault();
        view.tab = a.getAttribute('data-tab');
        if (view.tab !== 'index') view.bank = '';
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      });
    });

    document.getElementById('qInput').addEventListener('input', function (ev) {
      view.q = ev.target.value;
      view.page = 1;
      UrlState.sync(FIELDS, view);
      renderTable();
      refreshIndexAiBox();
    });

    ['instSelect', 'stateSelect', 'sizeSelect', 'typeSelect', 'factorSelect', 'citedSelect', 'sortSelect'].forEach(function (id) {
      var key = id.replace('Select', '');
      document.getElementById(id).addEventListener('change', function (ev) {
        view[key] = ev.target.value;
        view.page = 1;
        UrlState.sync(FIELDS, view);
        renderTable();
        refreshIndexAiBox();
      });
    });

    document.getElementById('resetBtn').addEventListener('click', function () {
      view = { tab: 'index', q: '', inst: 'all', state: 'all', size: 'all', type: 'all', factor: 'all', cited: 'all', sort: 'public', page: 1, bank: '' };
      UrlState.sync(FIELDS, view, { push: true });
      renderAll();
    });

    UrlState.onBack(FIELDS, function (nextView) {
      view = nextView;
      renderAll();
    });
  }

  function init() {
    wireEvents();
    fetch('/data/index.json')
      .then(function (r) {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then(function (json) {
        DATA = json;
        populateStates();
        renderStats();
        renderKeyFindings();
        renderMethodology();
        renderTable();
        refreshIndexAiBox();
        document.getElementById('footerDates').textContent =
          'Rubric v' + DATA.rubricVersion + ' · ' + DATA.stats.fdicBankCount.toLocaleString('en-US') + ' FDIC banks + ' +
          DATA.stats.ncuaCreditUnionCount.toLocaleString('en-US') + ' NCUA credit unions · Website and email checks: ' + Dates.scanRange(DATA.banks) +
          ' · Open feeds updated ' + Dates.format(DATA.feedsFetchedDate) + ' · Bank pages last read ' + Dates.format(DATA.policiesAuditedDate);
        renderAll();
      })
      .catch(function (err) {
        document.getElementById('banksBody').innerHTML = '';
        document.getElementById('banksBody').appendChild(
          el('tr', null, el('td', { colspan: '7', className: 'muted', text: 'Failed to load bank index data: ' + err.message }))
        );
      });
  }

  init();
})();
