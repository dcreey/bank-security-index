// Client app for U.S. Bank Cybersecurity Readiness Index (vendored LabUrlState + LabAiCopy).
(function () {
  'use strict';

  var UrlState = window.LabUrlState;
  var AiCopy = window.LabAiCopy;
  var Dates = window.BankDates;
  var Search = window.BankSearch;
  var Login = window.BankLogin;
  var Plain = window.BankPlain;

  var PAGE_SIZE = 50;
  var FILTER_KEYS = ['inst', 'state', 'size', 'type', 'factor', 'cited', 'sort'];

  var FIELDS = {
    tab: { type: 'enum', values: ['index', 'methodology', 'contribute'], default: 'index' },
    q: { type: 'string', max: 120 },
    inst: { type: 'enum', values: ['all', 'bank', 'credit-union'], default: 'all' },
    state: { type: 'string', max: 4, default: 'all' },
    size: { type: 'enum', values: ['all', 'mega', 'large', 'midsize', 'community'], default: 'all' },
    type: { type: 'enum', values: ['all', 'retail', 'online'], default: 'all' },
    factor: { type: 'enum', values: ['all', 'phishing-resistant', 'app-or-token', 'sms-voice-email', 'none-documented'], default: 'all' },
    cited: { type: 'enum', values: ['all', 'yes'], default: 'all' },
    sort: { type: 'enum', values: ['login', 'assets', 'setup', 'name', 'public', 'score', 'email', 'web'], default: 'login' },
    page: { type: 'int', default: 1, min: 1 },
    bank: { type: 'string', max: 32 }
  };

  var TIER_LABELS = {
    tier1_passive: { text: 'Seen from outside', cls: 'tier1' },
    tier2_policy: { text: 'Bank page or open dataset', cls: 'tier2' },
    tier3_customer: { text: 'Customer report', cls: 'tier3' },
    unverified: { text: 'Nothing found yet', cls: 'unverified' }
  };

  var SORT_TEXT = {
    login: 'by the strongest sign-in method we found, biggest banks first',
    assets: 'biggest first',
    setup: 'by website and email setup, which isn’t login safety',
    name: 'by name'
  };

  var FACTOR_BADGE = { 'phishing-resistant': 'good', 'app-or-token': 'warn', 'sms-voice-email': 'bad' };
  // Old sort query values from before login and website setup were separated: keep old links working.
  var OLD_SORTS = { public: 'setup', email: 'setup', web: 'setup', score: 'login' };
  var SORTERS = {
    assets: function (a, b) { return ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || Login.compare(a, b); },
    setup: Login.compareSetup,
    name: function (a, b) { return a.brand.localeCompare(b.brand); },
    login: Login.compare
  };

  var DATA = null;
  var SHARD_CACHE = {};
  var ACTIVE_DETAIL_TOKEN = 0;
  var view = currentView(UrlState.read(FIELDS, location.search));
  var indexAiBox = null;

  var fmtNum = function (n) { return n.toLocaleString('en-US'); };
  var pctText = function (n) { return n == null ? '—' : n + '%'; };
  var factorBadge = function (factor) { return FACTOR_BADGE[factor] || 'muted'; };

  function currentView(v) {
    v.sort = OLD_SORTS[v.sort] || v.sort;
    return v;
  }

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

  function extLink(href, text, className) {
    var attrs = { href: href, target: '_blank', rel: 'noopener noreferrer', text: text };
    if (className) attrs.className = className;
    return el('a', attrs);
  }

  function formatAssets(b) {
    if (b.assetsBillions == null) return '—';
    if (b.assetsBillions >= 1) return '$' + b.assetsBillions.toLocaleString('en-US', { maximumFractionDigits: 1 }) + 'B';
    return '$' + fmtNum(Math.round(b.assetsBillions * 1000)) + 'M';
  }

  function regId(b, long) {
    if (b.cert != null) return (long ? 'FDIC CERT ' : 'FDIC ') + b.cert;
    if (b.ncuaCharter != null) return (long ? 'NCUA Charter ' : 'NCUA ') + b.ncuaCharter;
    return b.id;
  }

  function isPolicyCheckId(id) {
    return id.indexOf('web.') !== 0 && id.indexOf('email.') !== 0 && id !== 'login.wellKnownDiscovery' && id !== 'disclosure.securityTxt';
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

    var cmp = SORTERS[view.sort] || Login.compare;
    list.sort(function (a, b) {
      // While searching, closest name comes first unless the user picked another order.
      if (q && view.sort === FIELDS.sort.default && ranks[a.id] !== ranks[b.id]) return ranks[a.id] - ranks[b.id];
      return cmp(a, b);
    });
    return list;
  }

  function populateStates() {
    var sel = document.getElementById('stateSelect');
    sel.innerHTML = '';
    sel.appendChild(el('option', { value: 'all', text: 'All states (' + fmtNum(DATA.stats.bankCount) + ')' }));
    (DATA.states || []).forEach(function (st) {
      sel.appendChild(el('option', { value: st.code, text: st.code + ' (' + fmtNum(st.count) + ')' }));
    });
    if (view.state && view.state !== 'all') {
      var up = view.state.toUpperCase();
      view.state = (DATA.states || []).some(function (st) { return st.code === up; }) ? up : 'all';
    }
  }

  function renderStats() {
    var s = DATA.stats;
    var bar = document.getElementById('statsBar');
    bar.innerHTML = '';
    var cards = [
      { num: fmtNum(s.bankCount), lbl: 'banks and credit unions: ' + fmtNum(s.fdicBankCount) + ' banks (FDIC) + ' + fmtNum(s.ncuaCreditUnionCount) + ' credit unions (NCUA)' },
      { num: fmtNum(s.knownLoginCount), lbl: 'where we know how sign-ins are protected. For the other ' + fmtNum(s.bankCount - s.knownLoginCount) + ', we don’t know yet' },
      { num: fmtNum(s.phishingResistantCount), lbl: 'offer a passkey or security key' },
      { num: fmtNum(s.appOrTokenCount), lbl: 'offer app or device codes, but no passkey or key that we found' },
      { num: fmtNum(s.smsOnlyCount), lbl: 'where text, call or email codes are all we found' },
      { num: s.avgPublicHygiene + '%', lbl: 'average website and email setup (' + fmtNum(s.scannedCount) + ' scanned). This isn’t login safety' }
    ];
    cards.forEach(function (c) {
      bar.appendChild(el('div', { className: 'stat' }, [
        el('div', { className: 'num', text: c.num }),
        el('div', { className: 'lbl', text: c.lbl })
      ]));
    });
  }

  function applyQuickFilter(key, val) {
    view.tab = 'index';
    view[key] = val;
    view.page = 1;
    UrlState.sync(FIELDS, view, { push: true });
    renderAll();
  }

  function renderKeyFindings() {
    var box = document.getElementById('keyFindings');
    if (!box || !DATA) return;
    var s = DATA.stats;
    var strongList = DATA.banks.filter(function (b) { return Login.textCodes(b) === 'Yes, if you choose to'; });
    var megaAll = DATA.banks.filter(function (b) { return b.sizeTier === 'mega'; });
    var megaKeys = megaAll.filter(function (b) { return Login.group(b) <= 1; });
    var megaUnknown = megaAll.filter(function (b) { return Login.group(b) === Login.UNKNOWN; });

    box.innerHTML = '';
    box.hidden = false;
    box.appendChild(el('h2', { text: 'What we found' }));

    var items = [
      el('li', null, [
        el('strong', { text: 'Most sign-ins are still unknown. ' }),
        'We know how ' + fmtNum(s.knownLoginCount) + ' of ' + fmtNum(s.bankCount) + ' banks and credit unions protect them. Unknown isn’t a bad mark.'
      ]),
      el('li', null, [
        el('strong', { text: megaKeys.length + ' of the ' + megaAll.length + ' biggest banks ($100 billion or more)' }),
        ' offer a passkey or security key: ' + megaKeys.map(function (b) { return b.brand; }).join(', ') + '. For ' + megaUnknown.length + ' of them we don’t know.'
      ])
    ];
    if (strongList.length) {
      items.push(el('li', null, [
        el('strong', { text: strongList.length === 1 ? 'One lets you turn off text codes, that we found: ' : strongList.length + ' let you turn off text codes, that we found: ' }),
        strongList.map(function (b) { return b.brand + (b.state ? ' (' + b.state + ')' : ''); }).join(', ') + '. It only helps if you switch it on.'
      ]));
    }
    items.push(el('li', null, [
      el('strong', { text: 'Website and email setup is a separate result. ' }),
      fmtNum(s.dmarcRejectCount) + ' of the ' + fmtNum(s.scannedCount) + ' we could scan tell email services to reject mail that fakes their address. That helps against fake emails. It says nothing about how your login is protected.'
    ]));

    box.appendChild(el('ul', null, items));
    box.appendChild(el('div', { className: 'findings-actions' }, [
      el('button', { type: 'button', className: 'ghost small', text: 'Banks with a fact quoted from their own page (' + (s.citedPolicyInstitutionsCount || 0) + ')', onClick: function () { applyQuickFilter('cited', 'yes'); } }),
      el('button', { type: 'button', className: 'ghost small', text: 'Banks with a passkey or security key (' + s.phishingResistantCount + ')', onClick: function () { applyQuickFilter('factor', 'phishing-resistant'); } })
    ]));
  }

  function refreshIndexAiBox() {
    var aiHost = document.getElementById('indexAiCopy');
    if (!aiHost || !DATA) return;
    aiHost.innerHTML = '';
    indexAiBox = AiCopy.box({
      site: 'U.S. Bank Cybersecurity Readiness Index',
      url: UrlState.url(FIELDS, view),
      question: 'Compare how these U.S. banks and credit unions protect sign-ins, and say which ones are unknown.',
      get: function () { return buildIndexCopyText(); }
    });
    aiHost.appendChild(indexAiBox);
  }

  function buildIndexCopyText() {
    var list = filteredBanks();
    var sample = list.slice(0, 60);
    var notBank = Search.notABank(view.q);
    var s = DATA.stats;
    return AiCopy.build({
      intro: 'U.S. Bank Cybersecurity Readiness Index (Useful AI Lab) — what is known about how ' + fmtNum(s.bankCount) + ' U.S. banks and credit unions protect sign-ins, and separately, how their websites and email are set up.',
      url: UrlState.url(FIELDS, view),
      blocks: [{
        heading: 'Current filtered view (' + fmtNum(list.length) + ' matching institutions, ' + (view.sort === 'login' && Search.norm(view.q) ? 'closest name first' : SORT_TEXT[view.sort]) + ')',
        lines: [
          'Website and email checks: ' + Dates.scanRange(sample) + ' (each row has its own date) | Open feeds updated: ' + Dates.format(DATA.feedsFetchedDate) + ' | Rubric v' + DATA.rubricVersion,
          'National stats (' + fmtNum(s.fdicBankCount) + ' FDIC banks + ' + fmtNum(s.ncuaCreditUnionCount) + ' NCUA credit unions): ' +
          fmtNum(s.dmarcRejectCount) + ' DMARC p=reject; ' + fmtNum(s.postQuantumTlsCount) + ' TLS 1.3 Post-Quantum ML-KEM; ' + fmtNum(s.validSecurityTxtCount) + ' valid security.txt.'
        ].concat(notBank ? [notBank.text + ' Quote: "' + notBank.quote + '" (' + notBank.sourceUrl + ', ' + Dates.label('Checked', notBank.verifiedDate) + ')'] : []),
        table: {
          head: ['Institution', 'Registry ID', 'State', 'Assets', 'Strongest sign-in method found', 'Can text codes be turned off?', 'Login info date', 'Website and email setup (not login safety)', 'Website and email date'],
          rows: sample.map(function (b) {
            return [
              b.brand,
              regId(b, false),
              b.state || '—',
              formatAssets(b),
              b.bestFactorShort,
              Login.textCodes(b) || '—',
              Dates.entry(b).login,
              b.notScanned ? 'Not scanned' : pctText(b.publicHygieneScore),
              Dates.entry(b).scan
            ];
          }),
          total: list.length,
          noun: 'institutions'
        }
      }],
      sources: [
        'FDIC BankFind Suite & NCUA Call Report Data (Public Domain), ' + DATA.feedsFetchedDate,
        '2FA Directory & Passkeys Directory (CC-BY-4.0), ' + DATA.feedsFetchedDate,
        'disclose.io (CC0-1.0), bounty-targets-data (MIT), & Chromium HSTS Preload List (BSD-3-Clause), ' + DATA.feedsFetchedDate,
        'Strictly passive public DNS/TLS/HTTPS/.well-known scans, ' + Dates.scanRange(sample)
      ],
      caveats: [
        'Measures observable customer-facing protections and public web/email technical hygiene, not internal security operations or financial safety.',
        '"We don\'t know yet" means we found no page or open dataset that says. It isn\'t a low mark: don\'t rank those banks against the others on login safety.',
        'Website and email setup is measured from outside. It says nothing about how a login is protected.'
      ],
      question: 'Which banks in this list offer the strongest sign-in protection, and which ones are unknown?'
    });
  }

  function rowOf(b) {
    return DATA.banks.find(function (x) { return x.id === b.id; }) || b;
  }

  // Group website checks that live under login/disclosure in data files with the website section.
  function sectionsOf(b) {
    var moved = { 'login.wellKnownDiscovery': 1, 'disclosure.securityTxt': 1 };
    var of = function (id, kept) { return b.areas[id].checks.filter(function (c) { return Boolean(moved[c.id]) !== kept; }); };
    return [
      { title: 'Signing in', checks: of('login', true) },
      { title: 'Recovering your account and stopping transfers', checks: of('recovery', true) },
      { title: 'Connecting other apps', checks: of('openBanking', true) },
      { title: 'Website and email setup (separate from login safety)', checks: of('email', true).concat(of('web', true), of('login', false), of('disclosure', false)), setup: true },
      { title: 'Reporting security flaws', checks: of('disclosure', true) }
    ];
  }

  // Never show numeric points per check so unknown can't look like zero.
  function resultOf(c, b) {
    if (c.id === 'login.bestFactor') return { text: b.bestFactorShort, cls: factorBadge(b.bestFactor) };
    if (c.status === 'pass') return { text: 'Yes', cls: 'good' };
    if (c.status === 'partial') return { text: 'Partly', cls: 'warn' };
    if (c.status === 'fail') return { text: 'No', cls: 'bad' };
    return { text: 'Unknown', cls: 'muted' };
  }

  function buildBankCopyText(b) {
    var advice = Login.advice(b);
    var blocks = [
      {
        heading: b.brand + ' (' + b.legalName + ')',
        lines: [
          regId(b, true) + (b.fedRssd ? ' | Federal Reserve RSSD ID: ' + b.fedRssd : '') + ' | Domain: ' + b.domain + ' | Assets: ' + formatAssets(b),
          'Signing in: ' + Login.answer(b) + ' (' + Dates.entry(rowOf(b)).login + ')',
          'Strongest sign-in method found: ' + b.bestFactorShort + (Login.textCodes(b) ? ' | Can text codes be turned off? ' + Login.textCodes(b) : ''),
          'Website and email setup (separate from login safety): ' + (b.notScanned ? b.notScanned + ' (' + b.domain + ')' : b.publicHygieneScore + '%') + ' (' + Dates.entry(b).scan + ')'
        ].concat(b.sharedSiteNote || []).concat(b.readNote ? ['Read but not counted: ' + b.readNote.text + ' Quote: "' + b.readNote.quote + '" (' + b.readNote.sourceUrl + ', checked ' + b.readNote.verifiedDate + ')'] : [])
      },
      {
        heading: 'What to do',
        lines: advice.steps.concat(advice.fake, advice.sources.map(function (s) { return 'Source: ' + s.name + ', ' + s.url + ' (' + Dates.label('Checked', s.verifiedDate) + ')'; }))
      }
    ];
    sectionsOf(b).forEach(function (sec) {
      blocks.push({
        heading: sec.title,
        table: {
          head: ['Check', 'Result', 'Kind of evidence', 'What we saw', 'Date'],
          rows: sec.checks.map(function (c) {
            return [
              Plain.CHECKS[c.id][0],
              resultOf(c, b).text,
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
      url: UrlState.url(FIELDS, view),
      blocks: blocks,
      sources: [
        (b.registry === 'NCUA' ? 'NCUA Call Report Data' : 'FDIC BankFind Suite') + ' (' + DATA.feedsFetchedDate + ')',
        'Strictly passive DNS/TLS/HTTPS/.well-known scan (' + Dates.entry(b).scan + ')',
        '2FA Directory / Passkeys Directory / disclose.io / Chromium HSTS Preload / cited public policies'
      ],
      caveats: [
        'Observable customer-facing account-takeover protections only, not internal security operations or financial solvency.',
        '"Unknown" means we haven\'t found out. It isn\'t a "no".'
      ],
      question: 'How does ' + b.brand + ' protect sign-ins, what isn\'t known, and which settings should I check in my account?'
    });
  }

  function renderCheckSection(b, sec) {
    var det = el('details', { className: 'area-card', open: '' });
    var known = sec.checks.filter(function (c) { return c.status !== 'unverified'; }).length;
    det.appendChild(el('summary', null, [
      el('span', { text: sec.title }),
      el('span', { className: 'area-score', text: sec.setup && !b.notScanned ? b.publicHygieneScore + '%' : known ? known + ' of ' + sec.checks.length + ' known' : 'Unknown' })
    ]));

    var list = el('div', { className: 'check-list' });
    sec.checks.forEach(function (c) {
      var result = resultOf(c, b);
      var tierInfo = TIER_LABELS[c.tier] || TIER_LABELS.unverified;
      var meta = el('div', { className: 'check-meta' }, [
        el('span', { className: 'tier ' + tierInfo.cls, text: tierInfo.text }),
        c.source ? el('span', { text: c.source }) : null,
        c.sourceUrl ? extLink(c.sourceUrl, 'Source ↗') : null,
        el('span', { text: Dates.check(c) })
      ]);
      list.appendChild(el('div', { className: 'check-row' }, [
        el('div', { className: 'check-top' }, [
          el('strong', { text: Plain.CHECKS[c.id][0] }),
          el('span', { className: 'badge ' + result.cls, text: result.text })
        ]),
        el('div', { className: 'note', text: Plain.CHECKS[c.id][1] }),
        c.status !== 'unverified' ? el('div', null, 'What we saw: ' + c.summary) : null,
        meta,
        c.quote ? el('blockquote', { className: 'quote', text: '“' + c.quote + '”' }) : null,
        c.raw ? el('pre', { className: 'raw-rec', text: c.raw }) : null
      ]));
    });
    det.appendChild(list);
    return det;
  }

  function paintBankDetail(b) {
    var box = document.getElementById('bankDetail');
    box.hidden = false;
    box.innerHTML = '';

    var qBank = encodeURIComponent(b.brand + ' (' + regId(b, true) + ')');
    var correctionUrl = 'https://github.com/dcreey/bank-security-index/issues/new?template=bank-correction.yml&title=' + encodeURIComponent('[Correction] ' + b.brand) + '&bank=' + qBank;
    var customerUrl = 'https://github.com/dcreey/bank-security-index/issues/new?template=customer-report.yml&title=' + encodeURIComponent('[Customer Report] ' + b.brand) + '&bank=' + qBank;

    box.appendChild(el('div', { className: 'detail-head' }, [
      el('div', null, [
        el('h2', { text: b.brand }),
        el('div', { className: 'note', text: b.legalName + ' · ' + regId(b, true) + (b.fedRssd ? ' · Fed RSSD ' + b.fedRssd : '') + (b.city ? ' · ' + b.city + ', ' + b.state : '') + (b.regulator ? ' · Regulator: ' + b.regulator : '') + ' · Assets: ' + formatAssets(b) }),
        el('div', { className: 'note' }, ['Consumer domain: ', el('code', { text: b.domain }), ' · Website and email: ' + Dates.entry(b).scan])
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
    ]));

    var codes = Login.textCodes(b);
    box.appendChild(el('div', { className: 'login-answer' }, [
      el('div', { className: 'k', text: 'Signing in' }),
      el('div', { className: 'v' }, [el('span', { className: 'badge ' + factorBadge(b.bestFactor), text: b.bestFactorShort })]),
      el('p', { text: Login.answer(b) }),
      el('div', { className: 'note', text: 'Login info: ' + Dates.entry(rowOf(b)).login })
    ]));

    box.appendChild(el('div', { className: 'detail-kpis' }, [
      codes ? el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Can you turn off text codes?' }),
        el('div', { className: 'v', text: codes }),
        el('div', { className: 's', text: b.strictestEnforceableStatus === 'strong' ? 'Only protects customers who switch it on' : b.strictestEnforceableStatus === 'weak' ? 'A thief could still use them' : 'We haven’t found a page that says' })
      ]) : null,
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Website and email setup' }),
        el('div', { className: 'v', text: b.notScanned ? 'Not scanned' : b.publicHygieneScore + '%' }),
        el('div', { className: 's', text: b.notScanned ? "We couldn't reach the address on record" : 'A separate result, seen from outside. It says nothing about how your login is protected.' })
      ])
    ]));

    var advice = Login.advice(b);
    var howTo = b.areas.login.checks[0];
    var bullets = function (items) { return el('ul', { className: 'plain' }, items.map(function (t) { return el('li', { text: t }); })); };
    box.appendChild(el('section', { className: 'what-to-do', 'aria-label': 'What to do' }, [
      el('h3', { text: 'What to do' }),
      bullets(advice.steps),
      Login.group(b) !== Login.UNKNOWN && howTo.sourceUrl ? el('p', null, [
        extLink(howTo.sourceUrl, 'The page about signing in at ' + b.brand + ' ↗'),
        ' · ' + Dates.check(howTo)
      ]) : null,
      el('h4', { text: 'Is that message really from ' + b.brand + '?' }),
      bullets(advice.fake),
      el('details', { className: 'note' }, [
        el('summary', { text: 'Where this advice comes from' }),
        el('ul', { className: 'plain' }, advice.sources.map(function (s) {
          return el('li', null, [extLink(s.url, s.name + ' ↗'), ' “' + s.quote + '” ' + Dates.label('Checked', s.verifiedDate)]);
        }))
      ])
    ]));

    if (b.sharedSiteNote) box.appendChild(el('div', { className: 'gap-box' }, b.sharedSiteNote));
    if (b.readNote) {
      box.appendChild(el('div', { className: 'gap-box' }, [
        el('strong', { text: 'What we read, but don\u2019t count: ' }),
        b.readNote.text + ' ',
        extLink(b.readNote.sourceUrl, 'Source ↗'),
        ' (' + Dates.label('Checked', b.readNote.verifiedDate) + ')',
        el('blockquote', { className: 'quote', text: '“' + b.readNote.quote + '”' })
      ]));
    }

    var unverifiedChecks = [];
    DATA.areas.forEach(function (areaMeta) {
      b.areas[areaMeta.id].checks.forEach(function (c) {
        if (c.status === 'unverified' && isPolicyCheckId(c.id)) unverifiedChecks.push(c);
      });
    });
    if (unverifiedChecks.length > 0) {
      box.appendChild(el('div', { className: 'verify-box' }, [
        el('strong', { text: 'Do you bank with ' + b.brand + '? Help us find out:' }),
        el('ul', null, unverifiedChecks.map(function (c) { return el('li', { text: Plain.CHECKS[c.id][0] }); })),
        el('div', { className: 'detail-actions' }, [
          extLink(customerUrl, 'Tell us what you see in your account ↗', 'btn small'),
          extLink(correctionUrl, 'Send us the bank’s page about it ↗', 'btn ghost small')
        ])
      ]));
    }

    sectionsOf(b).forEach(function (sec) { box.appendChild(renderCheckSection(b, sec)); });

    box.appendChild(el('div', { className: 'detail-actions' }, [
      extLink(correctionUrl, 'Correct something here ↗', 'btn ghost'),
      extLink(customerUrl, 'Report what you see in your account ↗', 'btn ghost')
    ]));

    box.appendChild(el('div', { className: 'ai-section' }, [
      el('h3', { text: 'Ask an AI about ' + b.brand }),
      AiCopy.box({
        site: 'U.S. Bank Cybersecurity Readiness Index',
        url: UrlState.url(FIELDS, view),
        question: 'How does ' + b.brand + ' protect my login, and what isn\'t known?',
        get: function () { return buildBankCopyText(b); }
      })
    ]));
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
    box.appendChild(el('p', { className: 'muted', text: 'Loading detailed evidence for ' + summary.brand + ' (' + regId(summary, true) + ')…' }));

    loadInstitutionDetail(summary)
      .then(function (full) {
        if (token !== ACTIVE_DETAIL_TOKEN) return;
        if (!full) {
          box.innerHTML = '';
          box.appendChild(el('p', { className: 'muted', text: 'Detailed evidence not found for ' + regId(summary, true) + '.' }));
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

  function openBank(b) {
    view.tab = 'index';
    view.bank = b.cert != null ? String(b.cert) : b.id;
    UrlState.sync(FIELDS, view, { push: true });
    renderAll();
    var det = document.getElementById('bankDetail');
    if (det && det.scrollIntoView) det.scrollIntoView({ behavior: 'smooth', block: 'start' });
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
      extLink(n.sourceUrl, 'Source ↗'),
      ' · ' + Dates.label('Checked', n.verifiedDate)
    ]));
  }

  function renderTable() {
    renderNotBank();
    var grouped = view.sort === 'login' && !Search.norm(view.q);
    var list = filteredBanks();
    var total = list.length;
    var totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    view.page = Math.max(1, Math.min(view.page, totalPages));

    var startIdx = (view.page - 1) * PAGE_SIZE;
    var pageItems = list.slice(startIdx, startIdx + PAGE_SIZE);

    var meta = document.getElementById('resultMeta');
    meta.textContent = total === 0
      ? '0 of ' + fmtNum(DATA.banks.length) + ' U.S. institutions match the current filters.'
      : 'Showing ' + fmtNum(startIdx + 1) + '–' + fmtNum(startIdx + pageItems.length) +
        ' of ' + fmtNum(total) + ' matching institutions (' + fmtNum(DATA.banks.length) + ' total), ' +
        (grouped ? SORT_TEXT.login : view.sort === 'login' ? 'closest name first' : SORT_TEXT[view.sort]) + '.';

    renderPager(document.getElementById('pagerTop'), view.page, totalPages);
    renderPager(document.getElementById('pagerBottom'), view.page, totalPages);

    var body = document.getElementById('banksBody');
    body.innerHTML = '';
    if (!pageItems.length) {
      body.appendChild(el('tr', null, el('td', { colspan: '4', className: 'muted', text: 'No institutions match the current filters.' })));
      return;
    }

    var activeInst = findInstitutionByParam(view.bank);
    var lastGroup = null;
    pageItems.forEach(function (b) {
      var open = function () { openBank(b); };
      var isSel = activeInst && activeInst.id === b.id;
      var codes = Login.textCodes(b);
      if (grouped && Login.group(b) !== lastGroup) {
        lastGroup = Login.group(b);
        body.appendChild(el('tr', { className: 'group-row' }, el('th', { colspan: '4', scope: 'rowgroup', text: Login.GROUPS[lastGroup] })));
      }
      body.appendChild(el('tr', { className: isSel ? 'selected' : '' }, [
        el('td', null, [
          el('button', { type: 'button', className: 'bank-name-btn', text: b.brand, onClick: open }),
          el('span', { className: 'subline', text: regId(b, false) + (b.state ? ' · ' + b.state : '') + ' · ' + b.domain + ' · ' + formatAssets(b) }),
          b.notScanned ? el('span', { className: 'subline', text: b.notScanned }) : null,
          el('span', { className: 'subline entry-dates', text: 'Login info: ' + Dates.entry(b).login + ' · Website and email: ' + Dates.entry(b).scan })
        ]),
        el('td', { 'data-label': 'How you can sign in' }, [
          el('span', { className: 'badge ' + factorBadge(b.bestFactor), text: b.bestFactorShort }),
          codes ? el('span', { className: 'subline', text: 'Can you turn off text codes? ' + codes }) : null
        ]),
        el('td', { 'data-label': 'Website and email setup' }, [b.notScanned ? 'Not scanned' : b.publicHygieneScore + '%']),
        el('td', null, [el('button', { type: 'button', className: isSel ? 'small' : 'ghost small', text: isSel ? 'Viewing' : 'See details', onClick: open })])
      ]));
    });
  }

  function renderMethodology() {
    var tbody = document.getElementById('rubricBody');
    tbody.innerHTML = '';
    (DATA.areas || []).forEach(function (a) {
      tbody.appendChild(el('tr', null, [
        el('td', null, el('strong', { text: a.name })),
        el('td', { text: a.standards.join(', ') }),
        el('td', { text: a.description })
      ]));
    });

    var terms = document.getElementById('termsList');
    terms.innerHTML = '';
    Plain.TERMS.forEach(function (t) {
      terms.appendChild(el('li', null, [el('strong', { text: t[0] + ': ' }), t[1]]));
    });

    var srcDiv = document.getElementById('sourcesList');
    srcDiv.innerHTML = '';
    srcDiv.appendChild(el('ul', { className: 'plain' }, Object.keys(DATA.sources || {}).map(function (k) {
      var s = DATA.sources[k];
      return el('li', null, [extLink(s.url, s.name), ' — License: ' + s.license]);
    })));
  }

  function syncControlsFromView() {
    document.getElementById('qInput').value = view.q || '';
    FILTER_KEYS.forEach(function (k) {
      document.getElementById(k + 'Select').value = view[k] || FIELDS[k].default;
    });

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

  // Filters start open on wide screens and whenever a filter is active.
  function openFiltersIfNeeded() {
    var used = FILTER_KEYS.some(function (k) { return view[k] !== FIELDS[k].default; });
    if (used || window.matchMedia('(min-width: 641px)').matches) document.getElementById('filters').open = true;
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

  function onFilterChange(key, value) {
    view[key] = value;
    view.page = 1;
    UrlState.sync(FIELDS, view);
    renderTable();
    refreshIndexAiBox();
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

    document.getElementById('qInput').addEventListener('input', function (ev) { onFilterChange('q', ev.target.value); });
    FILTER_KEYS.forEach(function (k) {
      document.getElementById(k + 'Select').addEventListener('change', function (ev) { onFilterChange(k, ev.target.value); });
    });

    document.getElementById('resetBtn').addEventListener('click', function () {
      view = UrlState.read(FIELDS, '');
      UrlState.sync(FIELDS, view, { push: true });
      renderAll();
    });

    UrlState.onBack(FIELDS, function (nextView) {
      view = currentView(nextView);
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
        openFiltersIfNeeded();
        renderStats();
        renderKeyFindings();
        renderMethodology();
        if (view.tab !== 'index') renderTable();
        document.getElementById('footerDates').textContent =
          'Rubric v' + DATA.rubricVersion + ' · ' + fmtNum(DATA.stats.fdicBankCount) + ' FDIC banks + ' +
          fmtNum(DATA.stats.ncuaCreditUnionCount) + ' NCUA credit unions · Website and email checks: ' + Dates.scanRange(DATA.banks) +
          ' · Open feeds updated ' + Dates.format(DATA.feedsFetchedDate) + ' · Bank pages last read ' + Dates.format(DATA.policiesAuditedDate);
        renderAll();
      })
      .catch(function (err) {
        var body = document.getElementById('banksBody');
        body.innerHTML = '';
        body.appendChild(el('tr', null, el('td', { colspan: '4', className: 'muted', text: 'Failed to load bank index data: ' + err.message })));
      });
  }

  init();
})();
