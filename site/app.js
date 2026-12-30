// Client application for U.S. Bank Cybersecurity Readiness Index (~7,900+ FDIC banks & NCUA credit unions).
// Pure vanilla JS, zero third-party requests, uses vendored Useful AI Lab kit (LabUrlState + LabAiCopy).
// Loads compact /data/index.json on startup and fetches individual /data/shards/<numId % 64>.json on demand.
(function () {
  'use strict';

  var UrlState = window.LabUrlState;
  var AiCopy = window.LabAiCopy;
  var Dates = window.BankDates;
  var Search = window.BankSearch;
  var Login = window.BankLogin;
  var Plain = window.BankPlain;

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

  var DATA = null;
  var SHARD_CACHE = {};
  var ACTIVE_DETAIL_TOKEN = 0;
  // Sort orders from before login and website setup were separated: their old links still open.
  var OLD_SORTS = { public: 'setup', email: 'setup', web: 'setup', score: 'login' };
  var view = currentView(UrlState.read(FIELDS, location.search));
  var indexAiBox = null;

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

  function factorBadgeClass(factor) {
    if (factor === 'phishing-resistant') return 'good';
    if (factor === 'app-or-token') return 'warn';
    if (factor === 'sms-voice-email') return 'bad';
    return 'muted';
  }

  function pctText(n) {
    return n == null ? '—' : n + '%';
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
      if (view.sort === 'assets') return ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || Login.compare(a, b);
      if (view.sort === 'setup') return Login.compareSetup(a, b);
      if (view.sort === 'name') return a.brand.localeCompare(b.brand);
      return Login.compare(a, b);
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
    var num = function (n) { return n.toLocaleString('en-US'); };
    var cards = [
      { num: num(s.bankCount), lbl: 'banks and credit unions: ' + num(s.fdicBankCount) + ' banks (FDIC) + ' + num(s.ncuaCreditUnionCount) + ' credit unions (NCUA)' },
      { num: num(s.knownLoginCount), lbl: 'where we know how sign-ins are protected. For the other ' + num(s.bankCount - s.knownLoginCount) + ', we don’t know yet' },
      { num: num(s.phishingResistantCount), lbl: 'offer a passkey or security key' },
      { num: num(s.appOrTokenCount), lbl: 'offer app or device codes, but no passkey or key that we found' },
      { num: num(s.smsOnlyCount), lbl: 'where text, call or email codes are all we found' },
      { num: s.avgPublicHygiene + '%', lbl: 'average website and email setup (' + num(s.scannedCount) + ' scanned). This isn’t login safety' }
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
    var strongList = DATA.banks.filter(function (b) { return Login.textCodes(b) === 'Yes, if you choose to'; });
    var megaAll = DATA.banks.filter(function (b) { return b.sizeTier === 'mega'; });
    var megaKeys = megaAll.filter(function (b) { return Login.group(b) <= 1; });
    var megaUnknown = megaAll.filter(function (b) { return Login.group(b) === Login.UNKNOWN; });
    var num = function (n) { return n.toLocaleString('en-US'); };

    box.innerHTML = '';
    box.hidden = false;
    box.appendChild(el('h2', { text: 'What we found' }));

    var items = [
      el('li', null, [
        el('strong', { text: 'Most sign-ins are still unknown. ' }),
        'We know how ' + num(s.knownLoginCount) + ' of ' + num(s.bankCount) + ' banks and credit unions protect them. Unknown isn’t a bad mark.'
      ]),
      el('li', null, [
        el('strong', { text: megaKeys.length + ' of the ' + megaAll.length + ' biggest banks ($100 billion or more)' }),
        ' offer a passkey or security key: ' + megaKeys.map(function (b) { return b.brand; }).join(', ') + '. For ' + megaUnknown.length + ' of them we don’t know.'
      ])
    ];
    if (strongList.length) items.push(el('li', null, [
      el('strong', { text: strongList.length === 1 ? 'One lets you turn off text codes, that we found: ' : strongList.length + ' let you turn off text codes, that we found: ' }),
      strongList.map(function (b) { return b.brand + (b.state ? ' (' + b.state + ')' : ''); }).join(', ') + '. It only helps if you switch it on.'
    ]));
    items.push(el('li', null, [
      el('strong', { text: 'Website and email setup is a separate result. ' }),
      num(s.dmarcRejectCount) + ' of the ' + num(s.scannedCount) + ' we could scan tell email services to reject mail that fakes their address. That helps against fake emails. It says nothing about how your login is protected.'
    ]));

    box.appendChild(el('ul', null, items));

    var actions = el('div', { className: 'findings-actions' });
    actions.appendChild(el('button', {
      type: 'button',
      className: 'ghost small',
      text: 'Banks with a fact quoted from their own page (' + (s.citedPolicyInstitutionsCount || 0) + ')',
      onClick: function () {
        view.tab = 'index';
        view.cited = 'yes';
        view.page = 1;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      }
    }));
    actions.appendChild(el('button', {
      type: 'button',
      className: 'ghost small',
      text: 'Banks with a passkey or security key (' + s.phishingResistantCount + ')',
      onClick: function () {
        view.tab = 'index';
        view.factor = 'phishing-resistant';
        view.page = 1;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      }
    }));

    box.appendChild(actions);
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
    var pageUrl = UrlState.url(FIELDS, view);
    var sample = list.slice(0, 60);
    var notBank = Search.notABank(view.q);
    return AiCopy.build({
      intro: 'U.S. Bank Cybersecurity Readiness Index (Useful AI Lab) — what is known about how ' + DATA.stats.bankCount.toLocaleString('en-US') + ' U.S. banks and credit unions protect sign-ins, and separately, how their websites and email are set up.',
      url: pageUrl,
      blocks: [
        {
          heading: 'Current filtered view (' + list.length.toLocaleString('en-US') + ' matching institutions, ' + (view.sort === 'login' && Search.norm(view.q) ? 'closest name first' : SORT_TEXT[view.sort]) + ')',
          lines: [
            'Website and email checks: ' + Dates.scanRange(sample) + ' (each row has its own date) | Open feeds updated: ' + Dates.format(DATA.feedsFetchedDate) + ' | Rubric v' + DATA.rubricVersion,
            'National stats (' + DATA.stats.fdicBankCount.toLocaleString('en-US') + ' FDIC banks + ' + DATA.stats.ncuaCreditUnionCount.toLocaleString('en-US') + ' NCUA credit unions): ' +
            DATA.stats.dmarcRejectCount.toLocaleString('en-US') + ' DMARC p=reject; ' +
            DATA.stats.postQuantumTlsCount.toLocaleString('en-US') + ' TLS 1.3 Post-Quantum ML-KEM; ' +
            DATA.stats.validSecurityTxtCount.toLocaleString('en-US') + ' valid security.txt.'
          ].concat(notBank ? [notBank.text + ' Quote: "' + notBank.quote + '" (' + notBank.sourceUrl + ', ' + Dates.label('Checked', notBank.verifiedDate) + ')'] : []),
          table: {
            head: ['Institution', 'Registry ID', 'State', 'Assets', 'Strongest sign-in method found', 'Can text codes be turned off?', 'Login info date', 'Website and email setup (not login safety)', 'Website and email date'],
            rows: sample.map(function (b) {
              return [
                b.brand,
                regShort(b),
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
        '"We don\'t know yet" means we found no page or open dataset that says. It isn\'t a low mark: don\'t rank those banks against the others on login safety.',
        'Website and email setup is measured from outside. It says nothing about how a login is protected.'
      ],
      question: 'Which banks in this list offer the strongest sign-in protection, and which ones are unknown?'
    });
  }

  /** A bank's list row, which carries the login answer's date. */
  function rowOf(b) {
    return DATA.banks.find(function (x) { return x.id === b.id; }) || b;
  }

  /** A bank's checks under five headings. The website checks that the data files keep under login and disclosure go with the website. */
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

  /** A check's result in a word: never a number, so unknown can't look like zero. */
  function resultOf(c, b) {
    if (c.id === 'login.bestFactor') return { text: b.bestFactorShort, cls: factorBadgeClass(b.bestFactor) };
    if (c.status === 'pass') return { text: 'Yes', cls: 'good' };
    if (c.status === 'partial') return { text: 'Partly', cls: 'warn' };
    if (c.status === 'fail') return { text: 'No', cls: 'bad' };
    return { text: 'Unknown', cls: 'muted' };
  }

  function buildBankCopyText(b) {
    var pageUrl = UrlState.url(FIELDS, view);
    var blocks = [
      {
        heading: b.brand + ' (' + b.legalName + ')',
        lines: [
          regLabel(b) + (b.fedRssd ? ' | Federal Reserve RSSD ID: ' + b.fedRssd : '') + ' | Domain: ' + b.domain + ' | Assets: ' + formatAssets(b),
          'Signing in: ' + Login.answer(b) + ' (' + Dates.entry(rowOf(b)).login + ')',
          'Strongest sign-in method found: ' + b.bestFactorShort + (Login.textCodes(b) ? ' | Can text codes be turned off? ' + Login.textCodes(b) : ''),
          'Website and email setup (separate from login safety): ' + (b.notScanned ? b.notScanned + ' (' + b.domain + ')' : b.publicHygieneScore + '%') + ' (' + Dates.entry(b).scan + ')'
        ].concat(b.sharedSiteNote || []).concat(b.readNote ? ['Read but not counted: ' + b.readNote.text + ' Quote: "' + b.readNote.quote + '" (' + b.readNote.sourceUrl + ', checked ' + b.readNote.verifiedDate + ')'] : [])
      }
    ];
    var advice = Login.advice(b);
    blocks.push({
      heading: 'What to do',
      lines: advice.steps.concat(advice.fake, advice.sources.map(function (s) { return 'Source: ' + s.name + ', ' + s.url + ' (' + Dates.label('Checked', s.verifiedDate) + ')'; }))
    });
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
      url: pageUrl,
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

    var codes = Login.textCodes(b);
    box.appendChild(el('div', { className: 'login-answer' }, [
      el('div', { className: 'k', text: 'Signing in' }),
      el('div', { className: 'v' }, [el('span', { className: 'badge ' + factorBadgeClass(b.bestFactor), text: b.bestFactorShort })]),
      el('p', { text: Login.answer(b) }),
      el('div', { className: 'note', text: 'Login info: ' + Dates.entry(rowOf(b)).login })
    ]));

    var kpis = el('div', { className: 'detail-kpis' }, [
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
    ]);
    box.appendChild(kpis);

    var advice = Login.advice(b);
    var howTo = b.areas.login.checks[0];
    var bullets = function (items) { return el('ul', { className: 'plain' }, items.map(function (t) { return el('li', { text: t }); })); };
    box.appendChild(el('section', { className: 'what-to-do', 'aria-label': 'What to do' }, [
      el('h3', { text: 'What to do' }),
      bullets(advice.steps),
      Login.group(b) !== Login.UNKNOWN && howTo.sourceUrl ? el('p', null, [
        el('a', { href: howTo.sourceUrl, target: '_blank', rel: 'noopener noreferrer', text: 'The page about signing in at ' + b.brand + ' ↗' }),
        ' · ' + Dates.check(howTo)
      ]) : null,
      el('h4', { text: 'Is that message really from ' + b.brand + '?' }),
      bullets(advice.fake),
      el('details', { className: 'note' }, [
        el('summary', { text: 'Where this advice comes from' }),
        el('ul', { className: 'plain' }, advice.sources.map(function (s) {
          return el('li', null, [el('a', { href: s.url, target: '_blank', rel: 'noopener noreferrer', text: s.name + ' ↗' }), ' “' + s.quote + '” ' + Dates.label('Checked', s.verifiedDate)]);
        }))
      ])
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
        el('strong', { text: 'Do you bank with ' + b.brand + '? Help us find out:' }),
        el('ul', null, unverifiedChecks.map(function (c) {
          return el('li', { text: Plain.CHECKS[c.id][0] });
        })),
        el('div', { className: 'detail-actions' }, [
          el('a', { className: 'btn small', href: customerUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Tell us what you see in your account ↗' }),
          el('a', { className: 'btn ghost small', href: correctionUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Send us the bank’s page about it ↗' })
        ])
      ]);
      box.appendChild(vBox);
    }

    sectionsOf(b).forEach(function (sec) {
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
        var row = el('div', { className: 'check-row' });
        row.appendChild(el('div', { className: 'check-top' }, [
          el('strong', { text: Plain.CHECKS[c.id][0] }),
          el('span', { className: 'badge ' + result.cls, text: result.text })
        ]));
        row.appendChild(el('div', { className: 'note', text: Plain.CHECKS[c.id][1] }));
        if (c.status !== 'unverified') row.appendChild(el('div', null, 'What we saw: ' + c.summary));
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
      el('a', { className: 'btn ghost', href: correctionUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Correct something here ↗' }),
      el('a', { className: 'btn ghost', href: customerUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Report what you see in your account ↗' })
    ]));

    var aiWrap = el('div', { className: 'ai-section' }, [
      el('h3', { text: 'Ask an AI about ' + b.brand })
    ]);
    var bankAiBox = AiCopy.box({
      site: 'U.S. Bank Cybersecurity Readiness Index',
      url: UrlState.url(FIELDS, view),
      question: 'How does ' + b.brand + ' protect my login, and what isn\'t known?',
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
    var grouped = view.sort === 'login' && !Search.norm(view.q);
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
        ' of ' + total.toLocaleString('en-US') + ' matching institutions (' + DATA.banks.length.toLocaleString('en-US') + ' total), ' + (grouped ? SORT_TEXT.login : view.sort === 'login' ? 'closest name first' : SORT_TEXT[view.sort]) + '.';
    }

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
      var tr = el('tr', { className: isSel ? 'selected' : '' }, [
        el('td', null, [
          el('button', { type: 'button', className: 'bank-name-btn', text: b.brand, onClick: open }),
          el('span', { className: 'subline', text: regShort(b) + (b.state ? ' · ' + b.state : '') + ' · ' + b.domain + ' · ' + formatAssets(b) }),
          b.notScanned ? el('span', { className: 'subline', text: b.notScanned }) : null,
          el('span', { className: 'subline entry-dates', text: 'Login info: ' + Dates.entry(b).login + ' · Website and email: ' + Dates.entry(b).scan })
        ]),
        el('td', { 'data-label': 'How you can sign in' }, [
          el('span', { className: 'badge ' + factorBadgeClass(b.bestFactor), text: b.bestFactorShort }),
          codes ? el('span', { className: 'subline', text: 'Can you turn off text codes? ' + codes }) : null
        ]),
        el('td', { 'data-label': 'Website and email setup' }, [
          b.notScanned ? 'Not scanned' : b.publicHygieneScore + '%'
        ]),
        el('td', null, [
          el('button', {
            type: 'button',
            className: isSel ? 'small' : 'ghost small',
            text: isSel ? 'Viewing' : 'See details',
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

  /** Filters start open on a wide screen, and wherever one is in use. */
  function openFiltersIfNeeded() {
    var used = ['inst', 'state', 'size', 'type', 'factor', 'cited', 'sort'].some(function (k) { return view[k] !== FIELDS[k].default; });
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
          el('tr', null, el('td', { colspan: '4', className: 'muted', text: 'Failed to load bank index data: ' + err.message }))
        );
      });
  }

  init();
})();
