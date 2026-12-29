// Client application for U.S. Bank Cybersecurity Readiness Index.
// Pure vanilla JS, zero third-party requests, uses vendored Useful AI Lab kit (LabUrlState + LabAiCopy).
(function () {
  'use strict';

  var UrlState = window.LabUrlState;
  var AiCopy = window.LabAiCopy;
  var Scoring = window.BankSecurityScoring;

  var FIELDS = {
    tab: { type: 'enum', values: ['index', 'methodology', 'contribute'], default: 'index' },
    q: { type: 'string', max: 120 },
    type: { type: 'enum', values: ['all', 'retail', 'online'], default: 'all' },
    factor: { type: 'enum', values: ['all', 'phishing-resistant', 'app-or-token', 'sms-voice-email', 'none-documented'], default: 'all' },
    sort: { type: 'enum', values: ['score', 'public', 'login', 'email', 'web', 'assets', 'name'], default: 'score' },
    bank: { type: 'int', min: 1 }
  };

  var TIER_LABELS = {
    tier1_passive: { text: 'Tier 1 · Passive Scan', cls: 'tier1' },
    tier2_policy: { text: 'Tier 2 · Cited Policy / Feed', cls: 'tier2' },
    tier3_customer: { text: 'Tier 3 · Customer Report', cls: 'tier3' },
    unverified: { text: 'Unverified', cls: 'unverified' }
  };

  var DATA = null;
  var view = UrlState.read(FIELDS, location.search);
  var indexAiBox = null;

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === 'className') node.className = attrs[k];
        else if (k === 'text') node.textContent = attrs[k];
        else if (k === 'onClick') node.addEventListener('click', attrs[k]);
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

  function scoreClass(score) {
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

  function formatAssets(b) {
    if (b.assetsBillions == null) return '—';
    return '$' + b.assetsBillions.toLocaleString('en-US', { maximumFractionDigits: 1 }) + 'B';
  }

  function filteredBanks() {
    if (!DATA) return [];
    var q = (view.q || '').trim().toLowerCase();
    var list = DATA.banks.filter(function (b) {
      if (view.type !== 'all' && b.type !== view.type) return false;
      if (view.factor !== 'all' && b.bestFactor !== view.factor) return false;
      if (q) {
        var hay = [b.brand, b.legalName, b.domain, String(b.cert), b.fedRssd, b.city || '', b.state || ''].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });

    list.sort(function (a, b) {
      if (view.sort === 'public') return (b.publicHygieneScore - a.publicHygieneScore) || (b.score - a.score);
      if (view.sort === 'login') return (b.areas.login.score - a.areas.login.score) || (b.score - a.score);
      if (view.sort === 'email') return (b.areas.email.score - a.areas.email.score) || (b.score - a.score);
      if (view.sort === 'web') return (b.areas.web.score - a.areas.web.score) || (b.score - a.score);
      if (view.sort === 'assets') return ((b.assetsBillions || 0) - (a.assetsBillions || 0)) || (b.score - a.score);
      if (view.sort === 'name') return a.brand.localeCompare(b.brand);
      return (b.score - a.score) || (b.publicHygieneScore - a.publicHygieneScore) || ((b.assetsBillions || 0) - (a.assetsBillions || 0));
    });
    return list;
  }

  function renderStats() {
    var s = DATA.stats;
    var bar = document.getElementById('statsBar');
    bar.innerHTML = '';
    var cards = [
      { num: String(s.bankCount), lbl: 'U.S. banks tracked (' + s.retailCount + ' retail, ' + s.onlineCount + ' online)' },
      { num: s.phishingResistantCount + ' / ' + s.bankCount, lbl: 'Document passkeys or security keys' },
      { num: s.postQuantumTlsCount + ' / ' + s.bankCount, lbl: 'TLS 1.3 + Post-Quantum (ML-KEM)' },
      { num: s.validSecurityTxtCount + ' / ' + s.bankCount, lbl: 'Valid RFC 9116 security.txt' },
      { num: s.avgPublicHygiene + '%', lbl: 'Avg passive public hygiene (Tier 1)' },
      { num: s.avgCoveragePct + '%', lbl: 'Avg rubric verified so far' }
    ];
    cards.forEach(function (c) {
      bar.appendChild(el('div', { className: 'stat' }, [
        el('div', { className: 'num', text: c.num }),
        el('div', { className: 'lbl', text: c.lbl })
      ]));
    });
  }

  function buildIndexCopyText() {
    var list = filteredBanks();
    var pageUrl = UrlState.url(FIELDS, view);
    return AiCopy.build({
      intro: 'U.S. Bank Cybersecurity Readiness Index (Useful AI Lab) — observable customer-facing account-takeover protections across ' + list.length + ' U.S. banks.',
      url: pageUrl,
      blocks: [
        {
          heading: 'Current comparison (' + list.length + ' of ' + DATA.banks.length + ' banks, sorted by ' + view.sort + ')',
          lines: [
            'Scanned: ' + DATA.scannedDate + ' | Open feeds fetched: ' + DATA.feedsFetchedDate + ' | Rubric v' + DATA.rubricVersion
          ],
          table: {
            head: ['Bank', 'FDIC CERT', 'Score /100', 'Public Hygiene', 'Best Login Factor', 'Strictest Enforceable Policy', 'Coverage', 'Weakest-Link Cap'],
            rows: list.map(function (b) {
              return [
                b.brand,
                b.cert,
                b.score + '/100',
                b.publicHygieneScore + '%',
                b.bestFactorShort,
                b.strictestEnforceablePolicy,
                b.coveragePct + '%',
                b.capsApplied.length ? b.capsApplied.map(function (c) { return c.label; }).join('; ') : 'None'
              ];
            }),
            total: list.length,
            noun: 'banks'
          }
        }
      ],
      sources: [
        'FDIC BankFind Suite (Public Domain), ' + DATA.feedsFetchedDate,
        '2FA Directory & Passkeys Directory (CC-BY-4.0), ' + DATA.feedsFetchedDate,
        'disclose.io (CC0-1.0) & bounty-targets-data (MIT), ' + DATA.feedsFetchedDate,
        'Strictly passive public DNS/TLS/HTTPS/.well-known scans, ' + DATA.scannedDate
      ],
      caveats: [
        'Measures observable customer-facing protections and public technical hygiene, not internal bank security operations or financial safety.',
        'Unknown behind-the-login policies (disabling SMS fallback, transfer lockdowns, KBA recovery) are left unverified (0 pts) rather than guessed; check Coverage %.'
      ],
      question: 'Which banks in this list have the strongest verified account-takeover protections, and what are the most important unverified gaps to check before choosing one?'
    });
  }

  function buildBankCopyText(b) {
    var pageUrl = UrlState.url(FIELDS, view);
    var blocks = [
      {
        heading: b.brand + ' (' + b.legalName + ')',
        lines: [
          'FDIC CERT: ' + b.cert + ' | Federal Reserve RSSD ID: ' + b.fedRssd + ' | Domain: ' + b.domain + ' | Assets: ' + formatAssets(b),
          'Overall Verified Score: ' + b.score + '/100 (Uncapped: ' + b.uncappedScore + '/100) | Passive Public Hygiene: ' + b.publicHygieneScore + '% | Data Coverage: ' + b.coveragePct + '%',
          'Best Login Factor: ' + b.bestFactorLabel,
          'Strictest Enforceable Policy: ' + b.strictestEnforceablePolicy,
          b.capsApplied.length ? ('Caps Applied: ' + b.capsApplied.map(function (c) { return c.label + ' — ' + c.reason; }).join(' ')) : 'Caps Applied: None',
          'Plain-English Gap Summary: ' + b.gapSummary
        ]
      }
    ];
    DATA.areas.forEach(function (areaMeta) {
      var a = b.areas[areaMeta.id];
      blocks.push({
        heading: areaMeta.name + ' (' + a.score + '/' + a.maxPoints + ')',
        table: {
          head: ['Check', 'Pts', 'Tier', 'Observation / Citation'],
          rows: a.checks.map(function (c) {
            return [
              c.label,
              c.points + '/' + c.maxPoints,
              (TIER_LABELS[c.tier] || TIER_LABELS.unverified).text,
              c.summary + (c.quote ? ' | Quote: "' + c.quote + '"' : '') + (c.sourceUrl ? ' (' + c.sourceUrl + ')' : '')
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
        'FDIC BankFind Suite (' + DATA.feedsFetchedDate + ')',
        'Strictly passive DNS/TLS/HTTPS/.well-known scan (' + b.scannedDate + ')',
        '2FA Directory / Passkeys Directory / disclose.io / cited public policies'
      ],
      caveats: [
        'Observable customer-facing account-takeover protections only, not internal security operations or financial solvency.',
        'Checks marked Unverified are behind the login and have not yet been independently verified.'
      ],
      question: 'Explain ' + b.brand + '\'s strongest protections, its weakest-link gaps, and what specific settings a customer should check inside their account.'
    });
  }

  function renderBankDetail() {
    var box = document.getElementById('bankDetail');
    if (!view.bank) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    var b = DATA.banks.find(function (x) { return x.cert === view.bank; });
    if (!b) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    box.hidden = false;
    box.innerHTML = '';

    var head = el('div', { className: 'detail-head' }, [
      el('div', null, [
        el('h2', { text: b.brand }),
        el('div', { className: 'note', text: b.legalName + ' · FDIC CERT ' + b.cert + ' · Fed RSSD ' + b.fedRssd + (b.city ? ' · ' + b.city + ', ' + b.state : '') + (b.regulator ? ' · Regulator: ' + b.regulator : '') + ' · Assets: ' + formatAssets(b) }),
        el('div', { className: 'note' }, [
          'Consumer domain: ',
          el('code', { text: b.domain }),
          ' · Passive scan: ' + (b.scannedDate || '—')
        ])
      ]),
      el('button', {
        type: 'button',
        className: 'ghost small',
        text: 'Close details ×',
        onClick: function () {
          view.bank = null;
          UrlState.sync(FIELDS, view, { push: true });
          renderAll();
        }
      })
    ]);
    box.appendChild(head);

    var kpis = el('div', { className: 'detail-kpis' }, [
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Verified Score' }),
        el('div', { className: 'v', text: b.score + ' / 100' }),
        el('div', { className: 's', text: b.uncappedScore !== b.score ? ('Uncapped: ' + b.uncappedScore + '/100') : ('Coverage: ' + b.coveragePct + '% of rubric verified') })
      ]),
      el('div', { className: 'detail-kpi' }, [
        el('div', { className: 'k', text: 'Passive Public Hygiene' }),
        el('div', { className: 'v', text: b.publicHygieneScore + '%' }),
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
        el('div', { className: 's', text: 'Weakest path an attacker can still target' })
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

    DATA.areas.forEach(function (areaMeta) {
      var area = b.areas[areaMeta.id];
      var pct = area.maxPoints > 0 ? Math.round((area.score / area.maxPoints) * 100) : 0;
      var det = el('details', { className: 'area-card', open: '' });
      det.appendChild(el('summary', null, [
        el('span', { text: areaMeta.name }),
        el('span', { className: 'note', text: areaMeta.standards.join(' · ') }),
        el('span', { className: 'area-score', text: area.score + ' / ' + area.maxPoints })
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
          el('span', { className: 'check-pts', text: c.points + ' / ' + c.maxPoints })
        ]));
        row.appendChild(el('div', null, c.summary));
        var meta = el('div', { className: 'check-meta' }, [
          el('span', { className: 'tier ' + tierInfo.cls, text: tierInfo.text })
        ]);
        if (c.source) meta.appendChild(el('span', { text: c.source }));
        if (c.sourceUrl) {
          meta.appendChild(el('a', { href: c.sourceUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Source ↗' }));
        }
        if (c.verifiedDate) meta.appendChild(el('span', { text: 'Checked ' + c.verifiedDate }));
        row.appendChild(meta);
        if (c.quote) row.appendChild(el('blockquote', { className: 'quote', text: '“' + c.quote + '”' }));
        if (c.raw) row.appendChild(el('pre', { className: 'raw-rec', text: c.raw }));
        list.appendChild(row);
      });
      det.appendChild(list);
      box.appendChild(det);
    });

    var qBank = encodeURIComponent(b.brand + ' (FDIC CERT ' + b.cert + ')');
    box.appendChild(el('div', { className: 'detail-actions' }, [
      el('a', {
        className: 'btn ghost',
        href: 'https://github.com/dcreey/bank-security-index/issues/new?template=bank-correction.yml&title=' + encodeURIComponent('[Correction] ' + b.brand) + '&bank=' + qBank,
        target: '_blank',
        rel: 'noopener noreferrer',
        text: 'Submit bank correction (Tier 2) ↗'
      }),
      el('a', {
        className: 'btn ghost',
        href: 'https://github.com/dcreey/bank-security-index/issues/new?template=customer-report.yml&title=' + encodeURIComponent('[Customer Report] ' + b.brand) + '&bank=' + qBank,
        target: '_blank',
        rel: 'noopener noreferrer',
        text: 'Report behind-the-login control (Tier 3) ↗'
      })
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

  function renderTable() {
    var list = filteredBanks();
    var body = document.getElementById('banksBody');
    var meta = document.getElementById('resultMeta');
    meta.textContent = 'Showing ' + list.length + ' of ' + DATA.banks.length + ' U.S. banks · Click any bank for full 6-area evidence, raw DNS/TLS records, and citations.';
    body.innerHTML = '';

    if (!list.length) {
      body.appendChild(el('tr', null, el('td', { colspan: '7', className: 'muted', text: 'No banks match the current filters.' })));
      return;
    }

    list.forEach(function (b) {
      var openBank = function () {
        view.tab = 'index';
        view.bank = b.cert;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
        var det = document.getElementById('bankDetail');
        if (det && det.scrollIntoView) det.scrollIntoView({ behavior: 'smooth', block: 'start' });
      };

      var tr = el('tr', { className: view.bank === b.cert ? 'selected' : '' }, [
        el('td', null, [
          el('button', { type: 'button', className: 'bank-name-btn', text: b.brand, onClick: openBank }),
          el('span', { className: 'subline', text: 'CERT ' + b.cert + ' · ' + b.domain + ' · ' + formatAssets(b) })
        ]),
        el('td', { className: 'n' }, [
          el('span', { className: 'score-pill ' + scoreClass(b.score), text: String(b.score) }),
          b.capsApplied.length ? el('span', { className: 'subline', text: 'capped' }) : null
        ]),
        el('td', { className: 'n', text: b.publicHygieneScore + '%' }),
        el('td', null, [
          el('span', { className: 'badge ' + factorBadgeClass(b.bestFactor), text: b.bestFactorShort })
        ]),
        el('td', null, [
          el('span', { className: 'badge ' + enforceableBadgeClass(b.strictestEnforceableStatus), text: b.strictestEnforceablePolicy }),
          b.capsApplied.length ? el('span', { className: 'badge bad', text: b.capsApplied[0].label }) : null
        ]),
        el('td', { className: 'n', text: b.coveragePct + '%' }),
        el('td', null, [
          el('button', {
            type: 'button',
            className: view.bank === b.cert ? 'small' : 'ghost small',
            text: view.bank === b.cert ? 'Viewing' : 'Inspect',
            onClick: openBank
          })
        ])
      ]);
      body.appendChild(tr);
    });
  }

  function renderMethodology() {
    var tbody = document.getElementById('rubricBody');
    tbody.innerHTML = '';
    (DATA.areas || Scoring.AREAS).forEach(function (a) {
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
    document.getElementById('typeSelect').value = view.type;
    document.getElementById('factorSelect').value = view.factor;
    document.getElementById('sortSelect').value = view.sort;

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
      if (indexAiBox) indexAiBox.update();
    }
  }

  function wireEvents() {
    document.querySelectorAll('nav .links a[data-tab]').forEach(function (a) {
      a.addEventListener('click', function (ev) {
        ev.preventDefault();
        view.tab = a.getAttribute('data-tab');
        if (view.tab !== 'index') view.bank = null;
        UrlState.sync(FIELDS, view, { push: true });
        renderAll();
      });
    });

    document.getElementById('qInput').addEventListener('input', function (ev) {
      view.q = ev.target.value;
      UrlState.sync(FIELDS, view);
      renderTable();
      if (indexAiBox) indexAiBox.update();
    });

    ['typeSelect', 'factorSelect', 'sortSelect'].forEach(function (id) {
      var key = id.replace('Select', '');
      document.getElementById(id).addEventListener('change', function (ev) {
        view[key] = ev.target.value;
        UrlState.sync(FIELDS, view);
        renderTable();
        if (indexAiBox) indexAiBox.update();
      });
    });

    document.getElementById('resetBtn').addEventListener('click', function () {
      view = { tab: 'index', q: '', type: 'all', factor: 'all', sort: 'score', bank: null };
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
        renderStats();
        renderMethodology();
        renderTable();
        var aiHost = document.getElementById('indexAiCopy');
        indexAiBox = AiCopy.box({
          site: 'U.S. Bank Cybersecurity Readiness Index',
          url: UrlState.url(FIELDS, view),
          question: 'Compare these U.S. banks on account-takeover protection and highlight the weakest-link gaps.',
          get: function () { return buildIndexCopyText(); }
        });
        aiHost.appendChild(indexAiBox);
        document.getElementById('footerDates').textContent =
          'Rubric v' + DATA.rubricVersion + ' · Passive scans: ' + DATA.scannedDate +
          ' · Open feeds: ' + DATA.feedsFetchedDate + ' · Policies audited: ' + DATA.policiesAuditedDate;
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
