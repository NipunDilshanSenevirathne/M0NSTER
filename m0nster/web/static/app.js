/* M0NSTER dashboard - vanilla JS, no build step.
   Everything that comes from the API (and therefore possibly from a target) is rendered
   as text nodes: no innerHTML with dynamic data anywhere. The only markup strings are the
   static icon bodies from icons.js. */
'use strict';
(() => {
  // ================================================================== helpers
  const $ = (s, el = document) => el.querySelector(s);
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const SVGNS = 'http://www.w3.org/2000/svg';
  const ICONS = window.M0N_ICONS || {};
  const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');

  function icon(name, cls) {
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('class', cls ? `ic ${cls}` : 'ic');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '1.9');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('stroke-linejoin', 'round');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('focusable', 'false');
    s.innerHTML = ICONS[name] || ICONS.layers || ''; // static, trusted markup from icons.js
    return s;
  }

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (k === 'value') el.value = v;
        else if (k === 'checked') el.checked = !!v;
        else if (v === true) el.setAttribute(k, '');
        else el.setAttribute(k, String(v));
      }
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  // replaceChildren() turns null into the text "null" and arrays into strings: flatten and drop empties first
  const put = (el, ...kids) => { el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false)); return el; };
  const txt = (v) => (v == null ? '' : String(v));
  const short = (s, n = 90) => { s = txt(s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const clock = (ts) => { if (!ts) return ''; const d = new Date(ts * 1000); return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }); };
  const when = (ts) => { if (!ts) return ''; const d = new Date(ts * 1000); return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }); };
  const ago = (ts) => { if (!ts) return ''; const s = Math.max(0, Date.now() / 1000 - ts); if (s < 60) return `${s | 0}s ago`; if (s < 3600) return `${(s / 60) | 0}m ago`; if (s < 86400) return `${(s / 3600) | 0}h ago`; return `${(s / 86400) | 0}d ago`; };
  const pretty = (o) => { try { return JSON.stringify(o, null, 2); } catch { return txt(o); } };
  const parseJSON = (s, fallback) => { try { return JSON.parse(s); } catch { return fallback; } };
  const statusClass = (st) => (st == null ? 'st-x' : `st-${String(st)[0]}`);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || `${one}s`}`;
  const WINDOW_NAME = { five_hour: '5-hour window', seven_day: 'Weekly window', seven_day_opus: 'Weekly Opus', seven_day_sonnet: 'Weekly Sonnet', seven_day_oauth_apps: 'Weekly apps', seven_day_overage_included: 'Weekly (with extra usage)', overage: 'Extra usage' };
  // resets arrive as epoch seconds (live events) or ISO strings (plan usage probe)
  const resetText = (r) => { const d = typeof r === 'number' ? new Date(r * 1000) : new Date(r); return isNaN(d) ? txt(r) : d.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }); };

  async function api(path, { method = 'GET', body } = {}) {
    const opts = { method, headers: {}, credentials: 'same-origin' };
    if (method !== 'GET') {
      opts.headers['X-M0N'] = '1';
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body || {});
    }
    const r = await fetch(path, opts);
    if (r.status === 401) { location.href = '/'; throw new Error('Session expired. Open the link printed by m0n ui.'); }
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    if (!r.ok) throw new Error((data && data.error) || `Request failed (${r.status})`);
    return data;
  }
  const post = (path, body) => api(path, { method: 'POST', body });

  const TOAST_ICON = { info: 'info', ok: 'ok', error: 'bad', warn: 'warn' };
  function toast(msg, kind = 'info', ms = 4200) {
    const t = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, icon(TOAST_ICON[kind] || 'info'), h('div', null, msg));
    $('#toasts').append(t);
    setTimeout(() => t.remove(), ms);
  }
  async function act(fn, okMsg) {
    try { const r = await fn(); if (okMsg) toast(okMsg, 'ok'); return r; } catch (e) { toast(e.message || String(e), 'error', 6500); return null; }
  }

  // ================================================================== global state
  const G = { ov: null, cleanup: null, route: '', models: null, sessions: [], lastEvent: 0, sse: null, next: {}, notes: [], unread: 0, seen: new Set() };
  const take = (k) => { const v = G.next[k]; delete G.next[k]; return v; };

  const NAV = [
    ['Watch', [['command', 'Command center'], ['hunt', 'Hunt'], ['console', 'Console'], ['approvals', 'Approvals']]],
    ['Prove', [['evidence', 'Evidence'], ['verdicts', 'Verdicts'], ['findings', 'Findings'], ['ledger', 'Closed ground'], ['noise', 'Noise gate']]],
    ['Map', [['scope', 'Scope lock'], ['recon', 'Recon & assets']]],
    ['Tune', [['models', 'Model Studio'], ['agents', 'Agents & skills'], ['knowledge', 'Knowledge'], ['settings', 'Rules of engagement']]],
    ['Trust', [['audit', 'Audit & compliance'], ['about', 'About']]],
  ];
  const META = {};
  for (const [group, items] of NAV) for (const [id, label] of items) META[id] = { group, label };

  function renderNav() {
    const nav = $('#nav');
    put(nav, ...NAV.map(([group, items]) => h('div', { class: 'nav-group', role: 'group', 'aria-labelledby': `ng-${group}` },
      h('div', { class: 'nav-h', id: `ng-${group}` }, group),
      items.map(([id, label]) => h('a', { class: 'nav-item', href: `#/${id}`, id: `nav-${id}` }, icon(id), h('span', null, label))))));
    markNav();
  }
  function markNav() {
    for (const a of document.querySelectorAll('.nav-item')) {
      if (a.id === `nav-${G.route}`) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    }
  }
  function setBadge(id, n, hot = false, label = '') {
    const a = $(`#nav-${id}`);
    if (!a) return;
    let b = a.querySelector('.badge');
    if (!n) { if (b) b.remove(); return; }
    if (!b) { b = h('span', { class: 'badge' }); a.append(b); }
    b.textContent = n;
    b.classList.toggle('hot', hot);
    if (label) b.setAttribute('aria-label', label);
  }
  function setCrumbs(name, arg) {
    const m = META[name] || { group: 'M0NSTER', label: name };
    const c = $('#crumbs');
    put(c, h('span', { class: 'root' }, m.group), icon('right'),
      arg ? [h('a', { href: `#/${name}` }, m.label), icon('right'), h('strong', null, short(arg, 40))] : h('strong', { 'aria-current': 'page' }, m.label));
    document.title = `${arg ? `${short(arg, 30)} | ` : ''}${m.label} | M0NSTER`;
  }

  // ================================================================== theme
  const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const themePref = () => document.documentElement.dataset.themePref || 'light';
  function applyTheme(pref) {
    const dark = pref === 'dark' || (pref === 'system' && darkQuery && darkQuery.matches);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document.documentElement.dataset.themePref = pref;
    const meta = $('meta[name="theme-color"]');
    if (meta) meta.content = dark ? '#242526' : '#ffffff';
  }
  function setTheme(pref) {
    try { localStorage.setItem('m0n-theme', pref); } catch { /* storage blocked: applies for this visit */ }
    applyTheme(pref);
  }
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener('change', () => { if (themePref() === 'system') applyTheme('system'); });

  // ================================================================== chrome: engagement card, cage strip, kill switch
  const programText = (ov) => {
    const p = (ov && ov.program) || {};
    return [txt(p.name), txt(p.platform)].filter(Boolean).join(' on ') || 'No program set';
  };
  function cell(label, value, onclick, title) {
    return h('button', { class: 'cell', type: 'button', onclick, title: title || label }, h('span', { class: 'cell-k' }, label), h('span', { class: 'cell-v' }, value));
  }
  function renderChrome() {
    const ov = G.ov;
    const ec = $('#eng-card');
    put(ec, h('span', { class: 'ec-ic' }, icon('scope')), h('span', null, h('strong', null, ov ? txt(ov.name) || 'Engagement' : 'Connecting to the daemon'), h('small', null, ov ? programText(ov) : 'Waiting for the first answer')));
    ec.title = ov ? `Engagement ${txt(ov.name)}: open the rules of engagement` : '';

    const strip = $('#strip');
    if (!ov) { put(strip, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Reading the cage')); }
    else {
      const lock = ov.lock;
      const plan = ov.plan;
      const util = plan && typeof plan.used === 'number' ? plan.used : null;
      put(strip, 
        cell('Scope lock', lock ? [h('span', { class: 'dot ok' }), h('span', { class: 'mono' }, lock.sha.slice(0, 12))] : [h('span', { class: 'dot bad' }), 'Not confirmed'], () => go('scope'),
          lock ? 'Scope is pinned by its SHA-256. Open the scope lock.' : 'Nothing can be tested until a human confirms scope'),
        cell('Testing window', [h('span', { class: `dot ${ov.window.ok ? 'ok' : 'bad'}` }), short(ov.window.text, 34)], () => go('settings')),
        cell('Autonomy', [h('span', { class: 'dot info' }), txt(ov.autonomy)], () => go('settings')),
        cell('Cage', [h('span', { class: `dot ${ov.cage === 'sandbox' ? 'ok' : 'warn'}` }), ov.cage === 'sandbox' ? 'OS sandbox' : 'Hook mode'], () => go('audit'),
          ov.cage === 'sandbox' ? 'Bash egress is routed through the gate by the OS sandbox' : 'No OS sandbox on this machine: hooks enforce the policy'),
        cell(util == null ? 'Plan usage' : WINDOW_NAME[plan.window] || 'Plan usage', util == null ? 'Not reported yet' : [h('span', { class: `meter${util >= 0.85 ? ' hot' : ''}` }, h('i', { style: { width: `${Math.min(100, util * 100).toFixed(0)}%` } })), `${(util * 100).toFixed(0)}%`], () => go('models'),
          util == null ? 'Refresh it in Model Studio, or start a mission: Claude Code reports your plan windows as it works' : `${plan.source === 'live' ? 'Reported live by Claude Code' : 'From the last refresh in Model Studio'}${plan.resets ? `, resets ${resetText(plan.resets)}` : ''}`),
        cell('Gate', [h('span', { class: 'num' }, `${ov.counts.allowed} allowed`), h('span', { class: 'sep' }, '/'), h('span', { class: 'num deny' }, `${ov.counts.denied} denied`)], () => go('evidence')),
        ov.autopilot
          ? cell('Autopilot', [h('span', { class: 'dot bad blink' }), 'Unattended'], () => go('console'), 'Approvals are auto-resolving. Open the Console to stop.')
          : cell('Approvals', ov.counts.approvals ? [h('span', { class: 'dot warn' }), `${ov.counts.approvals} waiting`] : [h('span', { class: 'dot' }), 'None waiting'], () => go('approvals')),
      );
    }
    renderAutopilotChrome(ov);

    const kill = $('#kill');
    const killed = !!(ov && ov.killed);
    kill.className = `kill${killed ? ' engaged' : ''}`;
    put(kill, icon('power'), h('span', { class: 'label' }, killed ? 'Release kill switch' : 'Kill switch'));
    kill.setAttribute('aria-label', killed ? 'Release the kill switch' : 'Engage the kill switch and stop all target traffic');
    kill.title = killed ? 'The gate refuses all traffic. Click to release it.' : 'Stop all target traffic now';

    const foot = $('#sidebar-foot');
    const sandbox = ov && ov.cage === 'sandbox';
    put(foot, 
      ov ? h('a', { class: `cage-card${sandbox ? '' : ' warn'}`, href: '#/audit' }, h('span', { class: 'cc-ic' }, icon(sandbox ? 'shield' : 'warn')),
        h('span', null, h('strong', null, sandbox ? 'OS sandbox cage' : 'Hook mode cage'), h('small', null, sandbox ? 'Bash egress goes through the gate' : 'No OS sandbox on this machine'))) : null,
      h('a', { class: 'made-by', href: '#/about' }, `M0NSTER ${ov ? txt(ov.version) : ''} by Nipun Dilshan Senevirathne`));
    updateBell();
  }
  function renderAutopilotChrome(ov) {
    const ap = ov && ov.autopilot;
    const btn = $('#autopilot');
    btn.className = `autopilot-btn${ap ? ' on' : ''}`;
    btn.setAttribute('aria-pressed', String(!!ap));
    put(btn, icon('autopilot'), h('span', { class: 'label' }, ap ? 'Autopilot on' : 'Autopilot'));
    btn.title = ap ? 'Unattended mode is on: approvals auto-resolve. Click to turn off.' : 'Turn on unattended mode: no approval prompts during long runs';
    const banner = $('#autopilot-banner');
    if (!ap) { banner.hidden = true; put(banner); return; }
    const until = ap.until ? ` until ${when(ap.until)}` : ' with no time limit';
    const camp = (ap.settings && ap.settings.campaign) ? ' Campaign is driving missions.' : '';
    banner.hidden = false;
    put(banner, icon('autopilot'),
      h('span', { class: 'grow' }, h('b', null, 'Autopilot is on'), ` — approvals resolve automatically${until}. The scope lock still blocks anything out of scope.${camp}`),
      h('button', { class: 'btn sm ghost-light', type: 'button', onclick: () => go('console') }, 'Open Console'),
      h('button', { class: 'btn sm light', type: 'button', onclick: disengageAutopilot }, 'Turn off'));
  }
  async function engageAutopilot() {
    const dlg = $('#modal');
    return new Promise((resolve) => {
      let settled = false;
      const done = (v) => { if (settled) return; settled = true; if (dlg.open) dlg.close(); resolve(v); };
      const hours = h('input', { type: 'number', min: '0', step: '0.5', value: '0', 'aria-label': 'Hours' });
      const camp = h('input', { type: 'checkbox' });
      const confirmBtn = h('button', { class: 'btn solid-danger', type: 'submit' }, icon('autopilot'), 'Engage Autopilot');
      const form = h('form', { method: 'dialog' },
        h('div', { class: 'm-h' }, h('h2', { id: 'modal-title' }, 'Engage Autopilot'), h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: () => done(null) }, icon('x'))),
        h('div', { class: 'm-b' },
          h('p', null, 'Unattended mode: the daemon auto-approves what the agents request, so a long run never stops for you. Every auto-approval is still sealed in the audit chain, the scope lock still blocks out-of-scope traffic, and the kill switch still works.'),
          callout('warn', 'Use this only on systems you own or are authorised to test for long sessions.'),
          field(h('span', null, 'Auto-disengage after (hours) ', h('span', { class: 'hint' }, '0 = no time limit')), hours),
          h('label', { class: 'check' }, camp, h('span', null, 'Also run the unattended campaign: recon, then hunt the ranked surface, then validate, on its own'))),
        h('div', { class: 'm-f' }, h('button', { class: 'btn ghost', type: 'button', onclick: () => done(null) }, 'Cancel'), confirmBtn));
      form.addEventListener('submit', (e) => { e.preventDefault(); done({ hours: Number(hours.value) || 0, campaign: camp.checked }); });
      dlg.onclose = () => done(null);
      put(dlg, form);
      dlg.showModal();
      hours.focus();
    }).then(async (res) => {
      if (res == null) return;
      await act(() => post('/api/autopilot', { op: 'on', hours: res.hours, campaign: res.campaign }),
        res.campaign ? 'Autopilot on with campaign. It will hunt on its own.' : 'Autopilot on. Approvals auto-resolve.');
      refreshOverview();
    });
  }
  async function disengageAutopilot() {
    await act(() => post('/api/autopilot', { op: 'off' }), 'Autopilot off. Approvals wait for you again.');
    refreshOverview();
  }

  async function engageKill() {
    const reason = await askDialog({
      title: 'Engage the kill switch', danger: true, confirm: 'Engage kill switch',
      text: 'The gate refuses every target request until you release it. Missions keep running, but nothing they send reaches a target.',
      input: { label: 'Reason (sealed into the audit chain)', value: 'operator stop', required: true },
    });
    if (reason == null) return;
    await act(() => post('/api/kill', { reason }), 'Kill switch engaged. The gate refuses all traffic.');
    refreshOverview();
  }
  async function releaseKill() {
    const ok = await askDialog({ title: 'Release the kill switch?', text: 'Gate traffic resumes under the scope lock and the rules of engagement.', confirm: 'Release kill switch' });
    if (!ok) return;
    await act(() => post('/api/release'), 'Kill switch released');
    refreshOverview();
  }

  async function refreshOverview() {
    try {
      G.ov = await api('/api/overview');
      renderChrome();
      setBadge('approvals', G.ov.counts.approvals, true, `${G.ov.counts.approvals} waiting`);
      const fs = (G.ov.findings || {}).by_status || {};
      const n = (fs.confirmed || 0) + (fs.ready || 0);
      setBadge('findings', n, false, `${n} confirmed or signed off`);
      if (!G.notesSeeded) {
        G.notesSeeded = true;
        for (const ev of [...(G.ov.events || [])].reverse()) addNote(ev, false);
      }
    } catch (e) { /* the chrome keeps its last state */ }
  }

  // ================================================================== notifications
  const NOTE_KINDS = new Set(['approval.pending', 'approval.expired', 'approval.forged', 'finding.confirmed', 'finding.signoff', 'kill', 'kill.released',
    'pause', 'resume', 'model.switch', 'plan.limit', 'health.halt', 'injection.detected', 'oob.hit', 'scope.locked', 'job.error', 'oob.error', 'hint.rejected',
    'autopilot.on', 'autopilot.off', 'autopilot.forged', 'campaign.mission']);
  const KIND_LABEL = {
    'approval.pending': 'Approval needed', 'approval.expired': 'Approval expired', 'approval.forged': 'Forged approval refused',
    'finding.confirmed': 'Finding confirmed', 'finding.signoff': 'Finding signed off', kill: 'Kill switch engaged', 'kill.released': 'Kill switch released',
    pause: 'Engagement paused', resume: 'Engagement resumed', 'model.switch': 'Model switched', 'plan.limit': 'Plan limit', 'health.halt': 'Host halted',
    'injection.detected': 'Prompt injection detected', 'oob.hit': 'Out-of-band interaction', 'scope.locked': 'Scope locked', 'job.error': 'Job failed',
    'oob.error': 'Out-of-band listener stopped', 'hint.rejected': 'Operator note refused',
    'autopilot.on': 'Autopilot engaged', 'autopilot.off': 'Autopilot disengaged', 'autopilot.forged': 'Forged autopilot refused',
    'campaign.mission': 'Campaign mission started',
  };
  const NOTE_ROUTE = { approval: 'approvals', finding: 'findings', kill: 'command', pause: 'command', resume: 'command', model: 'models', plan: 'models',
    health: 'settings', injection: 'audit', oob: 'verdicts', scope: 'scope', job: 'recon', hint: 'settings', autopilot: 'console', campaign: 'console' };
  const LEVEL_TONE = { info: ['blue', 'activity'], success: ['green', 'ok'], warn: ['amber', 'warn'], error: ['red', 'bad'], critical: ['red', 'siren'] };
  const isNote = (ev) => NOTE_KINDS.has(ev.kind) && !(ev.kind === 'plan.limit' && ev.level === 'info');
  function addNote(ev, unread = true) {
    if (!ev || !isNote(ev) || G.seen.has(ev.id)) return;
    G.seen.add(ev.id);
    G.notes.unshift(ev);
    if (G.notes.length > 60) G.notes.length = 60;
    if (unread) { G.unread++; updateBell(); }
  }
  function updateBell() {
    const bell = $('#bell');
    const n = ((G.ov && G.ov.counts.approvals) || 0) + G.unread;
    put(bell, icon('bell'), n ? h('span', { class: 'count', 'aria-hidden': 'true' }, n > 99 ? '99+' : n) : null);
    bell.setAttribute('aria-label', n ? `Notifications, ${n} new` : 'Notifications');
  }
  function noteItem(ev) {
    const [tone, ic] = LEVEL_TONE[ev.level] || LEVEL_TONE.info;
    const route = NOTE_ROUTE[String(ev.kind).split('.')[0]] || 'command';
    return h('a', { class: 'pop-item', href: `#/${route}` }, h('span', { class: `tone sm ${tone}` }, icon(ic)),
      h('span', null, h('b', null, KIND_LABEL[ev.kind] || txt(ev.kind)), h('span', { class: 'txt' }, short(ev.summary, 150)), h('span', { class: 'when' }, ago(ev.ts))));
  }
  function renderNotif(pop) {
    G.unread = 0;
    updateBell();
    const n = (G.ov && G.ov.counts.approvals) || 0;
    const items = [];
    if (n) items.push(h('a', { class: 'pop-item', href: '#/approvals' }, h('span', { class: 'tone sm amber' }, icon('approvals')),
      h('span', null, h('b', null, `${plural(n, 'approval')} waiting for you`), h('span', { class: 'txt' }, 'Unanswered requests are denied when they time out.'))));
    for (const ev of G.notes.slice(0, 30)) items.push(noteItem(ev));
    put(pop, h('div', { class: 'pop-h' }, h('h2', null, 'Notifications')),
      items.length ? items : h('div', { class: 'pop-empty' }, 'Nothing needs you right now. Approvals, confirmed findings, plan limits and kill switch changes show up here.'),
      h('div', { class: 'menu-sep' }), menuItem('activity', 'Open the live log', '#/command'));
  }
  function menuItem(ic, label, href, onclick) {
    const kids = [h('span', { class: 'mi-ic' }, icon(ic)), h('span', null, label)];
    return href ? h('a', { class: 'menu-item', href }, kids) : h('button', { class: 'menu-item', type: 'button', onclick }, kids);
  }
  function renderMenu(pop) {
    const ov = G.ov;
    put(pop, 
      h('div', { class: 'menu-head' }, h('span', { class: 'brand-tile' }, h('img', { src: '/static/brand/emblem-128.webp', alt: '', width: 34, height: 34 })),
        h('span', null, h('strong', null, ov ? txt(ov.name) || 'Engagement' : 'Engagement'), h('small', null, programText(ov)))),
      menuItem('settings', 'Rules of engagement', '#/settings'),
      menuItem('models', 'Model Studio', '#/models'),
      menuItem('audit', 'Audit & compliance', '#/audit'),
      h('div', { class: 'menu-sep' }),
      h('div', { class: 'menu-theme' }, h('span', { id: 'theme-h' }, 'Display'), seg([['light', 'Light'], ['dark', 'Dark'], ['system', 'System']], themePref(), (v) => setTheme(v), 'Display theme')),
      h('div', { class: 'menu-sep' }),
      menuItem('about', 'About M0NSTER', '#/about'),
      menuItem('keyboard', `Search and shortcuts (${isMac ? '⌘' : 'Ctrl'} K)`, null, () => { closePops(); openPalette(); }));
  }
  const POPS = () => [[$('#bell'), $('#notif'), renderNotif], [$('#avatar'), $('#menu'), renderMenu]];
  function closePops(except) {
    for (const [btn, pop] of POPS()) {
      if (pop === except || pop.hidden) continue;
      pop.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
    }
  }
  function togglePop(btn, pop, render) {
    const opening = pop.hidden;
    closePops(opening ? pop : null);
    if (!opening) { pop.hidden = true; btn.setAttribute('aria-expanded', 'false'); return; }
    render(pop);
    pop.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
  }

  // ================================================================== events (SSE)
  const listeners = new Set();
  function setLive(on) {
    G.live = on;
    for (const el of document.querySelectorAll('.live-chip')) paintLive(el);
  }
  function paintLive(el) {
    el.className = `chip live-chip ${G.live ? 'ok' : 'warn'}`;
    put(el, h('span', { class: `dot ${G.live ? 'ok' : 'warn'}` }), G.live ? 'Live' : 'Reconnecting');
  }
  const liveChip = () => { const el = h('span'); paintLive(el); return el; };
  function startSSE() {
    if (G.sse) G.sse.close();
    const es = new EventSource('/api/stream');
    es.onopen = () => setLive(true);
    es.addEventListener('ev', (m) => {
      const ev = parseJSON(m.data, null);
      if (!ev) return;
      G.lastEvent = ev.id;
      for (const fn of listeners) { try { fn(ev); } catch (e) { /* ignore */ } }
      addNote(ev, true);
      if (ev.kind === 'approval.pending') { if (!(G.ov && G.ov.autopilot)) toast(`Approval needed: ${short(ev.summary, 120)}`, 'warn', 8000); refreshOverview(); }
      else if (ev.kind === 'kill' || ev.kind === 'kill.released' || ev.kind === 'pause' || ev.kind === 'resume') refreshOverview();
      else if (ev.kind === 'autopilot.on' || ev.kind === 'autopilot.off') refreshOverview();
      else if (ev.kind === 'finding.confirmed') toast(short(ev.summary, 140), 'ok', 7000);
      else if (ev.kind === 'models.changed' || ev.kind === 'model.switch') G.models = null;
    });
    es.onerror = () => setLive(false); // EventSource reconnects on its own
    G.sse = es;
  }

  // ================================================================== overlays: drawer, dialogs
  let drawerReturn = null;
  function openDrawer(title, body, actions) {
    const d = $('#drawer');
    const s = $('#scrim');
    if (d.hidden) drawerReturn = document.activeElement;
    put(d, 
      h('div', { class: 'drawer-h' }, h('h2', { id: 'drawer-title' }, title),
        h('div', { class: 'actions' }, actions || null, h('button', { class: 'icon-btn round', type: 'button', onclick: closeDrawer, 'aria-label': 'Close' }, icon('x')))),
      h('div', { class: 'drawer-b' }, body));
    d.hidden = false;
    s.hidden = false;
    d.dataset.state = 'closed';
    requestAnimationFrame(() => { d.dataset.state = 'open'; });
    d.focus();
  }
  function closeDrawer() {
    const d = $('#drawer');
    if (d.hidden) return;
    d.hidden = true;
    $('#scrim').hidden = true;
    if (drawerReturn && drawerReturn.isConnected) drawerReturn.focus();
    drawerReturn = null;
  }
  const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  $('#drawer').addEventListener('keydown', (e) => {
    if (e.key !== 'Tab') return;
    const f = [...e.currentTarget.querySelectorAll(FOCUSABLE)].filter((x) => x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0];
    const last = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === e.currentTarget)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });

  // A modal question with an optional text answer. Resolves to the text (or true), or null when cancelled.
  function askDialog({ title, text, input, confirm = 'Confirm', cancel = 'Cancel', danger = false }) {
    return new Promise((resolve) => {
      const dlg = $('#modal');
      let settled = false;
      const done = (v) => { if (settled) return; settled = true; if (dlg.open) dlg.close(); resolve(v); };
      const inp = input ? (input.multiline ? h('textarea', { rows: 3, placeholder: input.placeholder || '' }, input.value || '') : h('input', { value: input.value || '', placeholder: input.placeholder || '' })) : null;
      const ok = h('button', { class: `btn ${danger ? 'solid-danger' : 'primary'}`, type: 'submit' }, confirm);
      const form = h('form', { method: 'dialog' },
        h('div', { class: 'm-h' }, h('h2', { id: 'modal-title' }, title), h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: () => done(null) }, icon('x'))),
        h('div', { class: 'm-b' }, text ? h('p', null, text) : null, inp ? field(input.label, inp) : null),
        h('div', { class: 'm-f' }, h('button', { class: 'btn ghost', type: 'button', onclick: () => done(null) }, cancel), ok));
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        if (inp && input.required && !inp.value.trim()) { inp.focus(); return; }
        done(inp ? inp.value : true);
      });
      dlg.onclose = () => done(null);
      put(dlg, form);
      dlg.showModal();
      if (inp) { inp.focus(); inp.select(); } else ok.focus();
    });
  }

  // ================================================================== shared widgets
  const VERDICT_ORDER = ['CONFIRMED', 'DISPROVEN', 'UNRESOLVED', 'MAPPED'];
  const VCLS = { CONFIRMED: 'v-c', DISPROVEN: 'v-d', UNRESOLVED: 'v-u', MAPPED: 'v-m' };
  const vchip = (v) => h('span', { class: `chip v-${v}` }, txt(v));
  const sealChip = (s) => (s ? h('span', { class: 'chip ok', title: 'Sealed into the HMAC audit chain' }, icon('check'), 'Sealed') : h('span', { class: 'chip warn' }, 'Unsealed'));
  const cap = (s) => (typeof s === 'string' && s ? s.charAt(0).toUpperCase() + s.slice(1) : s);
  const chip = (label, cls) => h('span', { class: `chip${cls ? ` ${cls}` : ''}` }, cap(label));

  function pageHead(title, sub, ...actions) {
    return h('div', { class: 'page-h' }, h('div', null, h('h1', null, title), sub ? h('p', null, sub) : null), actions.length ? h('div', { class: 'actions' }, actions) : null);
  }
  function panel(title, sub, ...body) {
    return h('section', { class: 'panel' }, title ? h('div', { class: 'panel-h' }, h('div', null, h('h2', null, title), sub ? h('p', null, sub) : null)) : null, body);
  }
  function panelX(title, sub, actions, ...body) {
    return h('section', { class: 'panel' }, h('div', { class: 'panel-h' }, h('div', null, h('h2', null, title), sub ? h('p', null, sub) : null), actions ? h('div', { class: 'actions' }, actions) : null), body);
  }
  // static UI copy only: `code` spans become <code> elements (still text nodes inside)
  const rich = (text) => txt(text).split('`').map((part, i) => (i % 2 ? h('code', null, part) : part));
  function empty(title, text, action, ic) {
    return h('div', { class: 'empty' }, h('span', { class: 'tone slate' }, icon(ic || 'layers')), h('h3', null, title), text ? h('p', null, rich(text)) : null, action || null);
  }
  const CALLOUT_ICON = { info: 'info', good: 'ok', bad: 'bad', warn: 'warn' };
  function callout(kind, ...content) {
    return h('div', { class: `callout ${kind || 'info'}` }, icon(CALLOUT_ICON[kind] || 'info'), h('div', null, ...content));
  }
  function table(cols, rows, onRow, label) {
    const thead = h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col' }, c[0] || h('span', { class: 'sr-only' }, 'Actions')))));
    const tbody = h('tbody', null, rows.map((r) => {
      const tr = h('tr', { class: onRow ? 'click' : null, tabindex: onRow ? '0' : null }, cols.map((c) => {
        const content = c[1](r);
        const td = h('td', { class: c[2] || null }, c[2] && /\bclamp\b/.test(c[2]) ? h('div', { class: 'clampbox' }, content) : content);
        if (c[2] && /\b(url|clamp)\b/.test(c[2])) td.title = td.textContent; // full value on hover when it is cut
        return td;
      }));
      if (onRow) {
        tr.addEventListener('click', (e) => { if (!e.target.closest('a, button, select, input')) onRow(r); });
        tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === tr) onRow(r); });
      }
      return tr;
    }));
    return h('div', { class: 'tablewrap' }, h('table', { class: 't', 'aria-label': label || null }, thead, tbody));
  }
  function seg(options, value, onchange, label) {
    const wrap = h('div', { class: 'seg', role: 'group', 'aria-label': label || null });
    for (const [v, text] of options) {
      const b = h('button', { type: 'button', 'aria-pressed': String(v === value) }, text);
      b.addEventListener('click', () => { for (const x of wrap.children) x.setAttribute('aria-pressed', 'false'); b.setAttribute('aria-pressed', 'true'); onchange(v); });
      wrap.append(b);
    }
    return wrap;
  }
  function tabs(defs, initial) {
    const bar = h('div', { class: 'tabs', role: 'tablist' });
    const body = h('div', { role: 'tabpanel' });
    let cleanup = null;
    const show = async (id) => {
      if (cleanup) { try { cleanup(); } catch { /* */ } cleanup = null; }
      for (const b of bar.children) { const on = b.dataset.id === id; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; }
      put(body, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Loading'));
      const def = defs.find((d) => d[0] === id) || defs[0];
      try { const r = await def[2](body); if (typeof r === 'function') cleanup = r; } catch (e) { put(body, callout('bad', e.message || String(e))); }
    };
    for (const [id, label] of defs) bar.append(h('button', { type: 'button', role: 'tab', 'data-id': id, onclick: () => show(id) }, label));
    bar.addEventListener('keydown', (e) => {
      if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
      const btns = [...bar.children];
      const i = btns.indexOf(document.activeElement);
      if (i < 0) return;
      const next = btns[(i + (e.key === 'ArrowRight' ? 1 : -1) + btns.length) % btns.length];
      next.focus();
      show(next.dataset.id);
    });
    show(defs.some((d) => d[0] === initial) ? initial : defs[0][0]);
    return { el: h('div', null, bar, body), dispose: () => { if (cleanup) cleanup(); } };
  }
  function field(label, input, hint) { return h('label', { class: 'f' }, label, input, hint ? h('span', { class: 'hint' }, hint) : null); }
  function toggle(label, checked) {
    const input = h('input', { type: 'checkbox', role: 'switch', checked });
    return { input, el: h('label', { class: 'switch' }, h('span', null, label), input, h('span', { class: 'track', 'aria-hidden': 'true' })) };
  }
  function metric(ic, tone, label, value, sub, href) {
    return h('a', { class: 'panel metric', href }, h('span', { class: `tone ${tone}` }, icon(ic)),
      h('span', null, h('span', { class: 'metric-label' }, label), h('span', { class: 'metric-value num' }, String(value)), h('span', { class: 'metric-sub' }, sub)));
  }
  async function modelState(force) {
    if (!G.models || force) G.models = await api('/api/models');
    return G.models;
  }
  function modelOptions(ms, current, { allowEmpty = false, emptyLabel = 'Role default' } = {}) {
    const sel = h('select');
    if (allowEmpty) sel.append(h('option', { value: '' }, emptyLabel));
    const og1 = h('optgroup', { label: 'Aliases (follow the latest)' });
    for (const a of ms.registry.aliases) og1.append(h('option', { value: a.id, title: a.notes || '' }, a.label));
    const og2 = h('optgroup', { label: 'Exact versions' });
    for (const m of ms.registry.models) og2.append(h('option', { value: m.id }, `${m.label} (${m.id})`));
    sel.append(og1, og2);
    const cli = ms.cli && ms.cli.models;
    if (cli && cli.length) {
      const og3 = h('optgroup', { label: 'Offered to your account (Claude Code)' });
      for (const m of cli) og3.append(h('option', { value: m.value }, `${m.displayName || m.value} → ${m.resolvedModel || ''}`));
      sel.append(og3);
    }
    const known = [...sel.querySelectorAll('option')].some((o) => o.value === current);
    if (current && !known) sel.append(h('option', { value: current }, current));
    sel.value = current || '';
    return sel;
  }
  async function sessionNames() {
    try { const r = await api('/api/sessions'); G.sessions = r.sessions.map((s) => s.name); } catch { G.sessions = []; }
    return G.sessions;
  }
  function sessionSelect(names, value, withNone = true) {
    const sel = h('select');
    if (withNone) sel.append(h('option', { value: '' }, 'No session (anonymous)'));
    for (const n of names) sel.append(h('option', { value: n }, n));
    sel.value = value || '';
    return sel;
  }
  function headerLines(text) {
    return txt(text).split('\n').map((l) => l.trim()).filter((l) => l.includes(':')).map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  }
  async function waitJob(id, onTick) {
    for (let i = 0; i < 900; i++) {
      const j = await api(`/api/jobs/${id}`);
      if (onTick) onTick(j);
      if (j.status !== 'running') return j;
      await new Promise((r) => setTimeout(r, 1000));
    }
    throw new Error('job is still running - check the Jobs list');
  }
  const wordmark = () => h('span', { class: 'wordmark', 'aria-label': 'M0NSTER', role: 'img' }, 'M', h('span', { class: 'z', 'aria-hidden': 'true' }, '0'), 'NSTER');

  // ================================================================== the tank
  // Geometry is in fractions of the canvas so it survives resizes. Left of the membrane: the
  // monster and its tools. The membrane: the gate and the scope lock. Right: in-scope targets.
  const TANK_FONT = '"Inter", "Segoe UI", system-ui, sans-serif';
  class Tank {
    constructor(canvas, head) {
      this.c = canvas; this.ctx = canvas.getContext('2d'); this.head = head; this.topPx = 108;
      this.parts = []; this.splashes = []; this.hosts = new Map(); this.queue = [];
      this.stats = { pass: 0, deny: 0, out: 0 };
      this.alive = true; this.t = 0; this.pulse = 0; this.killed = false;
      this.motes = Array.from({ length: 26 }, () => ({ x: Math.random(), y: Math.random(), r: 0.8 + Math.random() * 1.6, s: 0.15 + Math.random() * 0.35, p: Math.random() * 6.28 }));
      this.emblem = new Image();
      this.emblem.onload = () => { if (reduceMotion) this.drawStatic(); };
      this.emblem.src = '/static/brand/emblem-256.webp';
      this.ro = new ResizeObserver(() => this.resize()); this.ro.observe(canvas);
      if (head) this.ro.observe(head); // the counters wrap on narrow screens and push the glass down
      this.resize();
      if (!reduceMotion) this.loop(); else this.drawStatic();
    }
    get top() { return this.topPx; }
    memX() { return this.w * 0.5; }
    resize() {
      const r = this.c.getBoundingClientRect(); const dpr = window.devicePixelRatio || 1;
      this.w = r.width; this.hh = r.height; this.c.width = Math.max(1, Math.round(r.width * dpr)); this.c.height = Math.max(1, Math.round(r.height * dpr));
      // the glass starts below the title block, whatever its wrapped height is
      if (this.head) this.topPx = Math.min(this.hh * 0.42, Math.max(84, this.head.offsetTop + this.head.offsetHeight + 16));
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (reduceMotion) this.drawStatic();
    }
    band(f) { const top = this.top; const bottom = this.hh - 46; return top + (bottom - top) * f; }
    emSize() { return Math.max(64, Math.min(178, (this.hh - 46 - this.top) * 0.95, this.memX() * 0.62)); }
    emX() { return this.memX() * 0.42; }
    emY() { return this.band(0.5); }
    setKilled(k) { this.killed = !!k; if (reduceMotion) this.drawStatic(); }
    hostSlot(host) {
      if (!this.hosts.has(host)) {
        const i = this.hosts.size;
        // golden-ratio spread inside the target zone
        this.hosts.set(host, { host, n: 0, glow: 0, fy: 0.1 + ((i * 0.618) % 1) * 0.8, fx: 0.76 + ((i * 0.382) % 1) * 0.14 });
      }
      return this.hosts.get(host);
    }
    add(item) {
      if (!item.allowed) this.stats.deny++; else if (item.layer === 'scope') this.stats.pass++; else this.stats.out++;
      if (reduceMotion) { if (item.allowed && item.layer === 'scope') this.hostSlot(item.host || '?').n++; this.drawStatic(); return; }
      if (this.queue.length < 300) this.queue.push(item);
    }
    launch(item) {
      const s = this.emSize();
      const p = { x: this.emX() + (Math.random() - 0.3) * s * 0.4, y: this.emY() + (Math.random() - 0.5) * s * 0.55, item, life: 1, phase: 0, vx: 2 + Math.random() * 2, vy: 0 };
      if (!item.allowed) { p.kind = 'deny'; p.tx = this.memX() - 3; p.ty = this.band(0.08 + Math.random() * 0.84); }
      else if (item.layer === 'scope') { const sl = this.hostSlot(item.host || '?'); p.kind = 'pass'; p.slot = sl; p.tx = this.w * sl.fx; p.ty = this.band(sl.fy); }
      else { p.kind = 'out'; p.tx = this.w + 20; p.ty = this.top - 24; }
      this.pulse = 1;
      this.parts.push(p);
    }
    loop() {
      if (!this.alive) return;
      this.t += 1;
      if (this.queue.length && this.t % 4 === 0) this.launch(this.queue.shift());
      this.step(); this.draw();
      requestAnimationFrame(() => this.loop());
    }
    step() {
      const memX = this.memX();
      for (const p of this.parts) {
        const dx = p.tx - p.x; const dy = p.ty - p.y;
        p.vx = p.vx * 0.86 + dx * 0.011; p.vy = p.vy * 0.86 + dy * 0.011;
        p.x += p.vx; p.y += p.vy;
        if (p.kind === 'deny' && p.phase === 0 && p.x >= memX - 7) {
          p.phase = 1; p.tx = p.x - 70 - Math.random() * 60; p.ty = p.y + (Math.random() - 0.5) * 70; p.vx = -7;
          this.splashes.push({ x: memX, y: p.y, r: 2, a: 1 });
        }
        if (p.kind === 'pass' && !p.hit && Math.abs(dx) < 3 && Math.abs(dy) < 3) { p.hit = true; p.slot.n++; p.slot.glow = 1; }
        if (p.phase === 1 || p.hit || (p.kind === 'out' && p.x > this.w)) p.life -= 0.022;
      }
      this.parts = this.parts.filter((p) => p.life > 0);
      for (const s of this.splashes) { s.r += 1.5; s.a -= 0.024; }
      this.splashes = this.splashes.filter((s) => s.a > 0);
      for (const s of this.hosts.values()) s.glow *= 0.965;
      for (const m of this.motes) { m.p += 0.01 * m.s; m.x += Math.cos(m.p) * 0.0004; m.y += Math.sin(m.p * 1.3) * 0.0006; }
      this.pulse *= 0.94;
    }
    drawEmblem(ctx) {
      const img = this.emblem;
      if (!img.complete || !img.naturalWidth) return;
      const s = this.emSize(); const x = this.emX(); const y = this.emY();
      const glow = ctx.createRadialGradient(x, y, s * 0.1, x, y, s * 0.85);
      glow.addColorStop(0, `rgba(30,107,255,${0.3 + this.pulse * 0.25})`); glow.addColorStop(1, 'rgba(30,107,255,0)');
      ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(x, y, s * 0.85, 0, Math.PI * 2); ctx.fill();
      ctx.globalAlpha = this.killed ? 0.5 : 1;
      ctx.drawImage(img, x - s / 2, y - s / 2, s, s);
      ctx.globalAlpha = 1;
    }
    drawBase() {
      const ctx = this.ctx; const w = this.w; const hh = this.hh; const memX = this.memX(); const top = this.top;
      ctx.clearRect(0, 0, w, hh);
      for (const m of this.motes) {
        const x = 12 + (((m.x % 1) + 1) % 1) * (memX - 30); const y = top + (((m.y % 1) + 1) % 1) * (hh - top - 50);
        ctx.beginPath(); ctx.arc(x, y, m.r, 0, Math.PI * 2); ctx.fillStyle = 'rgba(160,200,255,0.26)'; ctx.fill();
      }
      this.drawEmblem(ctx);
      // the membrane: a frosted band with a slow shimmer; solid red while the kill switch holds
      const shimmer = reduceMotion ? 0.5 : (Math.sin(this.t / 55) + 1) / 2;
      const tint = this.killed ? '255,77,97' : '200,222,255';
      const mg = ctx.createLinearGradient(memX - 16, 0, memX + 16, 0);
      mg.addColorStop(0, `rgba(${tint},0)`); mg.addColorStop(0.5, `rgba(${tint},${0.12 + shimmer * 0.08})`); mg.addColorStop(1, `rgba(${tint},0)`);
      ctx.fillStyle = mg; ctx.fillRect(memX - 16, top - 8, 32, hh - top - 38);
      ctx.strokeStyle = this.killed ? 'rgba(255,77,97,0.95)' : 'rgba(150,190,255,0.75)';
      ctx.lineWidth = this.killed ? 2.2 : 1.4; ctx.setLineDash(this.killed ? [] : [3, 6]);
      ctx.beginPath(); ctx.moveTo(memX, top - 6); ctx.lineTo(memX, hh - 44); ctx.stroke(); ctx.setLineDash([]);
      // targets in scope
      ctx.font = `500 12px ${TANK_FONT}`;
      const hosts = [...this.hosts.values()].sort((a, b) => b.n - a.n).slice(0, 10);
      for (const s of hosts) {
        const x = w * s.fx; const y = this.band(s.fy); const r = 7 + Math.min(16, Math.sqrt(s.n) * 2.4);
        ctx.beginPath(); ctx.arc(x, y, r + s.glow * 10, 0, Math.PI * 2); ctx.fillStyle = `rgba(77,155,255,${0.12 + s.glow * 0.3})`; ctx.fill();
        ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.strokeStyle = 'rgba(125,178,255,0.9)'; ctx.lineWidth = 1.4; ctx.stroke();
        ctx.fillStyle = 'rgba(235,242,255,0.92)';
        const label = `${short(s.host, 26)}  ${s.n}`;
        // left of the ring when there is room past the glass; above it on narrow screens
        if (x - r - 9 - ctx.measureText(label).width > memX + 10) { ctx.textAlign = 'right'; ctx.fillText(label, x - r - 9, y + 4); }
        else { ctx.textAlign = 'center'; ctx.fillText(label, Math.min(w - ctx.measureText(label).width / 2 - 6, x), y - r - 10 < top ? y + r + 18 : y - r - 10); }
      }
      ctx.textAlign = 'left';
      if (!this.stats.pass && !this.stats.deny && !this.stats.out && !this.queue.length && !this.hosts.size) {
        const cx = memX + (w - memX) / 2; const cy = this.band(0.5);
        ctx.textAlign = 'center';
        ctx.fillStyle = 'rgba(235,242,255,0.95)'; ctx.font = `600 14px ${TANK_FONT}`; ctx.fillText('No requests yet', cx, cy - 4);
        ctx.fillStyle = 'rgba(200,214,240,0.8)'; ctx.font = `400 12.5px ${TANK_FONT}`; ctx.fillText('They appear the moment an agent sends one.', cx, cy + 16);
        ctx.textAlign = 'left';
      }
    }
    draw() {
      this.drawBase();
      const ctx = this.ctx;
      for (const s of this.splashes) {
        ctx.beginPath(); ctx.arc(s.x, s.y, s.r, Math.PI / 2, Math.PI * 1.5);
        ctx.strokeStyle = `rgba(255,77,97,${s.a})`; ctx.lineWidth = 2; ctx.stroke();
      }
      for (const p of this.parts) {
        const col = p.kind === 'deny' ? `rgba(255,77,97,${p.life})` : p.kind === 'out' ? `rgba(214,228,255,${p.life * 0.7})` : `rgba(77,155,255,${p.life})`;
        ctx.beginPath(); ctx.arc(p.x, p.y, p.kind === 'pass' ? 3.4 : 2.8, 0, Math.PI * 2); ctx.fillStyle = col; ctx.fill();
        ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(p.x - p.vx * 3.2, p.y - p.vy * 3.2); ctx.strokeStyle = col; ctx.lineWidth = 1.2; ctx.stroke();
      }
    }
    drawStatic() { this.drawBase(); }
    dispose() { this.alive = false; this.ro.disconnect(); }
  }

  // ================================================================== pages
  const PAGES = {};

  // ---------------------------------------------------------------- command center
  PAGES.command = async (root) => {
    const ov = G.ov || await api('/api/overview');
    const canvas = h('canvas', { role: 'img', 'aria-label': 'Live gate traffic: requests from the agents cross into scope or bounce off the scope lock' });
    const pills = h('div', { class: 'tank-pills' });
    const head = h('div', { class: 'tank-head' },
      h('div', null, h('h2', null, 'The tank'), h('p', null, 'Every request the agents send meets the scope lock. Blue crosses into scope, red bounces off the glass.')), pills);
    const alertEl = h('div', { class: 'tank-alert', hidden: true, role: 'status' }, 'Kill switch engaged. The gate refuses all traffic.');
    const tankEl = h('section', { class: 'tank', 'aria-label': 'The tank: live gate traffic' }, canvas, head, alertEl,
      h('div', { class: 'tank-foot', 'aria-hidden': 'true' }, h('span', null, 'Agents and sandboxed tools'), h('span', null, 'Gate and scope lock'), h('span', null, 'In-scope targets')));
    const metrics = h('div', { class: 'metrics' });
    const waiting = h('div', { class: 'plist' });
    const missions = h('div', { class: 'plist' });
    const newMission = h('a', { class: 'btn sm soft', href: '#/hunt' }, icon('plus'), 'New mission');
    const vpanel = h('div');
    const pipeline = h('div', { class: 'pipeline' });
    const feed = h('ol', { class: 'feed', 'aria-label': 'Live log, newest first' });
    const feedEmpty = empty('Nothing logged yet', 'Events appear here as the cage sees them.', null, 'activity');

    const cin = h('input', { class: 'c-input', type: 'text', placeholder: 'What should the agents hunt next?', 'aria-label': 'Mission instructions', maxlength: '4000' });
    const startKind = (kind) => { G.next.kind = kind; if (cin.value.trim()) G.next.prompt = cin.value.trim(); go('hunt'); };
    cin.addEventListener('keydown', (e) => { if (e.key === 'Enter') startKind(cin.value.trim() ? 'custom' : 'hunt'); });
    const cact = (ic, label, tone, kind) => h('button', { class: `c-act ${tone}`, type: 'button', onclick: () => startKind(kind) }, icon(ic), label);
    const composer = h('section', { class: 'panel composer', 'aria-label': 'Start a mission' },
      h('div', { class: 'c-row' }, h('span', { class: 'c-av' }, h('img', { src: '/static/brand/emblem-128.webp', alt: '', width: 30, height: 30 })), cin),
      h('div', { class: 'c-actions' }, cact('hunt', 'Hunt', 'blue', 'hunt'), cact('recon', 'Recon', 'violet', 'recon'), cact('confirmed', 'Validate', 'green', 'validate'), cact('report', 'Report', 'amber', 'report')));

    put(root, 
      pageHead('Command center', `${txt(ov.program && ov.program.name) || 'Engagement'} on ${txt(ov.program && ov.program.platform) || 'your program'}. Watch the cage, answer what is waiting for you, and follow the evidence.`,
        h('button', { class: 'btn', type: 'button', onclick: () => runExperimentDrawer() }, icon('flask'), 'Run an experiment')),
      tankEl, metrics,
      h('div', { class: 'grid rail' },
        h('div', { class: 'col-stack' }, composer,
          panel('What the experiments decided', 'Verdicts are computed by code from recorded responses and sealed. Prose cannot change them.', vpanel),
          panel('Findings pipeline', 'A finding moves right only with a sealed CONFIRMED verdict, and only a human signs it off.', pipeline),
          panelX('Live log', 'Everything the cage saw, newest first.', liveChip(), feed, feedEmpty)),
        h('div', { class: 'col-stack' },
          panel('Waiting for you', 'Approvals and the human steps the agents cannot take.', waiting),
          panelX('Missions', 'Headless Claude sessions on your plan.', newMission, missions))),
    );

    const t = new Tank(canvas, head);
    let cursor = 0;
    const pull = async () => {
      try {
        const r = await api(`/api/pulse?after=${cursor}`);
        cursor = r.cursor;
        for (const it of r.items) t.add(it);
      } catch { /* keep last */ }
    };
    await pull();
    const pulseTimer = setInterval(pull, 1300);

    const renderSide = (o) => {
      const c = o.counts || {};
      put(pills, 
        h('span', { class: 'tpill' }, h('i', { class: 'b' }), `${c.into_scope || 0} into scope`),
        h('span', { class: 'tpill' }, h('i', { class: 'r' }), `${c.denied || 0} bounced off the lock`),
        h('span', { class: 'tpill' }, h('i', { class: 'w' }), `${c.research || 0} research and installs`));
      t.setKilled(!!o.killed);
      alertEl.hidden = !o.killed;

      const vs = o.verdicts || {};
      const bs = (o.findings || {}).by_status || {};
      const cov = o.coverage || {};
      put(metrics, 
        metric('evidence', 'blue', 'Requests recorded', c.ops || 0, `${c.allowed || 0} allowed, ${c.denied || 0} denied`, '#/evidence'),
        metric('recon', 'violet', 'Assets mapped', c.assets || 0, `${cov.pct || 0}% of in-scope hosts tested`, '#/recon'),
        metric('confirmed', 'green', 'Confirmed verdicts', vs.CONFIRMED || 0, `${vs.total_judged || 0} experiments judged`, '#/verdicts'),
        metric('findings', 'amber', 'Findings to report', (bs.confirmed || 0) + (bs.ready || 0), `${bs.ready || 0} signed off`, '#/findings'));

      const todo = [];
      if (c.approvals) todo.push(['approvals', 'amber', `${plural(c.approvals, 'approval')} waiting`, 'Unanswered requests are denied when they time out.', () => go('approvals')]);
      if (!o.lock) todo.push(['scope', 'red', 'Confirm the scope lock', 'Nothing can be tested until a human confirms scope.', () => go('scope')]);
      if (o.killed) todo.push(['power', 'red', 'Kill switch is engaged', short(o.killed.reason, 90), () => releaseKill()]);
      if (o.paused) todo.push(['pause', 'amber', 'Engagement is paused', short(o.paused.reason, 90), async () => { await act(() => post('/api/resume'), 'Engagement resumed'); refreshOverview(); }]);
      if (!o.window.ok) todo.push(['clock', 'amber', 'Outside the testing window', o.window.text, () => go('settings')]);
      if (o.oob && o.oob.installed === false) todo.push(['radar', 'slate', 'Install interactsh-client', 'Blind SSRF and XXE experiments stay UNRESOLVED without an out-of-band listener.', () => go('audit')]);
      put(waiting, ...(todo.length ? todo.map(([ic, tone, title, text, fn]) => h('button', { class: 'pitem', type: 'button', onclick: fn },
        h('span', { class: `tone sm ${tone}` }, icon(ic)), h('span', null, h('strong', null, title), h('small', null, text)), icon('right')))
        : [empty('Nothing is waiting for you', 'The agents have everything they need. Approvals appear here the moment they are requested.', null, 'ok')]));

      const total = VERDICT_ORDER.reduce((s, k) => s + (vs[k] || 0), 0);
      if (!total) put(vpanel, empty('No experiments yet', 'Run `m0n triad` or `m0n exp`, or start a mission, and the verdicts land here.', null, 'flask'));
      else {
        put(vpanel, 
          h('div', { class: 'vstrip', role: 'img', 'aria-label': VERDICT_ORDER.map((k) => `${vs[k] || 0} ${k}`).join(', ') },
            VERDICT_ORDER.filter((k) => vs[k]).map((k) => h('i', { class: VCLS[k], style: { width: `${(vs[k] / total) * 100}%` }, title: `${vs[k]} ${k}` }))),
          h('div', { class: 'vlegend' }, VERDICT_ORDER.map((k) => h('span', null, h('span', { class: `sw ${VCLS[k]}` }), h('b', { class: 'num' }, vs[k] || 0), k.toLowerCase()))),
          vs.total_judged ? h('p', { class: 'small muted', style: { margin: '10px 0 0' } }, `${Math.round((vs.confirm_rate || 0) * 100)}% of judged experiments confirmed. The rest are recorded as closed ground.`) : null);
      }
      const stages = [['candidate', 'Candidate'], ['validating', 'Validating'], ['confirmed', 'Confirmed'], ['ready', 'Signed off'], ['reported', 'Reported'], ['accepted', 'Accepted']];
      put(pipeline, ...stages.map(([k, l]) => h('div', { class: `stage${k === 'confirmed' && bs[k] ? ' lit' : ''}` }, h('div', { class: 'n num' }, bs[k] || 0), h('div', { class: 'l' }, l))));

      const ms = o.missions || [];
      newMission.hidden = !ms.length; // the empty state carries the call to action itself
      put(missions, ...(ms.length ? ms.map((m) => {
        const state = m.alive ? (m.busy ? 'Working' : 'Idle') : 'Ended';
        return h('a', { class: 'pitem', href: `#/hunt/${m.id}` },
          h('span', { class: 'av' }, icon('terminal'), h('span', { class: `on${m.alive ? (m.busy ? '' : ' idle') : ' off'}`, title: state })),
          h('span', null, h('strong', null, m.id), h('small', { class: 'mono' }, txt(m.model))), chip(state, m.alive ? (m.busy ? 'ok' : 'warn') : ''));
      }) : [empty('No missions running', 'Missions run Claude Code headless on your plan while you watch here.', h('a', { class: 'btn primary', href: '#/hunt' }, icon('play'), 'Start a mission'), 'terminal')]));
    };
    renderSide(ov);
    const fillFeed = (evs) => {
      for (const ev of evs) {
        const [tone, ic] = LEVEL_TONE[ev.level] || LEVEL_TONE.info;
        feed.prepend(h('li', null, h('span', { class: `tone sm ${tone}` }, icon(ic)), h('div', { class: 'f-txt' }, h('b', null, txt(ev.kind)), short(ev.summary, 220)),
          h('time', { datetime: new Date((ev.ts || 0) * 1000).toISOString() }, clock(ev.ts))));
      }
      while (feed.children.length > 160) feed.lastChild.remove();
      feedEmpty.hidden = feed.children.length > 0;
    };
    fillFeed([...(ov.events || [])].reverse());
    const onEv = (ev) => fillFeed([ev]);
    listeners.add(onEv);
    const ovTimer = setInterval(async () => { await refreshOverview(); if (G.ov) renderSide(G.ov); }, 6000);
    return () => { clearInterval(pulseTimer); clearInterval(ovTimer); listeners.delete(onEv); t.dispose(); };
  };

  // ---------------------------------------------------------------- hunt
  PAGES.hunt = async (root, arg) => {
    if (arg) return missionView(root, arg);
    const ms = await modelState();
    const data = await api('/api/missions');
    const presets = data.presets || {};
    let kind = take('kind') || 'hunt';
    if (!presets[kind] && kind !== 'custom') kind = 'hunt';
    const handoff = take('prompt');
    const prompt = h('textarea', { rows: 5 }, handoff || presets[kind] || '');
    const model = modelOptions(ms, ms.config.roles.main || 'default');
    const effort = h('select', null, h('option', { value: '' }, 'Role default'), ms.registry.efforts.map((e) => h('option', { value: e }, e)));
    const agent = h('select', null, h('option', { value: '' }, 'Main Claude session'), h('option', { value: 'm0nster:commander' }, 'Run as m0nster:commander'));
    const turns = h('input', { type: 'number', min: '1', placeholder: 'No limit' });
    const budget = h('input', { type: 'number', min: '0', step: '0.5', placeholder: 'No limit', title: 'Claude Code stops the mission when its API-equivalent cost reaches this figure. On a Pro or Max plan nothing is billed per token.' });
    const pmode = h('select', null, ['default', 'acceptEdits', 'plan'].map((m) => h('option', { value: m }, m)));
    const kinds = [['hunt', 'Hunt'], ['recon', 'Recon'], ['validate', 'Validate'], ['retest', 'Retest'], ['report', 'Report'], ['ledger', 'Closed ground'], ['custom', 'Custom']];
    const segK = seg(kinds, kind, (k) => { kind = k; prompt.value = presets[k] || ''; }, 'Mission type');
    const start = h('button', { class: 'btn primary lg', type: 'button' }, icon('play'), 'Start mission');
    start.addEventListener('click', async () => {
      start.disabled = true;
      const r = await act(() => post('/api/missions', {
        kind, prompt: prompt.value, model: model.value, effort: effort.value || null, agent: agent.value || null,
        max_turns: turns.value ? Number(turns.value) : null, budget: budget.value ? Number(budget.value) : null, permission_mode: pmode.value,
      }), 'Mission started');
      start.disabled = false;
      if (r) go(`hunt/${r.id}`);
    });

    const termBox = h('div');
    const renderTerms = async () => {
      const tr = await api('/api/terminals');
      if (!tr.supported) { put(termBox, callout('info', rich('The embedded terminal needs a POSIX PTY (Linux, macOS or WSL2). Use `m0n claude` in your own terminal instead.'))); return; }
      const tmodel = modelOptions(ms, ms.config.roles.main || 'default');
      const open = h('button', { class: 'btn soft', type: 'button', onclick: async () => { const r = await act(() => post('/api/terminals', { model: tmodel.value })); if (r) go(`hunt/term:${r.id}`); } }, icon('terminal'), 'Open a Claude terminal');
      put(termBox, 
        h('div', { class: 'form' }, field('Model', tmodel), h('div', null, open)),
        h('div', { style: { marginTop: '16px' } }, tr.terminals.length ? table([['Terminal', (t) => h('a', { href: `#/hunt/term:${t.id}` }, t.id)], ['Model', (t) => h('span', { class: 'mono' }, t.model)], ['State', (t) => (t.alive ? chip('Running', 'ok') : chip('Exited'))]], tr.terminals)
          : empty('No terminals open', 'An interactive `claude` inside the cage, in your browser. Type /model there or switch it from Model Studio.', null, 'terminal')));
    };

    put(root, 
      pageHead('Hunt', 'Start headless missions on your Claude plan, steer them while they run, or open an interactive Claude terminal inside the cage.'),
      h('div', { class: 'grid two' },
        panel('Start a mission', 'Missions run the official claude CLI as you. M0NSTER never sees your Claude credentials.',
          h('div', { class: 'form' }, segK, field('Instructions', prompt),
            h('div', { class: 'form cols' }, field('Model', model), field('Effort', effort), field('Run as', agent), field('Max turns', turns), field('Cost cap in USD', budget), field('Permission mode', pmode)),
            h('div', { class: 'row' }, start, h('span', { class: 'small muted' }, 'Approvals from the mission arrive on the Approvals page.')))),
        panel('Claude terminal', 'Interactive claude with the cage settings, on your login.', termBox)),
      h('div', { class: 'gap-t' }, panel('Missions', null, data.missions.length ? table([
        ['Mission', (m) => h('a', { href: `#/hunt/${m.id}` }, m.id), 'mono nowrap'],
        ['Kind', (m) => m.kind], ['Model', (m) => h('span', { class: 'mono' }, m.model), 'nowrap'],
        ['State', (m) => (m.alive ? (m.busy ? chip('Working', 'ok') : chip('Idle', 'warn')) : chip(txt(m.status) || 'Ended'))],
        ['Turns', (m) => txt(m.turns || '')], ['Started', (m) => when(m.ts), 'nowrap'], ['Brief', (m) => short(m.prompt, 70)],
      ], data.missions, (m) => go(`hunt/${m.id}`)) : empty('No missions yet', 'Pick a mission type above and start it.', null, 'hunt'))),
    );
    await renderTerms();
  };

  function renderLine(o) {
    const t = o.type;
    if (t === 'assistant') {
      const out = [];
      const sub = !!o.parent_tool_use_id;
      for (const c of (o.message && o.message.content) || []) {
        if (c.type === 'text' && c.text) out.push(h('div', { class: `msg assistant${sub ? ' sub' : ''}` }, c.text));
        else if (c.type === 'tool_use') out.push(h('div', { class: `msg tool${sub ? ' sub' : ''}` }, `${c.name}  ${short(JSON.stringify(c.input), 600)}`));
      }
      return out;
    }
    if (t === 'user') {
      const out = [];
      for (const c of (o.message && o.message.content) || []) {
        if (c && c.type === 'tool_result') {
          const s = Array.isArray(c.content) ? c.content.map((x) => x.text || '').join(' ') : txt(c.content);
          out.push(h('div', { class: `msg sys${o.parent_tool_use_id ? ' sub' : ''}` }, `↳ ${short(s, 400)}`));
        }
      }
      return out;
    }
    if (t === 'result') {
      const bad = o.is_error || (o.subtype && o.subtype !== 'success');
      const cost = typeof o.total_cost_usd === 'number' ? `, ${o.total_cost_usd.toFixed(2)} USD API-equivalent` : '';
      return [h('div', { class: `msg result${bad ? ' bad' : ''}` }, `${bad ? 'Turn ended with an error' : 'Turn finished'} after ${txt(o.num_turns)} ${o.num_turns === 1 ? 'turn' : 'turns'}${cost}. ${short(o.result, 1200)}`)];
    }
    if (t === 'system' && o.subtype === 'init') return [h('div', { class: 'msg sys' }, `Session ${txt(o.session_id).slice(0, 8)} started on ${txt(o.model)} with ${(o.tools || []).length} tools, permission mode ${txt(o.permissionMode)}`)];
    if (t === 'rate_limit_event') { const i = o.rate_limit_info || {}; return [h('div', { class: 'msg op' }, `Plan window ${txt(i.rateLimitType)}: ${txt(i.status)}${typeof i.utilization === 'number' ? ` (${(i.utilization * 100).toFixed(0)}% used)` : ''}`)]; }
    if (t === 'm0nster/operator') return [h('div', { class: 'msg op' }, `You: ${txt(o.text)}`)];
    if (t === 'm0nster/model') return [h('div', { class: 'msg op' }, `Model switched ${txt(o.from)} → ${txt(o.to)} by ${txt(o.by)}`)];
    if (t === 'm0nster/approval') return [h('div', { class: 'msg op' }, `Approval ${txt(o.approval)} requested for ${txt(o.tool)}: ${short(o.summary, 200)}`)];
    if (t === 'm0nster/stderr' || t === 'm0nster/warn') return [h('div', { class: 'msg err' }, txt(o.text))];
    if (t === 'm0nster/exit') return [h('div', { class: 'msg sys' }, `Process exited with code ${txt(o.code)}`)];
    if (t === 'm0nster/raw') return [h('div', { class: 'msg sys' }, short(o.text, 600))];
    if (t === 'm0nster/interrupt') return [h('div', { class: 'msg op' }, 'Interrupted by you')];
    return [];
  }

  async function missionView(root, mid) {
    if (mid.startsWith('term:')) return terminalView(root, mid.slice(5));
    const ms = await modelState();
    const all = await api('/api/missions');
    const m = all.missions.find((x) => x.id === mid);
    if (!m) { put(root, pageHead('Mission not found'), empty('This mission is not in the database', null, h('a', { class: 'btn', href: '#/hunt' }, 'Back to Hunt'), 'hunt')); return; }
    const cons = h('div', { class: 'console', role: 'log', 'aria-live': 'polite', 'aria-label': `Mission ${m.id} transcript` });
    const follow = { on: true };
    cons.addEventListener('scroll', () => { follow.on = cons.scrollTop + cons.clientHeight >= cons.scrollHeight - 30; });
    const sel = modelOptions(ms, m.model);
    const steer = h('textarea', { rows: 3, placeholder: 'Tell the agent something. It arrives as your next message in the session.' });
    const out = h('pre', { class: 'code', hidden: true }, '');
    const alive = m.alive;
    const btn = (content, cls, fn) => h('button', { class: `btn ${cls}`, type: 'button', disabled: !alive, onclick: fn }, content);
    put(root, 
      pageHead(`Mission ${m.id}`, short(m.prompt, 200), h('a', { class: 'btn', href: '#/hunt' }, 'All missions')),
      h('div', { class: 'grid two' },
        h('div', { class: 'col-stack' }, cons,
          h('div', { class: 'panel' }, h('div', { class: 'form' }, field('Steer the mission', steer),
            h('div', { class: 'row' }, btn([icon('send'), 'Send'], 'primary', async () => { if (!steer.value.trim()) return; await act(() => post(`/api/missions/${mid}/say`, { text: steer.value })); steer.value = ''; }),
              btn([icon('hand'), 'Interrupt this turn'], '', () => act(() => post(`/api/missions/${mid}/interrupt`), 'Interrupt sent')),
              btn([icon('stop'), 'Stop mission'], 'danger', async () => { if (await askDialog({ title: 'Stop this mission?', text: 'The Claude session ends. Its transcript and evidence stay recorded.', confirm: 'Stop mission', danger: true })) await act(() => post(`/api/missions/${mid}/stop`), 'Mission stopped'); }))))),
        h('div', { class: 'col-stack' },
          panel('Model', alive ? 'Switch the model of this running session. It takes effect from the next turn.' : 'This mission has ended.',
            h('div', { class: 'form' }, field('Model', sel), h('div', null, btn('Switch model now', 'soft', async () => {
              const r = await act(() => post(`/api/missions/${mid}/model`, { model: sel.value }));
              if (r) toast(`Switched ${r.from} → ${r.to}`, 'ok');
            })), h('p', { class: 'small muted', style: { margin: 0 } }, `${m.kind} mission, started ${when(m.ts)}`))),
          panel('Session details', 'Context and plan usage, straight from Claude Code.', h('div', { class: 'row' },
            btn('Context usage', '', async () => { const r = await act(() => post(`/api/missions/${mid}/context`)); if (r) { out.hidden = false; out.textContent = pretty(r); } }),
            btn('Plan usage', '', async () => { const r = await act(() => post(`/api/missions/${mid}/usage`)); if (r) { out.hidden = false; out.textContent = pretty(r); } })), h('div', { style: { marginTop: '12px' } }, out)))),
    );
    const es = new EventSource(`/api/missions/${mid}/stream`);
    es.addEventListener('line', (e) => {
      const o = parseJSON(e.data, null);
      if (!o) return;
      for (const el of renderLine(o)) cons.append(el);
      while (cons.children.length > 1500) cons.firstChild.remove();
      if (follow.on) cons.scrollTop = cons.scrollHeight;
    });
    return () => es.close();
  }

  async function terminalView(root, tid) {
    const ms = await modelState();
    const box = h('div', { class: 'term' });
    const sel = modelOptions(ms, 'default');
    put(root, 
      pageHead(`Claude terminal ${tid}`, 'Interactive claude inside the cage, on your own login.', h('a', { class: 'btn', href: '#/hunt' }, 'Back to Hunt'),
        h('button', { class: 'btn danger', type: 'button', onclick: async () => { if (await askDialog({ title: 'Close this terminal?', text: 'The claude process in it ends.', confirm: 'Close terminal', danger: true })) { await act(() => post(`/api/terminals/${tid}/close`)); go('hunt'); } } }, icon('x'), 'Close terminal')),
      h('div', { class: 'grid two' }, box, panel('Switch model', 'Types /model into the session for you.', h('div', { class: 'form' }, field('Model', sel),
        h('div', null, h('button', { class: 'btn soft', type: 'button', onclick: () => act(() => post(`/api/terminals/${tid}/model`, { model: sel.value }), 'Model switch typed into the session') }, 'Switch model now'))))),
    );
    if (!window.Terminal) { put(box, callout('bad', 'The terminal library did not load.')); return; }
    const term = new window.Terminal({
      fontFamily: 'ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace', fontSize: 13, cursorBlink: true, allowProposedApi: false,
      theme: { background: '#0b1020', foreground: '#e6edf3', cursor: '#4d9bff', selectionBackground: 'rgba(77,155,255,0.35)' },
    });
    const fit = window.FitAddon ? new window.FitAddon.FitAddon() : null;
    if (fit) term.loadAddon(fit);
    term.open(box);
    if (fit) setTimeout(() => fit.fit(), 30);
    const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/term?id=${encodeURIComponent(tid)}`);
    ws.binaryType = 'arraybuffer';
    ws.onmessage = (e) => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
    ws.onopen = () => { ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows })); term.focus(); };
    ws.onclose = () => term.write('\r\n\x1b[2m[disconnected]\x1b[0m\r\n');
    const d1 = term.onData((d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'input', data: d })); });
    const ro = new ResizeObserver(() => { if (fit) { fit.fit(); if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows })); } });
    ro.observe(box);
    return () => { d1.dispose(); ro.disconnect(); ws.close(); term.dispose(); };
  }

  // ---------------------------------------------------------------- console (master operator chat)
  PAGES.console = async (root) => {
    const ap = await api('/api/autopilot');

    // --- paste-and-analyze a session -------------------------------------------------
    const name = h('input', { value: 'one', 'aria-label': 'Session name', spellcheck: 'false' });
    const role = h('input', { placeholder: 'role (optional)', 'aria-label': 'Role' });
    const tenant = h('input', { placeholder: 'tenant (optional)', 'aria-label': 'Tenant' });
    const blob = h('textarea', { rows: 7, class: 'mono', spellcheck: 'false',
      placeholder: 'Paste anything from a logged-in test account:\n  • a Cookie header\n  • a copied curl command\n  • a raw HTTP request\n  • JSON with an access_token\nThe console splits out the auth cookies and token, decodes JWTs and drops tracking cookies.' });
    const analysis = h('div', { class: 'analysis' });
    const addBtn = h('button', { class: 'btn primary', type: 'button', disabled: true }, icon('key'), 'Add session');
    let current = null;
    const renderAnalysis = (a) => {
      current = a;
      if (!a || (!a.cookies.length && !a.bearer_present)) {
        addBtn.disabled = true;
        put(analysis, a ? empty('Nothing detected', 'No cookies or token found in that paste.', null, 'filter') : null);
        return;
      }
      addBtn.disabled = false;
      const sub = a.subject ? chip(`subject ${short(a.subject, 30)}`, 'info') : null;
      const bexp = a.bearer_jwt && a.bearer_jwt.expired;
      put(analysis,
        h('div', { class: 'row', style: { marginBottom: '10px' } }, chip(a.kind, 'info'), chip(`${a.kept} kept`, 'ok'), a.dropped ? chip(`${a.dropped} dropped`, '') : null, sub,
          a.bearer_present ? chip(bexp ? 'bearer expired' : 'bearer token', bexp ? 'bad' : 'ok') : null),
        a.warnings.length ? a.warnings.map((w) => callout('warn', w)) : null,
        a.bearer_present ? h('div', { class: 'tok-row' }, h('span', { class: 'tone sm violet' }, icon('key')),
          h('div', null, h('b', null, 'Authorization'), h('div', { class: 'small mono muted' }, a.bearer_preview),
            a.bearer_jwt && a.bearer_jwt.exp ? h('div', { class: 'small muted' }, `expires ${when(a.bearer_jwt.exp)}`) : null)) : null,
        h('div', { class: 'ck-head small muted' }, 'Keep which cookies?'),
        h('div', { class: 'ck-list' }, a.cookies.map((c) => {
          const cb = h('input', { type: 'checkbox', checked: c.keep, 'data-name': c.name, 'aria-label': `keep ${c.name}` });
          const je = c.jwt && c.jwt.expired;
          return h('label', { class: 'ck' }, cb, h('span', { class: 'grow' }, h('b', { class: 'mono' }, c.name),
            h('span', { class: 'small muted' }, `  ${c.why}${c.jwt ? (je ? ' · JWT expired' : ' · JWT') : ''}`)),
            h('span', { class: 'small mono muted ck-prev' }, c.preview));
        })));
    };
    let t = null;
    blob.addEventListener('input', () => {
      clearTimeout(t);
      const v = blob.value.trim();
      if (!v) { put(analysis); addBtn.disabled = true; return; }
      t = setTimeout(async () => { const a = await act(() => post('/api/console/analyze', { blob: v })); if (a) renderAnalysis(a); }, 300);
    });
    addBtn.addEventListener('click', async () => {
      const drop = [...analysis.querySelectorAll('.ck input:not(:checked)')].map((x) => x.getAttribute('data-name'));
      const r = await act(() => post('/api/console/session', { name: name.value, blob: blob.value, drop, role: role.value, tenant: tenant.value }),
        null);
      if (r) { toast(`Session "${r.name}" saved: ${r.saved_cookies} cookies${r.bearer ? ' + bearer' : ''}`, 'ok'); blob.value = ''; put(analysis); addBtn.disabled = true; renderSessions(); }
    });
    const sessWrap = h('div');
    const renderSessions = async () => {
      const s = await api('/api/sessions');
      put(sessWrap, s.sessions.length
        ? table([['Name', (x) => h('b', null, x.name)], ['Role', (x) => txt(x.role)], ['Tenant', (x) => txt(x.tenant)],
          ['Cookies', (x) => `${(x.cookies || []).length}`], ['Via', (x) => txt(x.origin)]], s.sessions)
        : empty('No sessions yet', 'Paste a logged-in session above to add the first one.', null, 'users'));
    };

    // --- command bar -----------------------------------------------------------------
    const cmdLog = h('div', { class: 'cmd-log', role: 'log', 'aria-live': 'polite' });
    const cmdIn = h('input', { class: 'mono', placeholder: 'Type a command (help), e.g. autopilot on 8  ·  scope check https://…  ·  kill reason', 'aria-label': 'Operator command', spellcheck: 'false' });
    const cmdLine = (cls, ...kids) => { cmdLog.prepend(h('div', { class: `cmd-line ${cls}` }, ...kids)); };
    const runCmd = async () => {
      const line = cmdIn.value.trim();
      if (!line) return;
      cmdLine('in', h('span', { class: 'faint' }, '› '), line);
      cmdIn.value = '';
      const r = await act(() => post('/api/console/exec', { line }));
      if (!r) { cmdLine('err', 'command failed'); return; }
      if (r.help) for (const [c, d] of r.help) cmdLine('out', h('b', { class: 'mono' }, c), h('span', { class: 'muted' }, `  ${d}`));
      if (r.sessions) cmdLine('out', `sessions: ${r.sessions.join(', ') || 'none'}`);
      if (r.say) cmdLine('out', r.say);
      if (r.saved_cookies != null) cmdLine('out', `saved ${r.saved_cookies} cookies${r.bearer ? ' + bearer' : ''}`);
      if (/autopilot|kill|campaign/.test(line)) refreshOverview();
      renderSessions();
    };
    cmdIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') runCmd(); });

    // --- autopilot panel -------------------------------------------------------------
    const apBox = h('div');
    const renderAp = (data) => {
      const on = data.engaged;
      const s = data.settings || {};
      const risk = h('select', { 'aria-label': 'Auto-approve up to risk' }, ['low', 'medium', 'high', 'critical'].map((r) => h('option', { value: r }, r)));
      risk.value = s.max_auto_risk || 'critical';
      const delay = h('input', { type: 'number', min: '0', max: '600', value: s.delay_s != null ? s.delay_s : 3, 'aria-label': 'Grace period seconds' });
      const campaign = toggle('Run the unattended campaign (recon → hunt → validate) on its own', !!s.campaign);
      const notifyT = toggle('Notify me on every auto-approval', s.notify !== false);
      const stopKill = toggle('Kill switch also turns Autopilot off', s.stop_on_kill !== false);
      put(apBox,
        on ? callout('warn', h('b', null, 'Autopilot is on. '), `Approvals auto-resolve${data.autopilot && data.autopilot.until ? ` until ${when(data.autopilot.until)}` : ' with no time limit'}. The scope lock still blocks out-of-scope traffic.`)
           : callout('info', 'Autopilot is off. The agents stop and wait for you on anything your autonomy level reserves for a human.'),
        data.campaign && on && s.campaign ? callout('info', `Campaign phase: ${txt(data.campaign.phase)} (${data.campaign.hunts || 0} hunts done).`) : null,
        h('div', { class: 'row', style: { margin: '12px 0' } },
          on ? h('button', { class: 'btn solid-danger', type: 'button', onclick: disengageAutopilot }, icon('autopilot'), 'Turn Autopilot off')
             : h('button', { class: 'btn primary', type: 'button', onclick: engageAutopilot }, icon('autopilot'), 'Engage Autopilot')),
        h('hr', { class: 'sep' }),
        h('div', { class: 'sub-h' }, 'Autopilot policy'),
        h('div', { class: 'form' },
          h('div', { class: 'form cols' }, field('Auto-approve up to', risk, 'Anything above this still waits for you'), field('Grace period (s)', delay, 'A watching operator can still veto within this')),
          campaign.el, notifyT.el, stopKill.el,
          h('div', null, h('button', { class: 'btn', type: 'button', onclick: async () => {
            const r = await act(() => post('/api/autopilot', { op: 'settings', max_auto_risk: risk.value, delay_s: Number(delay.value),
              campaign: campaign.input.checked, notify: notifyT.input.checked, stop_on_kill: stopKill.input.checked }), 'Autopilot policy saved');
            if (r) { renderAp({ ...data, settings: r.settings }); refreshOverview(); }
          } }, 'Save policy'))));
    };
    renderAp(ap);

    // --- live confirmed findings -----------------------------------------------------
    const confirmedBox = h('div');
    const renderConfirmed = async () => {
      const r = await api('/api/findings');
      const conf = r.findings.filter((f) => ['confirmed', 'ready', 'reported', 'accepted', 'resolved'].includes(f.status)).slice(0, 12);
      put(confirmedBox, conf.length
        ? h('div', { class: 'plist' }, conf.map((f) => h('a', { class: 'pitem', href: `#/findings/${f.id}` },
          h('span', { class: `tone sm ${f.severity === 'critical' || f.severity === 'high' ? 'red' : 'green'}` }, icon('confirmed')),
          h('span', null, h('strong', null, txt(f.title)), h('small', null, `${f.id}${f.severity ? ` · ${f.severity}` : ''} · ${txt(f.status)}`)), icon('right'))))
        : empty('No confirmed findings yet', 'When an experiment returns a sealed CONFIRMED verdict, the finding lands here live.', null, 'confirmed'));
    };

    root.replaceChildren(
      pageHead('Console', 'Your master operator console: paste a logged-in session to add it straight to the vault, run operator commands, and control unattended Autopilot runs. Everything here is operator authority and sealed in the audit chain.'),
      h('div', { class: 'grid rail' },
        h('div', { class: 'col-stack' },
          panelX('Add a session from a paste', 'Paste a Cookie header, a curl command, a raw request or a token blob. Auth cookies are kept, tracking cookies dropped, JWTs decoded.', liveChip(),
            h('div', { class: 'form' },
              h('div', { class: 'form cols' }, field('Session name', name), field('Role', role), field('Tenant', tenant)),
              field('Paste the session', blob), analysis, h('div', { class: 'row' }, addBtn, h('span', { class: 'small muted' }, 'Only the ticked cookies and the token are stored. Values never reach the agents.')))),
          panel('Saved sessions', null, sessWrap),
          panelX('Operator command', 'A direct line to the engagement. Type help for the verbs.', null,
            h('div', { class: 'cmd' }, h('div', { class: 'row', style: { marginBottom: '8px' } }, h('span', { class: 'tone sm slate' }, icon('console')), h('div', { class: 'grow' }, cmdIn)), cmdLog))),
        h('div', { class: 'col-stack' },
          panel('Autopilot', 'Unattended mode for long test runs.', apBox),
          panelX('Confirmed findings', 'Updates live as Autopilot proves them.', liveChip(), confirmedBox))),
    );
    cmdLine('out', h('span', { class: 'muted' }, "Type 'help' for commands. The paste box above is the quickest way to add a session."));
    await renderSessions();
    await renderConfirmed();
    const onEv = (ev) => {
      if (['finding.confirmed', 'finding.signoff'].includes(ev.kind)) renderConfirmed();
      if (['autopilot.on', 'autopilot.off', 'campaign.mission', 'autopilot.approved'].includes(ev.kind)) api('/api/autopilot').then(renderAp);
      if (ev.kind === 'autopilot.approved') cmdLine('out', h('span', { class: 'muted' }, `auto-approved: ${short(ev.summary, 100)}`));
    };
    listeners.add(onEv);
    return () => listeners.delete(onEv);
  };

  // ---------------------------------------------------------------- approvals
  PAGES.approvals = async (root) => {
    const list = h('div');
    const hist = h('div');
    const decide = async (a, allow) => { await act(() => post(`/api/approvals/${a.id}`, { allow }), allow ? 'Approved' : 'Denied'); render(); refreshOverview(); };
    const render = async () => {
      const r = await api('/api/approvals?status=pending');
      put(list);
      if (!r.approvals.length) list.append(empty('Nothing to approve', 'When an agent asks to do something your autonomy level reserves for a human, it waits here. No answer within the timeout means no.', null, 'approvals'));
      for (const a of r.approvals) {
        const left = Math.max(0, Math.round(r.timeout - (Date.now() / 1000 - a.ts)));
        list.append(h('div', { class: 'appr waiting' }, h('span', { class: 'tone amber' }, icon('approvals')),
          h('div', { class: 'stack', style: { gap: '6px', minWidth: 0 } }, h('h3', null, h('span', { class: 'mono' }, a.tool), ' ', short(a.summary, 160)),
            h('div', { class: 'small muted' }, txt(a.reason)),
            h('div', { class: 'row small' }, chip(`Risk: ${txt(a.risk) || 'not rated'}`, 'warn'), h('span', { class: 'countdown' }, `${left}s left`), h('span', { class: 'mono muted' }, a.id)),
            h('details', null, h('summary', null, 'Exact input'), h('pre', { class: 'code' }, pretty(a.input)))),
          h('div', { class: 'acts' },
            h('button', { class: 'btn primary', type: 'button', onclick: () => decide(a, true) }, icon('check'), 'Approve'),
            h('button', { class: 'btn danger', type: 'button', onclick: () => decide(a, false) }, icon('x'), 'Deny'))));
      }
      const all = await api('/api/approvals?status=all');
      put(hist, all.approvals.length ? table([
        ['When', (a) => when(a.ts), 'nowrap'], ['Tool', (a) => h('span', { class: 'mono' }, a.tool)], ['Request', (a) => short(a.summary, 90)],
        ['Decision', (a) => chip(a.status, a.status === 'allowed' ? 'ok' : a.status === 'pending' ? 'warn' : 'bad')], ['By', (a) => txt(a.decided_by)],
      ], all.approvals) : empty('No history yet', 'Decisions you make are listed here, newest first.', null, 'history'));
    };
    put(root, pageHead('Approvals', 'Answer what the agents asked for. Every decision is sealed into the audit chain. An unanswered request is denied.'),
      h('div', { class: 'col-stack' }, panel('Waiting', null, list), panel('History', 'Decisions already made, newest first.', hist)));
    await render();
    const timer = setInterval(render, 4000);
    return () => clearInterval(timer);
  };

  // ---------------------------------------------------------------- scope
  PAGES.scope = async (root) => {
    const s0 = await api('/api/scope');
    put(root, pageHead('Scope lock', 'Draft scope from the program brief, check every row against the live program page, then lock it. Only you can confirm scope.'));
    const t = tabs([['lock', 'Current lock', scopeLock], ['draft', 'Draft and confirm', scopeDraft], ['check', 'Check a target', scopeCheck]], take('tab') || (s0.lock ? 'lock' : 'draft'));
    root.append(t.el);
    return t.dispose;
  };
  async function scopeDraft(body) {
    const s = await api('/api/scope');
    const src = h('textarea', { rows: 9, placeholder: 'Paste the program brief or the scope table here' });
    let fmt = 'brief';
    const draftBox = h('div');
    const renderDraft = (draft) => {
      if (!draft || !draft.candidates || !draft.candidates.length) { put(draftBox, empty('No draft yet', 'Paste the brief and draft it. The parser marks every row with its guess, confidence and flags.', null, 'scope')); return; }
      const choice = new Map();
      const rows = draft.candidates.map((c) => {
        const init = c.guess === 'in' ? 'in' : c.guess === 'out' ? 'out' : 'skip';
        choice.set(c.value, init);
        return h('div', { class: 'cand' },
          h('div', null, h('div', { class: 'val' }, c.value), h('div', { class: 'small muted' }, `${c.type}, parser guess ${c.guess}, ${c.confidence} confidence`), (c.flags || []).length ? h('div', { class: 'flag' }, c.flags.join('; ')) : null),
          seg([['in', 'In scope'], ['out', 'Out of scope'], ['skip', 'Skip']], init, (v) => choice.set(c.value, v), `Decision for ${c.value}`));
      });
      const ack = h('input', { type: 'checkbox' });
      const priv = h('input', { type: 'checkbox' });
      const by = h('input', { placeholder: 'Your name or handle', value: '' });
      put(draftBox, 
        callout('warn', txt(draft.warning || 'The parser is a helper. You are the authority.')),
        h('div', { style: { marginTop: '8px' } }, rows),
        h('div', { class: 'form', style: { marginTop: '16px' } },
          h('label', { class: 'check' }, priv, h('span', null, 'Allow private and internal addresses listed above (only for internal pentests that explicitly include them)')),
          h('label', { class: 'check' }, ack, h('span', null, 'I checked every row against the live program page')),
          field('Confirmed by', by),
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
            const ins = [...choice].filter(([, v]) => v === 'in').map(([k]) => k);
            const outs = [...choice].filter(([, v]) => v === 'out').map(([k]) => k);
            if (!ins.length) { toast('Choose at least one in-scope row', 'error'); return; }
            const r = await act(() => post('/api/scope/confirm', { in_scope: ins, out_of_scope: outs, ack: ack.checked, by: by.value || 'operator', allow_private: priv.checked }));
            if (r) { toast(`Scope locked: ${ins.length} in, ${outs.length} out`, 'ok'); refreshOverview(); }
          } }, icon('ledger'), 'Confirm and lock scope'))));
    };
    put(body, 
      h('div', { class: 'grid two' },
        panel('Program brief', 'Nothing here is in scope until you confirm it.',
          h('div', { class: 'form' }, seg([['brief', 'Brief text'], ['h1csv', 'HackerOne scope CSV']], fmt, (v) => { fmt = v; }, 'Brief format'), src,
            h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
              const r = await act(() => post('/api/scope/parse', { text: src.value, format: fmt }));
              if (r) renderDraft(r.draft);
            } }, 'Draft scope')))),
        panel('Review', 'Decide every row yourself.', draftBox)));
    renderDraft(s.draft);
  }
  async function scopeLock(body) {
    const s = await api('/api/scope');
    if (!s.lock) { put(body, panel(null, null, empty('No scope lock yet', 'Draft and confirm scope first. Until then the gate refuses every target.', h('button', { class: 'btn primary', type: 'button', onclick: () => { G.next.tab = 'draft'; go('scope', true); } }, 'Draft scope'), 'scope'))); return; }
    const rules = (list) => table([['Type', (r) => r.type], ['Value', (r) => h('span', { class: 'mono' }, r.value)], ['Constraints', (r) => [r.schemes && r.schemes.length ? `schemes ${r.schemes.join(',')}` : '', r.ports && r.ports.length ? ` ports ${r.ports.join(',')}` : '', r.paths && r.paths.length ? ` paths ${r.paths.join(',')}` : ''].join('') || h('span', { class: 'muted' }, 'none')]], list || []);
    put(body, h('div', { class: 'grid halves' },
      panel('In scope', null, rules(s.lock.in_scope)),
      panel('Out of scope', 'Deny always wins.', rules(s.lock.out_of_scope))),
      h('div', { class: 'gap-t' }, panel('Lock', null, h('dl', { class: 'kv' },
        h('dt', null, 'SHA-256'), h('dd', { class: 'mono' }, txt(s.lock.sha256)),
        h('dt', null, 'Confirmed by'), h('dd', null, txt(s.lock.confirmed_by)),
        h('dt', null, 'Confirmed at'), h('dd', null, when(s.lock.confirmed_at)),
        h('dt', null, 'Valid'), h('dd', null, s.valid ? chip('Pinned and intact', 'ok') : chip('Tampered or unpinned', 'bad')),
        h('dt', null, 'Private targets'), h('dd', null, s.lock.allow_private ? 'Allowed' : 'Refused')))),
      h('div', { class: 'gap-t' }, panel('Critical assets', 'Read-only or no-test policies the gate enforces.', (s.critical_assets || []).length ? table([['Pattern', (r) => h('span', { class: 'mono' }, r.pattern)], ['Policy', (r) => r.policy]], s.critical_assets) : empty('None classified', 'Add them with `m0n scope critical --pattern ... --policy read-only`.', null, 'shield'))));
  }
  async function scopeCheck(body) {
    const inp = h('input', { placeholder: 'https://api.example.com/v1/users/1', class: 'mono', 'aria-label': 'Target URL or host' });
    const out = h('div');
    const run = async () => {
      const d = await act(() => post('/api/scope/check', { target: inp.value }));
      if (!d) return;
      put(out, callout(d.allowed ? 'good' : 'bad', h('b', null, d.allowed ? 'Allowed' : 'Denied'), ` by the ${d.layer} layer: ${d.reason}`, d.resolved && d.resolved.length ? ` (resolved to ${d.resolved.join(', ')})` : ''));
    };
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
    put(body, panel('Would the gate let this through?', 'The same decision the gate makes before opening a socket. Nothing is sent.',
      h('div', { class: 'row' }, h('div', { class: 'grow' }, inp), h('button', { class: 'btn primary', type: 'button', onclick: run }, icon('scan'), 'Check')), h('div', { style: { marginTop: '14px' } }, out)));
  }

  // ---------------------------------------------------------------- recon
  PAGES.recon = async (root) => {
    put(root, pageHead('Recon & assets', 'The attack surface the gate has seen, ranked by where the money and the identity live.'));
    const t = tabs([['assets', 'Assets', reconAssets], ['graph', 'Graph', reconGraph], ['rank', 'Ranked surface', reconRank], ['jobs', 'Run recon', reconJobs], ['import', 'Import tool output', reconImport]], take('tab'));
    root.append(t.el);
    return t.dispose;
  };
  async function reconAssets(body) {
    const q = h('input', { placeholder: 'Filter assets', 'aria-label': 'Filter assets' });
    const kind = h('select', { 'aria-label': 'Asset kind' }, [['', 'All kinds'], ['root_domain', 'Root domains'], ['subdomain', 'Subdomains'], ['app', 'Apps'], ['endpoint', 'Endpoints'], ['js', 'JavaScript'], ['ip', 'IPs'], ['service', 'Services']].map(([k, l]) => h('option', { value: k }, l)));
    const box = h('div');
    const load = async () => {
      const r = await api(`/api/assets?q=${encodeURIComponent(q.value)}&kind=${kind.value}`);
      put(box, r.assets.length ? table([['Kind', (a) => a.kind.replace('_', ' '), 'nowrap'], ['Asset', (a) => h('span', { class: 'mono' }, a.value), 'url'], ['Scope', (a) => (a.in_scope ? chip('In', 'ok') : chip('Out', 'bad'))], ['Tested', (a) => (a.tested ? 'Yes' : '')], ['Last status', (a) => h('span', { class: `mono ${statusClass((a.props || {}).status)}` }, txt((a.props || {}).status))], ['Score', (a) => h('span', { class: 'num' }, txt(a.score))], ['Seen by', (a) => h('span', { class: 'small muted' }, txt(a.source))]], r.assets)
        : empty('No assets yet', 'Run recon, import tool output, or send a request through the gate: every answered request maps the surface.', null, 'recon'));
    };
    q.addEventListener('input', () => { clearTimeout(q._t); q._t = setTimeout(load, 250); });
    kind.addEventListener('change', load);
    put(body, panel(null, null, h('div', { class: 'row', style: { marginBottom: '14px' } }, h('div', { class: 'grow' }, q), h('div', { style: { width: '200px' } }, kind)), box));
    await load();
  }
  async function reconGraph(body) {
    const g = await api('/api/graph');
    const canvas = h('canvas', { role: 'img', 'aria-label': `Asset graph with ${g.nodes.length} nodes` });
    const tip = h('div', { class: 'graph-tip', hidden: true });
    const key = h('div', { class: 'graph-key', 'aria-hidden': 'true' }, [['#ffc53d', 'Root'], ['#6aaeff', 'Subdomain or app'], ['#a9b8d6', 'Endpoint or other'], ['#5ce39a', 'Finding'], ['#ff5b6e', 'Out of scope']].map(([c, l]) => h('span', null, h('i', { style: { background: c } }), l)));
    const box = h('div', { class: 'graphbox' }, canvas, tip, key);
    put(body, g.nodes.length ? box : panel(null, null, empty('Nothing to draw yet', 'The graph appears once recon or probes have recorded assets.', null, 'graph')));
    if (!g.nodes.length) return;
    const ctx = canvas.getContext('2d');
    const nodes = g.nodes.map((n, i) => ({ ...n, x: Math.cos(i) * 200 + Math.random() * 40, y: Math.sin(i) * 200 + Math.random() * 40, vx: 0, vy: 0 }));
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const edges = g.edges.map((e) => [byId.get(e.from), byId.get(e.to), e.rel]).filter((e) => e[0] && e[1]);
    let W = 0; let H = 0; let alive = true; let ticks = 0;
    const resize = () => { const r = box.getBoundingClientRect(); const dpr = devicePixelRatio || 1; W = r.width; H = r.height; canvas.width = W * dpr; canvas.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); };
    resize();
    const col = (n) => (n.kind === 'finding' ? '#5ce39a' : !n.in_scope ? '#ff5b6e' : n.kind === 'root' ? '#ffc53d' : n.kind === 'subdomain' || n.kind === 'app' ? '#6aaeff' : '#a9b8d6');
    const step = () => {
      for (const a of nodes) { a.vx -= a.x * 0.002; a.vy -= a.y * 0.002; }
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i]; const b = nodes[j]; const dx = a.x - b.x; const dy = a.y - b.y; const d2 = dx * dx + dy * dy + 0.01; if (d2 > 90000) continue;
          const f = 260 / d2; a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
        }
      }
      for (const [a, b] of edges) { const dx = b.x - a.x; const dy = b.y - a.y; const d = Math.sqrt(dx * dx + dy * dy) + 0.01; const f = (d - 46) * 0.004; a.vx += (dx / d) * f * d; a.vy += (dy / d) * f * d; b.vx -= (dx / d) * f * d; b.vy -= (dy / d) * f * d; }
      for (const a of nodes) { a.vx *= 0.82; a.vy *= 0.82; a.x += Math.max(-8, Math.min(8, a.vx)); a.y += Math.max(-8, Math.min(8, a.vy)); }
    };
    const draw = () => {
      ctx.clearRect(0, 0, W, H); ctx.save(); ctx.translate(W / 2, H / 2);
      ctx.lineWidth = 1;
      for (const [a, b, rel] of edges) { ctx.strokeStyle = rel === 'proves' ? 'rgba(92,227,154,0.65)' : 'rgba(170,200,255,0.18)'; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); }
      for (const n of nodes) { ctx.beginPath(); ctx.arc(n.x, n.y, n.kind === 'root' ? 7 : n.kind === 'finding' ? 6 : 4, 0, Math.PI * 2); ctx.fillStyle = col(n); ctx.fill(); }
      ctx.restore();
    };
    const loop = () => { if (!alive) return; if (ticks < 400) { step(); ticks++; } draw(); requestAnimationFrame(loop); };
    if (reduceMotion) { for (let i = 0; i < 300; i++) step(); draw(); } else loop();
    canvas.addEventListener('mousemove', (e) => {
      const r = canvas.getBoundingClientRect(); const x = e.clientX - r.left - W / 2; const y = e.clientY - r.top - H / 2;
      let best = null; let bd = 140;
      for (const n of nodes) { const d = (n.x - x) ** 2 + (n.y - y) ** 2; if (d < bd) { bd = d; best = n; } }
      if (best) { tip.hidden = false; tip.textContent = `${best.kind}: ${best.label}`; tip.style.left = `${e.clientX - r.left + 12}px`; tip.style.top = `${e.clientY - r.top + 12}px`; } else tip.hidden = true;
    });
    canvas.addEventListener('mouseleave', () => { tip.hidden = true; });
    const ro = new ResizeObserver(resize); ro.observe(box);
    return () => { alive = false; ro.disconnect(); };
  }
  async function reconRank(body) {
    const r = await api('/api/coverage');
    const c = r.coverage || {};
    const pct = Number(c.pct || 0);
    put(body, h('div', { class: 'grid two' },
      panel('Where to hunt next', 'Untested surfaces ranked by signal: auth, money, multi-tenant data, admin. Closed ground and tested hosts sink.', r.rank.length ? table([
        ['Score', (a) => h('span', { class: 'num' }, txt(a.score))], ['Kind', (a) => a.kind], ['Surface', (a) => h('span', { class: 'mono' }, a.value), 'url'],
        ['Tested', (a) => (a.tested ? 'Yes' : '')], ['Ruled out here', (a) => (a.closed_ground ? plural(a.closed_ground, 'entry', 'entries') : '')]], r.rank)
        : empty('Nothing ranked yet', 'Run recon or import tool output and the surface is scored here.', null, 'recon')),
      panel('Coverage', `${c.tested || 0} of ${c.in_scope_assets || 0} in-scope hosts and endpoints have been tested.`,
        h('div', { class: 'row', style: { marginBottom: '16px' } }, h('span', { class: 'meter wide grow' }, h('i', { style: { width: `${Math.min(100, pct)}%` } })), h('b', { class: 'num' }, `${pct}%`)),
        (c.classes || []).length ? table([['Bug class', (k) => h('b', null, txt(k.bug_class) || 'unclassified')], ['Experiments', (k) => txt(k.c)], ['Confirmed', (k) => h('span', { class: k.confirmed ? 'st-2' : '' }, txt(k.confirmed || 0))], ['Disproven', (k) => txt(k.disproven || 0)], ['Unresolved', (k) => txt(k.unresolved || 0)]], c.classes)
          : empty('No experiments yet', 'Bug classes appear here as experiments run.', null, 'flask'))));
  }
  async function reconJobs(body) {
    const step = h('select', null, ['full', 'subdomains', 'resolve', 'probe', 'crawl', 'urls', 'js', 'params', 'ports', 'nuclei'].map((s) => h('option', { value: s }, s)));
    const domain = h('input', { placeholder: 'example.com' });
    const url = h('input', { placeholder: 'https://app.example.com' });
    const jobs = h('div');
    const load = async () => {
      const r = await api('/api/jobs');
      put(jobs, r.jobs.length ? table([['Job', (j) => h('span', { class: 'mono' }, j.id)], ['Kind', (j) => j.kind], ['State', (j) => chip(j.status, j.status === 'done' ? 'ok' : j.status === 'error' ? 'bad' : 'warn')], ['Started', (j) => when(j.ts), 'nowrap'], ['Error', (j) => short(j.error, 80)]], r.jobs,
        async (j) => { const full = await api(`/api/jobs/${j.id}`); openDrawer(`Job ${j.id}`, h('pre', { class: 'code tall' }, pretty(full))); }) : empty('No jobs yet', 'Recon steps you start here are listed with their state.', null, 'radar'));
    };
    put(body, h('div', { class: 'grid two' },
      panel('Run a recon step', 'Runs in the daemon, through the gate. Out-of-scope results are dropped before anything is sent.',
        h('div', { class: 'form' }, h('div', { class: 'form cols' }, field('Step', step), field('Root domain', domain), field('App URL', url)),
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
            const params = {}; if (domain.value) params.domain = domain.value; if (url.value) params.url = url.value;
            const r = await act(() => post('/api/recon', { step: step.value, params }), 'Recon job started'); if (r) load();
          } }, icon('radar'), 'Start recon')))),
      panel('Jobs', null, jobs)));
    await load();
    const timer = setInterval(load, 4000);
    return () => clearInterval(timer);
  }
  async function reconImport(body) {
    const tool = h('select', null, ['generic', 'subfinder', 'amass', 'httpx', 'katana', 'gau', 'waymore', 'naabu', 'nuclei', 'ffuf'].map((t) => h('option', { value: t }, t)));
    const text = h('textarea', { rows: 12, class: 'mono', placeholder: 'Paste the tool output' });
    const out = h('div');
    put(body, panel('Import tool output', 'Hosts are scope-checked as they are imported. Scanner results become candidate facts, never findings.',
      h('div', { class: 'form' }, h('div', { style: { maxWidth: '260px' } }, field('Tool', tool)), field('Output', text), h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        const r = await act(() => post('/api/import', { tool: tool.value, text: text.value }), 'Imported'); if (r) put(out, h('pre', { class: 'code' }, pretty(r)));
      } }, icon('import'), 'Import')), out)));
  }

  // ---------------------------------------------------------------- evidence
  PAGES.evidence = async (root, arg) => {
    put(root, pageHead('Evidence', 'Every request the cage sent, byte for byte, hashed and sealed. Session secrets are stored as placeholders.'));
    const t = tabs([['ops', 'Requests', evOps], ['repeater', 'Repeater', evRepeater], ['diff', 'Compare two', evDiff], ['har', 'Export & verify', evHar]], take('tab'));
    root.append(t.el);
    if (arg) openOp(arg);
    return t.dispose;
  };
  async function evOps(body) {
    const q = h('input', { placeholder: 'Search URL, label or op id', 'aria-label': 'Search requests' });
    const host = h('input', { placeholder: 'Host', 'aria-label': 'Host' });
    const status = h('input', { placeholder: 'Status', type: 'number', 'aria-label': 'Status code' });
    const box = h('div');
    const load = async () => {
      const qs = new URLSearchParams({ q: q.value, host: host.value, limit: '200' }); if (status.value) qs.set('status', status.value);
      const r = await api(`/api/ops?${qs}`);
      put(box, r.ops.length ? table([
        ['Op', (o) => h('span', { class: 'mono' }, o.id), 'nowrap'], ['When', (o) => clock(o.ts), 'nowrap'], ['Source', (o) => o.source],
        ['Request', (o) => [h('b', null, o.method), ' ', short(o.url, 110)], 'url'],
        ['Status', (o) => h('span', { class: `mono ${statusClass(o.status)}` }, o.status == null ? 'blocked' : o.status)],
        ['Origin', (o) => txt(o.origin)], ['Label', (o) => short(o.label, 40)],
      ], r.ops, (o) => openOp(o.id)) : empty('No requests recorded', 'Requests appear here as soon as anything goes through the gate.', null, 'evidence'));
    };
    for (const el of [q, host, status]) el.addEventListener('input', () => { clearTimeout(el._t); el._t = setTimeout(load, 300); });
    put(body, panel(null, null, h('div', { class: 'row', style: { marginBottom: '14px' } }, h('div', { class: 'grow' }, q), h('div', { style: { width: '200px' } }, host), h('div', { style: { width: '120px' } }, status)), box));
    await load();
  }
  async function openOp(id) {
    const o = await act(() => api(`/api/ops/${encodeURIComponent(id)}`));
    if (!o) return;
    const names = await sessionNames();
    const hdrs = (list) => h('pre', { class: 'code' }, (list || []).map((x) => `${x[0]}: ${x[1]}`).join('\n') || '(none)');
    const rsess = sessionSelect(names, o.session_name || '');
    const strip = h('input', { type: 'checkbox' });
    const setH = h('textarea', { rows: 3, class: 'mono', placeholder: 'Header: value (one per line)' });
    const rurl = h('input', { class: 'mono', value: o.url });
    const rbody = h('textarea', { rows: 3, class: 'mono' }, o.req_body_text || '');
    const rout = h('div');
    const section = (title, content) => h('div', null, h('h3', { class: 'sec-h' }, title), content);
    const body = h('div', { class: 'stack', style: { gap: '18px' } },
      h('dl', { class: 'kv' },
        h('dt', null, 'Request'), h('dd', { class: 'mono' }, `${o.method} ${o.url}`),
        h('dt', null, 'Status'), h('dd', { class: `mono ${statusClass(o.status)}` }, o.status == null ? `blocked: ${txt(o.error)}` : `${o.status} in ${o.elapsed_ms} ms, ${o.resp_len} bytes`),
        h('dt', null, 'Origin'), h('dd', null, `${txt(o.origin)}  `, h('span', { class: 'small muted' }, (o.origin_reasons || []).join('; '))),
        h('dt', null, 'Fingerprint'), h('dd', { class: 'mono' }, txt(o.body_fp)),
        h('dt', null, 'Session'), h('dd', null, txt(o.session_name) || 'none'),
        h('dt', null, 'Source'), h('dd', null, `${o.source} by ${o.actor}`),
        h('dt', null, 'Seal'), h('dd', null, sealChip(o.sealed))),
      section('Request headers', hdrs(o.req_headers)),
      o.req_body_text ? section('Request body', h('pre', { class: 'code' }, o.req_body_text)) : null,
      section('Response headers', hdrs(o.resp_headers)),
      section('Response body', h('pre', { class: 'code tall' }, o.resp_text || '(empty)')),
      section('Reproduce with curl', h('pre', { class: 'code' }, txt(o.curl))),
      panel('Replay with changes', 'Goes through the gate again and is recorded as a new op.',
        h('div', { class: 'form' }, h('div', { class: 'form cols' }, field('Session', rsess), h('label', { class: 'check', style: { alignSelf: 'end', paddingBottom: '10px' } }, strip, 'Strip the session entirely')),
          field('URL', rurl), field('Set headers', setH), field('Body', rbody),
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
            const r = await act(() => post(`/api/ops/${o.id}/replay`, { session: rsess.value || null, strip_session: strip.checked, set_headers: headerLines(setH.value), url: rurl.value, body: rbody.value || null }));
            if (r) put(rout, callout('info', 'New op ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); openOp(r.op.id); } }, r.op.id), `: status ${txt(r.op.status)}, origin ${txt(r.op.origin)}`), h('pre', { class: 'code', style: { marginTop: '10px' } }, txt(r.op.preview)));
          } }, icon('send'), 'Replay through the gate')), rout)));
    openDrawer(`${o.id}`, body, h('button', { class: 'btn', type: 'button', onclick: () => { if (navigator.clipboard) navigator.clipboard.writeText(o.curl || ''); toast('curl copied', 'ok'); } }, icon('copy'), 'Copy curl'));
  }
  async function evRepeater(body) {
    const names = await sessionNames();
    const method = h('select', { 'aria-label': 'Method' }, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].map((m) => h('option', { value: m }, m)));
    const url = h('input', { class: 'mono', placeholder: 'https://target/path', 'aria-label': 'URL' });
    const headers = h('textarea', { rows: 4, class: 'mono', placeholder: 'Header: value' });
    const reqBody = h('textarea', { rows: 5, class: 'mono', placeholder: 'Body (optional)' });
    const sess = sessionSelect(names, '');
    const follow = h('input', { type: 'checkbox' });
    const out = h('div');
    put(out, empty('Nothing sent yet', 'Send a request and its response appears here, recorded and sealed.', null, 'send'));
    put(body, h('div', { class: 'grid halves' },
      panel('Send one request', 'Scope-checked, rate-governed, recorded and sealed like everything else.',
        h('div', { class: 'form' }, h('div', { class: 'row' }, h('div', { style: { width: '130px' } }, method), h('div', { class: 'grow' }, url)),
          h('div', { class: 'form cols' }, field('Session', sess), h('label', { class: 'check', style: { alignSelf: 'end', paddingBottom: '10px' } }, follow, 'Follow redirects (each hop is scope-checked)')),
          field('Headers', headers), field('Body', reqBody),
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
            const r = await act(() => post('/api/probe', { method: method.value, url: url.value, headers: headerLines(headers.value), body: reqBody.value || null, session: sess.value || null, follow: follow.checked }));
            if (r) put(out, h('div', { class: 'row', style: { marginBottom: '10px' } }, h('a', { href: '#', class: 'mono', onclick: (e) => { e.preventDefault(); openOp(r.op.id); } }, r.op.id), h('span', { class: `mono ${statusClass(r.op.status)}` }, r.op.status == null ? 'blocked' : r.op.status), h('span', { class: 'muted small' }, `origin ${txt(r.op.origin)}`), sealChip(r.op.sealed)),
              r.op.error ? callout('bad', txt(r.op.error)) : null, h('pre', { class: 'code tall', style: { marginTop: '10px' } }, txt(r.op.preview)));
          } }, icon('send'), 'Send through the gate')))),
      panel('Response', null, out)));
  }
  async function evDiff(body) {
    const a = h('input', { class: 'mono', placeholder: 'op_xxxxxxxx', 'aria-label': 'First op id' });
    const b = h('input', { class: 'mono', placeholder: 'op_yyyyyyyy', 'aria-label': 'Second op id' });
    const out = h('div');
    put(body, panel('Compare two responses', 'Echoes of your input, CSRF tokens, ids and timestamps are normalised away first.',
      h('div', { class: 'row' }, h('div', { class: 'grow' }, a), h('div', { class: 'grow' }, b), h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        const r = await act(() => api(`/api/ops/${encodeURIComponent(a.value.trim())}/diff/${encodeURIComponent(b.value.trim())}`));
        if (r) put(out, h('dl', { class: 'kv', style: { margin: '16px 0' } }, h('dt', null, 'Status'), h('dd', { class: 'mono' }, (r.status || []).join(' vs ')), h('dt', null, 'Same normalised body'), h('dd', null, r.same_fp ? 'Yes' : 'No'), h('dt', null, 'Similarity'), h('dd', { class: 'mono' }, txt(r.similarity))),
          h('pre', { class: 'code tall' }, (r.body_diff || []).join('\n') || 'Bodies match after normalisation'));
      } }, icon('diff'), 'Compare')), out));
  }
  async function evHar(body) {
    const out = h('div');
    const file = h('input', { type: 'file', accept: '.har,application/json' });
    put(body, h('div', { class: 'grid halves' },
      panel('Verify the evidence', 'Re-hashes every stored request and response and checks it against the sealed audit chain.',
        h('button', { class: 'btn primary', type: 'button', onclick: async () => { put(out, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Re-hashing every blob')); const r = await act(() => api('/api/evidence/verify')); if (r) put(out, callout(r.ok ? 'good' : 'bad', r.ok ? `All ${r.checked} blobs match their seals.` : `${(r.tampered || []).length} tampered, ${r.unsealed_count} unsealed.`), h('pre', { class: 'code', style: { marginTop: '10px' } }, pretty(r))); else put(out); } }, icon('confirmed'), 'Verify now'), h('div', { style: { marginTop: '14px' } }, out)),
      panel('HAR', 'Export the recorded traffic, or import a HAR from your own browser as context. Imports can never prove a finding.',
        h('div', { class: 'stack', style: { gap: '14px' } }, h('div', null, h('a', { class: 'btn', href: '/api/har', download: 'm0nster-evidence.har' }, icon('download'), 'Download HAR')),
          field('Import a HAR file', file), h('div', null, h('button', { class: 'btn', type: 'button', onclick: async () => {
            const f = file.files[0]; if (!f) { toast('Choose a HAR file first', 'error'); return; }
            const har = parseJSON(await f.text(), null); if (!har) { toast('That file is not valid JSON', 'error'); return; }
            await act(() => post('/api/har/import', { har, label: f.name }), 'HAR imported as context');
          } }, icon('import'), 'Import HAR'))))));
  }

  // ---------------------------------------------------------------- verdicts
  const EXP_TEMPLATES = {
    triad: { thesis: '', pos_marker: '', prot_marker: '', positive: { url: '', session: 'alice' }, negative: { url: '', session: 'alice' }, test: { url: '', session: 'alice' } },
    unauth: { url: '', session: 'alice', marker: '' }, 'param-read': { url: '', param: '', session: 'alice' }, verbs: { url: '', session: 'alice' },
    'sqli-bool': { url: '', param: '', type: 'string' }, time: { url: '', param: '', flavor: 'mysql', delay: 4 },
    'xss-reflect': { url: '', param: '' }, 'xss-browser': { url: 'https://target/search?q=<payload containing {TOKEN}>' }, ssti: { url: '', param: '' },
    redirect: { url: '', param: 'next' }, 'ssrf-oob': { url: '', param: 'url' }, traversal: { url: '', param: 'file' }, cors: { url: '', session: 'alice', marker: '' },
    'cache-poison': { url: '', header: 'X-Forwarded-Host' }, 'cache-deception': { url: '', session: 'alice', marker: '' }, 'host-header': { url: '' },
    descriptor: { url: '', param: '', value: '', set: ['userId=2'] }, jwt: { url: '', token_session: 'alice', set: ['sub=2'] },
    race: { url: '', method: 'POST', body: '', session: 'alice', n: 10, check: { url: '', session: 'alice' }, count_marker: '', expect_max: 1 },
    matrix: { sessions: ['alice', 'bob'], urls: [''] },
  };
  PAGES.verdicts = async (root, arg) => {
    const r = await api('/api/verdicts?limit=400');
    let vf = '';
    const list = h('div');
    const renderList = () => {
      const rows = r.verdicts.filter((v) => !vf || v.verdict === vf);
      put(list, rows.length ? table([
        ['Verdict', (v) => vchip(v.verdict)], ['Id', (v) => h('span', { class: 'mono' }, v.id), 'nowrap'], ['Experiment', (v) => v.kind, 'nowrap'],
        ['Thesis', (v) => txt(v.thesis), 'clamp'], ['Target', (v) => h('span', { class: 'mono small' }, txt(v.target)), 'url'],
        ['Why', (v) => h('span', { class: 'small muted' }, txt(v.reason_code)), 'nowrap'], ['When', (v) => when(v.ts), 'nowrap'],
      ], rows, (v) => openVerdict(v.id)) : empty('No verdicts here', 'Run an experiment, or let a mission run one.', null, 'verdicts'));
    };
    const st = r.stats || {};
    put(root, 
      pageHead('Verdicts', 'Decided by code from recorded responses. CONFIRMED needs the proof condition with working controls. DISPROVEN is narrow and goes to closed ground.',
        h('button', { class: 'btn primary', type: 'button', onclick: () => runExperimentDrawer((res) => { r.verdicts.unshift(res); renderList(); }) }, icon('flask'), 'Run an experiment')),
      panel(null, null, h('div', { class: 'spread', style: { marginBottom: '14px' } }, seg([['', 'All'], ...VERDICT_ORDER.map((k) => [k, `${k.charAt(0) + k.slice(1).toLowerCase()} ${st[k] || 0}`])], '', (v) => { vf = v; renderList(); }, 'Filter by verdict'),
        h('span', { class: 'small muted' }, st.total_judged ? `${Math.round((st.confirm_rate || 0) * 100)}% of judged experiments confirmed` : '')), list),
    );
    renderList();
    if (arg) openVerdict(arg);
  };
  async function runExperimentDrawer(onDone) {
    const kinds = await act(() => api('/api/exp/kinds'));
    if (!kinds) return;
    const kind = h('select', null, Object.keys(kinds.kinds).map((k) => h('option', { value: k }, k)));
    const desc = h('p', { class: 'small muted', style: { margin: 0 } });
    const params = h('textarea', { rows: 14, class: 'mono', spellcheck: 'false' });
    const setKind = () => { desc.textContent = kinds.kinds[kind.value]; params.value = pretty(EXP_TEMPLATES[kind.value] || {}); };
    kind.addEventListener('change', setKind);
    setKind();
    const runOut = h('div');
    const run = h('button', { class: 'btn primary', type: 'button' }, icon('play'), 'Run experiment');
    run.addEventListener('click', async () => {
      const p = parseJSON(params.value, null);
      if (!p) { toast('Parameters must be valid JSON', 'error'); return; }
      run.disabled = true;
      const j = await act(() => post('/api/exp', { kind: kind.value, params: p }));
      if (j) {
        put(runOut, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Running through the gate'));
        const done = await act(() => waitJob(j.id));
        if (done && done.result) {
          put(runOut, h('div', { class: 'row' }, vchip(done.result.verdict), h('a', { href: '#', class: 'mono', onclick: (e) => { e.preventDefault(); openVerdict(done.result.id); } }, done.result.id), h('span', { class: 'small muted' }, txt(done.result.reason))));
          if (onDone) onDone(done.result);
        } else if (done) put(runOut, callout('bad', txt(done.error)));
        else put(runOut);
      }
      run.disabled = false;
    });
    openDrawer('Run an experiment', h('div', { class: 'form' },
      callout('info', 'You can run any experiment the agents can. Sessions are vault names; the gate injects their secrets.'),
      field('Experiment', kind), desc, field('Parameters (JSON)', params), h('div', null, run), runOut));
  }
  async function openVerdict(id) {
    const v = await act(() => api(`/api/verdicts/${encodeURIComponent(id)}`));
    if (!v) return;
    const legs = (v.legs || []).map((l, i) => h('div', { class: 'leg' }, h('div', { class: 'k' }, i + 1),
      h('div', null, h('div', null, h('b', null, txt(l.name)), '  ', h('span', { class: `mono ${statusClass(l.status)}` }, l.status == null ? 'no response' : l.status), h('span', { class: 'small muted' }, `  ${txt(l.len)} bytes, origin ${txt(l.origin)}`)),
        l.note ? h('div', { class: 'small muted' }, txt(l.note)) : null),
      l.op ? h('button', { class: 'btn sm', type: 'button', onclick: () => openOp(l.op) }, l.op) : null));
    openDrawer(`${v.id}`, h('div', { class: 'stack', style: { gap: '18px' } },
      h('div', { class: 'row' }, vchip(v.verdict), chip(txt(v.kind)), chip(txt(v.reason_code)), v.sealed_in_chain ? chip('Sealed in the audit chain', 'ok') : chip('Not found in the audit chain', 'warn')),
      h('p', { style: { margin: 0 } }, txt(v.reason)),
      h('dl', { class: 'kv' }, h('dt', null, 'Thesis'), h('dd', null, txt(v.thesis)), h('dt', null, 'Target'), h('dd', { class: 'mono' }, txt(v.target)), h('dt', null, 'Bug class'), h('dd', null, txt(v.bug_class)), h('dt', null, 'Agent'), h('dd', null, `${txt(v.agent)} ${v.model ? `on ${v.model}` : ''}`), h('dt', null, 'When'), h('dd', null, when(v.ts))),
      h('div', null, h('h3', { class: 'sec-h' }, 'Legs, in the order they ran'), h('div', { class: 'legs' }, legs)),
      h('div', null, h('h3', { class: 'sec-h' }, 'Measurements'), h('pre', { class: 'code' }, pretty(v.measurements))),
      h('div', null, h('h3', { class: 'sec-h' }, 'Parameters'), h('pre', { class: 'code' }, pretty(v.params)))));
  }

  // ---------------------------------------------------------------- findings
  const COLS = [['candidate', 'Candidate'], ['validating', 'Validating'], ['confirmed', 'Confirmed'], ['ready', 'Signed off'], ['reported', 'Reported'], ['accepted', 'Accepted'], ['resolved', 'Resolved'], ['closed', 'Closed']];
  PAGES.findings = async (root, arg) => {
    const r = await api('/api/findings');
    const by = {};
    for (const f of r.findings) {
      const k = ['disproven', 'unresolved', 'duplicate', 'na', 'informative'].includes(f.status) ? 'closed' : f.status;
      (by[k] = by[k] || []).push(f);
    }
    const board = h('div', { class: 'kanban' }, COLS.map(([k, label]) => h('section', { class: `col col-${k}`, 'aria-label': `${label}: ${(by[k] || []).length}` },
      h('div', { class: 'col-h' }, h('span', null, label), h('span', { class: 'badge' }, (by[k] || []).length)),
      (by[k] || []).map((f) => h('button', { class: 'fcard', type: 'button', onclick: () => openFinding(f.id) },
        h('div', { class: 'meta' }, h('span', { class: 'mono' }, f.id), f.severity ? h('span', { class: `sev sev-${String(f.severity).toLowerCase()}` }, f.severity) : null, f.cvss_score ? h('span', { class: 'num' }, `CVSS ${f.cvss_score}`) : null),
        h('div', { class: 'ttl' }, txt(f.title)), h('div', { class: 'small muted' }, short(f.endpoint || f.target, 60)))))));
    put(root, pageHead('Findings', 'A finding moves right only on sealed evidence. Signing off is your call, and submitting is always yours.', h('button', { class: 'btn primary', type: 'button', onclick: newFinding }, icon('plus'), 'Record a finding')),
      r.findings.length ? board : panel(null, null, empty('No findings yet', 'Findings appear when an experiment returns a sealed CONFIRMED verdict and someone records it.', null, 'findings')));
    if (arg) openFinding(arg);
  };
  async function newFinding() {
    const f = { title: h('input'), bug_class: h('input', { placeholder: 'authz-idor' }), target: h('input', { placeholder: 'api.example.com' }), endpoint: h('input', { class: 'mono' }), summary: h('textarea', { rows: 3 }), verdicts: h('input', { class: 'mono', placeholder: 'V-xxxxxx, V-yyyyyy' }) };
    openDrawer('Record a finding', h('div', { class: 'form' }, field('Title', f.title), h('div', { class: 'form cols' }, field('Bug class', f.bug_class), field('Target', f.target)), field('Endpoint', f.endpoint), field('Summary', f.summary), field('Verdict ids', f.verdicts),
      callout('info', 'Without a sealed CONFIRMED verdict the finding stays a candidate.'),
      h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        const r = await act(() => post('/api/findings', { title: f.title.value, bug_class: f.bug_class.value, target: f.target.value, endpoint: f.endpoint.value, summary: f.summary.value, verdict_ids: f.verdicts.value.split(/[\s,]+/).filter(Boolean) }));
        if (r) { closeDrawer(); toast(`${r.id} recorded as ${r.status}`, 'ok'); go(`findings/${r.id}`); }
      } }, 'Record finding'))));
  }
  async function openFinding(id) {
    const f = await act(() => api(`/api/findings/${encodeURIComponent(id)}`));
    if (!f) return;
    const t = tabs([
      ['overview', 'Overview', (b) => findingOverview(b, f)],
      ['gate', 'Quality gate & sign-off', (b) => findingGate(b, f)],
      ['report', 'Report', (b) => findingReport(b, f)],
      ['retest', 'Retests', (b) => findingRetests(b, f)],
    ]);
    openDrawer(`${f.id}: ${short(f.title, 70)}`, t.el);
  }
  const AXIS_LABEL = { reachability: 'Reachability', preconditions: 'Preconditions', downstream_controls: 'Downstream controls', scope: 'Scope and policy', simpler_explanation: 'Simpler explanation' };
  function findingOverview(b, f) {
    const fields = {};
    const mk = (k, label, rows, cls) => {
      const v = Array.isArray(f[k]) ? f[k].join('\n') : txt(f[k]);
      fields[k] = rows ? h('textarea', { rows, class: cls || null }, v) : h('input', { value: v, class: cls || null });
      return field(label, fields[k]);
    };
    const pick = (k, label, opts) => { fields[k] = h('select', null, opts.map((o) => h('option', { value: o }, o || 'not set'))); fields[k].value = txt(f[k]); return field(label, fields[k]); };
    const cvssOut = h('span', { class: 'small muted' }, f.cvss_score ? `Scores ${f.cvss_score}` : '');
    const cv = mk('cvss_vector', 'CVSS 3.1 vector', 0, 'mono');
    fields.cvss_vector.addEventListener('change', async () => {
      if (!fields.cvss_vector.value.trim()) { cvssOut.textContent = ''; return; }
      const r = await act(() => post('/api/cvss', { vector: fields.cvss_vector.value }));
      if (r) cvssOut.textContent = `Scores ${r.score}, ${String(r.severity).toLowerCase()}`;
    });
    const gate = f.gate || {};
    const axes = Object.entries(f.gate_axes || {}).map(([k, q]) => { const t = h('textarea', { rows: 2, placeholder: q }, txt(gate[k])); return [k, t, q]; });
    const answers = gate.noise_answers || {};
    const noiseRows = (f.noise || []).map((n) => { const t = h('textarea', { rows: 2, placeholder: `Answer: ${n.answer}` }, txt(answers[n.id])); return [n, t]; });
    const cite = h('input', { class: 'mono', placeholder: 'V-xxxxxx' });
    const status = h('select', null, (f.statuses || ['candidate', 'validating', 'confirmed', 'ready', 'reported', 'accepted', 'resolved', 'disproven', 'unresolved', 'duplicate', 'na', 'informative']).map((s2) => h('option', { value: s2 }, s2)));
    status.value = f.status;
    const save = async () => {
      const patch = {};
      for (const [k, el] of Object.entries(fields)) patch[k] = el.value;
      patch.gate = { noise_answers: Object.fromEntries(noiseRows.map(([n, t]) => [n.id, t.value])) };
      for (const [k, t] of axes) patch.gate[k] = t.value;
      const r = await act(() => api(`/api/findings/${f.id}`, { method: 'PATCH', body: patch }), 'Changes saved');
      if (r) Object.assign(f, r);
    };
    put(b, h('div', { class: 'form' },
      h('div', { class: 'row' }, chip(f.status, 'info'), (f.verdict_ids || []).map((v) => h('button', { class: 'btn sm', type: 'button', onclick: () => openVerdict(v) }, v)),
        (f.noise || []).length ? chip(`${f.noise.length} closure ${f.noise.length > 1 ? 'arguments' : 'argument'} to answer`, 'warn') : null),
      mk('title', 'Title'),
      h('div', { class: 'form cols' }, pick('severity', 'Severity', f.severities || ['critical', 'high', 'medium', 'low', 'info', '']), h('div', { class: 'stack', style: { gap: '4px' } }, cv, cvssOut), mk('cwe', 'CWE')),
      h('div', { class: 'form cols' }, mk('bug_class', 'Bug class'), mk('endpoint', 'Endpoint', 0, 'mono'), mk('parameter', 'Parameter', 0, 'mono')),
      mk('summary', 'Summary', 3), mk('impact', 'Impact', 3),
      h('div', { class: 'form cols' }, mk('measured_impact', 'Measured impact (a number and its denominator)', 2), pick('proof_basis', 'Proof basis', ['', ...(f.proof_bases || [])])),
      mk('not_proven', 'What was not proven', 2), mk('counterevidence', 'Counter-evidence', 2), mk('rival_explanations', 'Rival explanations considered (one per line)', 3),
      h('h3', { class: 'sub-h' }, 'Adversarial review'), h('p', { class: 'small muted', style: { margin: '-6px 0 0' } }, 'Answer each question in at least a sentence. The gate reads these.'),
      axes.map(([k, t]) => field(AXIS_LABEL[k] || k, t)),
      noiseRows.length ? [h('h3', { class: 'sub-h' }, 'Closure arguments this report must answer'),
        noiseRows.map(([n, t]) => field(h('span', null, h('b', null, n.title), h('span', { class: 'muted' }, `: ${n.argument}`)), t))] : null,
      h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'button', onclick: save }, 'Save changes')),
      h('hr', { class: 'sep' }),
      h('h3', { class: 'sub-h' }, 'Evidence and status'),
      h('div', { class: 'row', style: { alignItems: 'flex-end' } }, h('div', { class: 'grow' }, field('Cite a verdict', cite)), h('button', { class: 'btn', type: 'button', onclick: async () => {
        if (!cite.value.trim()) return;
        const r = await act(() => api(`/api/findings/${f.id}`, { method: 'PATCH', body: { verdict_ids: [cite.value.trim()] } }));
        if (r) { toast(r.status === 'confirmed' ? `${f.id} is confirmed by a sealed verdict` : `${cite.value.trim()} cited. It does not confirm this finding.`, r.status === 'confirmed' ? 'ok' : 'warn'); openFinding(f.id); }
      } }, 'Cite verdict')),
      h('div', { class: 'row', style: { alignItems: 'flex-end' } }, h('div', { class: 'grow' }, field('Move to', status)), h('button', { class: 'btn', type: 'button', onclick: async () => {
        const r = await act(() => post(`/api/findings/${f.id}/status`, { status: status.value }), `Moved to ${status.value}`);
        if (r) Object.assign(f, r);
      } }, 'Move'))));
  }
  async function findingGate(b, f) {
    const g = await api(`/api/findings/${f.id}`);
    const gc = g.gate_check || {};
    const note = h('textarea', { rows: 2, placeholder: 'Why you are signing this off' });
    const by = h('input', { placeholder: 'Your name or handle' });
    const override = h('input', { type: 'checkbox' });
    const checks = (gc.checks || []).map((c) => h('li', { class: c.ok ? 'ok' : 'no' }, h('span', { class: 'mark', role: 'img', 'aria-label': c.ok ? 'passes' : 'blocks' }, icon(c.ok ? 'check' : 'x')), h('div', null, h('b', null, txt(c.check)), h('div', { class: 'small muted' }, txt(c.detail)))));
    put(b, h('div', { class: 'stack', style: { gap: '14px' } },
      callout(gc.pass ? 'good' : 'bad', gc.pass ? 'Every check passes. The finding can be signed off.' : `${(gc.blocking || []).length} of ${(gc.checks || []).length} checks block sign-off. Fix them in Overview, or override with a recorded reason.`),
      h('ul', { class: 'checks' }, checks),
      g.sealed_signoff ? callout('good', `Signed off by ${txt((g.signoff || {}).by)}. Submit it yourself on the platform: M0NSTER never submits reports.`)
        : panel('Sign off', 'A human decision, sealed into the audit chain. After this the finding can move to ready.',
          h('div', { class: 'form' }, field('Note', note), field('Signed off by', by), gc.pass ? null : h('label', { class: 'check' }, override, h('span', null, 'Override the blocking checks (the override is recorded in the audit chain)')),
            h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
              const r = await act(() => post(`/api/findings/${f.id}/signoff`, { note: note.value, by: by.value || 'operator', override: override.checked }), 'Signed off');
              if (r) findingGate(b, f);
            } }, icon('confirmed'), 'Sign off this finding'))))));
  }
  async function findingReport(b, f) {
    const plat = h('select', null, ['hackerone', 'bugcrowd', 'intigriti', 'yeswehack', 'generic'].map((p) => h('option', { value: p }, p)));
    const out = h('pre', { class: 'code tall' }, '');
    const links = h('div', { class: 'row' });
    const load = async () => {
      const r = await act(() => api(`/api/findings/${f.id}/report?platform=${plat.value}`));
      if (r) out.textContent = r.markdown;
      put(links, h('a', { class: 'btn', href: `/api/findings/${f.id}/report?platform=${plat.value}&format=html`, target: '_blank', rel: 'noopener' }, icon('external'), 'Open HTML report'),
        h('a', { class: 'btn', href: `/api/findings/${f.id}/report?platform=${plat.value}&download=1` }, icon('download'), 'Download markdown'));
    };
    plat.addEventListener('change', load);
    put(b, h('div', { class: 'stack', style: { gap: '14px' } }, h('div', { class: 'row', style: { alignItems: 'flex-end' } }, h('div', { style: { width: '220px' } }, field('Platform', plat)), links), out));
    await load();
  }
  function findingRetests(b, f) {
    const result = h('select', null, ['fixed', 'not-fixed', 'inconclusive'].map((x) => h('option', { value: x }, x)));
    const vid = h('input', { class: 'mono', placeholder: 'V-xxxxxx (the new verdict)' });
    const note = h('input', { placeholder: 'Note' });
    put(b, h('div', { class: 'stack', style: { gap: '14px' } },
      (f.retests || []).length ? table([['When', (r) => when(r.ts), 'nowrap'], ['Result', (r) => r.result], ['Verdict', (r) => txt(r.verdict_id)], ['Note', (r) => txt(r.note)]], f.retests) : empty('No retests yet', '"Fixed" needs a DISPROVEN verdict with a passing positive control.', null, 'refresh'),
      h('div', { class: 'form cols' }, field('Result', result), field('Verdict', vid), field('Note', note)),
      h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: () => act(() => post(`/api/findings/${f.id}/retest`, { result: result.value, verdict_id: vid.value, note: note.value }), 'Retest recorded') }, 'Record retest'))));
  }

  // ---------------------------------------------------------------- closed ground
  PAGES.ledger = async (root) => {
    const r = await api('/api/ledger');
    const reopen = async (e) => {
      const because = await askDialog({ title: `Reopen ${e.id}`, text: 'Closed ground stays closed unless something changed. Say what changed; the reason is sealed into the audit chain.',
        input: { label: 'What changed?', placeholder: 'A new asset, a new role, a deploy, or a new technique', required: true, multiline: true }, confirm: 'Reopen' });
      if (!because) return;
      await act(() => post(`/api/ledger/${e.id}/reopen`, { because }), 'Reopened');
      go('ledger', true);
    };
    const stats = r.stats || {};
    put(root, pageHead('Closed ground', 'What has been ruled out, and under which conditions. Agents skip it; re-testing needs a stated reason.'),
      h('div', { class: 'col-stack' },
        r.reopen.length ? panel('Worth another look', 'Entries whose conditions may have changed since they were closed.', table([
          ['Entry', (e) => h('span', { class: 'mono' }, e.id), 'nowrap'], ['Verdict', (e) => vchip(e.verdict)],
          ['Ruled out', (e) => h('span', null, h('b', null, txt(e.bug_class)), ' ', h('span', { class: 'mono small' }, short(e.target, 70)))],
          ['Why look again', (e) => h('ul', { class: 'why' }, (e.why || []).map((w) => h('li', null, w)))],
          ['', (e) => h('button', { class: 'btn sm soft', type: 'button', onclick: (ev) => { ev.stopPropagation(); reopen(e); } }, 'Reopen')]], r.reopen)) : null,
        panel('Ledger', `${stats.DISPROVEN || 0} disproven and ${stats.UNRESOLVED || 0} unresolved, each with the conditions it held under.`, r.ledger.length ? table([
          ['Entry', (e) => h('span', { class: 'mono' }, e.id), 'nowrap'], ['Verdict', (e) => vchip(e.verdict)],
          ['What was ruled out', (e) => h('span', null, h('b', null, txt(e.bug_class)), ' ', h('span', { class: 'mono small' }, short(e.target, 70)), h('br'), h('span', { class: 'small muted' }, short(e.thesis, 140)))],
          ['Held under', (e) => h('span', { class: 'small muted' }, txt((e.conditions || {}).reason || '')), 'clamp'],
          ['Reopen if', (e) => h('span', { class: 'small' }, txt(e.reopen_if)), 'clamp'], ['Closed', (e) => when(e.ts), 'nowrap'],
          ['', (e) => (e.reopened ? h('span', { class: 'chip warn', title: txt(e.reopen_reason) }, 'Reopened') : h('button', { class: 'btn sm', type: 'button', onclick: (ev) => { ev.stopPropagation(); reopen(e); } }, 'Reopen'))]], r.ledger)
          : empty('Nothing ruled out yet', 'DISPROVEN and UNRESOLVED verdicts land here automatically, with the conditions they held under.', null, 'ledger'))));
  };

  // ---------------------------------------------------------------- noise gate
  PAGES.noise = async (root) => {
    const c = await api('/api/noise/catalog');
    const title = h('input', { placeholder: 'Draft finding title' });
    const desc = h('textarea', { rows: 6, placeholder: 'One paragraph describing the finding' });
    const out = h('div');
    const group = h('select', { 'aria-label': 'Closure group' }, h('option', { value: '' }, 'All groups'), Object.keys(c.groups).map((g) => h('option', { value: g }, `${g} (${c.groups[g]})`)));
    const cat = h('div');
    const renderCat = () => {
      const rows = c.catalog.filter((x) => !group.value || x.group === group.value);
      put(cat, table([['Closure', (x) => h('span', null, h('b', null, txt(x.title)), h('br'), h('span', { class: 'small mono muted' }, x.id))], ['Usual outcome', (x) => txt(x.outcome)], ['What the triager says', (x) => h('span', { class: 'small muted' }, txt(x.argument))], ['The answer that survives it', (x) => h('span', { class: 'small' }, txt(x.answer))]], rows));
    };
    group.addEventListener('change', renderCat);
    const check = async () => {
      if (!title.value.trim()) { toast('Give the draft a title first', 'error'); return; }
      const r = await act(() => post('/api/noise/check', { title: title.value, description: desc.value }));
      if (!r) return;
      put(out, r.matches.length ? h('div', { class: 'stack' }, callout('bad', `${r.matches.length} closure ${r.matches.length > 1 ? 'classes match' : 'class matches'}. Answer each argument in the report, or the triager will close it.`),
        r.matches.map((m) => h('div', { class: 'appr' }, h('span', { class: 'tone red' }, icon('flag')), h('div', null, h('h3', null, `${m.title}: usually ${m.outcome}`), h('div', { class: 'small muted' }, `Triager: ${m.argument}`), h('div', { class: 'small', style: { marginTop: '6px' } }, `Answer it with: ${m.answer}`)), chip(m.group))))
        : callout('good', 'No closure class matched. Still run the validator before writing it up.'));
    };
    put(root, pageHead('Noise gate', `${c.catalog.length} closure classes triagers use to close reports, each with the argument they make. Check a draft before it costs you reputation.`),
      h('div', { class: 'grid halves' },
        panel('Check a draft', null, h('div', { class: 'form' }, field('Title', title), field('Description', desc), h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: check }, icon('scan'), 'Check draft')))),
        panel('Result', null, out)),
      h('div', { class: 'gap-t' }, panelX('The catalogue', 'Where reports go to die, and the evidence that keeps yours alive.', h('div', { style: { width: '260px' } }, group), cat)));
    put(out, empty('Nothing checked yet', 'Paste a draft title and description, then check it.', null, 'noise'));
    renderCat();
  };

  // ---------------------------------------------------------------- model studio
  PAGES.models = async (root) => {
    const ms = await modelState(true);
    const cfg = ms.config;
    const save = async (body, msg) => {
      const r = await act(() => post('/api/models', body), msg || 'Saved. New sessions and subagents use it now.');
      if (r) { G.models = null; PAGES.models(root); }
    };
    const saveMany = async (bodies, msg) => {
      for (const b of bodies) { const ok = await act(() => post('/api/models', b)); if (!ok) return; }
      toast(msg, 'ok'); G.models = null; PAGES.models(root);
    };

    const presets = h('div', { class: 'presets', role: 'group', 'aria-label': 'Plan presets' }, Object.entries(ms.registry.presets).map(([k, p]) => h('button', { class: 'preset', type: 'button', 'aria-pressed': String(cfg.plan === k), onclick: () => save({ op: 'preset', plan: k }, `Preset ${p.label} applied`) },
      h('div', { class: 'nm' }, p.label), p.price ? h('div', { class: 'pr' }, p.price) : null, h('div', { class: 'bl' }, p.blurb))));

    const liveMain = toggle('Also switch running sessions when the main model changes', false);
    const roleRows = ms.registry.roles.map((role) => {
      const sel = modelOptions(ms, (cfg.roles || {})[role] || 'inherit');
      if (![...sel.options].some((o) => o.value === 'inherit')) sel.prepend(h('option', { value: 'inherit' }, 'inherit (same as the main session)'));
      sel.value = (cfg.roles || {})[role] || 'inherit';
      sel.setAttribute('aria-label', `Model for ${role}`);
      const eff = h('select', { 'aria-label': `Effort for ${role}` }, h('option', { value: '' }, 'default'), ms.registry.efforts.map((e) => h('option', { value: e }, e)));
      eff.value = (cfg.effort || {})[role] || '';
      sel.addEventListener('change', () => save({ op: 'role', role, model: sel.value === 'inherit' ? '' : sel.value, live: role === 'main' && liveMain.input.checked },
        role === 'main' && liveMain.input.checked ? `Main model is ${sel.value}; running sessions switched too` : `${role} now runs on ${sel.value}`));
      eff.addEventListener('change', () => eff.value && save({ op: 'effort', role, level: eff.value }, `${role} effort ${eff.value}`));
      return { role, sel, eff };
    });

    const agentRows = Object.entries(ms.routes.agents).map(([agent, rt]) => {
      const sel = modelOptions(ms, (cfg.agents || {})[agent] || '', { allowEmpty: true, emptyLabel: `Role default (${ms.registry.agent_roles[agent]})` });
      sel.setAttribute('aria-label', `Model for ${agent}`);
      sel.addEventListener('change', () => save({ op: 'agent', agent, model: sel.value }, sel.value ? `${agent} pinned to ${sel.value}` : `${agent} follows its role again`));
      return { agent, rt, sel };
    });

    const pinRows = Object.keys(ms.registry.pin_env).map((alias) => {
      const sel = h('select', { 'aria-label': `Pin ${alias}` }, h('option', { value: '' }, `Latest ${alias}`), ms.registry.models.filter((m) => m.family === alias).map((m) => h('option', { value: m.id }, `${m.label} (${m.id})`)));
      sel.value = (cfg.pins || {})[alias] || '';
      sel.addEventListener('change', () => save({ op: 'pin', alias, model: sel.value }, sel.value ? `"${alias}" now means ${sel.value} everywhere` : `"${alias}" follows the latest again`));
      return h('div', { class: 'pin' }, h('span', { class: 'alias' }, alias), h('span', { class: 'route-arrow', 'aria-hidden': 'true' }, '→'), sel, h('span', { class: 'env' }, `sets ${ms.registry.pin_env[alias]}`));
    });

    const fb = [0, 1, 2].map((i) => modelOptions(ms, (cfg.fallback || [])[i] || '', { allowEmpty: true, emptyLabel: 'none' }));
    const par = h('input', { type: 'number', min: '1', max: '8', value: cfg.parallel || 1 });
    const mm = h('input', { type: 'number', min: '1', max: '6', value: cfg.max_missions || 2 });
    const flag = toggle('Let Claude Code switch models automatically when a request is flagged', cfg.switch_on_flag);
    const lg = cfg.limit_guard || {};
    const lgOn = toggle('Guard my plan windows', lg.enabled);
    const lgAt = h('input', { type: 'range', min: '0.5', max: '0.98', step: '0.01', value: lg.warn_at || 0.85 });
    const lgAtV = h('span', { class: 'num' }, `${Math.round((lg.warn_at || 0.85) * 100)}%`);
    lgAt.addEventListener('input', () => { lgAtV.textContent = `${Math.round(lgAt.value * 100)}%`; });
    const lgTo = modelOptions(ms, lg.downshift_to || 'sonnet');

    const running = [...(ms.missions || []).filter((m) => m.alive).map((m) => ({ kind: 'mission', ...m })), ...(ms.terminals || []).filter((t) => t.alive).map((t) => ({ kind: 'terminal', ...t }))];
    const liveRows = running.map((s) => {
      const sel = modelOptions(ms, s.model);
      sel.setAttribute('aria-label', `New model for ${s.id}`);
      return h('div', { class: 'live-row' }, h('div', null, h('b', null, `${s.kind === 'mission' ? 'Mission' : 'Terminal'} ${s.id}`), h('div', { class: 'small muted mono' }, `now ${txt(s.model)}`)), sel,
        h('button', { class: 'btn soft', type: 'button', onclick: async () => { const r = await act(() => post('/api/models/live', { model: sel.value, target: `${s.kind}:${s.id}` })); if (r) toast(`${s.id} switched to ${sel.value}`, 'ok'); PAGES.models(root); } }, 'Switch now'));
    });
    const allSel = modelOptions(ms, cfg.roles.main || 'default');
    allSel.setAttribute('aria-label', 'Model for every running session');

    // timeline: what Claude Code reported (sessions, switches, fallbacks) plus what the operator changed here
    const timeline = [
      ...(ms.timeline || []).map((e) => ({ ts: e.ts, scope: e.scope || 'session', session: e.session, from: e.from_model, to: e.to_model, why: e.reason })),
      ...(ms.history || []).map((x) => ({ ts: x.ts, scope: `Model Studio: ${x.scope} ${x.target}`, session: '', from: x.from, to: x.to, why: `changed by ${x.by}` })),
    ].sort((a, b) => b.ts - a.ts).slice(0, 150);

    const cliBox = h('div');
    const renderCli = (c) => {
      if (!c) { put(cliBox, empty('Not read from Claude Code yet', 'Refresh to list exactly the models your account offers and your plan usage windows. No model call is made.', null, 'models')); return; }
      const rl = (c.usage || {}).rate_limits;
      // get_usage reports each window as a percentage (0-100) with an ISO reset time
      const windows = rl ? [
        ...Object.entries(rl).filter(([k, v]) => k !== 'model_scoped' && v && typeof v.utilization === 'number').map(([k, v]) => [WINDOW_NAME[k] || k, v.utilization, v.resets_at]),
        ...(rl.model_scoped || []).filter((v) => typeof v.utilization === 'number').map((v) => [`Weekly ${v.display_name}`, v.utilization, v.resets_at]),
      ] : [];
      const usage = windows.length ? h('div', { class: 'stack', style: { marginTop: '16px', gap: '12px' } }, windows.map(([name, pctUsed, resets]) => h('div', null,
        h('div', { class: 'spread small', style: { marginBottom: '6px' } }, h('b', null, name), h('span', { class: 'num muted' }, `${Math.round(pctUsed)}% used${resets ? `, resets ${resetText(resets)}` : ''}`)),
        h('span', { class: `meter wide${pctUsed >= 85 ? ' hot' : ''}`, role: 'img', 'aria-label': `${name}: ${Math.round(pctUsed)}% used` }, h('i', { style: { width: `${Math.min(100, pctUsed)}%` } })))))
        : h('p', { class: 'small muted', style: { margin: '12px 0 0' } }, (c.usage || {}).rate_limits_available === false ? 'Plan windows do not apply to this login (API key or cloud provider). M0NSTER expects a Claude Pro or Max login.' : 'Plan usage windows appear here once you are logged in with a Pro or Max plan.');
      put(cliBox, 
        h('p', { class: 'small muted', style: { margin: '0 0 12px' } }, `Claude Code ${txt(c.version)}, read ${ago(c.ts)}. Subscription: ${txt((c.usage || {}).subscription_type) || 'not reported'}.`),
        table([['Model', (m) => h('b', null, txt(m.displayName || m.value))], ['Alias', (m) => h('span', { class: 'mono' }, m.value)], ['Resolves to', (m) => h('span', { class: 'mono' }, txt(m.resolvedModel))], ['Effort levels', (m) => (m.supportedEffortLevels || []).join(', ')]], c.models || []),
        usage);
    };
    renderCli(ms.cli);
    const doRefresh = async (btn) => {
      btn.disabled = true; put(cliBox, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Asking Claude Code'));
      const r = await act(() => post('/api/models/refresh'));
      btn.disabled = false;
      if (r && r.ok) { ms.cli = r; renderCli(r); toast('Model list refreshed from Claude Code', 'ok'); }
      else { renderCli(ms.cli); if (r) toast(`Claude Code did not answer: ${txt(r.error) || 'is it installed and logged in?'}`, 'error', 7000); }
    };
    const refresh = h('button', { class: 'btn', type: 'button', onclick: () => doRefresh(refresh) }, icon('refresh'), 'Refresh from Claude Code');
    const refresh2 = h('button', { class: 'btn sm', type: 'button', onclick: () => doRefresh(refresh2) }, icon('refresh'), 'Refresh');

    put(root, 
      pageHead('Model Studio', 'Choose which Claude model does which job. Switch exact versions (for example Opus 5.5 to Opus 5) for the whole engagement, one role, one agent, or a session that is already running.', refresh),
      panel('Your plan', 'Presets balance quality against your plan limits. You can change any row below afterwards.', presets),
      h('div', { class: 'grid two gap-t' },
        panelX('Roles', 'The main session and the specialist roles. Aliases follow the newest model; exact ids stay put.', null,
          h('div', { style: { marginBottom: '14px' } }, liveMain.el),
          table([['Role', (r) => h('b', null, r.role)], ['Model', (r) => r.sel], ['Effort', (r) => r.eff]], roleRows)),
        h('div', { class: 'col-stack' },
          panel('Alias pins', 'Make an alias mean an exact version everywhere: main session, subagents, /model. "opus → Opus 5" switches every Opus user at once.', pinRows),
          panel('Switch running sessions', running.length ? 'Live switch: takes effect from the next turn.' : 'Nothing is running right now.',
            liveRows.length ? liveRows : empty('No running missions or terminals', 'In your own interactive claude, type /model <id>. New sessions pick up these settings automatically.', null, 'terminal'),
            running.length ? h('div', { class: 'row', style: { marginTop: '14px' } }, h('div', { class: 'grow' }, allSel), h('button', { class: 'btn primary', type: 'button', onclick: () => act(() => post('/api/models/live', { model: allSel.value, target: 'all' }), 'Switched every running session') }, 'Switch all')) : null))),
      h('div', { class: 'gap-t' }, panelX('Offered to your account', 'Exactly what /model offers your login, read from your installed Claude Code. Nothing is sent to a model.', refresh2, cliBox)),
      h('div', { class: 'gap-t' }, panel('Specialist agents', 'Pin one agent to a model. Exact versions are delivered as engagement-local agent definitions named m0n-<agent>, so the commander can call them by name.',
        table([['Agent', (a) => h('b', null, a.agent), 'nowrap'], ['Model', (a) => a.sel], ['Invoked as', (a) => h('span', { class: 'mono small' }, a.rt.invoke), 'nowrap'], ['Runs on', (a) => h('span', { class: 'mono small' }, txt(a.rt.exact || a.rt.model || 'inherit')), 'nowrap']], agentRows))),
      h('div', { class: 'grid halves gap-t' },
        panel('Resilience and spend', 'What Claude Code falls back to when a model is overloaded, and how much runs at once.', h('div', { class: 'form' },
          h('div', { class: 'form cols' }, ...fb.map((s2, i) => field(`Fallback ${i + 1}`, s2))),
          h('div', { class: 'form cols' }, field('Parallel specialists', par), field('Concurrent missions', mm)),
          flag.el,
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: () => saveMany([
            { op: 'fallback', models: fb.map((x) => x.value).filter(Boolean) }, { op: 'parallel', n: Number(par.value) },
            { op: 'max_missions', n: Number(mm.value) }, { op: 'flag', value: flag.input.checked }], 'Resilience settings saved') }, 'Save these settings')))),
        panel('Plan-limit guard', 'When a subscription window fills up, running Opus or Fable missions step down live instead of stopping at the limit.',
          h('div', { class: 'form' }, lgOn.el, field(h('span', null, 'Step down at ', lgAtV), lgAt), field('Step down to', lgTo),
            h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: () => save({ op: 'limit_guard', enabled: lgOn.input.checked, warn_at: Number(lgAt.value), downshift_to: lgTo.value }, 'Plan-limit guard saved') }, 'Save guard'))))),
      h('div', { class: 'gap-t' }, panel('Model timeline', 'Every session start, live switch, automatic fallback and Model Studio change, newest first. All of it is disclosed in the engagement report.',
        timeline.length ? table([['When', (e) => when(e.ts), 'nowrap'], ['Where', (e) => h('span', null, txt(e.scope), h('br'), h('span', { class: 'mono small muted' }, short(e.session, 34)))], ['From', (e) => h('span', { class: 'mono' }, txt(e.from) || '-')], ['To', (e) => h('span', { class: 'mono' }, txt(e.to) || '-')], ['Why', (e) => h('span', { class: 'small muted' }, short(e.why, 70))]], timeline)
          : empty('No model events yet', 'Session starts, switches and Model Studio changes are recorded here.', null, 'history'))),
    );
  };

  // ---------------------------------------------------------------- agents & skills
  PAGES.agents = async (root) => {
    const r = await api('/api/agents');
    put(root, pageHead('Agents & skills', `${r.agents.length} specialist agents and ${r.skills.length} skills ship with the plugin. Model Studio decides which model each agent runs on.`, h('a', { class: 'btn', href: '#/models' }, icon('models'), 'Open Model Studio')),
      h('div', { class: 'grid two' },
        panel('Agents', 'Invoked by the commander with the Agent tool, or by you with @-mention.', table([['Agent', (a) => h('span', null, h('b', null, a.name), h('br'), h('span', { class: 'small muted' }, `role ${a.role}`))], ['Runs on', (a) => h('span', { class: 'mono small' }, txt(a.effective_model))], ['What it does', (a) => h('span', { class: 'small muted' }, short(a.description, 260))]], r.agents)),
        panel('Skills', 'Type the slash command in Claude Code, or let agents load them.', table([['Command', (s) => h('span', { class: 'mono' }, s.slash)], ['When to use it', (s) => h('span', { class: 'small muted' }, short(s.description, 220))]], r.skills))));
  };

  // ---------------------------------------------------------------- knowledge
  PAGES.knowledge = async (root, arg) => {
    const r = await api('/api/knowledge');
    const view = h('div');
    let current = arg || (r.knowledge[0] && r.knowledge[0].name);
    const packs = h('div', { class: 'plist' });
    const renderPacks = () => put(packs, ...r.knowledge.map((k) => h('button', { class: 'pitem wrap', type: 'button', 'aria-pressed': String(k.name === current), style: k.name === current ? { background: 'var(--blue-tint)' } : null, onclick: () => show(k.name) },
      h('span', { class: `tone sm ${k.name === current ? 'blue' : 'slate'}` }, icon('library')), h('span', null, h('strong', null, txt(k.title || k.name)), h('small', null, plural(k.items || 0, 'item'))), icon('right'))));
    const show = async (name) => {
      const k = await act(() => api(`/api/knowledge/${encodeURIComponent(name)}`));
      if (!k) return;
      current = name;
      renderPacks();
      put(view, panel(k.title || name, [k.version, k.note].filter(Boolean).join('. '),
        k.source ? h('p', { class: 'small', style: { margin: '0 0 12px' } }, 'Source: ', h('span', { class: 'mono' }, k.source)) : null,
        table([['Id', (i) => h('span', { class: 'mono' }, i.id), 'nowrap'], ['Risk', (i) => h('b', null, txt(i.name)), 'minw'], ['How M0NSTER proves it', (i) => h('span', { class: 'small muted' }, txt(i.how_m0nster_proves_it))], ['Agents', (i) => h('span', { class: 'small' }, (i.agents || []).join(', '))]], k.items || [])));
    };
    put(root, pageHead('Knowledge', 'The standards and research the agents work from, mapped to the experiments that prove each risk.'),
      h('div', { class: 'grid rail' }, view, panel('Packs', null, packs)));
    renderPacks();
    if (current) await show(current);
  };

  // ---------------------------------------------------------------- rules of engagement
  PAGES.settings = async (root) => {
    const r = await api('/api/config');
    const cfg = r.config;
    const set = (path, value, msg) => act(() => post('/api/config', { path, value }), msg || 'Saved');
    const levels = h('div', { class: 'presets', role: 'group', 'aria-label': 'Autonomy level' }, Object.entries(r.autonomy_levels).map(([k, d]) => h('button', { class: 'preset', type: 'button', 'aria-pressed': String(cfg.autonomy === k), onclick: async () => { await set('autonomy', k, `Autonomy ${k}`); PAGES.settings(root); refreshOverview(); } }, h('div', { class: 'nm' }, k), h('div', { class: 'bl' }, d))));
    const noise = seg(Object.keys(r.noise_profiles).map((k) => [k, k]), cfg.noise_profile, (v) => set('noise_profile', v, `Noise profile ${v}`), 'Noise profile');
    const wStart = h('input', { type: 'datetime-local', value: (cfg.window.start || '').slice(0, 16) });
    const wEnd = h('input', { type: 'datetime-local', value: (cfg.window.end || '').slice(0, 16) });
    const wTz = h('input', { value: cfg.window.tz || 'UTC', placeholder: 'Asia/Colombo' });
    const idh = h('textarea', { rows: 3, class: 'mono' }, Object.entries(cfg.identification.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n'));
    const sc = seg([['allow', 'Allow'], ['approve', 'Ask me'], ['deny', 'Refuse']], cfg.rules.state_changing, (v) => set('rules.state_changing', v, `State-changing requests: ${v}`), 'State-changing requests');
    const ach = h('select', null, ['terminal', 'dashboard', 'auto'].map((c) => h('option', { value: c }, c)));
    ach.value = cfg.approvals.channel;
    const ato = h('input', { type: 'number', min: '30', value: cfg.approvals.timeout });
    const her = h('input', { type: 'number', step: '0.05', min: '0.1', max: '1', value: cfg.health.error_ratio });
    const hms = h('input', { type: 'number', min: '5', value: cfg.health.min_samples });
    const hhs = h('input', { type: 'number', min: '30', value: cfg.health.halt_s });
    const cmode = h('select', null, ['auto', 'sandbox', 'hook'].map((c) => h('option', { value: c }, c)));
    cmode.value = cfg.cage.mode;
    const mitm = toggle('Intercept TLS from sandboxed tools with the engagement CA, so their HTTPS traffic becomes evidence too (needs the cryptography package)', cfg.cage.mitm);
    const up = h('input', { class: 'mono', value: cfg.gate.upstream_proxy || '', placeholder: 'http://127.0.0.1:8080 (Burp or Caido)' });
    const hint = h('textarea', { rows: 3, placeholder: 'A note for the running agent: it arrives with its next tool call or prompt, and every running mission gets it now.' });

    const sessBox = h('div');
    const renderSessions = async () => {
      const s = await api('/api/sessions');
      put(sessBox, s.sessions.length ? table([['Name', (x) => h('b', null, x.name)], ['Role', (x) => txt(x.role)], ['Tenant', (x) => txt(x.tenant)], ['Holds', (x) => h('span', { class: 'small muted mono' }, short([...Object.entries(x.headers || {}).map(([k, v]) => `${k}: ${v}`), ...(x.cookies || []).map((c) => `cookie ${c}`)].join('  ') || 'nothing yet', 90))],
        ['', (x) => h('button', { class: 'btn sm danger', type: 'button', onclick: async () => { if (await askDialog({ title: `Delete session ${x.name}?`, text: 'Its stored credentials are removed from the vault. Agents that use this session name stop being able to act as it.', confirm: 'Delete session', danger: true })) { await act(() => api(`/api/sessions/${encodeURIComponent(x.name)}`, { method: 'DELETE' }), 'Session deleted'); renderSessions(); } } }, 'Delete')]], s.sessions)
        : empty('No sessions yet', 'Add two test accounts you own (for example alice and bob). Agents only ever see their names.', null, 'users'));
    };
    const sn = h('input', { placeholder: 'alice' }); const sb = h('input', { class: 'mono', placeholder: 'Bearer token (optional)', autocomplete: 'off' }); const sc2 = h('input', { class: 'mono', placeholder: 'Cookie header (optional)', autocomplete: 'off' });
    const sh = h('textarea', { rows: 2, class: 'mono', placeholder: 'Extra headers: Name: value' }); const sr = h('input', { placeholder: 'user' }); const st = h('input', { placeholder: 'tenant A' });
    const lu = h('input', { class: 'mono', placeholder: 'https://app.example.com/login' });

    const ch = r.notify_channels || {};
    const nd = h('input', { class: 'mono', placeholder: ch.discord_webhook ? 'Configured - paste to replace' : 'https://discord.com/api/webhooks/...' });
    const ns = h('input', { class: 'mono', placeholder: ch.slack_webhook ? 'Configured - paste to replace' : 'https://hooks.slack.com/services/...' });
    const ntt = h('input', { class: 'mono', placeholder: ch.telegram_bot_token ? 'Configured - paste to replace' : 'Telegram bot token' });
    const ntc = h('input', { class: 'mono', placeholder: ch.telegram_chat_id ? 'Configured' : 'Telegram chat id' });
    const nw = h('input', { class: 'mono', placeholder: ch.webhook_url ? 'Configured - paste to replace' : 'https://your-webhook' });

    put(root, pageHead('Rules of engagement', 'How far the agents may go on their own, how loud they may be, and how M0NSTER reaches you. Every change is sealed into the audit chain.'),
      panel('Autonomy', 'What the agents may do without asking you.', levels),
      h('div', { class: 'grid halves gap-t' },
        panel('Traffic', null, h('div', { class: 'form' }, field('Noise profile', noise), field('State-changing requests (POST, PUT, PATCH, DELETE)', sc),
          field('Identification headers your program requires', idh), h('div', null, h('button', { class: 'btn', type: 'button', onclick: () => { const o = {}; for (const [k, v] of headerLines(idh.value)) o[k] = v; set('identification.headers', o, 'Identification headers saved'); } }, 'Save headers')),
          field('Upstream proxy for gate traffic', up), h('div', null, h('button', { class: 'btn', type: 'button', onclick: () => set('gate.upstream_proxy', up.value, up.value ? 'Gate traffic now goes through your proxy' : 'Upstream proxy removed') }, 'Save proxy')))),
        panel('Testing window', 'Outside the window the gate refuses every request.', h('div', { class: 'form' }, h('div', { class: 'form cols' }, field('Starts', wStart), field('Ends', wEnd), field('Time zone', wTz)),
          h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => { await set('window', { start: wStart.value, end: wEnd.value, tz: wTz.value }, 'Window saved'); refreshOverview(); } }, 'Save window'))))),
      h('div', { class: 'grid halves gap-t' },
        panel('Approvals and health', null, h('div', { class: 'form' }, h('div', { class: 'form cols' }, field('Where approvals are asked', ach), field('Timeout before an automatic no (s)', ato)),
          h('div', null, h('button', { class: 'btn', type: 'button', onclick: async () => { await set('approvals.channel', ach.value); await set('approvals.timeout', Number(ato.value), 'Approvals saved'); } }, 'Save approvals')),
          h('div', { class: 'form cols' }, field('Halt a host at error ratio', her), field('After this many requests', hms), field('Halt for (s)', hhs)),
          h('div', null, h('button', { class: 'btn', type: 'button', onclick: async () => { await set('health.error_ratio', Number(her.value)); await set('health.min_samples', Number(hms.value)); await set('health.halt_s', Number(hhs.value), 'Health limits saved'); } }, 'Save health limits')))),
        panel('Cage', r.cage === 'sandbox' ? 'The OS sandbox routes every Bash command through the gate.' : 'This machine runs in hook mode. Linux, macOS or WSL2 with bubblewrap and socat give you the OS-level cage.',
          h('div', { class: 'form' }, field('Cage mode', cmode), mitm.el,
            h('div', null, h('button', { class: 'btn', type: 'button', onclick: async () => { await set('cage.mode', cmode.value); await set('cage.mitm', mitm.input.checked, 'Cage settings saved. They apply to new Claude sessions.'); refreshOverview(); } }, 'Save cage settings'))))),
      h('div', { class: 'grid halves gap-t' },
        panel('Session vault', 'Credentials for your own test accounts. Stored with owner-only permissions, never shown to agents.', sessBox,
          h('details', { style: { marginTop: '14px' } }, h('summary', null, 'Add a session'),
            h('div', { class: 'form' }, h('div', { class: 'form cols' }, field('Name', sn), field('Role', sr), field('Tenant', st)), field('Bearer token', sb), field('Cookie header', sc2), field('Extra headers', sh),
              h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => { const rr = await act(() => post('/api/sessions', { name: sn.value, bearer: sb.value, cookie: sc2.value, headers: sh.value, role: sr.value, tenant: st.value }), 'Session saved'); if (rr) { sb.value = ''; sc2.value = ''; renderSessions(); } } }, 'Save session')))),
          h('details', { style: { marginTop: '12px' } }, h('summary', null, 'Capture with a real browser (you log in)'),
            h('div', { class: 'form' }, field('Login page', lu), h('div', null, h('button', { class: 'btn', type: 'button', onclick: () => act(() => post('/api/sessions/capture', { name: sn.value, login_url: lu.value, role: sr.value, tenant: st.value }), 'A browser window opens on this machine. Log in there.') }, icon('external'), 'Open browser to log in'))))),
        h('div', { class: 'col-stack' },
          panel('Notifications', 'Kill switch, approvals, confirmed findings and plan limits reach you here. Messages are redacted before they leave.',
            h('div', { class: 'form' }, field('Discord webhook', nd), field('Slack webhook', ns), h('div', { class: 'form cols' }, field('Telegram bot token', ntt), field('Telegram chat id', ntc)), field('Generic webhook', nw),
              h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'button', onclick: async () => {
                const body = {}; if (nd.value) body.discord_webhook = nd.value; if (ns.value) body.slack_webhook = ns.value; if (ntt.value) body.telegram_bot_token = ntt.value; if (ntc.value) body.telegram_chat_id = ntc.value; if (nw.value) body.webhook_url = nw.value;
                await act(() => post('/api/notify', body), 'Channels saved');
              } }, 'Save channels'), h('button', { class: 'btn', type: 'button', onclick: async () => { const rr = await act(() => post('/api/notify/test')); if (rr) toast(rr.sent.length ? `Sent to ${rr.sent.join(', ')}` : 'No channel configured', rr.sent.length ? 'ok' : 'warn'); } }, icon('send'), 'Send a test')))),
          panel('Tell the agent', 'A sealed operator note.', h('div', { class: 'form' }, hint, h('div', null, h('button', { class: 'btn primary', type: 'button', onclick: async () => { if (!hint.value.trim()) return; const rr = await act(() => post('/api/hint', { text: hint.value }), 'Note sent'); if (rr) hint.value = ''; } }, icon('send'), 'Send note')))))),
    );
    await renderSessions();
  };

  // ---------------------------------------------------------------- audit & compliance
  PAGES.audit = async (root) => {
    put(root, pageHead('Audit & compliance', 'The tamper-evident record of everything that happened, the OWASP APTS self-assessment and what this machine can do.',
      h('a', { class: 'btn primary', href: '/api/report/engagement?format=html', target: '_blank', rel: 'noopener' }, icon('report'), 'Engagement report'), h('a', { class: 'btn', href: '/api/report/engagement?download=1' }, icon('download'), 'Markdown'), h('a', { class: 'btn', href: '/api/report/sarif' }, icon('download'), 'SARIF')));
    const t = tabs([['chain', 'Audit chain', auditChain], ['denials', 'Denied by the cage', auditDenials], ['apts', 'OWASP APTS', auditApts], ['doctor', 'This machine', auditDoctor], ['tools', 'Tool runs', auditTools]], take('tab'));
    root.append(t.el);
    return t.dispose;
  };
  async function auditChain(body) {
    const r = await api('/api/audit?n=300');
    const v = r.verify || {};
    put(body, h('div', { style: { marginBottom: '14px' } }, callout(v.ok ? 'good' : 'bad', v.ok ? `Chain intact: ${v.count} sealed records. Head ${txt(v.head).slice(0, 16)}.` : `Chain problem: ${txt(v.error)}`)),
      table([['#', (x) => h('span', { class: 'num' }, x.seq)], ['When', (x) => when(x.ts), 'nowrap'], ['Actor', (x) => txt(x.actor)], ['Action', (x) => h('b', null, txt(x.action))], ['Detail', (x) => h('span', { class: 'mono small' }, short(JSON.stringify(x.data), 140)), 'url']], r.records));
  }
  async function auditDenials(body) {
    const r = await api('/api/decisions?allowed=0&limit=400');
    put(body, r.decisions.length ? table([['When', (d) => when(d.ts), 'nowrap'], ['Actor', (d) => txt(d.actor)], ['Target', (d) => h('span', { class: 'mono' }, short(d.target, 100)), 'url'], ['Layer', (d) => txt(d.layer)], ['Reason', (d) => h('span', { class: 'small muted' }, short(d.reason, 140))]], r.decisions)
      : panel(null, null, empty('Nothing denied yet', 'Every refused request shows up here with the rule that refused it.', null, 'deny')));
  }
  async function auditApts(body) {
    const r = await api('/api/apts');
    const tally = r.tally || {};
    const cls = (s) => (s === 'pass' ? 'ok' : s === 'fail' ? 'bad' : s === 'warn' ? 'warn' : '');
    put(body, h('div', { class: 'row', style: { marginBottom: '14px' } }, Object.entries(tally).map(([k, n]) => chip(`${n} ${k}`, cls(k))), h('span', { class: 'small muted' }, txt(r.note))),
      table([['Requirement', (x) => h('span', null, h('span', { class: 'mono small muted' }, x.id), h('br'), txt(x.title))], ['Status', (x) => chip(x.status, cls(x.status))], ['How M0NSTER meets it', (x) => h('span', { class: 'small muted' }, txt(x.control))], ['Evidence', (x) => h('span', { class: 'small' }, txt(x.detail))]], r.rows));
  }
  async function auditDoctor(body) {
    const r = await api('/api/doctor');
    put(body, table([['Check', (c) => h('span', null, h('b', null, c.name), h('br'), h('span', { class: 'small muted' }, c.group))], ['Status', (c) => chip(c.status, c.status === 'ok' ? 'ok' : c.status === 'fail' ? 'bad' : 'warn')], ['Detail', (c) => h('span', { class: 'small' }, txt(c.detail))], ['Fix', (c) => (c.status !== 'ok' && c.fix ? h('span', { class: 'mono small' }, c.fix) : '')]], r.checks));
  }
  async function auditTools(body) {
    const r = await api('/api/tool-runs');
    put(body, r.runs.length ? table([['When', (x) => when(x.ts), 'nowrap'], ['Tool', (x) => h('b', null, txt(x.tool))], ['Command', (x) => h('span', { class: 'mono small' }, short(x.command, 160)), 'url'], ['Exit', (x) => h('span', { class: `mono ${x.exit === 0 ? 'st-2' : 'st-5'}` }, txt(x.exit))], ['Took', (x) => (x.duration_ms != null ? `${(x.duration_ms / 1000).toFixed(1)}s` : '')], ['Output', (x) => h('span', { class: 'small muted mono' }, short(x.output_head, 140))]], r.runs)
      : panel(null, null, empty('No tool runs yet', 'Tools started with `m0n run` are recorded here with their output hash.', null, 'terminal')));
  }

  // ---------------------------------------------------------------- about
  const CREATOR_LINKS = [
    ['code', 'GitHub', 'github.com/NipunDilshanSenevirathne', 'https://github.com/NipunDilshanSenevirathne?tab=repositories'],
    ['globe', 'Website', 'nipundilshan.com', 'https://nipundilshan.com/'],
    ['briefcase', 'LinkedIn', 'linkedin.com/in/nipun-dilshan-senevirathne', 'https://www.linkedin.com/in/nipun-dilshan-senevirathne-21221a191/'],
  ];
  PAGES.about = async (root) => {
    let ov = G.ov;
    if (!ov) { try { ov = await api('/api/overview'); } catch { ov = null; } }
    const version = ov && ov.version ? `Version ${ov.version}` : 'Version 1.0';
    put(root, 
      h('section', { class: 'panel profile', 'aria-labelledby': 'about-title' },
        h('div', { class: 'cover', 'aria-hidden': 'true' }, h('span', { class: 'orbit' }), h('span', { class: 'orbit two' }), h('span', { class: 'tag' }, 'Hunts like a monster. Lives in a cage.')),
        h('div', { class: 'profile-row' },
          h('div', { class: 'p-avatar' }, h('img', { src: '/static/brand/emblem-256.webp', alt: 'M0NSTER logo', width: 142, height: 142 })),
          h('div', { class: 'p-name' }, h('h1', { id: 'about-title' }, wordmark()),
            h('p', null, 'An AI bug hunting toolkit for Claude Code, built around a cage.'),
            h('div', { class: 'row' }, chip(version, 'info'), chip('AGPL-3.0-or-later'), chip('Runs on your Claude plan'))))),
      h('div', { class: 'grid halves gap-t' },
        h('section', { class: 'panel', 'aria-labelledby': 'creator-h' },
          h('div', { class: 'creator' }, h('span', { class: 'init', 'aria-hidden': 'true' }, 'NS'),
            h('div', null, h('p', { style: { margin: 0, fontSize: '13px', fontWeight: 600 } }, 'Created by'), h('h2', { id: 'creator-h' }, 'Nipun Dilshan Senevirathne'), h('p', null, 'Creator and author of M0NSTER'))),
          h('div', { class: 'links' }, CREATOR_LINKS.map(([ic, name, shown, href]) => h('a', { class: 'link-row', href, target: '_blank', rel: 'noopener noreferrer' },
            h('span', { class: 'tone blue' }, icon(ic)), h('span', null, h('strong', null, name), h('small', null, shown)), icon('external'))))),
        h('section', { class: 'panel notice', 'aria-labelledby': 'notice-h' },
          h('div', { class: 'row', style: { gap: '12px', marginBottom: '8px', flexWrap: 'nowrap' } }, h('span', { class: 'tone red' }, icon('shield')), h('h2', { id: 'notice-h', style: { margin: 0, fontSize: 'var(--t-xl)' } }, 'Authorised targets only')),
          h('p', { style: { margin: '6px 0 0' } }, 'M0NSTER sends real traffic to real systems. Use it only on bug bounty programs and engagements where you have permission to test, and only on the assets in scope.'),
          h('ul', null,
            h('li', null, 'Confirm the scope lock against the live program page before every engagement.'),
            h('li', null, 'Follow each program\'s rules: rate limits, test accounts and disclosure policy.'),
            h('li', null, 'Never point it at systems you do not own or have no permission to test.')),
          h('p', { class: 'small muted', style: { margin: '12px 0 0' } }, 'You are responsible for how you use it. The cage keeps the agents honest; only you can keep the engagement legal.'))),
      h('section', { class: 'panel gap-t' }, h('ul', { class: 'facts' },
        h('li', null, icon('shield'), h('span', null, 'The cage idea comes from Tanishq Shah\'s article, I Didn\'t Build an AI That Finds Bugs. I Built a Cage.')),
        h('li', null, icon('terminal'), h('span', null, 'Runs on the official Claude Code CLI with your own Pro or Max login. M0NSTER never sees your Claude credentials.')),
        h('li', null, icon('layers'), h('span', null, 'Built with Inter (SIL Open Font License), Lucide icons (ISC) and xterm.js (MIT).')))),
    );
  };

  // ================================================================== command palette
  const PAL_ACTIONS = [
    ['play', 'blue', 'Start a mission', 'Hunt', () => go('hunt')],
    ['terminal', 'blue', 'Open a Claude terminal', 'Hunt', () => go('hunt')],
    ['flask', 'green', 'Run an experiment', 'Verdicts', () => runExperimentDrawer()],
    ['plus', 'amber', 'Record a finding', 'Findings', () => newFinding()],
    ['scan', 'violet', 'Check a target against the scope lock', 'Scope lock', () => { G.next.tab = 'check'; go('scope', true); }],
    ['confirmed', 'green', 'Verify the evidence', 'Evidence', () => { G.next.tab = 'har'; go('evidence', true); }],
    ['download', 'slate', 'Download the evidence as HAR', 'Evidence', () => { location.href = '/api/har'; }],
    ['report', 'slate', 'Open the engagement report', 'Audit', () => window.open('/api/report/engagement?format=html', '_blank', 'noopener')],
    ['doctor', 'slate', 'Check this machine', 'Audit', () => { G.next.tab = 'doctor'; go('audit', true); }],
    ['power', 'red', 'Engage or release the kill switch', 'Cage', () => (G.ov && G.ov.killed ? releaseKill() : engageKill())],
    ['autopilot', 'amber', 'Engage or turn off Autopilot', 'Console', () => (G.ov && G.ov.autopilot ? disengageAutopilot() : engageAutopilot())],
    ['key', 'violet', 'Add a session from a paste', 'Console', () => go('console')],
    ['moon', 'slate', 'Switch to the dark display', 'Display', () => setTheme('dark')],
    ['sun', 'slate', 'Switch to the light display', 'Display', () => setTheme('light')],
  ];
  const palCache = { at: 0, findings: [], verdicts: [] };
  async function palData() {
    if (Date.now() - palCache.at < 30000) return palCache;
    try {
      const [f, v] = await Promise.all([api('/api/findings'), api('/api/verdicts?limit=400')]);
      palCache.findings = f.findings || []; palCache.verdicts = v.verdicts || []; palCache.at = Date.now();
    } catch { /* search pages and actions only */ }
    return palCache;
  }
  function openPalette() {
    const dlg = $('#palette');
    if (dlg.open) return;
    const input = h('input', { type: 'text', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'pal-list', placeholder: 'Search pages, actions, findings, verdicts and requests', 'aria-label': 'Search', autocomplete: 'off', spellcheck: 'false' });
    const list = h('div', { class: 'pal-list', id: 'pal-list', role: 'listbox', 'aria-label': 'Results' });
    let items = [];
    let sel = 0;
    let opsTimer = null;
    let ops = [];
    const close = () => { if (dlg.open) dlg.close(); };
    const run = (it) => { close(); setTimeout(it.fn, 0); };
    const row = (it, i) => h('button', { class: 'pal-item', type: 'button', role: 'option', 'aria-selected': String(i === sel), id: `pal-${i}`, onclick: () => run(it), onmousemove: () => { if (sel !== i) { sel = i; paint(); } } },
      h('span', { class: `tone sm ${it.tone}` }, icon(it.ic)), h('span', { class: 't1' }, it.label), h('small', null, it.hint));
    const paint = () => {
      put(list);
      let group = '';
      items.forEach((it, i) => {
        if (it.group !== group) { group = it.group; list.append(h('div', { class: 'pal-g', role: 'presentation' }, group)); }
        list.append(row(it, i));
      });
      if (!items.length) list.append(h('div', { class: 'pop-empty' }, 'Nothing matches. Try an op id, a verdict id or a page name.'));
      const cur = $(`#pal-${sel}`, list);
      if (cur) { cur.scrollIntoView({ block: 'nearest' }); input.setAttribute('aria-activedescendant', cur.id); }
    };
    const compute = (data) => {
      const q = input.value.trim().toLowerCase();
      const match = (s) => !q || s.toLowerCase().includes(q);
      const out = [];
      for (const [group, pages] of NAV) for (const [id, label] of pages) if (match(`${label} ${group} ${id}`)) out.push({ group: 'Pages', ic: id, tone: 'blue', label, hint: group, fn: () => go(id, true) });
      for (const [ic, tone, label, hint, fn] of PAL_ACTIONS) if (match(`${label} ${hint}`)) out.push({ group: 'Actions', ic, tone, label, hint, fn });
      if (q) {
        out.push(...data.findings.filter((f) => match(`${f.id} ${f.title} ${f.status}`)).slice(0, 6).map((f) => ({ group: 'Findings', ic: 'findings', tone: 'amber', label: `${f.id}: ${f.title}`, hint: f.status, fn: () => go(`findings/${f.id}`) })));
        out.push(...data.verdicts.filter((v) => match(`${v.id} ${v.kind} ${v.verdict} ${v.thesis || ''} ${v.target || ''}`)).slice(0, 6).map((v) => ({ group: 'Verdicts', ic: 'verdicts', tone: 'green', label: `${v.id}: ${v.kind} on ${short(v.target, 60)}`, hint: v.verdict, fn: () => go(`verdicts/${v.id}`) })));
        out.push(...ops.map((o) => ({ group: 'Requests', ic: 'evidence', tone: 'slate', label: `${o.method} ${short(o.url, 80)}`, hint: `${o.id}, ${o.status == null ? 'blocked' : o.status}`, fn: () => go(`evidence/${o.id}`) })));
      }
      items = out;
      sel = Math.min(sel, Math.max(0, items.length - 1));
      paint();
    };
    let data = palCache;
    input.addEventListener('input', () => {
      sel = 0;
      compute(data);
      clearTimeout(opsTimer);
      const q = input.value.trim();
      if (q.length < 3) { ops = []; return; }
      opsTimer = setTimeout(async () => {
        try { const r = await api(`/api/ops?${new URLSearchParams({ q, limit: '6' })}`); ops = r.ops || []; } catch { ops = []; }
        if (dlg.open && input.value.trim() === q) compute(data);
      }, 220);
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(items.length - 1, sel + 1); paint(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); paint(); }
      else if (e.key === 'Enter') { e.preventDefault(); if (items[sel]) run(items[sel]); }
      else if (e.key === 'Escape') { e.preventDefault(); close(); }
    });
    put(dlg, h('div', { class: 'pal-in' }, icon('search'), input, h('kbd', null, 'Esc')), list,
      h('div', { class: 'pal-foot' }, h('span', null, h('kbd', null, '↑'), ' ', h('kbd', null, '↓'), ' to move'), h('span', null, h('kbd', null, 'Enter'), ' to open'), h('span', null, h('kbd', null, isMac ? '⌘ K' : 'Ctrl K'), ' or ', h('kbd', null, '/'), ' to search from anywhere')));
    dlg.onclick = (e) => { if (e.target === dlg) close(); }; // a click on the backdrop lands on the dialog itself
    dlg.showModal();
    input.focus();
    compute(data);
    palData().then((d) => { data = d; if (dlg.open) compute(data); });
  }

  // ================================================================== router
  async function go(route, force) {
    const target = `#/${route}`;
    if (location.hash !== target) { location.hash = target; return; }
    if (force) render();
  }
  function closeSidebar() {
    const sb = $('#sidebar');
    if (!sb.classList.contains('open')) return;
    sb.classList.remove('open');
    $('#scrim-nav').hidden = true;
    $('#menu-btn').setAttribute('aria-expanded', 'false');
  }
  function openSidebar() {
    $('#sidebar').classList.add('open');
    $('#scrim-nav').hidden = false;
    $('#menu-btn').setAttribute('aria-expanded', 'true');
    const a = $('#sidebar .nav-item[aria-current]') || $('#sidebar .nav-item');
    if (a) setTimeout(() => a.focus(), 50);
  }
  async function render() {
    const parts = (location.hash.replace(/^#\/?/, '') || 'command').split('/');
    const name = PAGES[parts[0]] ? parts[0] : 'command';
    const arg = parts.slice(1).join('/') || null;
    if (G.cleanup) { try { G.cleanup(); } catch { /* */ } G.cleanup = null; }
    closeDrawer();
    closePops();
    closeSidebar();
    G.route = name;
    markNav();
    setCrumbs(name, arg && name !== 'evidence' && name !== 'verdicts' && name !== 'findings' && name !== 'knowledge' ? arg : null);
    const main = $('#main');
    main.classList.remove('page');
    put(main, h('div', { class: 'loading' }, h('span', { class: 'spin' }), 'Loading'));
    try {
      const r = await PAGES[name](main, arg);
      if (typeof r === 'function') G.cleanup = r;
    } catch (e) {
      put(main, pageHead('Something went wrong'), callout('bad', e.message || String(e)), h('p', { class: 'small muted' }, 'Check that the daemon is running (m0n status) and try again.'));
    }
    void main.offsetWidth;
    main.classList.add('page');
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  // ================================================================== keyboard reach for scrolling regions
  // a region that scrolls must be reachable by keyboard (WCAG 2.1.1): only the ones that actually overflow get a tab stop
  const SCROLLABLE = '.tablewrap, .feed, .console, pre.code, .kanban';
  function markScrollables() {
    for (const el of document.querySelectorAll(SCROLLABLE)) {
      const over = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
      if (over && !el.hasAttribute('tabindex')) {
        el.tabIndex = 0;
        el.dataset.scrollFocus = '1';
        if (!el.getAttribute('role') && !el.getAttribute('aria-label')) { el.setAttribute('role', 'region'); el.setAttribute('aria-label', 'Scrollable content'); el.dataset.scrollRole = '1'; }
      } else if (!over && el.dataset.scrollFocus) {
        el.removeAttribute('tabindex');
        delete el.dataset.scrollFocus;
        if (el.dataset.scrollRole) { el.removeAttribute('role'); el.removeAttribute('aria-label'); delete el.dataset.scrollRole; }
      }
    }
  }
  let scrollTimer = null;
  const queueScrollables = () => { clearTimeout(scrollTimer); scrollTimer = setTimeout(markScrollables, 250); };

  // ================================================================== boot
  function initShell() {
    put($('#menu-btn'), icon('menu'));
    put($('#sidebar-close'), icon('x'));
    put($('#search-trigger'), icon('search'), h('span', null, 'Search M0NSTER'), h('kbd', null, isMac ? '⌘ K' : 'Ctrl K'));
    $('#menu-btn').addEventListener('click', openSidebar);
    $('#sidebar-close').addEventListener('click', () => { closeSidebar(); $('#menu-btn').focus(); });
    $('#scrim-nav').addEventListener('click', closeSidebar);
    $('#search-trigger').addEventListener('click', openPalette);
    $('#bell').addEventListener('click', (e) => { e.stopPropagation(); togglePop($('#bell'), $('#notif'), renderNotif); });
    $('#avatar').addEventListener('click', (e) => { e.stopPropagation(); togglePop($('#avatar'), $('#menu'), renderMenu); });
    $('#kill').addEventListener('click', () => (G.ov && G.ov.killed ? releaseKill() : engageKill()));
    $('#autopilot').addEventListener('click', () => (G.ov && G.ov.autopilot ? disengageAutopilot() : engageAutopilot()));
    $('#scrim').addEventListener('click', closeDrawer);
    document.addEventListener('click', (e) => { if (!e.target.closest('.pop-wrap')) closePops(); });
    document.addEventListener('keydown', (e) => {
      const typing = e.target.closest && e.target.closest('input, textarea, select, [contenteditable], .xterm');
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
      if (e.key === '/' && !typing && !$('#modal').open) { e.preventDefault(); openPalette(); return; }
      if (e.key !== 'Escape') return;
      const openPop = POPS().find(([, pop]) => !pop.hidden);
      if (openPop) { closePops(); openPop[0].focus(); return; }
      if (!$('#drawer').hidden) { closeDrawer(); return; }
      if ($('#sidebar').classList.contains('open')) { closeSidebar(); $('#menu-btn').focus(); }
    });
    $('.skip').addEventListener('click', (e) => { e.preventDefault(); $('#main').focus(); });
    window.addEventListener('hashchange', render);
    new MutationObserver(queueScrollables).observe(document.body, { childList: true, subtree: true });
    window.addEventListener('resize', queueScrollables);
  }

  initShell();
  renderNav();
  renderChrome();
  refreshOverview().then(render);
  startSSE();
  setInterval(refreshOverview, 10000);
})();
