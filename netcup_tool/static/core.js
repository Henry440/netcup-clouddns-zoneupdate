'use strict';
/* Kern: Zustand (Record-Set), API-Aufrufe, Tabs, Hinweise. Alle Tabs hängen sich per NT.on(...) ein. */
const $ = id => document.getElementById(id);

const NT = {
  rows: [],          // Soll-Zustand (bearbeitbar)
  base: [],          // beim Laden gesicherter Ist-Zustand des Anbieters
  providers: {},     // Anbieter-Metadaten aus den Einstellungen
  loaded: false, deletes: [], counts: null, working: false, csrf: '', auth: null,
  listeners: {}, seq: 0, uid: 1, timer: null,

  on(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
  emit(ev, arg) { (this.listeners[ev] || []).forEach(fn => { try { fn(arg); } catch (e) { console.error(ev, e); } }); },

  /* DOM-Helfer: el('div', {class:'x', onclick:fn}, 'Text' | Node ...) – Texte immer als textContent */
  el(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? '' : v);
    }
    kids.flat().forEach(c => { if (c !== null && c !== undefined && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c))); });
    return e;
  },

  conn() {
    return {provider: $('provider').value, domain: $('domain').value.trim(), apikey: $('apikey').value, customer: $('customer').value,
            apipassword: $('apipassword').value, url: $('url').value, insecure: $('insecure').checked, timeout: $('timeout').value};
  },
  providerInfo() { return (NT.providers || {})[($('provider') || {}).value] || null; },
  providerLabel() { const i = NT.providerInfo(); return i ? i.label : 'Anbieter'; },
  async api(path, extra, withConn = true) {
    let res;
    const headers = {'Content-Type': 'application/json'};
    if (NT.csrf) headers['X-CSRF-Token'] = NT.csrf;
    try {
      res = await fetch('/api/' + path, {method: 'POST', credentials: 'same-origin', headers,
                                          body: JSON.stringify({...(withConn ? NT.conn() : {}), ...(extra || {})})});
    } catch (e) { throw new Error('Das Tool (lokaler Server) ist nicht erreichbar – läuft es noch?'); }
    if (res.status === 401 && !res.headers.get('WWW-Authenticate')) {
      let msg = 'Anmeldung erforderlich – bitte neu anmelden.';
      try { const e = await res.json(); if (e && e.error) msg = e.error; } catch (_) { /* egal */ }
      if (!NT._redirecting) { NT._redirecting = true; location.replace('/login'); }
      throw new Error(msg);
    }
    let d;
    try { d = await res.json(); } catch (e) { throw new Error('Ungültige Antwort vom lokalen Server (HTTP ' + res.status + ').'); }
    if (!d.ok) throw new Error(d.error || 'Unbekannter Fehler');
    return d;
  },

  toast(msg, kind) {
    const t = $('toast');
    t.textContent = msg; t.className = kind === 'err' ? 'err' : kind === 'ok' ? 'ok' : '';
    t.style.display = 'block';
    clearTimeout(NT._tt);
    NT._tt = setTimeout(() => { t.style.display = 'none'; }, kind === 'err' ? 12000 : 6000);
    t.onclick = () => { t.style.display = 'none'; };
  },
  guard(fn) {   // Fehler als Hinweis anzeigen
    return async (...a) => { try { return await fn(...a); } catch (e) { NT.toast(e.message, 'err'); } };
  },
  setWorking(on) {
    NT.working = on;
    ['hLoad', 'hApply', 'rLoad', 'rApply', 'rVerify', 'x_load', 'btnTest', 'btnMergeApply'].forEach(id => { if ($(id)) $(id).disabled = on; });
  },

  /* ---- Navigation (auf schmalen Fenstern als ausklappbares Menü) ---- */
  openNav() {
    const sb = $('sidebar');
    sb.classList.add('open'); sb.inert = false;
    $('navBackdrop').classList.remove('hidden');
    $('navToggle').setAttribute('aria-expanded', 'true');
    document.body.classList.add('nav-open');
    const active = sb.querySelector('#tabs button.on') || sb.querySelector('#tabs button');
    if (active) active.focus();
  },
  closeNav(restoreFocus) {
    const sb = $('sidebar'), mobile = window.matchMedia('(max-width: 960px)').matches, wasOpen = sb.classList.contains('open');
    sb.classList.remove('open');
    $('navBackdrop').classList.add('hidden');
    $('navToggle').setAttribute('aria-expanded', 'false');
    document.body.classList.remove('nav-open');
    if (mobile) sb.inert = true;
    if (restoreFocus && wasOpen) $('navToggle').focus();
  },
  syncNav() {
    const sb = $('sidebar'), mobile = window.matchMedia('(max-width: 960px)').matches;
    if (mobile) { if (!sb.classList.contains('open')) sb.inert = true; return; }
    sb.inert = false; sb.classList.remove('open');
    $('navBackdrop').classList.add('hidden');
    $('navToggle').setAttribute('aria-expanded', 'false');
    document.body.classList.remove('nav-open');
  },

  /* ---- Tabs ---- */
  showTab(name) {
    if (!$('tab-' + name)) name = 'settings';
    document.querySelectorAll('.tab').forEach(s => s.classList.toggle('on', s.id === 'tab-' + name));
    document.querySelectorAll('#tabs button').forEach(b => {
      const on = b.dataset.tab === name;
      b.classList.toggle('on', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    history.replaceState(null, '', '#' + name);
    NT.tab = name;
    NT.emit('tab', name); NT.emit('tab:' + name);
    window.scrollTo(0, 0);
    if ($('sidebar').classList.contains('open')) NT.closeNav(false);
  },

  /* ---- Record-Set ---- */
  mkRow(rec, orig) {
    return {id: NT.uid++, hostname: rec.hostname, type: rec.type, ttl: rec.ttl, rdata: rec.rdata,
            immutable: !!rec.immutable || rec.type === 'SOA' || rec.type === 'NS', orig: orig || null, error: '', state: '', message: '', verify: ''};
  },
  payloadRows(rows) {
    return (rows || NT.rows).map(r => ({hostname: r.hostname, type: r.type, ttl: r.ttl, rdata: r.rdata, immutable: r.immutable}));
  },
  setRows(rows) { NT.rows = rows; NT.emit('structure'); NT.changed(0); },
  addRow(rec, orig) { const r = NT.mkRow(rec, orig); NT.rows.push(r); NT.emit('structure'); NT.changed(0); return r; },
  removeRow(r) { NT.rows.splice(NT.rows.indexOf(r), 1); NT.emit('structure'); NT.changed(0); },
  /* Eintrag an Position idx ändern oder (idx null) neu hinzufügen */
  upsert(idx, rec) {
    const r = idx !== null && idx !== undefined ? NT.rows[idx] : null;
    if (r && !r.immutable) { Object.assign(r, rec); NT.emit('structure'); NT.changed(0); return r; }
    return NT.addRow({ttl: Number($('defttl').value) || 86400, ...rec});
  },
  isEdited(r) { return !!r.orig && ['hostname', 'type', 'ttl', 'rdata'].some(k => String(r[k]) !== String(r.orig[k])); },

  changed(ms) { clearTimeout(NT.timer); NT.timer = setTimeout(NT.refresh, ms === undefined ? 250 : ms); },
  async refresh() {
    const my = ++NT.seq;
    try {
      if (NT.rows.length) {
        const snap = NT.rows.map(r => JSON.stringify([r.hostname, r.type, r.ttl, r.rdata]));
        const c = await NT.api('records_check', {records: NT.payloadRows()});
        if (my !== NT.seq) return;
        c.records.forEach((n, i) => {
          const r = NT.rows[i];
          if (!r || r.immutable) return;
          const same = snap[i] === JSON.stringify([r.hostname, r.type, r.ttl, r.rdata]);
          const editing = document.activeElement && document.activeElement.dataset && document.activeElement.dataset.row == r.id;
          if (same && !editing) { r.hostname = n.hostname; r.type = n.type; r.ttl = n.ttl; r.rdata = n.rdata; }
          r.error = n.error;
        });
      }
      const d = await NT.api('records_diff', {records: NT.payloadRows(), base: NT.base});
      if (my !== NT.seq) return;
      d.items.forEach((it, i) => { if (NT.rows[i]) { NT.rows[i].state = it.state; NT.rows[i].message = it.message; } });
      NT.deletes = d.deletes; NT.counts = d.counts;
    } catch (e) { NT.toast(e.message, 'err'); return; }
    NT.updateDirty();
    NT.emit('refreshed');
  },
  pending() { return NT.counts ? NT.counts.new + NT.counts.delete : 0; },
  updateDirty() {
    const n = NT.pending();
    $('dirty').textContent = n ? n + ' ungesicherte Änderung' + (n === 1 ? '' : 'en') : '';
    $('hApply').classList.toggle('hidden', !n);
  },

  async loadRecords(opts = {}) {
    NT.setWorking(true);
    try {
      const d = await NT.api('records_load');
      NT.base = d.records.map(r => ({...r}));
      NT.loaded = true;
      if (!opts.keepDesired) NT.rows = d.records.map(r => NT.mkRow(r, r));
      else NT.rows.forEach(r => { r.verify = ''; });
      NT.emit('structure'); NT.emit('loaded');
      await NT.refresh();
      if (!opts.quiet) NT.toast(d.info, 'ok');
      return d;
    } finally { NT.setWorking(false); }
  },

  async applyChanges() {
    await NT.refresh();
    if (NT.rows.some(r => r.error)) { NT.toast('Es gibt ungültige Einträge – bitte zuerst im Tab „Records“ korrigieren.', 'err'); NT.showTab('records'); return; }
    const c = NT.counts;
    const label = NT.providerLabel();
    if (!c || (!c.new && !c.delete)) { NT.toast(`Keine Änderungen – das Record-Set entspricht dem Stand bei ${label}.`); return; }
    const dom = $('domain').value.trim();
    if (!confirm(`Zu ${label} übertragen (${dom})?\n\n${c.new} Eintrag/Einträge anlegen\n${c.delete} Eintrag/Einträge löschen bzw. ersetzen\n(Details im Tab „Records“)`)) return;
    if (c.delete >= Math.max(5, c.base / 2) &&
        prompt(`Achtung: ${c.delete} von ${c.base} vorhandenen Einträgen werden gelöscht.\nZur Bestätigung LÖSCHEN eingeben:`) !== 'LÖSCHEN') return;
    NT.setWorking(true);
    try {
      const d = await NT.api('records_apply', {records: NT.payloadRows(), base: NT.base});
      const errs = d.results.map((r, i) => [r, i]).filter(([r]) => r.status === 'error');
      const extra = d.errors || [];
      const failed = errs.length + extra.length;
      await NT.loadRecords({keepDesired: failed > 0, quiet: true});
      errs.forEach(([r, i]) => { if (NT.rows[i]) NT.rows[i].message = '✗ ' + r.message; });
      NT.emit('refreshed');
      if (failed) {
        const lines = errs.map(([r, i]) => `• ${NT.rows[i] ? NT.rows[i].hostname + ' ' + NT.rows[i].type : ''}: ${r.message}`).concat(extra.map(x => '• ' + x));
        NT.toast(`${failed} Problem(e) beim Übertragen:\n` + lines.join('\n'), 'err');
      } else NT.toast(d.info + ' Mit „Prüfen“ (Tab Records) kannst du das Ergebnis kontrollieren.', 'ok');
    } catch (e) {
      NT.toast(e.message, 'err');
      try { await NT.loadRecords({keepDesired: true, quiet: true}); } catch (_) { /* Anzeige bleibt unverändert */ }
    }
    finally { NT.setWorking(false); }
  },

  start() {
    document.querySelectorAll('#tabs button').forEach(b => b.addEventListener('click', () => NT.showTab(b.dataset.tab)));
    const sb = $('sidebar');
    $('navToggle').addEventListener('click', () => sb.classList.contains('open') ? NT.closeNav(true) : NT.openNav());
    $('navClose').addEventListener('click', () => NT.closeNav(true));
    $('navBackdrop').addEventListener('click', () => NT.closeNav(true));
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && sb.classList.contains('open')) NT.closeNav(true); });
    window.matchMedia('(max-width: 960px)').addEventListener('change', NT.syncNav);
    NT.syncNav();
    $('hLoad').addEventListener('click', NT.guard(async () => { await NT.loadRecords(); }));
    $('hApply').addEventListener('click', NT.guard(() => NT.applyChanges()));
    window.addEventListener('beforeunload', e => { if (NT.pending()) { e.preventDefault(); e.returnValue = ''; } });
    NT.emit('init');
    NT.showTab(location.hash.slice(1) || 'settings');
  },
};
