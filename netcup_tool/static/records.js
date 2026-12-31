'use strict';
/* Tab 6: Records laden, bearbeiten, übertragen, prüfen – unabhängig von einer Zonendatei */
(function () {
  const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'TLSA', 'DS', 'SSHFP', 'OPENPGPKEY', 'SMIMEA'];
  const typesFor = () => { const i = NT.providerInfo(); const t = i && i.supported && i.supported.length ? i.supported : TYPES; return t.filter(x => x !== 'NS' && x !== 'SOA'); };
  const views = new WeakMap();
  const el = NT.el;
  NT.fqdn = host => {
    const d = $('domain').value.trim().toLowerCase();
    return !host || host === '@' ? d : String(host).endsWith('.') ? String(host).slice(0, -1) : host + '.' + d;
  };

  function field(cls, child) { return el('div', {class: cls}, child); }

  function input(r, key, cls) {
    const i = el('input', {class: cls || '', 'data-row': r.id, spellcheck: 'false', autocomplete: 'off',
                            inputmode: key === 'ttl' ? 'numeric' : null, 'aria-label': key});
    i.value = r[key] === undefined || r[key] === null ? '' : r[key];
    i.addEventListener('input', () => { r[key] = key === 'ttl' && /^\d+$/.test(i.value) ? Number(i.value) : i.value; NT.changed(450); updateRow(r); });
    i.addEventListener('change', () => NT.changed(0));
    return i;
  }

  function buildRow(r) {
    const v = {inputs: {}};
    const root = el('div', {class: 'rrow'});
    if (r.immutable) {
      root.append(field('f-host ro', r.hostname), field('ro', r.type), field('ro', String(r.ttl)), field('f-rdata ro', r.rdata));
    } else {
      v.inputs.hostname = input(r, 'hostname');
      const types = typesFor();
      const sel = el('select', {'data-row': r.id, 'aria-label': 'Typ'}, (types.includes(r.type) ? types : types.concat([r.type])).map(t => el('option', {value: t}, t)));
      sel.value = r.type; sel.title = NT.wikiShort(r.type);
      sel.addEventListener('change', () => { r.type = sel.value; sel.title = NT.wikiShort(r.type); NT.changed(0); updateRow(r); });
      v.inputs.type = sel; v.inputs.ttl = input(r, 'ttl'); v.inputs.rdata = input(r, 'rdata');
      root.append(field('f-host', v.inputs.hostname), field('', sel), field('', v.inputs.ttl), field('f-rdata', v.inputs.rdata));
    }
    v.st = el('div', {class: 'f-st small'}); v.act = el('div', {class: 'f-act'});
    root.append(v.st, v.act);
    v.root = root;
    views.set(r, v);
    return root;
  }

  function updateRow(r) {
    const v = views.get(r);
    if (!v) return;
    const edited = NT.isEdited(r);
    v.root.className = 'rrow ' + (r.immutable ? 'locked' : r.error ? 'invalid' : r.state || '');
    for (const k of Object.keys(v.inputs)) {
      const val = r[k] === undefined || r[k] === null ? '' : String(r[k]);
      if (v.inputs[k].value !== val && document.activeElement !== v.inputs[k]) v.inputs[k].value = val;
    }
    let text = '', cls = '';
    if (r.immutable) { text = 'Systemeintrag – bleibt'; cls = 'st-same'; }
    else if (r.verify) { text = r.verify; cls = r.verify.startsWith('✓') ? 'st-ok' : 'st-err'; }
    else if (r.error) { text = '✗ ' + r.error; cls = 'st-err'; }
    else if (r.message && r.message.startsWith('✗')) { text = r.message; cls = 'st-err'; }
    else if (r.state === 'new') { text = '＋ ' + r.message; cls = 'st-new'; }
    else if (r.state === 'same') { text = '＝ ' + (r.message || 'Unverändert'); cls = 'st-same'; }
    v.st.textContent = text + (edited && r.state !== 'new' ? ' ✎' : '') ;
    v.st.className = 'f-st small ' + cls;
    v.act.replaceChildren();
    if (edited) v.act.append(el('button', {class: 'sec small', title: 'Auf den geladenen Wert zurücksetzen',
      onclick: () => { Object.assign(r, r.orig); r.error = ''; NT.emit('structure'); NT.changed(0); }}, '↺ zurück'));
    if (NT.loaded && r.orig && !edited && ['A', 'AAAA', 'CNAME'].includes(r.type) && !String(r.hostname).startsWith('_'))
      v.act.append(el('button', {class: 'sec small certbtn', title: 'TLS-Zertifikat für ' + NT.fqdn(r.hostname) + ' erzeugen (Tab Zertifikate)',
        onclick: () => NT.certFor(NT.fqdn(r.hostname))}, '🔒 Zertifikat'));
    if (!r.immutable) v.act.append(el('button', {class: 'sec small', title: 'Eintrag entfernen', onclick: () => NT.removeRow(r)}, '✕'));
  }

  /* ---- Filter, Suche, Sortierung ---- */
  const view = {types: new Set(), q: '', sys: false, sort: '', dir: 1};
  const SYS_TYPES = new Set(['SOA', 'NS']);
  const isSys = r => r.immutable || r.type === 'SOA' || r.type === 'NS';
  const globRe = t => new RegExp('^' + t.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');

  function matches(r, terms) {
    const dom = $('domain').value.trim().toLowerCase();
    const fq = (!r.hostname || r.hostname === '@') ? dom : (r.hostname.endsWith('.') ? r.hostname : r.hostname + '.' + dom);
    const fields = [String(r.hostname || ''), fq, r.type, String(r.rdata || ''), String(r.ttl)].map(f => f.toLowerCase());
    const joined = fields.join(' ');
    return terms.every(t => {
      if (/[*?]/.test(t)) { const re = globRe(t); return fields.some(f => re.test(f)); }
      return joined.includes(t.toLowerCase());
    });
  }
  function visibleRows() {
    const terms = view.q.split(/\s+/).filter(Boolean);
    let list = NT.rows.filter(r => (view.sys || !isSys(r)) && (!view.types.size || view.types.has(r.type)) && matches(r, terms));
    if (view.sort) {
      const k = view.sort, collator = new Intl.Collator('de', {numeric: true, sensitivity: 'base'});
      const val = r => k === 'ttl' ? Number(r.ttl) || 0 : k === 'state' ? ({new: 0, '': 1, same: 2})[r.state || ''] : k === 'hostname' ? (r.hostname === '@' ? '' : String(r.hostname)) : String(r[k] === undefined ? '' : r[k]);
      list = list.map((r, i) => [r, i]).sort((x, y) => {
        const a = val(x[0]), b = val(y[0]);
        const c = typeof a === 'number' ? a - b : collator.compare(a, b);
        return (c * view.dir) || (x[1] - y[1]);
      }).map(x => x[0]);
    }
    return list;
  }
  function layout() {
    const list = visibleRows();
    $('rRows').replaceChildren(...list.map(r => (views.get(r) || {}).root).filter(Boolean));
    const sys = NT.rows.filter(isSys).length;
    $('rShown').textContent = list.length === NT.rows.length ? '' : `${list.length} von ${NT.rows.length} angezeigt` + (!view.sys && sys ? ` (${sys} Systemeinträge ausgeblendet)` : '');
    document.querySelectorAll('.rhead .sortable').forEach(h => h.classList.toggle('asc', h.dataset.sort === view.sort && view.dir === 1) || h.classList.toggle('desc', h.dataset.sort === view.sort && view.dir === -1));
    $('rSortSel').value = view.sort; $('rSortDir').textContent = view.dir === 1 ? 'A → Z' : 'Z → A';
    $('rEmpty').classList.toggle('hidden', NT.rows.length > 0);
  }
  function buildTypeChips() {
    const counts = {};
    NT.rows.filter(r => view.sys || !isSys(r)).forEach(r => { counts[r.type] = (counts[r.type] || 0) + 1; });
    view.types.forEach(t => { if (!counts[t]) view.types.delete(t); });
    $('rTypes').replaceChildren(...Object.keys(counts).sort().map(t =>
      el('button', {class: 'tchip' + (view.types.has(t) ? ' on' : ''), title: 'Nur diesen Typ zeigen (mehrere wählbar)',
        onclick: () => { view.types.has(t) ? view.types.delete(t) : view.types.add(t); buildTypeChips(); layout(); }}, `${t} (${counts[t]})`)));
  }
  function setSort(k) {
    if (view.sort === k) { if (view.dir === 1) view.dir = -1; else { view.sort = ''; view.dir = 1; } } else { view.sort = k; view.dir = 1; }
    layout();
  }

  function buildAll() {
    NT.rows.forEach(r => buildRow(r));
    NT.rows.forEach(updateRow);
    buildTypeChips(); layout();
  }

  function updateAll() {
    NT.rows.forEach(updateRow);
    const c = NT.counts;
    $('rCounts').textContent = `${NT.rows.length} Einträge` + (c ? ` · ${c.new} neu/geändert · ${c.delete} zu löschen/ersetzen` : '');
    const lbl = NT.providerLabel(), info = NT.providerInfo();
    const ttlNote = info && info.ttl_matters === false ? ' TTL wird bei diesem Anbieter nicht pro Eintrag verglichen.' : '';
    $('rInfo').textContent = NT.loaded ? `Stand von ${lbl} geladen (${NT.base.length} Einträge).${ttlNote}` : `Noch nicht von ${lbl} geladen – Löschen/Ersetzen ist erst nach dem Laden möglich.`;
    const box = $('rDelRows');
    box.replaceChildren(...NT.deletes.map(d => {
      const replaced = NT.rows.some(r => r.orig && r.orig.hostname === d.hostname && r.orig.type === d.type && r.orig.rdata === d.rdata);
      return el('div', {class: 'rrow deleted'},
        field('f-host ro', d.hostname), field('ro', d.type), field('ro', String(d.ttl)), field('f-rdata ro', d.rdata),
        el('div', {class: 'f-st small st-warn'}, replaced ? 'durch Änderung ersetzt' : '✕ wird gelöscht'),
        el('div', {class: 'f-act'}, replaced ? '' : el('button', {class: 'sec small', onclick: () => NT.addRow(d, d)}, '↺ behalten')));
    }));
    $('rDeleted').classList.toggle('hidden', !NT.deletes.length);
    if (!$('rRows').contains(document.activeElement)) { buildTypeChips(); layout(); }   // beim Tippen nicht umsortieren
  }

  NT.on('structure', buildAll);
  NT.on('refreshed', updateAll);
  NT.on('loaded', updateAll);
  NT.on('apichanged', () => { NT.rows = []; NT.deletes = []; NT.counts = null; NT.updateDirty(); buildAll(); updateAll(); });
  NT.on('init', () => { $('rEmpty').classList.remove('hidden'); updateAll(); });

  $('rFilter').addEventListener('input', () => { view.q = $('rFilter').value; layout(); });
  $('rShowSys').addEventListener('change', () => { view.sys = $('rShowSys').checked; buildTypeChips(); layout(); });
  $('rFilterClear').addEventListener('click', () => { view.q = ''; view.types.clear(); $('rFilter').value = ''; buildTypeChips(); layout(); });
  document.querySelectorAll('.rhead .sortable').forEach(h => h.addEventListener('click', () => setSort(h.dataset.sort)));
  $('rSortSel').addEventListener('change', () => { view.sort = $('rSortSel').value; view.dir = 1; layout(); });
  $('rSortDir').addEventListener('click', () => { view.dir = -view.dir; layout(); });
  $('rLoad').addEventListener('click', NT.guard(async () => {
    if (NT.pending() && !confirm('Es gibt ungesicherte Änderungen. Beim Neuladen werden sie verworfen. Fortfahren?')) return;
    await NT.loadRecords();
  }));
  $('rAdd').addEventListener('click', () => {
    const r = NT.addRow({hostname: '', type: 'A', ttl: Number($('defttl').value) || 86400, rdata: ''});
    const v = views.get(r);
    if (v && v.inputs.hostname) v.inputs.hostname.focus();
  });
  $('rApply').addEventListener('click', NT.guard(() => NT.applyChanges()));
  $('rVerify').addEventListener('click', NT.guard(async () => {
    if (NT.rows.some(r => r.error)) throw new Error('Es gibt ungültige Einträge – bitte zuerst korrigieren.');
    NT.setWorking(true);
    try {
      const d = await NT.api('records_verify', {records: NT.payloadRows()});
      const lbl = NT.providerLabel();
      NT.rows.forEach((r, i) => { r.verify = d.results[i].found ? `✓ bei ${lbl} vorhanden` : `✗ fehlt bei ${lbl}`; });
      NT.emit('refreshed');
      const miss = d.results.filter(x => !x.found).length;
      NT.toast(miss ? `${miss} von ${NT.rows.length} Einträgen fehlen bei ${lbl} (noch nicht übertragen?).` : `Alle ${NT.rows.length} Einträge sind bei ${lbl} gesetzt. ${d.info}`, miss ? 'err' : 'ok');
    } finally { NT.setWorking(false); }
  }));
})();
