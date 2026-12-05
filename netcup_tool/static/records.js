'use strict';
/* Tab 6: Records laden, bearbeiten, übertragen, prüfen – unabhängig von einer Zonendatei */
(function () {
  const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS', 'TLSA', 'DS', 'SSHFP', 'OPENPGPKEY', 'SMIMEA'];
  const views = new WeakMap();
  const el = NT.el;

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
      const sel = el('select', {'data-row': r.id, 'aria-label': 'Typ'}, (TYPES.includes(r.type) ? TYPES : TYPES.concat([r.type])).map(t => el('option', {value: t}, t)));
      sel.value = r.type;
      sel.addEventListener('change', () => { r.type = sel.value; NT.changed(0); updateRow(r); });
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
    if (!r.immutable) v.act.append(el('button', {class: 'sec small', title: 'Eintrag entfernen', onclick: () => NT.removeRow(r)}, '✕'));
  }

  function applyFilter() {
    const q = $('rFilter').value.trim().toLowerCase();
    NT.rows.forEach(r => {
      const v = views.get(r);
      if (v) v.root.classList.toggle('hidden', !!q && !(`${r.hostname} ${r.type} ${r.rdata}`.toLowerCase().includes(q)));
    });
  }

  function buildAll() {
    const box = $('rRows');
    box.replaceChildren(...NT.rows.map(buildRow));
    $('rEmpty').classList.toggle('hidden', NT.rows.length > 0);
    NT.rows.forEach(updateRow);
    applyFilter();
  }

  function updateAll() {
    NT.rows.forEach(updateRow);
    const c = NT.counts;
    $('rCounts').textContent = `${NT.rows.length} Einträge` + (c ? ` · ${c.new} neu/geändert · ${c.delete} zu löschen/ersetzen` : '');
    $('rInfo').textContent = NT.loaded ? `Stand von netcup geladen (${NT.base.length} Einträge).` : 'Noch nicht von netcup geladen – Löschen/Ersetzen ist erst nach dem Laden möglich.';
    const box = $('rDelRows');
    box.replaceChildren(...NT.deletes.map(d => {
      const replaced = NT.rows.some(r => r.orig && r.orig.hostname === d.hostname && r.orig.type === d.type && r.orig.rdata === d.rdata);
      return el('div', {class: 'rrow deleted'},
        field('f-host ro', d.hostname), field('ro', d.type), field('ro', String(d.ttl)), field('f-rdata ro', d.rdata),
        el('div', {class: 'f-st small st-warn'}, replaced ? 'durch Änderung ersetzt' : '✕ wird gelöscht'),
        el('div', {class: 'f-act'}, replaced ? '' : el('button', {class: 'sec small', onclick: () => NT.addRow(d, d)}, '↺ behalten')));
    }));
    $('rDeleted').classList.toggle('hidden', !NT.deletes.length);
  }

  NT.on('structure', buildAll);
  NT.on('refreshed', updateAll);
  NT.on('loaded', updateAll);
  NT.on('apichanged', () => { NT.rows = []; NT.deletes = []; NT.counts = null; NT.updateDirty(); buildAll(); updateAll(); });
  NT.on('init', () => { $('rEmpty').classList.remove('hidden'); updateAll(); });

  $('rFilter').addEventListener('input', applyFilter);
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
      NT.rows.forEach((r, i) => { r.verify = d.results[i].found ? '✓ bei netcup vorhanden' : '✗ fehlt bei netcup'; });
      NT.emit('refreshed');
      const miss = d.results.filter(x => !x.found).length;
      NT.toast(miss ? `${miss} von ${NT.rows.length} Einträgen fehlen bei netcup (noch nicht übertragen?).` : `Alle ${NT.rows.length} Einträge sind bei netcup gesetzt. ${d.info}`, miss ? 'err' : 'ok');
    } finally { NT.setWorking(false); }
  }));
})();
