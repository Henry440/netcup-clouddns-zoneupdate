'use strict';
/* Tab 4: CAA-Einträge verwalten (beliebig viele, auch Subdomains) */
(function () {
  const TAGS = ['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc', 'contactemail', 'contactphone'];
  const el = NT.el;
  let rows = [], dirty = false, seq = 0, timer = null;

  function fromRecords() {
    return NT.api('caa_state', {records: NT.payloadRows(), acme: NT.acmeSettings()}, false).then(d => {
      rows = d.rows.map(r => ({host: r.host, flags: r.flags, tag: r.tag, value: r.value, error: '', rdata: ''}));
      dirty = false; build(); show(d);
    });
  }
  function show(d) {
    $('caaIssues').replaceChildren(...d.issues.map(i => el('div', {class: 'iss ' + i.level}, ({ok: '✓ ', info: 'ℹ ', warn: '⚠ ', error: '✗ '})[i.level] + i.text)));
    d.rows.forEach((r, i) => { if (rows[i]) { rows[i].error = r.error; rows[i].rdata = r.rdata; } });
    $('caaRows').querySelectorAll('.rerr').forEach((e, i) => { e.textContent = rows[i] && rows[i].error ? '✗ ' + rows[i].error : ''; });
    $('caaApply').disabled = !d.ok;
  }
  function check() {
    clearTimeout(timer);
    timer = setTimeout(NT.guard(async () => {
      const my = ++seq;
      const d = await NT.api('caa_check', {rows: rows.map(r => ({host: r.host, flags: r.flags, tag: r.tag, value: r.value})), acme: NT.acmeSettings()}, false);
      if (my === seq) show(d);
    }), 300);
  }
  function build() {
    $('caaRows').replaceChildren(...rows.map((r, i) => {
      const host = el('input', {value: r.host, 'aria-label': 'Host', spellcheck: 'false'});
      const flags = el('select', {'aria-label': 'Flag'}, el('option', {value: '0'}, '0'), el('option', {value: '128'}, '128 (kritisch)'));
      const tag = el('select', {'aria-label': 'Tag'}, (TAGS.includes(r.tag) ? TAGS : TAGS.concat([r.tag])).map(t => el('option', {value: t}, t)));
      const value = el('input', {value: r.value, 'aria-label': 'Wert', spellcheck: 'false', placeholder: 'letsencrypt.org'});
      flags.value = String(r.flags); tag.value = r.tag;
      const upd = () => { r.host = host.value; r.flags = flags.value; r.tag = tag.value; r.value = value.value; dirty = true; check(); };
      [host, flags, tag, value].forEach(x => { x.addEventListener('input', upd); x.addEventListener('change', upd); });
      const tagInfo = el('div', {class: 'small', style: 'grid-column:1/-1;color:var(--muted)'});
      const showTag = () => { tagInfo.textContent = NT.wikiShort('caa_' + tag.value); };
      tag.addEventListener('change', showTag); showTag();
      const tagHelp = () => NT.help('caa_' + tag.value);
      const tagLabel = el('label', {}, 'Tag ', NT.help('caa_' + r.tag));
      tag.addEventListener('change', () => { tagLabel.lastChild.replaceWith(tagHelp()); });
      return el('div', {class: 'rrow', style: 'grid-template-columns:1fr 1fr;'},
        el('div', {}, el('label', {}, 'Host'), host), el('div', {}, el('label', {}, 'Flag ', NT.help('caa_flag')), flags),
        el('div', {}, tagLabel, tag), el('div', {style: 'grid-column:1/-1'}, el('label', {}, 'Wert ', NT.help('caa_accounturi')), value), tagInfo,
        el('div', {class: 'rerr small st-err', style: 'grid-column:1/-1'}, ''),
        el('div', {class: 'f-act'}, el('button', {class: 'sec small', onclick: () => { rows.splice(i, 1); dirty = true; build(); check(); }}, '✕ Zeile entfernen')));
    }));
  }

  NT.on('apichanged', () => { rows = []; dirty = false; });
  NT.on('tab:caa', NT.guard(async () => { if (!dirty) await fromRecords(); else check(); }));
  NT.on('refreshed', () => { if (NT.tab === 'caa' && !dirty) NT.guard(fromRecords)(); });
  $('caaReload').addEventListener('click', NT.guard(fromRecords));
  $('caaAdd').addEventListener('click', () => { rows.push({host: '@', flags: 0, tag: 'issue', value: '', error: '', rdata: ''}); dirty = true; build(); check(); });
  document.querySelectorAll('#tab-caa .presets button[data-t]').forEach(b => b.addEventListener('click', NT.guard(async () => {
    const d = await NT.api('caa_template', {name: b.dataset.t, acme: NT.acmeSettings()}, false);
    if (!d.rows.length) { NT.toast('Für diese Vorlage fehlt eine Angabe (z. B. E-Mail unter Einstellungen → ACME).', 'err'); return; }
    const nr = d.rows.map(r => ({...r, error: '', rdata: ''}));
    rows = b.dataset.t === 'iodef' ? rows.concat(nr) : nr;
    dirty = true; build(); check();
    const acc = NT.acmeInfo && NT.acmeInfo.account_uri;
    $('caaTplInfo').textContent = b.dataset.t === 'account' && !acc ? 'Hinweis: Es gibt noch kein ACME-Konto – accounturi fehlt, bis das erste Zertifikat ausgestellt wurde (Tab 5).' : '';
  })));
  $('caaApply').addEventListener('click', NT.guard(async () => {
    const d = await NT.api('caa_check', {rows: rows.map(r => ({host: r.host, flags: r.flags, tag: r.tag, value: r.value})), acme: NT.acmeSettings()}, false);
    if (!d.ok) throw new Error('Bitte zuerst die markierten Fehler korrigieren.');
    const pool = NT.rows.filter(r => r.type === 'CAA' && !r.immutable);
    const next = [];
    d.rows.forEach(n => {
      const i = pool.findIndex(r => r.hostname === n.host && r.rdata === n.rdata);
      if (i >= 0) next.push(pool.splice(i, 1)[0]);
      else next.push(NT.mkRow({hostname: n.host, type: 'CAA', ttl: Number($('defttl').value) || 86400, rdata: n.rdata}, null));
    });
    NT.setRows(NT.rows.filter(r => r.type !== 'CAA' || r.immutable).concat(next));
    dirty = false;
    NT.toast(`${next.length} CAA-Einträge ins Record-Set übernommen. Mit „Übertragen“ (oben) werden sie zu netcup geschrieben.`, 'ok');
  }));
})();
