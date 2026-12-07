'use strict';
/* Tab 9: Geplante Aufgaben (Zone laden, Backup, Zertifikat erneuern, Healthcheck, Record-Lebensdauer) */
(function () {
  const el = NT.el;
  const HINT = {
    zone_load: 'Lädt die Zone regelmäßig und vergleicht sie mit dem letzten Stand: Änderungen werden geloggt und als Ereignis gemeldet.',
    zone_backup: 'Lädt die Zone und speichert sie als BIND-Zonendatei in .netcuptool/backups. Alte Backups werden nach Anzahl und/oder Alter gelöscht.',
    cert_renew: 'Erneuert das zuletzt erzeugte Zertifikat automatisch, wenn die Restlaufzeit unter die gewählte Schwelle fällt.',
    healthcheck: 'Prüft, ob alles läuft: Zugang, Nameserver, Zertifikat, Backups, andere Aufgaben. Auffälligkeiten werden als Ereignis gemeldet.',
    record_lifetime: 'Entfernt oder ändert Records nach X Tagen (z. B. Test-Einträge, _acme-challenge-Reste). Erst als Trockenlauf testen.',
  };
  let editing = null, data = null, rules = [];
  const LV = {ok: 'st-ok', warn: 'st-warn', error: 'st-err', info: 'st-same', bad: 'st-err'};
  const fmt = ts => ts ? new Date(ts * 1000).toLocaleString('de-DE', {dateStyle: 'short', timeStyle: 'short'}) : '–';

  /* ---------- Formular ---------- */
  function showKind() {
    const k = $('sc_kind').value;
    $('sc_kindHint').textContent = HINT[k] || '';
    document.querySelectorAll('#scForm .kp').forEach(n => n.classList.toggle('hidden', !n.dataset.kinds.split(' ').includes(k)));
  }
  function showMode() {
    const m = $('sc_mode').value;
    $('sc_intBox').classList.toggle('hidden', m !== 'interval');
    $('sc_wdBox').classList.toggle('hidden', m !== 'weekly');
    $('sc_tBox').classList.toggle('hidden', m === 'interval');
  }
  function renderRules() {
    $('sc_rules').replaceChildren(...rules.map((r, i) => {
      const inp = (k, ph, cls) => { const x = el('input', {placeholder: ph, class: cls || '', spellcheck: 'false', autocomplete: 'off'}); x.value = r[k] || ''; x.addEventListener('input', () => { r[k] = x.value; }); return x; };
      const type = el('select', {}, ['', 'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'].map(t => el('option', {value: t}, t || 'alle Typen')));
      type.value = r.type || ''; type.addEventListener('change', () => { r.type = type.value; });
      const act = el('select', {}, el('option', {value: 'delete'}, 'entfernen'), el('option', {value: 'ttl'}, 'TTL setzen auf …'), el('option', {value: 'rdata'}, 'Wert setzen auf …'));
      act.value = r.action || 'delete';
      const val = inp('value', 'neuer Wert / neue TTL');
      const upd = () => { r.action = act.value; val.classList.toggle('hidden', act.value === 'delete'); };
      act.addEventListener('change', upd); upd();
      const days = inp('after_days', 'Tage'); days.type = 'number'; days.min = 0; days.style.maxWidth = '90px';
      return el('div', {class: 'rrow', style: 'grid-template-columns:1fr 1fr'},
        el('div', {}, el('label', {}, 'Name (z. B. test*, *.dev)'), inp('name', '*')), el('div', {}, el('label', {}, 'Typ'), type),
        el('div', {style: 'grid-column:1/-1'}, el('label', {}, 'Wert enthält (Platzhalter *)'), inp('rdata', '*')),
        el('div', {}, el('label', {}, 'nach … Tagen'), days), el('div', {}, el('label', {}, 'Aktion'), act),
        el('div', {style: 'grid-column:1/-1'}, val),
        el('div', {class: 'f-act', style: 'grid-column:1/-1'}, el('button', {class: 'sec small', onclick: () => { rules.splice(i, 1); renderRules(); }}, '✕ Regel entfernen')));
    }));
  }
  const num = id => Number($(id).value);
  function readForm() {
    const k = $('sc_kind').value;
    const params = {detect_changes: $('sc_detect').checked};
    if (k === 'zone_backup') Object.assign(params, {keep_count: num('sc_keepcount'), keep_days: num('sc_keepdays'), only_on_change: $('sc_onlychange').checked});
    if (k === 'cert_renew') Object.assign(params, {renew_days: num('sc_renew'), mail_check: $('sc_cmail').checked});
    if (k === 'healthcheck') Object.assign(params, {warn_cert_days: num('sc_warncert'), max_backup_age_days: num('sc_bage'), mail_check: $('sc_hmail').checked});
    if (k === 'record_lifetime') Object.assign(params, {rules: rules.map(r => ({...r})), dry_run: $('sc_dry').checked, max_actions: num('sc_maxact')});
    return {id: editing, kind: k, domain: $('sc_domain').value, name: $('sc_name').value, enabled: $('sc_enabled').checked, params,
            schedule: {mode: $('sc_mode').value, every: num('sc_every'), unit: $('sc_unit').value, time: $('sc_time').value, weekday: num('sc_wday')}};
  }
  function fillForm(t) {
    editing = t ? t.id : null;
    $('scFormTitle').textContent = t ? 'Aufgabe bearbeiten: ' + t.name : 'Neue Aufgabe';
    const p = t ? t.params : {}, s = t ? t.schedule : {mode: 'interval', every: 6, unit: 'hours', time: '03:00', weekday: 0};
    $('sc_kind').value = t ? t.kind : 'zone_backup'; $('sc_kind').disabled = !!t;
    if (t) $('sc_domain').value = t.domain; else if (NT.profiles[$('domain').value.trim()]) $('sc_domain').value = $('domain').value.trim();
    $('sc_name').value = t ? t.name : ''; $('sc_enabled').checked = t ? t.enabled : true;
    $('sc_mode').value = s.mode; $('sc_every').value = s.every || 6; $('sc_unit').value = s.unit || 'hours'; $('sc_time').value = s.time || '03:00'; $('sc_wday').value = s.weekday || 0;
    $('sc_detect').checked = p.detect_changes !== false;
    $('sc_keepcount').value = p.keep_count ?? 30; $('sc_keepdays').value = p.keep_days ?? 90; $('sc_onlychange').checked = !!p.only_on_change;
    $('sc_renew').value = p.renew_days ?? 14; $('sc_cmail').checked = !!p.mail_check;
    $('sc_warncert').value = p.warn_cert_days ?? 14; $('sc_bage').value = p.max_backup_age_days ?? 2; $('sc_hmail').checked = !!p.mail_check;
    rules = (p.rules || []).map(r => ({...r}));
    if (!t) rules = [];
    $('sc_dry').checked = p.dry_run !== false; $('sc_maxact').value = p.max_actions ?? 10; $('sc_previewOut').textContent = '';
    showKind(); showMode(); renderRules();
  }

  /* ---------- Anzeige ---------- */
  function renderList() {
    const warn = [];
    if (!data.key_saved) warn.push('„API-Keys speichern“ ist in den Einstellungen aus – geplante Aufgaben können dann nicht ohne Browser auf netcup zugreifen.');
    data.tasks.filter(t => !t.has_key).forEach(t => warn.push(`Für ${t.domain} ist kein API-Key gespeichert (Aufgabe „${t.name}“ schlägt fehl).`));
    $('scWarn').classList.toggle('hidden', !warn.length); $('scWarn').textContent = warn.join(' ');
    $('scList').replaceChildren(...(data.tasks.length ? data.tasks.map(t => {
      const cls = t.running ? 'st-warn' : LV[t.last_status] || 'st-same';
      const card = el('div', {class: 'panel'},
        el('div', {}, el('b', {}, t.name), ' ', el('span', {class: 'chip ' + (t.enabled ? 'ok' : 'warn')}, t.enabled ? 'aktiv' : 'pausiert'),
          t.running ? el('span', {class: 'chip warn'}, 'läuft …') : ''),
        el('div', {class: 'small'}, `${t.kind_label} · ${t.domain} · ${t.when}`),
        el('div', {class: 'small'}, `Nächster Lauf: ${t.enabled ? fmt(t.next_run) : 'pausiert'} · Letzter Lauf: ${fmt(t.last_run)}`),
        t.last_message ? el('div', {class: 'small ' + cls}, ({ok: '✓ ', warn: '⚠ ', error: '✗ '})[t.last_status] + t.last_message) : '',
        (t.last_detail || []).length ? el('details', {}, el('summary', {class: 'small'}, `Details (${t.last_detail.length})`), el('pre', {class: 'log'}, t.last_detail.join('\n'))) : '',
        el('div', {class: 'row'},
          el('button', {class: 'blue small', disabled: t.running, onclick: NT.guard(async () => { await NT.api('sched_run', {id: t.id}, false); NT.toast('Aufgabe gestartet – Ergebnis erscheint hier und im Tab „Logs“.', 'ok'); setTimeout(load, 800); })}, '▶ Jetzt ausführen'),
          el('button', {class: 'sec small', onclick: () => { fillForm(t); $('scForm').scrollIntoView({behavior: 'smooth'}); }}, 'Bearbeiten'),
          el('button', {class: 'sec small', onclick: NT.guard(async () => { await save({...t, enabled: !t.enabled}); })}, t.enabled ? 'Pausieren' : 'Aktivieren'),
          el('button', {class: 'sec small', onclick: NT.guard(async () => { if (!confirm(`Aufgabe „${t.name}“ löschen?`)) return; data = await NT.api('sched_delete', {id: t.id}, false); if (editing === t.id) fillForm(null); render(); })}, '✕ Löschen')));
      return card;
    }) : [el('div', {class: 'small'}, 'Noch keine Aufgaben – unten die erste anlegen (Vorschlag: Backup + Healthcheck).')]));
  }
  function renderEvents() {
    $('scEvents').replaceChildren(...(data.events.length ? data.events.map(e =>
      el('div', {style: 'margin:4px 0'}, el('span', {class: LV[e.level] || ''}, ({info: 'ℹ ', warn: '⚠ ', bad: '✗ '})[e.level] || ''),
        el('span', {class: 'small'}, e.ts.replace('T', ' ').slice(0, 16) + ' · '), el('b', {}, e.domain), ' ' + e.text,
        e.details.length ? el('details', {}, el('summary', {class: 'small'}, `${e.details.length} Zeile(n)`), el('pre', {class: 'log'}, e.details.join('\n'))) : '')) : [el('div', {}, 'Noch keine Ereignisse.')]));
  }
  function renderDomains() {
    const cur = [$('sc_domain').value, $('sc_bdom').value];
    [$('sc_domain'), $('sc_bdom')].forEach((sel, i) => {
      sel.replaceChildren(...data.domains.map(d => el('option', {value: d.domain}, d.domain + (d.has_key ? '' : ' (kein Key gespeichert)'))));
      if (cur[i] && data.domains.some(d => d.domain === cur[i])) sel.value = cur[i];
      else if (NT.profiles[$('domain').value.trim()]) sel.value = $('domain').value.trim();
    });
  }
  function render() { renderList(); renderEvents(); renderDomains(); }
  async function load() { data = await NT.api('sched_list', {}, false); render(); }
  async function save(body) {
    data = await NT.api('sched_save', body, false);
    NT.toast('Aufgabe gespeichert.', 'ok'); render();
  }

  /* ---------- Ereignisse ---------- */
  $('sc_kind').append(...Object.entries({zone_load: 'Zone laden (mit Änderungserkennung)', zone_backup: 'Zone sichern (Backup mit Aufbewahrung)', cert_renew: 'Zertifikat automatisch erneuern',
    healthcheck: 'Healthcheck', record_lifetime: 'Record-Lebensdauer (entfernen/ändern nach X Tagen)'}).map(([v, t]) => el('option', {value: v}, t)));
  [1, 2, 7, 14, 21, 28].forEach(d => $('sc_dayChips').append(el('button', {class: 'tchip', onclick: () => { $('sc_renew').value = d; }}, d + (d === 1 ? ' Tag' : ' Tage'))));
  $('sc_kind').addEventListener('change', showKind); $('sc_mode').addEventListener('change', showMode);
  $('sc_ruleAdd').addEventListener('click', () => { rules.push({name: '*', type: '', rdata: '*', after_days: 7, action: 'delete', value: ''}); renderRules(); });
  $('sc_ruleAcme').addEventListener('click', () => { rules.push({name: '_acme-challenge*', type: 'TXT', rdata: '*', after_days: 1, action: 'delete', value: ''}); renderRules(); });
  $('sc_preview').addEventListener('click', NT.guard(async () => {
    $('sc_previewOut').textContent = 'Lade Zone …';
    const d = await NT.api('sched_preview', {domain: $('sc_domain').value, params: readForm().params}, false);
    $('sc_previewOut').replaceChildren(el('div', {}, `${d.count} Einträge geprüft – ${d.lines.length ? d.lines.length + ' würden bearbeitet:' : 'keine Record(s) abgelaufen.'}`), ...d.lines.map(l => el('div', {class: 'st-warn'}, '• ' + l)));
  }));
  $('sc_save').addEventListener('click', NT.guard(async () => { await save(readForm()); fillForm(null); }));
  $('sc_reset').addEventListener('click', () => fillForm(null));
  $('scEvClear').addEventListener('click', NT.guard(async () => { await NT.api('events_clear', {}, false); data.events = []; renderEvents(); }));

  /* ---------- Backups ---------- */
  $('sc_bload').addEventListener('click', NT.guard(async () => {
    const dom = $('sc_bdom').value;
    const d = await NT.api('backup_list', {domain: dom}, false);
    $('scBackups').replaceChildren(...(d.files.length ? d.files.map(f => el('div', {class: 'row', style: 'margin:4px 0'},
      el('span', {}, `${f.name.replace(/(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d).zone/, '$3.$2.$1 $4:$5:$6')} · ${(f.size / 1024).toFixed(1)} KB`),
      el('button', {class: 'sec small', onclick: NT.guard(async () => {
        const g = await NT.api('backup_get', {domain: dom, file: f.name}, false);
        const a = el('a', {href: URL.createObjectURL(new Blob([g.text], {type: 'text/plain'})), download: g.filename}); document.body.append(a); a.click(); a.remove();
      })}, 'Herunterladen'),
      el('button', {class: 'sec small', title: 'Text in den Tab „Zonendatei“ übernehmen (zum Wiederherstellen)', onclick: NT.guard(async () => {
        const g = await NT.api('backup_get', {domain: dom, file: f.name}, false);
        $('zoneText').value = g.text; NT.showTab('zone'); NT.toast('Backup im Tab „Zonendatei“ eingefügt – dort „Analysieren“.', 'ok');
      })}, 'In „Zonendatei“ öffnen'))) : [el('div', {}, 'Keine Backups für diese Domain.')]));
  }));

  NT.on('tab:tasks', NT.guard(async () => { await load(); fillForm(editing ? data.tasks.find(t => t.id === editing) || null : null); }));
  NT.on('init', () => fillForm(null));
  setInterval(() => { if (NT.tab === 'tasks' && !document.hidden) load().catch(() => {}); }, 6000);
})();
