'use strict';
/* Tab 9: Geplante Aufgaben (Zone laden, Backup, Zertifikat erneuern, Healthcheck, Record-Lebensdauer) */
(function () {
  const el = NT.el;
  const HINT = {
    zone_load: 'Lädt die Zone regelmäßig und vergleicht sie mit dem letzten Stand: Änderungen werden geloggt und als Ereignis gemeldet.',
    zone_backup: 'Lädt die Zone und speichert sie als BIND-Zonendatei in .netcuptool/backups. Alte Backups werden nach Anzahl und/oder Alter gelöscht.',
    cert_renew: 'Erneuert das zuletzt erzeugte Zertifikat automatisch, wenn die Restlaufzeit unter die gewählte Schwelle fällt.',
    cert_cleanup: 'Löscht alte, seit einer konfigurierbaren Zahl von Tagen abgelaufene Zertifikate der Domain. Das aktuellste Zertifikat bleibt immer erhalten.',
    instance_backup: 'Erstellt regelmäßig ein vollständiges, verschlüsseltes Instanz-Backup (.nctbackup) im Ordner instance-backups. Gilt für die ganze Instanz (ohne Domain).',
    instance_backup_cleanup: 'Löscht alte automatische Instanz-Backups nach Anzahl und/oder Alter. Das neueste Backup bleibt immer erhalten. Gilt für die ganze Instanz (ohne Domain).',
    healthcheck: 'Prüft, ob alles läuft: Zugang, Nameserver, Zertifikat, Backups, andere Aufgaben. Auffälligkeiten werden als Ereignis gemeldet.',
    dyndns: 'Hält den A-Record (z. B. @) mit der aktuellen öffentlichen IP synchron – mit festem Intervall oder nur bei IP-Änderung.',
    security_check: 'Prüft die Zone regelmäßig auf Fehlkonfigurationen (SPF, DMARC, DKIM, MX, CAA, CNAMEs …) und meldet neue Befunde nach Schweregrad.',
    api_tls: 'Prüft, ob das TLS-Zertifikat der netcup-API jetzt gültig ist oder weiterhin falsch ausgeliefert wird. Meldet Statuswechsel.',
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
    $('sc_domBox').classList.toggle('hidden', ['api_tls', 'instance_backup', 'instance_backup_cleanup'].includes(k));
  }
  function showMode() {
    const m = $('sc_mode').value;
    $('sc_intBox').classList.toggle('hidden', m !== 'interval');
    $('sc_wdBox').classList.toggle('hidden', m !== 'weekly');
    $('sc_tBox').classList.toggle('hidden', m === 'interval' || m === 'cron');
    $('sc_cronBox').classList.toggle('hidden', m !== 'cron');
    $('sc_cronHelp').classList.toggle('hidden', m !== 'cron');
    if (m === 'cron') cronPreview();
  }
  function dynParams() {
    return {hosts: $('sc_dhosts').value, ttl: $('sc_dttl').value, mode: $('sc_dmode').value, ipv6: $('sc_dv6').checked, verify: $('sc_dverify').checked, ip_url: $('sc_durl').value.trim(), ip_service: $('sc_dsvc').value};
  }
  let cronTimer = null;
  function cronPreview() {
    clearTimeout(cronTimer);
    cronTimer = setTimeout(async () => {
      try {
        const d = await NT.api('cron_preview', {cron: $('sc_cron').value}, false);
        $('sc_cronOut').replaceChildren(el('div', {}, 'Nächste Läufe: ' + d.times.join(' · ')), d.warn ? el('div', {class: 'st-err'}, '✗ ' + d.warn) : '');
      } catch (e) { $('sc_cronOut').replaceChildren(el('div', {class: 'st-err'}, '✗ ' + e.message)); }
    }, 300);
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
      return el('div', {class: 'rrow cols-2'},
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
    if (k === 'cert_cleanup') Object.assign(params, {after_expiry_days: num('sc_certexpire')});
    if (k === 'instance_backup') Object.assign(params, {password: $('sc_instpw').value});
    if (k === 'instance_backup_cleanup') Object.assign(params, {keep_count: num('sc_instkeepcount'), keep_days: num('sc_instkeepdays')});
    if (k === 'healthcheck') Object.assign(params, {warn_cert_days: num('sc_warncert'), max_backup_age_days: num('sc_bage'), mail_check: $('sc_hmail').checked});
    if (k === 'dyndns') Object.assign(params, dynParams());
    if (k === 'security_check') Object.assign(params, {min_sev: $('sc_minsev').value, live: $('sc_seclive').checked});
    if (k === 'record_lifetime') Object.assign(params, {rules: rules.map(r => ({...r})), dry_run: $('sc_dry').checked, max_actions: num('sc_maxact')});
    return {id: editing, kind: k, domain: $('sc_domain').value, name: $('sc_name').value, enabled: $('sc_enabled').checked, params,
            schedule: {mode: $('sc_mode').value, every: num('sc_every'), unit: $('sc_unit').value, time: $('sc_time').value, weekday: num('sc_wday'), cron: $('sc_cron').value}};
  }
  function fillForm(t) {
    editing = t ? t.id : null;
    $('scFormTitle').textContent = t ? 'Aufgabe bearbeiten: ' + t.name : 'Neue Aufgabe';
    const p = t ? t.params : {}, s = t ? t.schedule : {mode: 'interval', every: 6, unit: 'hours', time: '03:00', weekday: 0};
    $('sc_kind').value = t ? t.kind : 'zone_backup'; $('sc_kind').disabled = !!t;
    if (t) $('sc_domain').value = t.domain; else if (NT.profiles[$('domain').value.trim()]) $('sc_domain').value = $('domain').value.trim();
    $('sc_name').value = t ? t.name : ''; $('sc_enabled').checked = t ? t.enabled : true;
    $('sc_dhosts').value = (p.hosts || ['@']).join(', '); $('sc_dttl').value = p.ttl || 300; $('sc_dmode').value = p.mode || 'on_change'; $('sc_dv6').checked = !!p.ipv6; $('sc_dverify').checked = !!p.verify; $('sc_durl').value = p.ip_url || ''; $('sc_dsvc').value = p.ip_service || 'ipify'; $('sc_durl').classList.toggle('hidden', $('sc_dsvc').value !== 'custom');
    $('sc_cron').value = s.cron || '0 3 * * *'; $('sc_minsev').value = p.min_sev || 'low'; $('sc_seclive').checked = !!p.live;
    $('sc_mode').value = s.mode; $('sc_every').value = s.every || 6; $('sc_unit').value = s.unit || 'hours'; $('sc_time').value = s.time || '03:00'; $('sc_wday').value = s.weekday || 0;
    $('sc_detect').checked = p.detect_changes !== false;
    $('sc_keepcount').value = p.keep_count ?? 30; $('sc_keepdays').value = p.keep_days ?? 90; $('sc_onlychange').checked = !!p.only_on_change;
    $('sc_renew').value = p.renew_days ?? 14; $('sc_cmail').checked = !!p.mail_check;
    $('sc_certexpire').value = p.after_expiry_days ?? 10;
    $('sc_instpw').value = ''; $('sc_instpw').placeholder = t && p.password_saved ? 'gespeichert – leer lassen zum Beibehalten' : 'Mindestens 12 Zeichen';
    $('sc_instkeepcount').value = p.keep_count ?? 14; $('sc_instkeepdays').value = p.keep_days ?? 30;
    $('sc_warncert').value = p.warn_cert_days ?? 14; $('sc_bage').value = p.max_backup_age_days ?? 2; $('sc_hmail').checked = !!p.mail_check;
    rules = (p.rules || []).map(r => ({...r}));
    if (!t) rules = [];
    $('sc_dry').checked = p.dry_run !== false; $('sc_maxact').value = p.max_actions ?? 10; $('sc_previewOut').textContent = '';
    showKind(); showMode(); renderRules();
  }

  /* ---------- Anzeige ---------- */
  function renderList() {
    const warn = [];
    if (!data.key_saved) warn.push('„API-Keys speichern“ ist in den Einstellungen aus – geplante Aufgaben können dann nicht ohne Browser auf den Anbieter zugreifen.');
    data.tasks.filter(t => t.domain && !t.has_key && t.kind !== 'cert_cleanup').forEach(t => warn.push(`Für ${t.domain} ist kein API-Key gespeichert (Aufgabe „${t.name}“ schlägt fehl).`));
    $('scWarn').classList.toggle('hidden', !warn.length); $('scWarn').textContent = warn.join(' ');
    $('scList').replaceChildren(...(data.tasks.length ? data.tasks.map(t => {
      const cls = t.running ? 'st-warn' : LV[t.last_status] || 'st-same';
      const card = el('div', {class: 'panel'},
        el('div', {}, el('b', {}, t.name), ' ', el('span', {class: 'chip ' + (t.enabled ? 'ok' : 'warn')}, t.enabled ? 'aktiv' : 'pausiert'),
          t.running ? el('span', {class: 'chip warn'}, 'läuft …') : ''),
        el('div', {class: 'small'}, `${t.kind_label} · ${t.domain || 'ohne Domain'} · ${t.when}`),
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
    cert_cleanup: 'Alte Zertifikate löschen', instance_backup: 'Instanz-Backup erstellen', instance_backup_cleanup: 'Alte Instanz-Backups löschen', healthcheck: 'Healthcheck', security_check: 'Sicherheitsprüfung (Best Practice)', dyndns: 'DynDNS (IP-Update)',
    api_tls: 'API-TLS-Zertifikat prüfen', record_lifetime: 'Record-Lebensdauer (entfernen/ändern nach X Tagen)'}).map(([v, t]) => el('option', {value: v}, t)));
  [1, 2, 7, 14, 21, 28].forEach(d => $('sc_dayChips').append(el('button', {class: 'tchip', onclick: () => { $('sc_renew').value = d; }}, d + (d === 1 ? ' Tag' : ' Tage'))));
  [['alle 15 Min', '*/15 * * * *'], ['stündlich', '0 * * * *'], ['täglich 03:00', '0 3 * * *'], ['Mo–Fr 06:30', '30 6 * * 1-5'], ['sonntags 04:00', '0 4 * * 0'], ['monatlich am 1.', '0 2 1 * *']]
    .forEach(([t, v]) => $('sc_cronChips').append(el('button', {class: 'tchip', type: 'button', onclick: () => { $('sc_cron').value = v; cronPreview(); }}, t + ' · ' + v)));
  $('sc_cron').addEventListener('input', cronPreview);
  $('sc_dsvc').addEventListener('change', () => $('sc_durl').classList.toggle('hidden', $('sc_dsvc').value !== 'custom'));
  $('sc_dip').addEventListener('click', NT.guard(async () => {
    const d = await NT.api('dyndns_ip', {ip_url: $('sc_durl').value.trim(), ip_service: $('sc_dsvc').value}, false);
    $('sc_dout').textContent = `Öffentliche IPv4: ${d.ipv4}` + (d.ipv6 ? ` · IPv6: ${d.ipv6}` : ' · keine IPv6 erreichbar');
  }));
  $('sc_dnow').addEventListener('click', NT.guard(async () => {
    const d = await NT.api('dyndns_now', dynParams(), true);
    $('sc_dout').replaceChildren(el('div', {class: d.status === 'ok' ? 'st-ok' : 'st-err'}, (d.status === 'ok' ? '✓ ' : '✗ ') + d.message), ...d.lines.map(l => el('div', {}, l)));
  }));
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
