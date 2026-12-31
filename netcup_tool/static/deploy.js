'use strict';
/* Tab 6: Bereitstellung – Ziele (SSH/SCP, Stalwart JMAP) verwalten, neuestes Zertifikat manuell übertragen, Status/Fehler anzeigen */
(function () {
  const el = NT.el;
  let data = null, editing = null, busy = false, formReady = false;

  const typeLabel = id => (data && data.types && data.types[id]) || id || '';
  const targetById = id => ((data && data.targets) || []).find(t => t.id === id) || null;
  const certFor = domain => ((data && data.certs) || []).find(c => c.domain === domain) || null;
  const allDomains = () => {
    const set = new Set((data && data.domains) || []);
    ((data && data.certs) || []).forEach(c => set.add(c.domain));
    ((data && data.targets) || []).forEach(t => (t.domains || []).forEach(d => set.add(d)));
    return [...set].sort((a, b) => a.localeCompare(b, 'de'));
  };
  const activeTargetsFor = domain => ((data && data.targets) || []).filter(t => t.enabled !== false && (t.domains || []).includes(domain));
  const fmtTime = ts => ts ? new Date(ts * 1000).toLocaleString('de-DE', {dateStyle: 'short', timeStyle: 'medium'}) : '–';
  const daysText = c => {
    if (!c || !c.not_after) return '';
    const d = c.days_left;
    return `gültig bis ${c.not_after.slice(0, 10)}` + (d === null || d === undefined ? '' : d >= 0 ? ` (noch ${d} Tage)` : ' (abgelaufen)');
  };

  /* ---------- Ziel-Auswahl / Zertifikat ---------- */
  function populateDomains() {
    const sel = $('dep_domain');
    const prev = sel.value;
    const active = ($('domain') ? $('domain').value.trim().toLowerCase() : '');
    const doms = allDomains();
    sel.replaceChildren(...doms.map(d => {
      const c = certFor(d);
      return el('option', {value: d}, d + (c ? '' : ' (kein Zertifikat)'));
    }));
    if (prev && doms.includes(prev)) sel.value = prev;
    else if (active && doms.includes(active)) sel.value = active;
    else if (doms.length) sel.value = doms[0];
    if (!doms.length) sel.replaceChildren(el('option', {value: ''}, 'Keine Domain vorhanden'));
    populateTargets();
  }

  function populateTargets() {
    const sel = $('dep_target');
    const dom = $('dep_domain').value;
    const prev = sel.value;
    const list = activeTargetsFor(dom);
    const opts = [el('option', {value: ''}, list.length ? `Alle zugeordneten aktiven Ziele (${list.length})` : 'Keine aktiven Ziele zugeordnet')];
    list.forEach(t => opts.push(el('option', {value: t.id}, t.name)));
    sel.replaceChildren(...opts);
    if (prev && list.some(t => t.id === prev)) sel.value = prev;
    else sel.value = '';
    updateCertInfo();
  }

  function updateCertInfo() {
    const dom = $('dep_domain').value;
    const c = certFor(dom);
    const box = $('depCertInfo');
    const runBtn = $('dep_run');
    const list = activeTargetsFor(dom);
    if (!dom) {
      box.replaceChildren(el('div', {class: 'st-err'}, 'Bitte zuerst eine Domain anlegen oder ein Zertifikat ausstellen.'));
      runBtn.disabled = true; $('dep_target').disabled = true;
      return;
    }
    if (!c) {
      box.replaceChildren(el('div', {class: 'st-err'}, `Für ${dom} ist noch kein Zertifikat vorhanden – bitte zuerst im Tab „Zertifikate“ ausstellen.`));
      runBtn.disabled = true; $('dep_target').disabled = true;
      return;
    }
    box.replaceChildren(
      el('div', {}, el('b', {}, 'Neuestes Zertifikat: '), c.id, ' ', el('span', {class: 'chip ok'}, 'übertragbar')),
      el('div', {}, 'Namen: ' + (c.names || [dom]).join(', ')),
      el('div', {class: (c.days_left !== null && c.days_left < 14) ? 'st-err' : 'small'}, daysText(c)),
      el('div', {class: 'small'}, 'Nur das neueste Zertifikat einer Domain ist übertragbar; ältere werden abgelehnt.'),
      list.length ? el('div', {class: 'small'}, 'Zugeordnete aktive Ziele: ' + list.map(t => t.name).join(', '))
                  : el('div', {class: 'st-err'}, 'Dieser Domain sind noch keine aktiven Ziele zugeordnet – unten ein Ziel anlegen oder bearbeiten.'));
    const canRun = !busy && list.length > 0;
    runBtn.disabled = !canRun;
    $('dep_target').disabled = !canRun;
  }

  /* ---------- Ziel-Liste ---------- */
  function lastForTarget(id, limit) {
    return Object.values((data && data.status) || {}).filter(s => s && s.target_id === id)
      .sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, limit || 3);
  }

  function statusLine(s) {
    return el('div', {class: 'small'},
      el('span', {class: s.ok ? 'st-ok' : 'st-err'}, s.ok ? '✓' : '✗'), ' ',
      el('b', {}, s.domain || ''), ' → ', s.target_name || '', ' · ', fmtTime(s.ts),
      s.cert_id ? ' · Zertifikat ' + s.cert_id : '',
      el('div', {class: s.ok ? 'small' : 'st-err', style: 'overflow-wrap:anywhere'}, s.message || ''));
  }

  function targetSummary(t) {
    if (t.type === 'ssh') {
      const f = t.files || {};
      const files = ['fullchain', 'privkey', 'cert', 'chain'].map(k => f[k]).filter(Boolean).join(', ');
      return `${t.user}@${t.host}:${t.port} · Ordner ${t.remote_dir}` + (files ? ` · Dateien: ${files}` : '');
    }
    const auth = t.auth_mode === 'bearer' ? 'Bearer-Token' : 'Benutzer/Passwort';
    return `${t.url} · ${auth}` + (t.insecure ? ' · TLS-Prüfung aus' : '') + (t.reload === false ? ' · TLS-Reload aus' : ' · TLS-Reload über Action');
  }

  function renderTargets() {
    const ts = (data && data.targets) || [];
    $('depNoTargets').textContent = ts.length ? '' : 'Noch keine Ziele konfiguriert – bitte unten ein Ziel anlegen.';
    $('depTargetList').replaceChildren(...ts.map(t => {
      const doms = (t.domains || []);
      const sts = lastForTarget(t.id, 3);
      return el('div', {class: 'panel'},
        el('div', {class: 'panel-head'},
          el('div', {},
            el('b', {}, t.name), ' ',
            el('span', {class: 'chip ' + (t.enabled !== false ? 'ok' : 'warn')}, t.enabled !== false ? 'aktiv' : 'pausiert'),
            el('span', {class: 'chip'}, typeLabel(t.type)),
            el('div', {class: 'small', style: 'margin-top:4px;overflow-wrap:anywhere'}, targetSummary(t)),
            el('div', {class: 'small', style: 'margin-top:4px'},
              doms.length ? ['Domains: ', ...doms.map(d => el('span', {class: 'chip ok', style: 'margin-left:0;margin-right:4px'}, d))]
                          : el('span', {class: 'st-warn'}, 'Keiner Domain zugeordnet'))
          ),
          el('div', {class: 'row', style: 'margin-top:0'},
            el('button', {class: 'sec small', onclick: () => openForm(t)}, 'Bearbeiten'),
            el('button', {class: 'sec small danger', onclick: NT.guard(() => removeTarget(t))}, 'Löschen'))),
        sts.length ? el('div', {style: 'margin-top:8px'}, ...sts.map(statusLine)) : '');
    }));
  }

  function renderStatus() {
    const all = Object.values((data && data.status) || {}).filter(Boolean)
      .sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 40);
    $('depStatus').replaceChildren(...(all.length ? all.map(s => el('div', {class: 'mtcard'}, statusLine(s)))
      : [el('p', {class: 'small'}, 'Noch keine Übertragungen.')]));
  }

  function renderWarn() {
    const w = $('depWarn');
    const msgs = [];
    if (data && data.ssh_available === false) msgs.push('Der OpenSSH-Client „scp“ wurde nicht gefunden. SSH-Ziele können erst nach Installation von OpenSSH (z. B. Paket openssh-client) übertragen werden.');
    if (msgs.length) { w.textContent = msgs.join(' '); w.classList.remove('hidden'); }
    else { w.textContent = ''; w.classList.add('hidden'); }
  }

  function renderAll() {
    if (!data) return;
    $('depFile').textContent = data.file || 'targets.json';
    $('depKnownHosts').textContent = data.known_hosts || 'deploy_known_hosts';
    renderWarn();
    populateDomains();
    renderTargets();
    renderStatus();
  }

  /* ---------- Formular ---------- */
  function showTypeFields() {
    const typ = $('dep_type').value;
    $('depSsh').classList.toggle('hidden', typ !== 'ssh');
    $('depStalwart').classList.toggle('hidden', typ !== 'stalwart');
  }
  function showAuthFields() {
    const basic = $('dep_auth_mode').value === 'basic';
    $('dep_username').disabled = !basic;
    $('dep_password').disabled = !basic;
    $('dep_token').disabled = basic;
  }

  function renderDomainChecks(selected) {
    const box = $('dep_domainsBox');
    const doms = allDomains();
    if (!doms.length) {
      box.replaceChildren(el('span', {class: 'small'}, 'Noch keine Domains vorhanden – unten unter „Weitere Domains“ eintragen.'));
      return;
    }
    box.replaceChildren(...doms.map(d => {
      const cb = el('input', {type: 'checkbox'});
      cb.checked = selected.includes(d);
      return el('label', {class: 'chk', style: 'margin:0 14px 0 0'}, cb, el('span', {}, d));
    }));
  }

  function setSecretPlaceholder(input, saved, hint) {
    input.value = '';
    input.placeholder = saved ? 'gespeichert – leer lassen zum Beibehalten' : (hint || '');
  }

  function openForm(t) {
    editing = t ? t.id : null;
    $('depFormTitle').textContent = t ? 'Ziel bearbeiten: ' + t.name : 'Neues Ziel';
    $('dep_name').value = t ? (t.name || '') : '';
    $('dep_type').value = t ? (t.type || 'ssh') : 'ssh';
    $('dep_enabled').checked = t ? t.enabled !== false : true;
    const doms = t ? (t.domains || []) : [];
    const known = allDomains();
    renderDomainChecks(doms);
    $('dep_domainsExtra').value = doms.filter(d => !known.includes(d)).join(', ');
    if (t && t.type === 'ssh') {
      $('dep_host').value = t.host || '';
      $('dep_port').value = t.port || 22;
      $('dep_user').value = t.user || '';
      $('dep_remote_dir').value = t.remote_dir || '';
      setSecretPlaceholder($('dep_private_key'), t.has_private_key, '-----BEGIN OPENSSH PRIVATE KEY----- …');
      $('dep_public_key').value = t.public_key || '';
      const f = t.files || {};
      $('dep_f_fullchain').value = f.fullchain || '';
      $('dep_f_privkey').value = f.privkey || '';
      $('dep_f_cert').value = f.cert || '';
      $('dep_f_chain').value = f.chain || '';
    } else if (!t) {
      $('dep_port').value = 22;
      setSecretPlaceholder($('dep_private_key'), false, '-----BEGIN OPENSSH PRIVATE KEY----- …');
    }
    if (t && t.type === 'stalwart') {
      $('dep_url').value = t.url || '';
      $('dep_auth_mode').value = t.auth_mode || 'basic';
      $('dep_username').value = t.username || '';
      setSecretPlaceholder($('dep_password'), t.has_password, 'Passwort');
      setSecretPlaceholder($('dep_token'), t.has_token, 'API-Token');
      $('dep_insecure').checked = !!t.insecure;
      $('dep_reload').checked = t.reload !== false;
    } else if (!t) {
      $('dep_auth_mode').value = 'basic';
      $('dep_username').value = '';
      setSecretPlaceholder($('dep_password'), false, 'Passwort');
      setSecretPlaceholder($('dep_token'), false, 'API-Token');
      $('dep_insecure').checked = false;
      $('dep_reload').checked = true;
    }
    if (!t) {
      // Standardwerte für neue Ziele
      $('dep_host').value = ''; $('dep_user').value = ''; $('dep_remote_dir').value = '';
      $('dep_public_key').value = '';
      $('dep_f_fullchain').value = 'fullchain.pem'; $('dep_f_privkey').value = 'privkey.pem';
      $('dep_f_cert').value = 'cert.pem'; $('dep_f_chain').value = 'chain.pem';
      $('dep_url').value = '';
    } else if (t.type === 'ssh') {
      // Beim Wechsel von Stalwart zu SSH ggf. Standardwerte sicherstellen
    }
    showTypeFields(); showAuthFields();
  }

  function resetForm() { openForm(null); }

  function readFormDomains() {
    const out = new Set();
    $('dep_domainsBox').querySelectorAll('label').forEach(l => {
      const cb = l.querySelector('input[type=checkbox]');
      if (cb && cb.checked) {
        const name = l.querySelector('span');
        if (name) out.add(name.textContent.trim().toLowerCase());
      }
    });
    $('dep_domainsExtra').value.split(',').forEach(x => { const d = x.trim().toLowerCase().replace(/\.$/, ''); if (d) out.add(d); });
    return [...out].sort();
  }

  function readForm() {
    const typ = $('dep_type').value;
    const t = {
      name: $('dep_name').value.trim(),
      type: typ,
      enabled: $('dep_enabled').checked,
      domains: readFormDomains(),
    };
    if (editing) t.id = editing;
    if (typ === 'ssh') {
      t.host = $('dep_host').value.trim();
      t.port = $('dep_port').value;
      t.user = $('dep_user').value.trim();
      t.remote_dir = $('dep_remote_dir').value.trim();
      t.private_key = $('dep_private_key').value;
      t.public_key = $('dep_public_key').value;
      t.files = {fullchain: $('dep_f_fullchain').value.trim(), privkey: $('dep_f_privkey').value.trim(),
                 cert: $('dep_f_cert').value.trim(), chain: $('dep_f_chain').value.trim()};
    } else {
      t.url = $('dep_url').value.trim();
      t.auth_mode = $('dep_auth_mode').value;
      t.username = $('dep_username').value.trim();
      t.password = $('dep_password').value;
      t.token = $('dep_token').value;
      t.insecure = $('dep_insecure').checked;
      t.reload = $('dep_reload').checked;
    }
    return t;
  }

  async function removeTarget(t) {
    if (!confirm(`Bereitstellungsziel „${t.name}“ endgültig löschen?\n\nDie Zuordnung und die gespeicherten Zugangsdaten/Schlüssel dieses Ziels werden entfernt.`) ) return;
    const d = await NT.api('deploy_target_delete', {id: t.id}, false);
    data = d;
    if (editing === t.id) resetForm();
    renderAll();
    NT.toast('Bereitstellungsziel gelöscht.', 'ok');
  }

  /* ---------- Events ---------- */
  $('dep_type').addEventListener('change', showTypeFields);
  $('dep_auth_mode').addEventListener('change', showAuthFields);
  $('dep_domain').addEventListener('change', populateTargets);

  $('dep_reset').addEventListener('click', () => resetForm());

  $('dep_save').addEventListener('click', NT.guard(async () => {
    const target = readForm();
    if (!target.name) throw new Error('Bitte einen Namen für das Ziel angeben.');
    const d = await NT.api('deploy_target_save', {target: target}, false);
    data = d;
    resetForm();
    renderAll();
    NT.toast('Bereitstellungsziel gespeichert.', 'ok');
  }));

  $('dep_run').addEventListener('click', NT.guard(async () => {
    if (busy) return;
    const dom = $('dep_domain').value;
    const c = certFor(dom);
    if (!dom || !c) throw new Error('Für diese Domain ist kein Zertifikat vorhanden.');
    const targetId = $('dep_target').value;
    busy = true;
    $('dep_run').disabled = true;
    $('depRunInfo').textContent = 'Übertrage Zertifikat ' + c.id + ' …';
    $('depResults').replaceChildren();
    try {
      const d = await NT.api('deploy_run', {domain: dom, cert_id: c.id, target_id: targetId}, false);
      data = d;
      $('depResults').replaceChildren(...(d.results || []).map(s => el('div', {class: 'mtcard'}, statusLine(s))));
      NT.toast(d.info || 'Bereitstellung abgeschlossen.', d.ok_all ? 'ok' : 'err');
    } catch (e) {
      $('depResults').replaceChildren(el('div', {class: 'hint err'}, '✗ ' + e.message));
      throw e;
    } finally {
      busy = false;
      $('depRunInfo').textContent = '';
      renderAll();
    }
  }));

  async function load() {
    const d = await NT.api('deploy_view', {}, false);
    data = d;
    renderAll();
    if (!formReady) { resetForm(); formReady = true; }
  }

  NT.on('tab:deploy', NT.guard(load));
  NT.on('domain', () => {
    if (NT.tab !== 'deploy' || !data) return;
    const sel = $('dep_domain'), d = $('domain').value.trim().toLowerCase();
    if (d && allDomains().includes(d)) { sel.value = d; populateTargets(); }
  });
})();
