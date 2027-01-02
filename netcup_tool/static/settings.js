'use strict';
/* Tab 1: Einstellungen & Setup. Globales in .netcuptool/.env, Zugang je Domain in .netcuptool/domains.json */
(function () {
  let loaded = false, timer = null, cur = '';
  let menuOpen = false, menuAll = true, menuNames = [], menuActive = -1, choosing = false, choosingTimer = null;
  const norm = d => d.trim().toLowerCase().replace(/\.$/, '');
  const savedDomains = () => Object.keys(NT.profiles).sort((a, b) => a.localeCompare(b, 'de'));
  const metaOf = id => (NT.providers || {})[id] || null;
  const chipFor = p => {
    const m = metaOf(p.provider || 'netcup-cloud');
    return NT.el('span', {class: 'chip ' + ((m && m.badge) || 'ok')}, (m && (m.short || m.label)) || p.provider || '');
  };
  const PROFILE_INPUTS = {
    timeout: 'timeout', default_ttl: 'defttl', insecure: 'insecure',
    acme_email: 's_email', acme_ca: 's_ca', acme_directory: 's_dir', key_type: 's_keytype',
    acme_ttl: 's_acmettl', dns_check: 's_dnscheck', dns_wait: 's_dnswait', dns_interval: 's_dnsint',
  };
  const CRED_KEYS = ['provider', 'url', 'customer', 'apikey', 'apipassword'];
  const PROFILE_KEYS = [...CRED_KEYS, ...Object.keys(PROFILE_INPUTS)];
  const truthy = v => v === true || v === 1 || v === '1' || v === 'true';
  const defaultProfile = () => {
    const s = NT.defaultSettings || {};
    return {
      provider: 'netcup-cloud', url: '', customer: '', apikey: '', apipassword: '',
      timeout: s.timeout || '120', default_ttl: s.default_ttl || '86400', insecure: truthy(s.insecure) ? '1' : '0',
      acme_email: s.acme_email || '', acme_ca: s.acme_ca || 'letsencrypt', acme_directory: s.acme_directory || '',
      key_type: s.key_type || 'ec256', acme_ttl: s.acme_ttl || '300', dns_check: s.dns_check || 'auto',
      dns_wait: s.dns_wait || '900', dns_interval: s.dns_interval || '2',
    };
  };
  const secretKeys = () => {
    const keys = new Set(['apikey', 'apipassword']);
    Object.values(NT.providers || {}).forEach(m => ((m && m.fields) || []).forEach(f => { if (f.secret) keys.add(f.key); }));
    return keys;
  };
  const profileFromServer = p => {
    const d = defaultProfile(), out = {}, sk = secretKeys();
    const provider = p.provider || d.provider;
    PROFILE_KEYS.forEach(k => {
      if (sk.has(k)) out[k] = '';
      else out[k] = p[k] === undefined || p[k] === null ? d[k] : p[k];
    });
    out.saved = {};
    sk.forEach(k => {
      if (p['has_' + k] !== undefined) out.saved[k] = !!p['has_' + k];
      else if (p.saved && p.savedProvider === provider) out.saved[k] = !!p.saved[k];
      else out.saved[k] = false;
    });
    out.savedProvider = provider;
    if (p.has_key !== undefined) out.has_key = p.has_key;
    out.insecure = truthy(out.insecure) ? '1' : '0';
    return out;
  };
  const SECRET_INPUTS = ['apikey', 'apipassword'];
  const setSecretPlaceholders = saved => {
    SECRET_INPUTS.forEach(k => {
      const inp = $(k);
      if (inp) inp.placeholder = saved && saved[k] ? 'gespeichert – leer lassen zum Beibehalten' : '';
    });
  };
  NT.profiles = {};   // Domain → vollständiges Profil (Provider, Zugang, allgemeine Einstellungen, ACME)
  NT.acmeSettings = () => ({acme_email: $('s_email').value, acme_ca: $('s_ca').value, acme_directory: $('s_dir').value,
    key_type: $('s_keytype').value, acme_ttl: $('s_acmettl').value, dns_check: $('s_dnscheck').value, dns_wait: $('s_dnswait').value, dns_interval: $('s_dnsint').value});
  const fields = () => {
    const f = {provider: $('provider').value, url: $('url').value, customer: $('customer').value, apikey: $('apikey').value, apipassword: $('apipassword').value};
    Object.entries(PROFILE_INPUTS).forEach(([key, id]) => {
      f[key] = id === 'insecure' ? ($(id).checked ? '1' : '0') : $(id).value;
    });
    return f;
  };
  const remember = () => { if (cur) NT.profiles[cur] = {...(NT.profiles[cur] || {}), ...fields()}; };

  function applyProvider() {
    const id = $('provider').value;
    const meta = metaOf(id);
    const keys = new Set(((meta && meta.fields) || []).map(f => f.key));
    document.querySelectorAll('[data-cred]').forEach(e => e.classList.toggle('hidden', !!meta && !keys.has(e.dataset.cred)));
    if (meta) meta.fields.forEach(f => {
      const lbl = document.querySelector('[data-label="' + f.key + '"]');
      if (lbl) lbl.textContent = f.label;
      const inp = $(f.key);
      if (inp && f.type) inp.type = f.type;
    });
    $('apiHint').textContent = meta ? meta.hint : '';
    $('apiBadge').textContent = cur ? ((meta && (meta.short || meta.label)) || id) : '';
    $('apiBadge').className = 'chip ' + ((meta && meta.badge) || 'ok');
    $('accDomain').textContent = cur || '–';
    $('accDomainAcme').textContent = cur || '–';
  }
  function applyProfile(p) {
    const prof = profileFromServer(p || {});
    $('provider').value = prof.provider || 'netcup-cloud';
    $('url').value = prof.url || '';
    $('customer').value = prof.customer || '';
    $('apikey').value = prof.apikey || '';
    $('apipassword').value = prof.apipassword || '';
    setSecretPlaceholders(prof.saved);
    Object.entries(PROFILE_INPUTS).forEach(([key, id]) => {
      if (id === 'insecure') $(id).checked = truthy(prof[key]);
      else $(id).value = prof[key] === undefined || prof[key] === null ? '' : prof[key];
    });
    $('s_dirBox').classList.toggle('hidden', $('s_ca').value !== 'custom');
    applyProvider();
  }
  const missingCreds = p => {
    const m = metaOf(p.provider);
    const fs = (m && m.fields) || [{key: 'apikey', label: 'API-Key'}];
    const saved = p.saved || {};
    return fs.filter(f => !((f.secret && saved[f.key]) || String(p[f.key] || '').trim())).map(f => f.label || f.key);
  };
  function setMenuActive(i) {
    const opts = [...$('domainMenu').querySelectorAll('.domain-option')];
    if (!opts.length) { menuActive = -1; $('domain').removeAttribute('aria-activedescendant'); return; }
    menuActive = (i + opts.length) % opts.length;
    opts.forEach((o, n) => o.classList.toggle('active', n === menuActive));
    const opt = opts[menuActive];
    $('domain').setAttribute('aria-activedescendant', opt.id);
    opt.scrollIntoView({block: 'nearest'});
  }
  function renderDomainMenu() {
    const menu = $('domainMenu');
    if (!menuNames.length) {
      menu.replaceChildren(NT.el('div', {class: 'domain-empty'}, menuAll
        ? 'Noch keine Domain gespeichert – Domain eintippen und Enter drücken.'
        : 'Keine passende Domain – Enter übernimmt die Eingabe.'));
      $('domain').removeAttribute('aria-activedescendant');
      return;
    }
    menu.replaceChildren(...menuNames.map((n, i) => {
      const p = NT.profiles[n] || {};
      return NT.el('div', {class: 'domain-option' + (n === cur ? ' is-current' : ''), id: 'domainOpt-' + i,
        role: 'option', 'aria-selected': n === cur ? 'true' : 'false', 'data-domain': n},
        NT.el('span', {class: 'domain-option-name'}, n),
        n === cur ? NT.el('span', {class: 'domain-current', title: 'Aktive Domain', 'aria-label': 'Aktiv'}, '✓') : '',
        chipFor(p));
    }));
  }
  function openDomainMenu(all) {
    menuAll = all;
    const names = savedDomains();
    if (all) menuNames = names;
    else {
      const q = norm($('domain').value);
      menuNames = !q ? names : names.filter(n => n.includes(q));
    }
    menuOpen = true;
    renderDomainMenu();
    $('domainMenu').classList.remove('hidden');
    $('domain').setAttribute('aria-expanded', 'true');
    $('domainToggle').setAttribute('aria-expanded', 'true');
    if (!menuNames.length) { menuActive = -1; $('domain').removeAttribute('aria-activedescendant'); return; }
    setMenuActive(all ? Math.max(0, menuNames.indexOf(cur)) : 0);
  }
  function closeDomainMenu() {
    if (!menuOpen) return;
    menuOpen = false; menuNames = []; menuActive = -1;
    $('domainMenu').classList.add('hidden');
    $('domainMenu').replaceChildren();
    $('domain').setAttribute('aria-expanded', 'false'); $('domain').removeAttribute('aria-activedescendant');
    $('domainToggle').setAttribute('aria-expanded', 'false');
  }
  function chooseDomain(name) {
    if (!name) return;
    closeDomainMenu();
    $('domain').value = name;
    switchDomain(name);
  }

  function renderDomains() {
    const names = savedDomains();
    const rows = names.map(n => {
      const p = profileFromServer(NT.profiles[n] || {});
      const missing = missingCreds(p);
      const caLabel = (NT.casLabels || {})[p.acme_ca] || p.acme_ca || 'keine CA';
      return NT.el('div', {class: 'dom-card' + (n === cur ? ' is-active' : '')},
        NT.el('div', {class: 'dom-card-main'},
          NT.el('div', {class: 'dom-card-title'}, NT.el('b', {}, n), chipFor(p),
            n === cur ? NT.el('span', {class: 'chip ok'}, 'aktiv') : ''),
          NT.el('div', {class: 'dom-card-meta'},
            NT.el('span', {}, 'ACME: ' + (p.acme_email || 'keine E-Mail') + ' · ' + caLabel),
            NT.el('span', {}, 'Timeout ' + p.timeout + ' s · Standard-TTL ' + p.default_ttl + ' s'),
            NT.el('span', {class: missing.length ? 'st-warn' : 'st-ok'},
              missing.length ? 'Zugang fehlt: ' + missing.join(', ') : 'Zugang hinterlegt'))),
        NT.el('div', {class: 'dom-card-actions'},
          n === cur ? NT.el('span', {class: 'small st-ok'}, 'ausgewählt')
                    : NT.el('button', {class: 'sec small', onclick: () => switchDomain(n)}, 'Wählen'),
          NT.el('button', {class: 'sec small', title: 'Aus der Liste entfernen', onclick: NT.guard(() => removeDomain(n))}, '✕')));
    });
    $('domTable').replaceChildren(...(rows.length ? rows : [NT.el('div', {class: 'small empty-note'}, 'Noch keine Domain gespeichert – oben eine Domain anlegen.')]));
    if (menuOpen) openDomainMenu(menuAll);
  }
  async function loadAcmeInfo() {
    try { NT.acmeInfo = await NT.api('acme_info', NT.acmeSettings(), false); } catch (e) { NT.acmeInfo = {}; }
    NT.emit('acmeinfo');
  }
  const savePayload = (domain, profile) => ({settings: {domain, save_key: $('saveKey').checked},
    profile: domain ? {domain, ...profile} : null});
  async function save(manual) {
    if (!loaded) return;
    remember();
    try {
      const res = await NT.api('settings_save', savePayload(cur, fields()), false);
      if (cur && Array.isArray(res.domains)) {
        const srv = res.domains.find(x => x.domain === cur);
        if (srv) {
          const fresh = profileFromServer(srv), merged = {...(NT.profiles[cur] || {})};
          secretKeys().forEach(k => { if (k in merged) merged[k] = ''; });
          merged.saved = fresh.saved; merged.savedProvider = fresh.savedProvider;
          if (fresh.has_key !== undefined) merged.has_key = fresh.has_key;
          NT.profiles[cur] = merged;
        }
      }
      $('saveInfo').textContent = '✓ gespeichert um ' + new Date().toLocaleTimeString();
      if (manual) NT.toast('Einstellungen gespeichert.', 'ok');
    } catch (e) {
      $('saveInfo').textContent = '✗ nicht gespeichert: ' + e.message;
      if (manual) NT.toast(e.message, 'err');
    }
    renderDomains();
    loadAcmeInfo();
  }
  const later = () => { clearTimeout(timer); timer = setTimeout(() => save(false), 600); };

  /* Domain wechseln: eigener Zugang, Record-Set wird geleert (nie Änderungen einer Domain auf eine andere anwenden) */
  function resetState() {
    NT.rows = []; NT.base = []; NT.deletes = []; NT.counts = null; NT.loaded = false;
    NT.emit('apichanged'); NT.updateDirty();
  }
  function switchDomain(raw) {
    closeDomainMenu();
    const next = norm(raw || '');
    if (next === cur) { $('domain').value = cur; return; }
    if (NT.pending() && !confirm(`Es gibt ungesicherte Änderungen für ${cur}. Beim Wechsel zu ${next || 'einer anderen Domain'} werden sie verworfen. Fortfahren?`)) {
      $('domain').value = cur; return;
    }
    clearTimeout(timer);
    remember();
    if (loaded && cur) {
      const oldDomain = cur, oldProfile = {...NT.profiles[oldDomain]};
      NT.api('settings_save', savePayload(oldDomain, oldProfile), false)
        .catch(e => NT.toast(e.message, 'err'));
    }
    const known = NT.profiles[next];
    cur = next; $('domain').value = cur;
    if (known) {
      const prof = profileFromServer(known);
      applyProfile(prof);
      const missing = missingCreds(prof);
      if (missing.length) NT.toast(`Für ${cur} fehlen noch Zugangsdaten: ${missing.join(', ')} (Tab Einstellungen).`, 'err');
    } else if (cur) {
      const fresh = defaultProfile();
      NT.profiles[cur] = fresh;
      applyProfile(fresh);
      NT.toast(`Neue Domain ${cur}: eigene Einstellungen angelegt – bitte DNS-Zugang und ACME-Daten prüfen.`, 'ok');
    } else {
      applyProfile(defaultProfile());
    }
    resetState(); renderDomains(); NT.emit('domain'); loadAcmeInfo(); later();
  }
  async function removeDomain(n) {
    if (!confirm(`${n} aus der Domainliste entfernen? (Beim Anbieter wird nichts geändert; Zertifikate im Datenordner bleiben erhalten.)`)) return;
    clearTimeout(timer);
    await NT.api('domain_delete', {domain: n}, false);
    delete NT.profiles[n];
    if (n === cur) { cur = ''; $('domain').value = ''; resetState(); NT.emit('domain'); }
    applyProfile(cur ? (NT.profiles[cur] || defaultProfile()) : defaultProfile());
    renderDomains(); loadAcmeInfo(); later();
  }

  NT.on('init', NT.guard(async () => {
    const d = await NT.api('settings_get', {}, false);
    const s = d.settings;
    NT.providers = {};
    (d.providers || []).forEach(p => { NT.providers[p.id] = p; });
    const psel = $('provider');
    psel.replaceChildren(...(d.providers || []).map(p => NT.el('option', {value: p.id}, p.label)));
    Object.keys(d.cas).forEach(k => $('s_ca').append(NT.el('option', {value: k}, d.cas[k])));
    NT.defaultSettings = {...s};
    NT.casLabels = {...d.cas};
    d.domains.forEach(p => { NT.profiles[p.domain] = profileFromServer(p); });
    cur = s.domain;
    $('domain').value = cur;
    applyProfile(cur && NT.profiles[cur] ? NT.profiles[cur] : profileFromServer({}));
    $('saveKey').checked = s.save_key === '1';
    $('envPath').textContent = d.dir + '/.env';
    $('opensslWarn').classList.toggle('hidden', d.openssl);
    $('appVersion').textContent = 'v' + d.version;
    $('setupInfo').textContent = `Version: ${d.version} · Datenordner: ${d.dir} · OpenSSL: ${d.openssl ? 'gefunden' : 'fehlt'} · API-Keys gespeichert: ${s.save_key === '1' ? 'ja' : 'nein'} · Domains: ${d.domains.length}`;
    if (d.first_run) {
      $('firstRun').classList.remove('hidden');
      $('firstRun').textContent = 'Erster Start: Der Ordner ' + d.dir + ' wurde angelegt. Bitte Zugang und – für Zertifikate – ACME-E-Mail und CA prüfen. Die Einstellungen bleiben für weitere Starts erhalten.';
      if (!s.domain) NT.showTab('settings');
    }
    renderDomains(); loaded = true;
    NT.emit('domain'); NT.emit('settings-loaded');
    loadAcmeInfo();
  }));
  ['timeout', 'defttl', 'insecure', 'url', 'customer', 'apikey', 'apipassword', 's_email', 's_ca', 's_dir', 's_keytype', 's_acmettl',
   's_dnscheck', 's_dnswait', 's_dnsint'].forEach(id => $(id).addEventListener('change', () => {
    if (id === 's_ca') $('s_dirBox').classList.toggle('hidden', $('s_ca').value !== 'custom');
    later();
  }));
  $('saveKey').addEventListener('change', later);
  $('provider').addEventListener('change', () => {
    const id = $('provider').value, prev = cur ? NT.profiles[cur] : null;
    SECRET_INPUTS.forEach(k => { const inp = $(k); if (inp) inp.value = ''; });
    const saved = {};
    SECRET_INPUTS.forEach(k => { saved[k] = !!(prev && prev.savedProvider === id && prev.saved && prev.saved[k]); });
    setSecretPlaceholders(saved);
    applyProvider(); remember(); NT.loaded = false; NT.base = []; NT.emit('apichanged'); later();
  });
  const domainInput = $('domain'), domainMenu = $('domainMenu'), domainToggle = $('domainToggle'), domainPicker = domainInput.closest('.domain-field');
  domainInput.addEventListener('click', () => { if (!menuOpen) openDomainMenu(true); });
  domainInput.addEventListener('input', () => { choosing = false; openDomainMenu(false); });
  domainInput.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!menuOpen) { const v = norm(domainInput.value); openDomainMenu(!v || v === cur); }
      else if (menuNames.length) setMenuActive(menuActive + (e.key === 'ArrowDown' ? 1 : -1));
    } else if (e.key === 'Enter') {
      if (menuOpen && menuActive >= 0 && menuNames[menuActive]) { e.preventDefault(); chooseDomain(menuNames[menuActive]); }
      else if (!menuOpen || !menuNames.length) { e.preventDefault(); closeDomainMenu(); switchDomain(domainInput.value); }
    } else if (e.key === 'Escape' && menuOpen) {
      e.preventDefault(); e.stopPropagation(); domainInput.value = cur; closeDomainMenu();
    } else if (e.key === 'Tab' && menuOpen) closeDomainMenu();
  });
  domainInput.addEventListener('change', () => {
    if (choosing) return;
    closeDomainMenu();
    switchDomain(domainInput.value);
  });
  domainToggle.addEventListener('click', () => {
    if (menuOpen) { closeDomainMenu(); return; }
    openDomainMenu(true);
    domainInput.focus({preventScroll: true});
  });
  domainToggle.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!menuOpen) openDomainMenu(true);
      domainInput.focus({preventScroll: true});
    }
  });
  domainMenu.addEventListener('pointerdown', () => {
    choosing = true;
    clearTimeout(choosingTimer);
    choosingTimer = setTimeout(() => { choosing = false; }, 600);
  });
  domainMenu.addEventListener('mousedown', e => e.preventDefault());
  domainMenu.addEventListener('click', e => {
    const opt = e.target.closest('.domain-option');
    if (!opt) return;
    clearTimeout(choosingTimer); choosing = false;
    chooseDomain(opt.dataset.domain);
  });
  document.addEventListener('pointerdown', e => { if (menuOpen && !domainPicker.contains(e.target)) closeDomainMenu(); });
  const addDomain = () => {
    const v = $('domAdd').value.trim();
    if (!v) return;
    $('domAdd').value = '';
    switchDomain(v);
    if (cur) $('provider').focus();
  };
  $('domAddBtn').addEventListener('click', addDomain);
  $('domAdd').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addDomain(); } });
  $('btnSave').addEventListener('click', () => save(true));
  $('btnTest').addEventListener('click', NT.guard(async () => {
    $('testInfo').textContent = 'Teste …';
    try { const d = await NT.api('test_connection'); $('testInfo').textContent = '✓ ' + d.info; }
    catch (e) { $('testInfo').textContent = '✗ ' + e.message; throw e; }
  }));

  /* ---- Instanz-Backup ---- */
  function bytesToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function downloadB64(name, mime, b64) {
    const bin = atob(b64), bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const a = NT.el('a', {href: URL.createObjectURL(new Blob([bytes], {type: mime})), download: name});
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  let inspected = null;
  function resetImport() {
    inspected = null;
    $('instImport').classList.add('hidden');
    $('instPreview').replaceChildren();
  }
  $('inst_file').addEventListener('change', resetImport);
  $('inst_imp_pw').addEventListener('input', resetImport);
  $('instExport').addEventListener('click', NT.guard(async () => {
    const pw = $('inst_pw').value, pw2 = $('inst_pw2').value;
    if (pw.length < 12) throw new Error('Das Backup-Passwort muss mindestens 12 Zeichen lang sein.');
    if (pw !== pw2) throw new Error('Die beiden Passwörter stimmen nicht überein.');
    const btn = $('instExport'); btn.disabled = true; $('instExportInfo').textContent = 'Erstelle Backup …';
    try {
      const d = await NT.api('instance_export', {password: pw, include_extra: $('inst_extra').checked}, false);
      downloadB64(d.filename, d.mime, d.b64);
      $('inst_pw').value = ''; $('inst_pw2').value = '';
      $('instExportInfo').textContent = `${d.filename} (${(d.size / 1024).toFixed(1)} KB) heruntergeladen.`;
      NT.toast('Verschlüsseltes Instanz-Backup erstellt.', 'ok');
    } finally { btn.disabled = false; if (!$('instExportInfo').textContent || $('instExportInfo').textContent === 'Erstelle Backup …') $('instExportInfo').textContent = ''; }
  }));
  $('instInspect').addEventListener('click', NT.guard(async () => {
    const f = $('inst_file').files[0];
    if (!f) throw new Error('Bitte zuerst eine .nctbackup-Datei auswählen.');
    if (f.size > 50 * 1024 * 1024) throw new Error('Die Backup-Datei ist zu groß (maximal 50 MB).');
    const pw = $('inst_imp_pw').value;
    $('instPreview').textContent = 'Entschlüssele und prüfe Backup …';
    $('instInspect').disabled = true;
    try {
      const b64 = bytesToB64(await f.arrayBuffer());
      const d = await NT.api('instance_inspect', {b64: b64, password: pw}, false);
      const s = d.summary, c = s.counts || {}, sec = s.sections || {};
      const parts = [];
      if (sec.settings) parts.push('Einstellungen');
      if (sec.domains) parts.push('Domains/Zugangsdaten');
      if (sec.acme) parts.push('ACME-Konten');
      if (sec.certs) parts.push('Zertifikate');
      if (sec.tasks) parts.push('Aufgaben');
      if (sec.state) parts.push('Zustand/Verlauf');
      if (sec.zone_backups) parts.push('Zonen-Backups');
      if (sec.dkim) parts.push('DKIM-Schlüssel');
      if (sec.deploy) parts.push('Bereitstellungsziele');
      if (sec.auth) parts.push('Benutzerkonten (Passwort-Hashes)');
      const when = s.created_at ? new Date(s.created_at).toLocaleString('de-DE') : 'unbekannt';
      inspected = {b64: b64, password: pw, name: f.name};
      $('instPreview').replaceChildren(
        NT.el('div', {class: 'st-ok'}, `✓ Backup gültig: ${f.name} (${(s.size / 1024).toFixed(1)} KB), erstellt ${when}`),
        NT.el('div', {}, `Enthält: ${parts.join(', ') || 'keine Daten'}`),
        NT.el('div', {}, `Domains: ${(s.domains || []).join(', ') || 'keine'} · ${c.certs || 0} Zertifikat(e) · ${c.acme_accounts || 0} ACME-Konto/Konten · ${c.tasks || 0} Aufgabe(n)`),
        NT.el('div', {class: 'hint warn'}, 'Beim Import wird die aktuelle Instanz vollständig ersetzt. Vorher wird automatisch eine Sicherungskopie des bisherigen Datenordners im Ordner import-backups/ abgelegt.'));
      $('instImport').classList.remove('hidden');
    } catch (e) { resetImport(); $('instPreview').textContent = '✗ ' + e.message; throw e; }
    finally { $('instInspect').disabled = false; }
  }));
  $('instImport').addEventListener('click', NT.guard(async () => {
    if (!inspected) return;
    if (!confirm('Die aktuelle Instanz wird vollständig durch das Backup ersetzt.\nVorher wird automatisch eine Sicherungskopie erstellt.\n\nFortfahren?')) return;
    const btn = $('instImport'); btn.disabled = true;
    try {
      const d = await NT.api('instance_import', {b64: inspected.b64, password: inspected.password}, false);
      alert('Import erfolgreich.\n\nSicherungskopie der bisherigen Instanz:\n' + d.safety_backup + '\n\nDie Seite wird jetzt neu geladen.');
      location.reload();
    } finally { btn.disabled = false; }
  }));
})();
