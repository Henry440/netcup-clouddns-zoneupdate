'use strict';
/* Tab 1: Einstellungen & Setup. Globales in .netcuptool/.env, Zugang je Domain in .netcuptool/domains.json */
(function () {
  let loaded = false, timer = null, cur = '';
  const HINT = {
    cloud: 'CloudDNS-API: Der API-Key stammt aus dem netcup Customer Control Panel (Stammdaten → API). Änderungen werden atomar als Changeset übertragen.',
    legacy: 'Legacy-API (CCP): Kundennummer, API-Key und API-Passwort (CCP → Stammdaten → API). Die Legacy-API kennt keine TTL pro Eintrag und keine atomaren Änderungen.',
  };
  const LABEL = {cloud: 'CloudDNS', legacy: 'Legacy'};
  const norm = d => d.trim().toLowerCase().replace(/\.$/, '');
  NT.profiles = {};   // Domain → {api, customer, apikey, apipassword} (Sitzung + gespeicherte)
  NT.acmeSettings = () => ({acme_email: $('s_email').value, acme_ca: $('s_ca').value, acme_directory: $('s_dir').value,
    key_type: $('s_keytype').value, acme_ttl: $('s_acmettl').value, dns_check: $('s_dnscheck').value, dns_wait: $('s_dnswait').value, dns_interval: $('s_dnsint').value});
  const globals = () => ({...NT.acmeSettings(), domain: cur, timeout: $('timeout').value,
    default_ttl: $('defttl').value, insecure: $('insecure').checked, save_key: $('saveKey').checked});
  const fields = () => ({api: $('api').value, customer: $('customer').value, apikey: $('apikey').value, apipassword: $('apipassword').value});
  const remember = () => { if (cur) NT.profiles[cur] = {...(NT.profiles[cur] || {}), ...fields()}; };

  function applyApi() {
    const legacy = $('api').value === 'legacy';
    document.querySelectorAll('.legacy').forEach(e => e.classList.toggle('hidden', !legacy));
    $('apiHint').textContent = HINT[$('api').value];
    $('apiBadge').textContent = cur ? LABEL[$('api').value] : '';
    $('apiBadge').className = 'chip ' + ($('api').value === 'legacy' ? 'warn' : 'ok');
    $('accDomain').textContent = cur || '–';
  }
  function renderDomains() {
    const names = Object.keys(NT.profiles).sort();
    $('domList').replaceChildren(...names.map(n => NT.el('option', {value: n})));
    const rows = names.map(n => {
      const p = NT.profiles[n];
      return NT.el('div', {class: 'rrow' + (n === cur ? ' new' : ''), style: 'grid-template-columns:1fr auto;align-items:center'},
        NT.el('div', {}, NT.el('b', {}, n), ' ', NT.el('span', {class: 'chip ' + (p.api === 'legacy' ? 'warn' : 'ok')}, LABEL[p.api] || p.api),
          NT.el('span', {class: 'small'}, ' ' + (p.apikey ? '· Key vorhanden' : '· Key fehlt (bitte eintragen)'))),
        NT.el('div', {class: 'f-act'},
          n === cur ? NT.el('span', {class: 'small st-ok'}, 'aktiv') : NT.el('button', {class: 'sec small', onclick: () => switchDomain(n)}, 'Wählen'),
          NT.el('button', {class: 'sec small', title: 'Aus der Liste entfernen', onclick: NT.guard(() => removeDomain(n))}, '✕')));
    });
    $('domTable').replaceChildren(...(rows.length ? rows : [NT.el('div', {class: 'small'}, 'Noch keine Domain gespeichert – oben eine Domain eintragen.')]));
  }
  async function loadAcmeInfo() {
    try { NT.acmeInfo = await NT.api('acme_info', NT.acmeSettings(), false); } catch (e) { NT.acmeInfo = {}; }
    NT.emit('acmeinfo');
  }
  async function save(manual) {
    if (!loaded) return;
    remember();
    try {
      await NT.api('settings_save', {settings: globals(), profile: cur ? {domain: cur, ...fields()} : null}, false);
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
    const next = norm(raw || '');
    if (next === cur) { $('domain').value = cur; return; }
    if (NT.pending() && !confirm(`Es gibt ungesicherte Änderungen für ${cur}. Beim Wechsel zu ${next || 'einer anderen Domain'} werden sie verworfen. Fortfahren?`)) {
      $('domain').value = cur; return;
    }
    remember();
    const known = NT.profiles[next];
    cur = next; $('domain').value = cur;
    if (known) {
      $('api').value = known.api || 'cloud'; $('customer').value = known.customer || '';
      $('apikey').value = known.apikey || ''; $('apipassword').value = known.apipassword || '';
      if (!known.apikey) NT.toast(`Für ${cur} ist noch kein API-Key eingetragen (Tab Einstellungen).`, 'err');
    } else if (cur) {
      NT.toast(`Neue Domain ${cur}: Der Zugang der bisherigen Domain wurde als Vorlage übernommen – bei Bedarf in den Einstellungen ändern.`, 'ok');
    }
    resetState(); applyApi(); renderDomains(); NT.emit('domain'); later();
  }
  async function removeDomain(n) {
    if (!confirm(`${n} aus der Domainliste entfernen? (Bei netcup wird nichts geändert; Zertifikate im Datenordner bleiben erhalten.)`)) return;
    await NT.api('domain_delete', {domain: n}, false);
    delete NT.profiles[n];
    if (n === cur) { cur = ''; $('domain').value = ''; resetState(); NT.emit('domain'); }
    applyApi(); renderDomains(); later();
  }

  NT.on('init', NT.guard(async () => {
    const d = await NT.api('settings_get', {}, false);
    const s = d.settings;
    Object.keys(d.cas).forEach(k => $('s_ca').append(NT.el('option', {value: k}, d.cas[k])));
    d.domains.forEach(p => { NT.profiles[p.domain] = {api: p.api, customer: p.customer, apikey: p.apikey, apipassword: p.apipassword}; });
    cur = s.domain;
    const p = NT.profiles[cur] || {};
    $('domain').value = cur; $('api').value = p.api || 'cloud'; $('customer').value = p.customer || '';
    $('apikey').value = p.apikey || ''; $('apipassword').value = p.apipassword || '';
    $('timeout').value = s.timeout; $('defttl').value = s.default_ttl;
    $('insecure').checked = s.insecure === '1';
    $('s_email').value = s.acme_email; $('s_ca').value = s.acme_ca; $('s_dir').value = s.acme_directory;
    $('s_keytype').value = s.key_type; $('s_acmettl').value = s.acme_ttl; $('s_dnscheck').value = s.dns_check; $('s_dnswait').value = s.dns_wait; $('s_dnsint').value = s.dns_interval;
    $('saveKey').checked = s.save_key === '1';
    $('s_dirBox').classList.toggle('hidden', s.acme_ca !== 'custom');
    $('envPath').textContent = d.dir + '/.env';
    $('opensslWarn').classList.toggle('hidden', d.openssl);
    $('setupInfo').textContent = `Datenordner: ${d.dir} · OpenSSL: ${d.openssl ? 'gefunden' : 'fehlt'} · API-Keys gespeichert: ${s.save_key === '1' ? 'ja' : 'nein'} · Domains: ${d.domains.length}`;
    if (d.first_run) {
      $('firstRun').classList.remove('hidden');
      $('firstRun').textContent = 'Erster Start: Der Ordner ' + d.dir + ' wurde angelegt. Bitte Zugang und – für Zertifikate – ACME-E-Mail und CA prüfen. Die Einstellungen bleiben für weitere Starts erhalten.';
      if (!s.domain) NT.showTab('settings');
    }
    applyApi(); renderDomains(); loaded = true;
    NT.emit('domain'); NT.emit('settings-loaded');
    loadAcmeInfo();
  }));
  ['timeout', 'defttl', 'insecure', 'customer', 'apikey', 'apipassword', 's_email', 's_ca', 's_dir', 's_keytype', 's_acmettl',
   's_dnscheck', 's_dnswait', 's_dnsint', 'saveKey'].forEach(id => $(id).addEventListener('change', later));
  $('api').addEventListener('change', () => { applyApi(); remember(); NT.loaded = false; NT.base = []; NT.emit('apichanged'); later(); });
  $('s_ca').addEventListener('change', () => $('s_dirBox').classList.toggle('hidden', $('s_ca').value !== 'custom'));
  $('domain').addEventListener('change', () => switchDomain($('domain').value));
  $('domAddBtn').addEventListener('click', () => { const v = $('domAdd').value; if (v.trim()) { $('domAdd').value = ''; switchDomain(v); NT.toast('Domain angelegt – jetzt API-Art und Key prüfen.', 'ok'); } });
  $('btnSave').addEventListener('click', () => save(true));
  $('btnTest').addEventListener('click', NT.guard(async () => {
    $('testInfo').textContent = 'Teste …';
    try { const d = await NT.api('test_connection'); $('testInfo').textContent = '✓ ' + d.info; }
    catch (e) { $('testInfo').textContent = '✗ ' + e.message; throw e; }
  }));
})();
