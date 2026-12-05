'use strict';
/* Tab 1: Einstellungen & Setup, Speicherung in .netcuptool/.env */
(function () {
  let loaded = false, timer = null;
  const HINT = {
    cloud: 'CloudDNS-API: Der API-Key stammt aus dem netcup Customer Control Panel (Stammdaten → API). Änderungen werden atomar als Changeset übertragen.',
    legacy: 'Legacy-API (CCP): Kundennummer, API-Key und API-Passwort (CCP → Stammdaten → API). Die Legacy-API kennt keine TTL pro Eintrag und keine atomaren Änderungen.',
  };
  NT.acmeSettings = () => ({acme_email: $('s_email').value, acme_ca: $('s_ca').value, acme_directory: $('s_dir').value,
    key_type: $('s_keytype').value, acme_ttl: $('s_acmettl').value, dns_check: $('s_dnscheck').value, dns_wait: $('s_dnswait').value, dns_interval: $('s_dnsint').value});
  const all = () => ({...NT.acmeSettings(), api: $('api').value, domain: $('domain').value.trim(), timeout: $('timeout').value,
    default_ttl: $('defttl').value, insecure: $('insecure').checked, customer: $('customer').value,
    save_key: $('saveKey').checked, apikey: $('apikey').value, apipassword: $('apipassword').value});

  function applyApi() {
    const legacy = $('api').value === 'legacy';
    document.querySelectorAll('.legacy').forEach(e => e.classList.toggle('hidden', !legacy));
    $('apiHint').textContent = HINT[$('api').value];
  }
  async function loadAcmeInfo() {
    try { NT.acmeInfo = await NT.api('acme_info', NT.acmeSettings(), false); } catch (e) { NT.acmeInfo = {}; }
    NT.emit('acmeinfo');
  }
  async function save(manual) {
    if (!loaded) return;
    try {
      await NT.api('settings_save', {settings: all()}, false);
      $('saveInfo').textContent = '✓ gespeichert um ' + new Date().toLocaleTimeString();
      if (manual) NT.toast('Einstellungen gespeichert.', 'ok');
    } catch (e) {
      $('saveInfo').textContent = '✗ nicht gespeichert: ' + e.message;
      if (manual) NT.toast(e.message, 'err');
    }
    loadAcmeInfo();
  }
  NT.on('init', NT.guard(async () => {
    const d = await NT.api('settings_get', {}, false);
    const s = d.settings;
    Object.keys(d.cas).forEach(k => $('s_ca').append(NT.el('option', {value: k}, d.cas[k])));
    $('api').value = s.api; $('domain').value = s.domain; $('timeout').value = s.timeout; $('defttl').value = s.default_ttl;
    $('insecure').checked = s.insecure === '1'; $('customer').value = s.customer;
    $('s_email').value = s.acme_email; $('s_ca').value = s.acme_ca; $('s_dir').value = s.acme_directory;
    $('s_keytype').value = s.key_type; $('s_acmettl').value = s.acme_ttl; $('s_dnscheck').value = s.dns_check; $('s_dnswait').value = s.dns_wait; $('s_dnsint').value = s.dns_interval;
    $('saveKey').checked = s.save_key === '1';
    if (s.save_key === '1') { $('apikey').value = s.apikey; $('apipassword').value = s.apipassword; }
    $('s_dirBox').classList.toggle('hidden', s.acme_ca !== 'custom');
    $('envPath').textContent = d.dir + '/.env';
    $('opensslWarn').classList.toggle('hidden', d.openssl);
    $('setupInfo').textContent = `Datenordner: ${d.dir} · OpenSSL: ${d.openssl ? 'gefunden' : 'fehlt'} · API-Key in .env: ${s.save_key === '1' ? 'ja' : 'nein'}`;
    if (d.first_run) {
      $('firstRun').classList.remove('hidden');
      $('firstRun').textContent = 'Erster Start: Der Ordner ' + d.dir + ' wurde angelegt. Bitte Zugang und – für Zertifikate – ACME-E-Mail und CA prüfen. Die Einstellungen bleiben für weitere Starts erhalten.';
      if (!s.domain) NT.showTab('settings');
    }
    applyApi(); loaded = true;
    NT.emit('domain'); NT.emit('settings-loaded');
    loadAcmeInfo();
  }));
  ['api', 'domain', 'timeout', 'defttl', 'insecure', 'customer', 'apikey', 'apipassword', 's_email', 's_ca', 's_dir', 's_keytype', 's_acmettl',
   's_dnscheck', 's_dnswait', 's_dnsint', 'saveKey'].forEach(id => $(id).addEventListener('change', () => { clearTimeout(timer); timer = setTimeout(() => save(false), 600); }));
  $('api').addEventListener('change', () => { applyApi(); NT.loaded = false; NT.base = []; NT.emit('apichanged'); });
  $('s_ca').addEventListener('change', () => $('s_dirBox').classList.toggle('hidden', $('s_ca').value !== 'custom'));
  $('domain').addEventListener('input', () => NT.emit('domain'));
  $('btnSave').addEventListener('click', () => save(true));
  $('btnTest').addEventListener('click', NT.guard(async () => {
    $('testInfo').textContent = 'Teste …';
    try { const d = await NT.api('test_connection'); $('testInfo').textContent = '✓ ' + d.info; }
    catch (e) { $('testInfo').textContent = '✗ ' + e.message; throw e; }
  }));
})();
