'use strict';
/* Tab 3: SPF · DKIM · DMARC · BIMI – erkennen, umbauen, erzeugen (arbeitet mit dem Record-Set) */
(function () {
  let A = null, seq = 0, privPem = null, privName = '';
  const built = {}, keys = {}, timers = {};
  const LVL = {ok: '✓ ', info: 'ℹ ', warn: '⚠ ', error: '✗ '};
  const el = NT.el;

  function issues(id, list) {
    $(id).replaceChildren(...(list || []).map(i => el('div', {class: 'iss ' + i.level}, LVL[i.level] + i.text)));
  }
  function chip(id, found) {
    $(id).textContent = found ? '✓ gefunden' : '✗ nicht gefunden';
    $(id).className = 'chip ' + (found ? 'ok' : 'warn');
  }
  function form(kind) {
    if (kind === 'spf') return {mechanisms: $('spf_mech').value, all: $('spf_all').value};
    if (kind === 'dmarc') {
      const f = {extra: A ? A.dmarc.extra : {}};
      ['p', 'sp', 'np', 't', 'adkim', 'aspf', 'rua', 'ruf', 'fo', 'pct'].forEach(k => { f[k] = $('d_' + k).value; });
      return f;
    }
    if (kind === 'dkim') return {selector: $('k_sel').value, key_type: $('k_type').value, public_key: $('k_pub').value, testing: $('k_test').checked};
    return {selector: $('b_sel').value, l: $('b_l').value, a: $('b_a').value};
  }
  async function preview(kind) {
    try {
      const b = await NT.api('mail_build', {kind: kind, form: form(kind)}, false);
      built[kind] = b;
      $(kind + 'Out').textContent = b.hostname + '   TXT   ' + b.text;
      issues(kind + 'Build', b.issues);
      $(kind + 'Apply').disabled = !b.ok;
    } catch (e) {
      built[kind] = null; $(kind + 'Out').textContent = '';
      issues(kind + 'Build', [{level: 'error', text: e.message}]);
      $(kind + 'Apply').disabled = true;
    }
  }
  const later = (kind, ms) => { clearTimeout(timers[kind]); timers[kind] = setTimeout(() => preview(kind), ms === undefined ? 250 : ms); };
  function fill(kind, d, fn) {   // Formular nur neu füllen, wenn sich der erkannte Eintrag geändert hat
    const key = JSON.stringify([d.found, d.index, d.text]);
    if (keys[kind] !== key) { keys[kind] = key; fn(); later(kind, 0); }
  }

  function render() {
    const has = NT.rows.length > 0;
    $('mailNeed').classList.toggle('hidden', has);
    $('mailCards').classList.toggle('hidden', !has);
    if (!A || !has) return;
    chip('spfChip', A.spf.found); issues('spfIssues', A.spf.issues);
    $('spfApply').textContent = A.spf.found ? 'In Records übernehmen' : 'Als neuen Eintrag hinzufügen';
    fill('spf', A.spf, () => { $('spf_mech').value = A.spf.mechanisms.join(' '); $('spf_all').value = ['-all', '~all', '?all'].includes(A.spf.all) ? A.spf.all : ''; });

    chip('dmarcChip', A.dmarc.found); issues('dmarcIssues', A.dmarc.issues);
    $('dmarcApply').textContent = A.dmarc.found ? 'In Records übernehmen' : 'Als neuen Eintrag hinzufügen';
    fill('dmarc', A.dmarc, () => {
      ['p', 'sp', 'np', 't', 'adkim', 'aspf'].forEach(k => { $('d_' + k).value = (A.dmarc.tags[k] || '').toLowerCase(); });
      if (!$('d_p').value) $('d_p').value = 'none';
      ['rua', 'ruf', 'fo', 'pct'].forEach(k => { $('d_' + k).value = A.dmarc.tags[k] || ''; });
    });

    chip('dkimChip', A.dkim.found); issues('dkimIssues', A.dkim.issues);
    $('dkimItems').replaceChildren(...A.dkim.items.map(i => el('div', {}, `${i.selector}._domainkey  ${i.kind}: ${i.text}`)));

    const b = A.bimi;
    chip('bimiChip', b.found);
    const list = b.issues.slice();
    if (!b.found && b.show) list.unshift({level: 'info', text: 'SPF, DKIM und DMARC sind gesetzt – ein BIMI-Eintrag (Logo im Postfach) fehlt noch.'});
    issues('bimiIssues', list);
    $('bimiForm').classList.toggle('hidden', !b.show);
    $('bimiInfo').textContent = b.show ? '' : 'BIMI lässt sich erst sinnvoll einrichten, wenn SPF, DKIM und DMARC gesetzt sind – es fehlt: ' + b.missing.join(', ') + '.';
    issues('bimiBlock', b.blockers.map(t => ({level: 'warn', text: 'Voraussetzung nicht erfüllt: ' + t + '.'})));
    $('bimiApply').textContent = b.found ? 'In Records übernehmen' : 'Als neuen Eintrag hinzufügen';
    fill('bimi', b, () => { $('b_sel').value = b.selector || 'default'; $('b_l').value = b.l || ''; $('b_a').value = b.a || ''; });
    if (!keys.dkim) { keys.dkim = 1; later('dkim', 0); }
  }

  async function analyze() {
    if (!NT.rows.length) { A = null; return render(); }
    const my = ++seq;
    try {
      const d = await NT.api('mail_analyze', {records: NT.payloadRows()}, false);
      if (my !== seq) return;
      A = d; render();
    } catch (e) { NT.toast(e.message, 'err'); }
  }
  NT.on('refreshed', () => { if (NT.tab === 'mail') analyze(); });
  NT.on('tab:mail', analyze);

  function apply(kind) {
    const b = built[kind];
    if (!b || !b.ok) return;
    let idx = A && A[kind] && A[kind].found ? A[kind].index : null;
    if (kind === 'dkim') {   // vorhandenen TXT-Eintrag desselben Selectors ersetzen
      const hit = A && A.dkim.items.find(i => i.selector === $('k_sel').value.trim().toLowerCase() && i.kind.startsWith('TXT'));
      idx = hit ? hit.index : null;
    }
    NT.upsert(idx, {hostname: b.hostname, type: 'TXT', rdata: b.rdata});
    if (A && A[kind] && kind !== 'dkim') { A[kind].found = true; A[kind].index = NT.rows.length - 1; if (idx !== null) A[kind].index = idx; }
    NT.toast(kind.toUpperCase() + '-Eintrag ins Record-Set übernommen. Mit „Übertragen“ (Seitenleiste) wird er an den Anbieter geschrieben.', 'ok');
  }

  const fields = {spf: ['spf_mech', 'spf_all'], dmarc: ['d_p', 'd_sp', 'd_np', 'd_t', 'd_adkim', 'd_aspf', 'd_rua', 'd_ruf', 'd_fo', 'd_pct'],
                  dkim: ['k_sel', 'k_type', 'k_pub', 'k_test'], bimi: ['b_sel', 'b_l', 'b_a']};
  Object.keys(fields).forEach(kind => {
    fields[kind].forEach(id => { $(id).addEventListener('input', () => later(kind)); $(id).addEventListener('change', () => later(kind)); });
    $(kind + 'Apply').addEventListener('click', () => apply(kind));
  });
  document.querySelectorAll('.presets button[data-p]').forEach(b => b.addEventListener('click', () => { $('d_p').value = b.dataset.p; later('dmarc', 0); }));

  $('k_gen').addEventListener('click', NT.guard(async () => {
    const d = await NT.api('dkim_generate', {selector: $('k_sel').value, key_type: $('k_type').value});
    $('k_pub').value = d.public_key; privPem = d.private_pem; privName = d.filename;
    $('k_dl').classList.remove('hidden');
    $('k_info').textContent = 'Schlüsselpaar erzeugt. Der private Schlüssel gehört auf den Mailserver (Download unten); er liegt außerdem in ' + d.path + '.';
    later('dkim', 0);
    NT.toast('Schlüsselpaar erzeugt – den privaten Schlüssel jetzt herunterladen und auf dem Mailserver hinterlegen.', 'ok');
  }));
  $('k_dl').addEventListener('click', () => {
    const a = el('a', {href: URL.createObjectURL(new Blob([privPem], {type: 'application/x-pem-file'})), download: privName});
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
})();
