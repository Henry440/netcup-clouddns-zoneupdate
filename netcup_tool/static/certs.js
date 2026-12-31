'use strict';
/* Tab 5: Zertifikate per ACME DNS-01 anfordern, auflisten, exportieren (Public- und Private Key) */
(function () {
  const el = NT.el;
  let running = false;

  function names() {
    const d = $('domain').value.trim().toLowerCase() || 'beispiel.de';
    $('nmApex').textContent = d; $('nmWild').textContent = '*.' + d;
  }
  NT.on('domain', names);
  NT.on('acmeinfo', () => {
    const i = NT.acmeInfo || {};
    $('certCa').textContent = i.directory ? 'CA: ' + i.directory + (i.account_uri ? ' · Konto vorhanden' : ' · Konto wird beim ersten Zertifikat angelegt') : '';
  });

  function save(name, mime, b64) {
    const bin = atob(b64), bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const a = el('a', {href: URL.createObjectURL(new Blob([bytes], {type: mime})), download: name});
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  const exportCert = (c, fmt, file) => NT.guard(async () => {
    let password = '';
    if (fmt === 'pfx') { password = prompt('Passwort für die PFX-Datei (wird beim Import benötigt):'); if (!password) return; }
    const d = await NT.api('cert_export', {domain: c.domain, id: c.id, format: fmt, file: file, password: password}, false);
    save(d.filename, d.mime, d.b64);
    NT.toast(d.filename + ' exportiert' + (file === 'privkey' || fmt === 'zip' || fmt === 'pfx' ? ' – enthält den privaten Schlüssel, sicher aufbewahren.' : '.'), 'ok');
  });

  const saveNote = (c, input) => NT.guard(async () => {
    const d = await NT.api('cert_note', {domain: c.domain, id: c.id, note: input.value}, false);
    c.note = d.note; input.value = d.note;
    NT.toast('Notiz gespeichert.', 'ok');
  });
  const deleteCert = c => NT.guard(async () => {
    if (c.is_latest) return;
    if (!confirm(`Zertifikat ${c.names.join(', ')} (${c.id}) endgültig löschen?\n\nZertifikat, Kette und privater Schlüssel werden entfernt.`)) return;
    await NT.api('cert_delete', {domain: c.domain, id: c.id}, false);
    NT.toast('Zertifikat gelöscht.', 'ok');
    await list();
  });

  async function list() {
    const d = await NT.api('cert_list', {}, false);
    $('certNone').textContent = d.certs.length ? '' : 'Noch keine Zertifikate ausgestellt.';
    $('certList').replaceChildren(...d.certs.map(c => {
      const staging = c.ca.indexOf('staging') >= 0;
      const note = el('textarea', {class: 'cert-note', rows: 2, maxlength: 1000, spellcheck: 'false',
        placeholder: 'Notiz: wo ist dieses Zertifikat überall verteilt?', 'aria-label': 'Notiz zu ' + c.names.join(', ') + ' (' + c.id + ')'});
      note.value = c.note || '';
      return el('div', {class: 'panel'},
        el('div', {}, el('b', {}, c.names.join(', ')), c.is_latest ? el('span', {class: 'chip ok'}, 'aktuellstes') : ''),
        el('div', {class: 'small ' + (c.days_left < 14 ? 'st-err' : 'st-ok')}, `gültig bis ${c.not_after.slice(0, 10)} (${c.days_left >= 0 ? 'noch ' + c.days_left + ' Tage' : 'abgelaufen'})`),
        el('div', {class: 'small'}, `${c.key_type}${staging ? ' · Staging (nicht vertrauenswürdig)' : ''} · ausgestellt ${c.id} · ${c.path}`),
        el('div', {class: 'cert-note-row'},
          el('label', {class: 'small'}, 'Notiz – wo ist das Zertifikat verteilt?'),
          el('div', {class: 'cert-note-edit'}, note, el('button', {class: 'sec small', onclick: saveNote(c, note)}, 'Notiz speichern'))),
        el('div', {class: 'row'},
          el('button', {class: 'sec small', title: 'Zertifikat (öffentlicher Teil)', onclick: exportCert(c, 'file', 'cert')}, 'Public: cert.pem'),
          el('button', {class: 'sec small', title: 'Zertifikat + Zwischenzertifikate', onclick: exportCert(c, 'file', 'fullchain')}, 'Public: fullchain.pem'),
          el('button', {class: 'sec small', onclick: exportCert(c, 'file', 'chain')}, 'chain.pem'),
          el('button', {class: 'sec small', title: 'Privater Schlüssel – geheim halten', onclick: exportCert(c, 'file', 'privkey')}, '🔑 Private: privkey.pem'),
          el('button', {class: 'blue small', onclick: exportCert(c, 'zip')}, 'Alles als ZIP'),
          el('button', {class: 'sec small', onclick: exportCert(c, 'pfx')}, 'PFX …'),
          el('button', {class: 'sec small danger', disabled: !!c.is_latest, title: c.is_latest ? 'Das aktuellste Zertifikat der Domain ist vor dem Löschen geschützt.' : 'Zertifikat und privaten Schlüssel löschen', onclick: deleteCert(c)}, 'Zertifikat löschen')));
    }));
  }
  NT.on('tab:certs', NT.guard(list));
  NT.on('init', names);
  $('btnCertList').addEventListener('click', NT.guard(list));

  async function poll(job) {
    const log = $('certLog');
    let since = 0;
    for (;;) {
      await new Promise(r => setTimeout(r, 1500));
      const d = await NT.api('cert_status', {job: job, since: since}, false);
      if (d.log.length) { log.textContent += (log.textContent ? '\n' : '') + d.log.join('\n'); log.scrollTop = log.scrollHeight; }
      since = d.next;
      if (d.state === 'ok') { NT.toast('Zertifikat ausgestellt (gültig bis ' + d.result.not_after.slice(0, 10) + '). Unten exportieren.', 'ok'); return; }
      if (d.state === 'error') { NT.toast(d.error || 'Zertifikatsanforderung fehlgeschlagen.', 'err'); return; }
    }
  }
  /* ---- Namen aus den geladenen Records (Stand beim Anbieter) ---- */
  const picked = new Set();
  const certHosts = () => {
    const dom = $('domain').value.trim().toLowerCase(), seen = new Map();
    NT.base.filter(r => ['A', 'AAAA', 'CNAME'].includes(r.type)).forEach(r => {
      const h = String(r.hostname);
      if (h === '@' || h.split('.').some(l => l.startsWith('_'))) return;
      const fq = NT.fqdn(h);
      if (!seen.has(fq)) seen.set(fq, {fq: fq, types: new Set(), target: r.rdata});
      seen.get(fq).types.add(r.type);
    });
    return [...seen.values()].sort((a, b) => a.fq.localeCompare(b.fq, 'de', {numeric: true}));
  };
  const wildcardCovers = fq => $('cert_wc').checked && fq.split('.').length === $('domain').value.trim().split('.').length + 1 && !fq.startsWith('*.');
  function renderHosts() {
    $('certNoRec').classList.toggle('hidden', NT.loaded || NT.base.length > 0);
    const list = NT.base.length ? certHosts() : [];
    $('certHostBox').classList.toggle('hidden', !list.length);
    $('certHosts').replaceChildren(...list.map(h => {
      const cb = el('input', {type: 'checkbox'}); cb.checked = picked.has(h.fq);
      cb.addEventListener('change', () => { cb.checked ? picked.add(h.fq) : picked.delete(h.fq); });
      return el('label', {class: 'chk', style: 'margin:0 14px 0 0', title: [...h.types].join('/') + ' → ' + h.target},
        cb, el('span', {}, h.fq, ' ', el('span', {class: 'small'}, '(' + [...h.types].join('/') + (wildcardCovers(h.fq) ? ', schon durch Wildcard abgedeckt' : '') + ')')));
    }));
  }
  NT.on('loaded', renderHosts); NT.on('tab:certs', renderHosts); NT.on('apichanged', () => { picked.clear(); renderHosts(); });
  $('cert_wc').addEventListener('change', renderHosts);
  $('certLoadRec').addEventListener('click', NT.guard(async () => { await NT.loadRecords({quiet: true}); renderHosts(); }));
  /* Aus dem Records-Tab: „🔒 Zertifikat“ am Eintrag */
  NT.certFor = fq => {
    const dom = $('domain').value.trim().toLowerCase();
    if (fq === dom) $('cert_apex').checked = true;
    else if (fq === '*.' + dom) $('cert_wc').checked = true;
    else picked.add(fq);
    NT.showTab('certs'); renderHosts();
    NT.toast(`${fq} ist für das Zertifikat vorgemerkt – unten „Zertifikat anfordern“.`, 'ok');
  };

  $('btnCert').addEventListener('click', NT.guard(async () => {
    if (running) return;
    running = true; $('btnCert').disabled = true;
    const log = $('certLog'); log.classList.remove('hidden'); log.textContent = '';
    try {
      const d = await NT.api('cert_start', {apex: $('cert_apex').checked, wildcard: $('cert_wc').checked, extra: [$('cert_extra').value, ...picked].join(','), acme: NT.acmeSettings()});
      await poll(d.job);
    } catch (e) { log.textContent = '✗ ' + e.message; throw e; }
    finally {
      running = false; $('btnCert').disabled = false;
      try { await list(); const r = await NT.api('acme_info', NT.acmeSettings(), false); NT.acmeInfo = r; NT.emit('acmeinfo'); } catch (e) { /* egal */ }
    }
  }));
})();
