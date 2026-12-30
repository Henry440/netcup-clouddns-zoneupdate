'use strict';
/* Tab 8: Mailserver-Zertifikate prüfen */
(function () {
  const el = NT.el;
  const PORTS = [['smtp25', 'SMTP 25', 1], ['smtps465', 'SMTPS 465', 1], ['submission587', 'Submission 587', 1], ['imaps993', 'IMAPS 993', 1],
                 ['imap143', 'IMAP 143', 0], ['pop3s995', 'POP3S 995', 0], ['pop3110', 'POP3 110', 0]];
  PORTS.forEach(([k, t, on]) => $('mt_ports').append(el('label', {class: 'chk'}, el('input', {type: 'checkbox', value: k, checked: !!on}), el('span', {}, t))));

  const cls = {ok: 'ok', warn: 'warn', bad: 'error', info: 'info'};
  const sym = {ok: '✓ ', warn: '⚠ ', bad: '✗ ', info: 'ℹ '};
  function card(r) {
    const chip = el('span', {class: 'chip ' + (r.status === 'ok' ? 'ok' : r.status === 'warn' ? 'warn' : 'err')},
      r.status === 'ok' ? 'in Ordnung' : r.status === 'warn' ? 'Hinweis' : r.status === 'bad' ? 'Problem' : 'Fehler');
    const c = el('div', {class: 'mtcard'}, el('h4', {}, r.host + ' · ' + r.label, chip));
    if (r.message) { c.append(el('div', {class: 'iss error'}, '✗ ' + r.message)); return c; }
    r.findings.forEach(([k, t]) => c.append(el('div', {class: 'iss ' + cls[k]}, sym[k] + t)));
    const x = r.cert;
    c.append(el('div', {class: 'small'}, `${r.tls} · ${r.cipher} · ${r.ms} ms`));
    c.append(el('div', {class: 'small'}, 'Aussteller: ' + (x.issuer || '?')));
    c.append(el('div', {class: 'small'}, 'Namen: ' + (x.san.join(', ') || '–')));
    c.append(el('div', {class: 'small'}, 'SHA-256: ' + (x.fingerprint || '?')));
    return c;
  }
  async function run() {
    const dom = $('domain').value.trim();
    if (!dom) throw new Error('Bitte in der Seitenleiste die Domain eintragen.');
    const ports = [...$('mt_ports').querySelectorAll('input:checked')].map(i => i.value);
    $('mt_out').replaceChildren(el('div', {class: 'small'}, 'Prüfe … (kann bei gesperrten Ports bis zu 8 s je Verbindung dauern)'));
    const d = await NT.api('mail_tls', {domain: dom, hosts: $('mt_hosts').value, ports: ports}, false);
    const loc = d.local.length ? 'Verglichen mit dem zuletzt erzeugten Zertifikat (' + d.local[0].id + ').' : 'Noch kein selbst erzeugtes Zertifikat zum Vergleich vorhanden.';
    $('mt_out').replaceChildren(el('div', {class: 'small'}, `Hosts (${d.source}): ${d.hosts.join(', ')}. ${loc}`), ...d.results.map(card));
    const bad = d.results.filter(r => r.status !== 'ok').length;
    NT.toast(bad ? `${bad} von ${d.results.length} Prüfungen mit Hinweis oder Problem.` : 'Alle Prüfungen in Ordnung.', bad ? 'err' : 'ok');
  }
  $('mt_run').addEventListener('click', NT.guard(run));
})();
