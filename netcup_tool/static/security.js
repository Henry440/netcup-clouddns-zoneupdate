'use strict';
/* Tab 9: Sicherheit & Best Practice – plus die API-TLS-Prüfung in den Einstellungen */
(function () {
  const el = NT.el;
  const SEV = {high: ['schwerwiegend', 'err'], medium: ['mittel', 'warn'], low: ['leicht', 'ok']};
  const TABS = {mail: ['mail', 'Tab „Mail-Auth“'], caa: ['caa', 'Tab „CAA“'], records: ['records', 'Tab „Records“'], settings: ['settings', 'Einstellungen']};
  let last = null, filter = 'all';

  function finding(f) {
    const [lbl, cls] = SEV[f.sev];
    const d = el('details', {class: 'finding sev-' + f.sev, open: f.sev === 'high'},
      el('summary', {}, el('span', {class: 'chip ' + cls}, lbl), ' ' + f.title),
      el('div', {class: 'small'}, f.detail),
      el('div', {class: 'small fix'}, '→ ' + f.fix),
      f.affected.length ? el('div', {class: 'small'}, 'Betroffen: ' + f.affected.join(', ')) : '');
    const row = el('div', {class: 'row', style: 'margin:4px 0'});
    if (TABS[f.tab]) row.append(el('button', {class: 'sec small', onclick: () => NT.showTab(TABS[f.tab][0])}, 'Zu ' + TABS[f.tab][1]));
    if (f.wiki && NT.wikiData[f.wiki]) row.append(el('button', {class: 'sec small', onclick: () => NT.wiki(f.wiki)}, 'Wiki: ' + NT.wikiData[f.wiki][1]));
    d.append(row);
    return d;
  }
  function render() {
    if (!last) return;
    const c = last.counts;
    const chips = [['all', 'alle ' + last.findings.length, 'info'], ['high', 'schwerwiegend ' + c.high, 'err'], ['medium', 'mittel ' + c.medium, 'warn'], ['low', 'leicht ' + c.low, 'ok']]
      .map(([k, t, cls]) => el('button', {class: 'tchip' + (filter === k ? ' on' : ''), onclick: () => { filter = k; render(); }}, t));
    const shown = last.findings.filter(f => filter === 'all' || f.sev === filter);
    const gcls = {A: 'ok', B: 'ok', C: 'warn', D: 'err', E: 'err'}[last.grade];
    $('sec_out').replaceChildren(
      el('div', {class: 'panel'},
        el('div', {class: 'secscore'}, el('span', {class: 'grade ' + gcls}, last.grade), el('div', {}, el('b', {}, `${last.score} / 100 Punkte`),
          el('div', {class: 'small'}, `${last.domain} · ${last.count} Einträge (${last.source})${last.live ? ' · inkl. Live-Prüfung' : ''}`),
          el('div', {class: 'small'}, last.mail_domain ? 'Domain nimmt Mail an (MX vorhanden).' : (last.mail_note || 'Domain nimmt keine Mail an (Null-MX).')))),
        el('div', {class: 'row'}, ...chips)),
      shown.length ? el('div', {}, ...shown.map(finding)) : el('div', {class: 'hint'}, last.findings.length ? 'Keine Befunde dieser Stufe.' : '✓ Keine Auffälligkeiten gefunden.'),
      last.ok.length ? el('div', {class: 'panel'}, el('b', {}, 'In Ordnung: '), el('span', {class: 'small st-ok'}, last.ok.map(t => '✓ ' + t).join('  ·  '))) : '',
      el('div', {class: 'small'}, 'Hinweis: Die Prüfung bewertet nur, was in der Zone steht. Ob Mailserver, Weiterleitungen oder Zertifikate dahinter korrekt arbeiten, zeigen die Tabs „Mailserver“ und „Zertifikate“.'));
  }
  async function run() {
    const dom = $('domain').value.trim();
    if (!dom) throw new Error('Bitte in der Seitenleiste die Domain eintragen.');
    const src = document.querySelector('input[name=sec_src]:checked').value;
    if (src === 'table' && !NT.rows.length) throw new Error('Tab „Records“ ist leer – dort zuerst die Zone laden oder „Frisch vom Anbieter laden“ wählen.');
    $('sec_out').replaceChildren(el('div', {class: 'small'}, 'Prüfe …'));
    const extra = {live: $('sec_live').checked, domain: dom};
    if (src === 'table') extra.records = NT.payloadRows();
    last = await NT.api('security_check', extra, src !== 'table');
    filter = 'all'; render();
    const h = last.counts.high;
    NT.toast(h ? `${h} schwerwiegende(r) Befund(e)!` : last.findings.length ? 'Nur mittlere/leichte Befunde.' : 'Keine Auffälligkeiten.', h ? 'err' : 'ok');
  }
  $('sec_run').addEventListener('click', NT.guard(run));

  /* ---------- API-TLS (Einstellungen) ---------- */
  async function apiTls() {
    $('apiTlsOut').replaceChildren(el('div', {class: 'small'}, 'Prüfe …'));
    const d = await NT.api('api_tls', {}, false);
    $('apiTlsOut').replaceChildren(...d.results.map(r => {
      const chip = el('span', {class: 'chip ' + (r.status === 'ok' ? 'ok' : r.status === 'warn' ? 'warn' : 'err')}, r.status === 'ok' ? 'gültig' : r.status === 'warn' ? 'Hinweis' : 'Problem');
      const c = el('div', {class: 'mtcard'}, el('h4', {}, `${r.label} · ${r.host}:${r.port}`, chip), el('div', {class: 'iss ' + ({ok: 'ok', warn: 'warn', bad: 'bad'})[r.status]}, (r.status === 'ok' ? '✓ ' : '✗ ') + r.message));
      if (r.cert) c.append(el('div', {class: 'small'}, `${r.tls || ''} · Aussteller: ${r.cert.issuer || '?'}`), el('div', {class: 'small'}, 'Namen: ' + (r.cert.san.join(', ') || '–') + ` · gültig bis ${(r.cert.not_after || '').slice(0, 10)} (${r.cert.days_left} Tage)`));
      return c;
    }), d.status === 'ok' && $('insecure').checked ? el('div', {class: 'hint'}, 'Das Zertifikat ist jetzt gültig – „TLS-Zertifikatsfehler ignorieren“ kann ausgeschaltet werden.') : '');
  }
  $('apiTlsRun').addEventListener('click', NT.guard(apiTls));
})();
