'use strict';
/* Tab 2: Zonendatei analysieren und ins Record-Set übernehmen */
(function () {
  let imported = [];
  const el = NT.el;

  function mode() { return document.querySelector('input[name=zmode]:checked').value; }

  $('btnParse').addEventListener('click', NT.guard(async () => {
    const d = await NT.api('zone_parse', {zone: $('zoneText').value, default_ttl: $('defttl').value});
    imported = d.records;
    $('zoneResult').classList.remove('hidden');
    $('zoneCount').textContent = `${d.records.length} Einträge` + (d.skipped.length ? `, ${d.skipped.length} übersprungen` : '');
    $('zoneRows').replaceChildren(...d.records.map(r => el('tr', {}, el('td', {}, r.hostname), el('td', {}, r.type), el('td', {}, String(r.ttl)),
      el('td', {style: 'word-break:break-all'}, r.rdata), el('td', {class: r.note ? 'st-err' : ''}, r.note || ''))));
    $('zoneWarn').classList.toggle('hidden', !d.warnings.length);
    $('zoneWarn').textContent = d.warnings.join('\n');
    $('zoneSkipped').textContent = d.skipped.length ? 'Übersprungen (verwaltet der Anbieter selbst oder nicht unterstützt): ' +
      d.skipped.map(s => `${s.hostname} ${s.type}${s.note ? ' – ' + s.note : ''}`).join('; ') : '';
    NT.toast(`${d.records.length} Einträge gefunden.`, 'ok');
  }));

  async function merge() {
    if (!imported.length) throw new Error('Bitte zuerst die Zonendatei analysieren.');
    if (mode() !== 'add' && !NT.loaded) {
      NT.toast('Für „überschreiben“/„komplett neu“ werden zuerst die vorhandenen Einträge vom Anbieter geladen …');
      await NT.loadRecords({quiet: true});
    }
    const d = await NT.api('zone_merge', {records: NT.payloadRows(), imported: imported, mode: mode()}, true);
    // vorhandene Zeilen behalten ihre Identität (orig), neue kommen dazu
    const byKey = new Map(NT.rows.map(r => [r.hostname + '|' + r.type + '|' + r.ttl + '|' + r.rdata, r]));
    NT.setRows(d.records.map(x => byKey.get(x.hostname + '|' + x.type + '|' + x.ttl + '|' + x.rdata) || NT.mkRow(x, null)));
    await NT.refresh();
  }
  $('btnMerge').addEventListener('click', NT.guard(async () => {
    await merge();
    NT.showTab('records');
    NT.toast(`Zonendatei übernommen (${NT.counts ? NT.counts.new : 0} neu, ${NT.counts ? NT.counts.delete : 0} zu löschen). Prüfe die Tabelle und klicke „Übertragen“.`, 'ok');
  }));
  $('btnMergeApply').addEventListener('click', NT.guard(async () => { await merge(); await NT.applyChanges(); }));
  document.querySelectorAll('input[name=zmode]').forEach(r => r.addEventListener('change', () => {
    $('zoneModeWarn').textContent = {
      add: 'Es werden nur Einträge ergänzt, die es noch nicht gibt. Erst im Tab „Records“ per „Übertragen“ wird an den Anbieter geschrieben.',
      replace: 'Vorhandene Einträge mit gleichem Namen + Typ werden ersetzt. Du siehst vor dem Übertragen im Tab „Records“, was gelöscht wird.',
      all: 'ACHTUNG: Alle vorhandenen Einträge außer Systemeinträgen (NS) werden gelöscht und durch die Zonendatei ersetzt – z. B. gehen Einträge verloren, die nicht in der Zonendatei stehen (Mail, Verifizierungen).',
    }[mode()];
    $('zoneModeWarn').className = 'hint ' + (mode() === 'all' ? 'err' : 'warn');
  }));
})();
