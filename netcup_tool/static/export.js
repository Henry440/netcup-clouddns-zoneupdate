'use strict';
/* Tab 7: Zonendatei aus dem Record-Set erzeugen */
(function () {
  function download(name, mime, text) {
    const a = NT.el('a', {href: URL.createObjectURL(new Blob([text], {type: mime})), download: name});
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  let filename = 'zone.zone';
  async function generate() {
    if (!NT.rows.length) throw new Error('Keine Einträge vorhanden – erst „Records laden“.');
    const d = await NT.api('zone_export', {records: NT.payloadRows(), soa: $('x_soa').checked});
    $('x_text').value = d.text; filename = d.filename;
    $('x_copy').classList.remove('hidden'); $('x_dl').classList.remove('hidden');
    NT.toast(`Zonendatei erzeugt (${d.text.split('\n').length} Zeilen).`, 'ok');
  }
  $('x_gen').addEventListener('click', NT.guard(generate));
  $('x_load').addEventListener('click', NT.guard(async () => { await NT.loadRecords({quiet: true}); await generate(); }));
  $('x_copy').addEventListener('click', NT.guard(async () => { await navigator.clipboard.writeText($('x_text').value); NT.toast('Kopiert.', 'ok'); }));
  $('x_dl').addEventListener('click', () => download(filename, 'text/plain', $('x_text').value));
})();
