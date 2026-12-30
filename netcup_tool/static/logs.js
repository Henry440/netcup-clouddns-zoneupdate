'use strict';
/* Tab 8: Logs und laufende Aufgaben */
(function () {
  const el = NT.el;
  let entries = [], last = 0, seenErr = 0, timer = null;

  function fmt(e) { return new Date(e.ts * 1000).toLocaleTimeString(); }
  function visible(e) {
    const lvl = $('lvl').value, q = $('lgFilter').value.trim().toLowerCase();
    if (lvl === 'error' && e.level !== 'error') return false;
    if (lvl === 'warn' && e.level === 'info') return false;
    return !q || (e.src + ' ' + e.msg).toLowerCase().includes(q);
  }
  const line = e => el('div', {class: 'lg ' + e.level}, el('span', {class: 't'}, fmt(e) + ' [' + e.src + '] '), e.msg);
  function renderAll() { $('lgBox').replaceChildren(...entries.filter(visible).map(line)); scroll(); }
  function scroll() { if ($('lgFollow').checked) $('lgBox').scrollTop = $('lgBox').scrollHeight; }

  function tasks(list) {
    $('taskList').replaceChildren(...(list.length ? list.map(t => {
      const dur = ((t.ended || Date.now() / 1000) - t.started).toFixed(1);
      return el('div', {class: 'task'}, el('span', {class: t.state === 'running' ? 'st-warn' : t.state === 'ok' ? 'st-ok' : 'st-err'},
        t.state === 'running' ? '⏳' : t.state === 'ok' ? '✓' : '✗'), el('b', {}, t.name), t.detail ? el('span', {}, t.detail) : '',
        el('span', {class: 'small'}, dur + ' s' + (t.message ? ' – ' + t.message : '')));
    }) : [el('div', {class: 'small'}, 'Noch keine Aufgaben.')]));
  }
  function badge(list) {
    const running = list.filter(t => t.state === 'running').length;
    const errs = entries.filter(e => e.level === 'error').length - seenErr;
    const b = $('logBadge'), show = running || (errs > 0 && NT.tab !== 'logs');
    b.className = 'badge' + (running ? ' run' : '') + (show ? '' : ' hidden');
    b.textContent = show ? (running ? '⏳ ' + running : String(errs)) : '';
  }
  async function tick() {
    try {
      const d = await NT.api('logs', {since: last}, false);
      last = d.last;
      if (d.entries.length) {
        entries = entries.concat(d.entries).slice(-3000);
        if (NT.tab === 'logs') { d.entries.filter(visible).forEach(e => $('lgBox').append(line(e))); scroll(); }
      }
      if (NT.tab === 'logs') seenErr = entries.filter(e => e.level === 'error').length;
      tasks(d.tasks); badge(d.tasks);
    } catch (e) { /* Server weg – beim nächsten Takt erneut */ }
    timer = setTimeout(tick, NT.tab === 'logs' ? 1500 : 4000);
  }
  NT.on('init', tick);
  NT.on('tab:logs', () => { renderAll(); seenErr = entries.filter(e => e.level === 'error').length; $('logBadge').classList.add('hidden'); });
  ['lvl', 'lgFilter', 'lgFollow'].forEach(id => $(id).addEventListener('input', renderAll));
  $('lgClear').addEventListener('click', NT.guard(async () => { await NT.api('log_clear', {}, false); entries = []; seenErr = 0; renderAll(); }));
  $('lgCopy').addEventListener('click', NT.guard(async () => {
    await navigator.clipboard.writeText(entries.filter(visible).map(e => `${fmt(e)} [${e.src}] ${e.level.toUpperCase()} ${e.msg}`).join('\n'));
    NT.toast('Log kopiert.', 'ok');
  }));
})();
