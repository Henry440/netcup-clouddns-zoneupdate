'use strict';
/* Bevor die App startet: Login-Status und CSRF-Token abholen (bei aktivem Login ggf. zur Login-Seite). */
(async () => {
  try {
    const res = await fetch('/api/auth_status', {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'}, body: '{}'});
    const d = await res.json();
    if (res.ok && d && d.enabled && !d.authenticated) { location.replace('/login'); return; }
    if (d && d.csrf) NT.csrf = d.csrf;
    if (d) NT.auth = {enabled: !!d.enabled, username: d.username || ''};
  } catch (e) { /* ohne Login bzw. bei kurzen Verbindungsfehlern normal starten */ }
  NT.start();
})();
