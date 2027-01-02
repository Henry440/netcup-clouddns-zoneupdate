'use strict';
(function () {
  const form = document.getElementById('loginForm');
  const user = document.getElementById('loginUser');
  const pass = document.getElementById('loginPass');
  const err = document.getElementById('loginError');
  const btn = document.getElementById('loginBtn');
  if (location.protocol === 'http:') document.getElementById('loginInsecure').classList.remove('hidden');
  const next = new URLSearchParams(location.search).get('next') || '/';

  function showErr(msg) {
    err.textContent = msg;
    err.classList.remove('hidden');
  }

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    err.classList.add('hidden');
    if (!user.value.trim() || !pass.value) {
      showErr('Bitte Benutzername und Passwort eingeben.');
      return;
    }
    btn.disabled = true;
    btn.textContent = 'Anmeldung läuft …';
    try {
      const res = await fetch('/api/auth_login', {
        method: 'POST', credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({username: user.value.trim(), password: pass.value, next})
      });
      let d = null;
      try { d = await res.json(); } catch (_) { d = null; }
      if (res.ok && d && d.ok) {
        location.replace(d.redirect || '/');
        return;
      }
      if (res.status === 429) showErr((d && d.error) || 'Zu viele Anmeldeversuche – bitte kurz warten.');
      else showErr((d && d.error) || 'Benutzername oder Passwort ist falsch.');
    } catch (e) {
      showErr('Das Tool ist nicht erreichbar – läuft der Server?');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Anmelden';
    }
    pass.value = '';
    pass.focus();
  });
})();
