'use strict';
/* Optionales Benutzerlogin: Einstellungen-Panel, Benutzerverwaltung und Abmelden. */
(function () {
  const $id = id => document.getElementById(id);
  let state = null;

  function showMsg(text, kind) {
    NT.toast(text, kind || 'ok');
  }

  function render(d) {
    state = d;
    const info = $id('authInfo');
    $id('authDisabled').classList.toggle('hidden', !!d.enabled);
    $id('authEnabled').classList.toggle('hidden', !d.enabled);
    if (d.enabled) {
      info.textContent = 'Das Benutzerlogin ist aktiv. Angemeldet als ' + (d.username || '–') +
        '. Sitzungen laufen nach 60 Minuten Inaktivität bzw. spätestens nach 12 Stunden ab; CSRF-Schutz ist aktiv.';
    } else if (d.configured && !(d.users || []).length) {
      info.textContent = 'Das Benutzerlogin ist in der Konfiguration aktiviert, aber es existiert kein Benutzerkonto. ' +
        'Bitte unten einen Benutzer anlegen oder das Login deaktivieren.';
    } else {
      info.textContent = 'Das Benutzerlogin ist deaktiviert – das Tool ist ohne Anmeldung erreichbar. ' +
        'Beim Aktivieren wird ein Benutzerkonto angelegt und der Zugriff auf Oberfläche und API geschützt.';
    }
    const who = $id('authWho'), logout = $id('btnLogout');
    if (who) {
      who.textContent = d.enabled && d.username ? 'Angemeldet: ' + d.username : '';
      who.classList.toggle('hidden', !(d.enabled && d.username));
    }
    if (logout) logout.classList.toggle('hidden', !(d.enabled && d.csrf));
    if (!d.enabled) return;
    const list = $id('authUsers');
    const users = d.users || [];
    if (!users.length) {
      list.textContent = 'Keine Benutzerkonten vorhanden.';
      return;
    }
    list.replaceChildren(...users.map(u => {
      const meta = [];
      if (u.created_at) meta.push('angelegt ' + u.created_at);
      if (u.last_login) meta.push('zuletzt angemeldet ' + u.last_login);
      return NT.el('div', {class: 'auth-user'},
        NT.el('div', {class: 'auth-user-main'},
          NT.el('b', {}, u.username),
          u.username === d.username ? NT.el('span', {class: 'chip ok'}, 'aktiv') : '',
          NT.el('div', {class: 'small'}, meta.join(' · '))),
        NT.el('button', {class: 'sec small danger', disabled: u.username === d.username,
          title: u.username === d.username ? 'Das aktive Konto kann nicht gelöscht werden' : 'Benutzer löschen',
          onclick: NT.guard(async () => {
            if (!confirm(`Benutzer „${u.username}“ löschen? Dessen Sitzungen werden abgemeldet.`)) return;
            await NT.api('auth_user_delete', {username: u.username}, false);
            showMsg('Benutzer gelöscht.');
            await load();
          })}, 'Löschen'));
    }));
  }

  async function load() {
    const d = await NT.api('auth_state', {}, false);
    if (d.csrf) NT.csrf = d.csrf;
    render(d);
  }

  function checkPassword(pw, pw2) {
    const min = (state && state.password_min) || 12;
    if (String(pw || '').length < min) throw new Error('Das Passwort muss mindestens ' + min + ' Zeichen lang sein.');
    if (pw !== pw2) throw new Error('Die beiden Passwörter stimmen nicht überein.');
  }

  $id('authSetupBtn').addEventListener('click', NT.guard(async () => {
    const username = $id('authSetupUser').value.trim();
    const pw = $id('authSetupPass').value, pw2 = $id('authSetupPass2').value;
    if (!username) throw new Error('Bitte einen Benutzernamen eingeben.');
    checkPassword(pw, pw2);
    const d = await NT.api('auth_setup', {username, password: pw}, false);
    if (d.csrf) NT.csrf = d.csrf;
    NT.auth = {enabled: true, username: d.username || username};
    $id('authSetupUser').value = ''; $id('authSetupPass').value = ''; $id('authSetupPass2').value = '';
    showMsg('Benutzerlogin aktiviert. Weitere Seitenaufrufe erfordern jetzt eine Anmeldung.', 'ok');
    await load();
  }));

  $id('authAddBtn').addEventListener('click', NT.guard(async () => {
    const username = $id('authNewUser').value.trim();
    const pw = $id('authNewPass').value, pw2 = $id('authNewPass2').value;
    if (!username) throw new Error('Bitte einen Benutzernamen eingeben.');
    checkPassword(pw, pw2);
    await NT.api('auth_user_add', {username, password: pw}, false);
    $id('authNewUser').value = ''; $id('authNewPass').value = ''; $id('authNewPass2').value = '';
    showMsg('Benutzer angelegt.', 'ok');
    await load();
  }));

  $id('authPwBtn').addEventListener('click', NT.guard(async () => {
    const cur = $id('authCurPass').value, pw = $id('authNewPw').value, pw2 = $id('authNewPw2').value;
    checkPassword(pw, pw2);
    if (!cur) throw new Error('Bitte das aktuelle Passwort eingeben.');
    const d = await NT.api('auth_password', {current_password: cur, new_password: pw}, false);
    if (d.csrf) NT.csrf = d.csrf;
    $id('authCurPass').value = ''; $id('authNewPw').value = ''; $id('authNewPw2').value = '';
    showMsg('Passwort geändert. Andere Sitzungen wurden abgemeldet.', 'ok');
  }));

  $id('authDisableBtn').addEventListener('click', NT.guard(async () => {
    if (!confirm('Benutzerlogin deaktivieren? Das Tool ist danach wieder ohne Anmeldung erreichbar; alle Sitzungen werden beendet.')) return;
    await NT.api('auth_disable', {}, false);
    NT.csrf = '';
    NT.auth = {enabled: false, username: ''};
    showMsg('Benutzerlogin deaktiviert.', 'ok');
    location.reload();
  }));

  $id('btnLogout').addEventListener('click', NT.guard(async () => {
    try { await NT.api('auth_logout', {}, false); }
    finally { location.replace('/login'); }
  }));

  NT.on('init', NT.guard(load));
})();
