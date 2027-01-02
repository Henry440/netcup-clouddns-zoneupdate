"""Tests für das optionale Benutzerlogin (Hashes, Sessions, CSRF, Server, Backup)."""
import base64
import hashlib
import http.client
import json
import os
import stat
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

os.environ.setdefault("NETCUPTOOL_HOME", tempfile.mkdtemp(prefix="nctool-auth-test-"))

from netcup_tool import auth, backup, config, server  # noqa: E402
from netcup_tool.errors import UserError  # noqa: E402
from netcup_tool.tasks import LOG  # noqa: E402

PW = "Sicheres-Passwort-123!"


@contextmanager
def isolated_data():
    """Alle Datenpfade in ein temporäres Verzeichnis umlenken (echtes .netcuptool bleibt unberührt)."""
    tmp = Path(tempfile.mkdtemp(prefix="nctool-auth-data-"))
    patches = [
        mock.patch.object(config, "DATA_DIR", tmp),
        mock.patch.object(config, "ENV_FILE", tmp / ".env"),
        mock.patch.object(config, "DOMAINS_FILE", tmp / "domains.json"),
        mock.patch.object(auth, "USERS_FILE", tmp / "users.json"),
        mock.patch.object(auth, "SESSIONS_DIR", tmp / "sessions"),
        mock.patch.object(backup, "DATA_DIR", tmp),
        mock.patch.object(backup, "INSTANCE_BACKUP_DIR", tmp / "instance-backups"),
        mock.patch.object(backup, "IMPORT_SAFETY_DIR", tmp / "import-backups"),
    ]
    for p in patches:
        p.start()
    auth.reset_rate_limits()
    try:
        yield tmp
    finally:
        auth.reset_rate_limits()
        for p in reversed(patches):
            p.stop()


class AuthUnitTests(unittest.TestCase):
    def test_opt_in_default_off_and_no_users(self):
        with isolated_data() as tmp:
            self.assertFalse(config.read_env().get("login_enabled") == "1")
            self.assertFalse(auth.login_enabled())
            self.assertFalse(auth.login_active())
            self.assertFalse(auth.has_users())
            self.assertFalse((tmp / "users.json").exists())

    def test_password_hashing_scrypt_pbkdf2_and_validation(self):
        with isolated_data() as tmp:
            with self.assertRaises(UserError):
                auth.add_user("admin", "kurz")
            with self.assertRaises(UserError):
                auth.add_user("admin", "x" * (auth.PASSWORD_MAX + 1))
            with self.assertRaises(UserError):
                auth.add_user("admin", "gültiges-passwort\n")
            for bad in ("", "Admin!", "-admin", "a" * 65, "ad min", "admin@example"):
                with self.assertRaises(UserError, msg=bad):
                    auth.add_user(bad, PW)

            rec = auth.add_user("Admin", PW)
            self.assertEqual(rec["username"], "admin")
            self.assertNotIn("password", rec)
            self.assertNotIn("hash", rec)
            raw = (tmp / "users.json").read_text(encoding="utf-8")
            self.assertNotIn(PW, raw)
            self.assertNotIn(PW.encode("utf-8").hex(), raw)
            self.assertEqual(stat.S_IMODE((tmp / "users.json").stat().st_mode), 0o600)
            stored = json.loads(raw)["users"][0]
            self.assertIn(stored.get("algo"), ("scrypt", "pbkdf2-sha256"))
            self.assertTrue(base64.b64decode(stored["salt"]))
            self.assertTrue(auth._verify_hash(PW, stored))
            self.assertFalse(auth._verify_hash(PW + "x", stored))
            self.assertFalse(auth._verify_hash("x" * (auth.PASSWORD_MAX + 1), stored))
            with self.assertRaises(UserError):
                auth.add_user("admin", "anderes-passwort-123")

            # PBKDF2-Fallback wird ebenfalls akzeptiert und geprüft.
            salt = os.urandom(16)
            dk = hashlib.pbkdf2_hmac("sha256", PW.encode("utf-8"), salt, 10_000, dklen=32)
            legacy = {"algo": "pbkdf2-sha256", "iterations": 10_000,
                      "salt": base64.b64encode(salt).decode("ascii"),
                      "hash": base64.b64encode(dk).decode("ascii")}
            self.assertTrue(auth._verify_hash(PW, legacy))
            self.assertFalse(auth._verify_hash(PW + "!", legacy))
            self.assertFalse(auth._verify_hash(PW, {"algo": "md5", "salt": legacy["salt"], "hash": legacy["hash"]}))
            self.assertFalse(auth._verify_hash(PW, {"algo": "scrypt", "n": 1, "r": 8, "p": 1,
                                                    "salt": legacy["salt"], "hash": legacy["hash"]}))

    def test_setup_disable_and_user_rules(self):
        with isolated_data():
            rec = auth.setup_login("Admin", PW)
            self.assertEqual(rec["username"], "admin")
            self.assertTrue(auth.login_enabled())
            self.assertTrue(auth.login_active())
            with self.assertRaises(UserError):
                auth.setup_login("other", PW)
            with self.assertRaises(UserError):
                auth.delete_user("admin")  # letzter Benutzer bei aktivem Login
            auth.add_user("bob", PW)
            self.assertEqual([u["username"] for u in auth.list_users()], ["admin", "bob"])
            bob_sess = auth.create_session("bob")
            admin_sess = auth.create_session("admin")
            auth.delete_user("bob")
            self.assertIsNone(auth.get_session(bob_sess["token"]))
            self.assertIsNotNone(auth.get_session(admin_sess["token"]))
            with self.assertRaises(UserError):
                auth.delete_user("bob")
            self.assertFalse(auth.user_exists("bob"))

            auth.disable_login()
            self.assertFalse(auth.login_enabled())
            self.assertFalse(auth.login_active())
            self.assertIsNone(auth.get_session(admin_sess["token"]))
            self.assertTrue((auth.USERS_FILE).exists())  # Benutzer bleiben erhalten
            # Bei deaktiviertem Login darf der letzte Benutzer entfernt werden.
            auth.delete_user("admin")
            self.assertEqual(auth.list_users(), [])

    def test_enabled_flag_without_users_does_not_lock_out(self):
        with isolated_data():
            config.write_env(dict(config.SETTINGS_DEFAULTS, login_enabled="1"))
            self.assertTrue(auth.login_enabled())
            self.assertFalse(auth.login_active())
            # setup_login repariert den Zustand (Flag an, aber keine Benutzer).
            auth.setup_login("admin", PW)
            self.assertTrue(auth.login_active())

    def test_session_creation_permissions_expiry_touch_and_revocation(self):
        with isolated_data() as tmp:
            auth.add_user("admin", PW)
            s = auth.create_session("admin")
            path = auth.SESSIONS_DIR / (hashlib.sha256(s["token"].encode("ascii")).hexdigest() + ".json")
            self.assertEqual(stat.S_IMODE(auth.SESSIONS_DIR.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertNotIn(s["token"], path.name)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["username"], "admin")
            self.assertEqual(data["csrf"], s["csrf"])
            self.assertTrue(auth._token_ok(s["token"]))
            self.assertFalse(auth._token_ok("kurz"))
            self.assertIsNone(auth.get_session("ungültig"))
            self.assertIsNone(auth.get_session("a" * 40))

            with mock.patch.object(auth, "SESSION_IDLE", 10), \
                 mock.patch.object(auth, "SESSION_MAX", 50), \
                 mock.patch.object(auth, "SESSION_TOUCH", 2):
                s1 = auth.create_session("admin", now=100)
                got = auth.get_session(s1["token"], now=101)
                self.assertIsNotNone(got)
                self.assertEqual(json.loads(auth._session_path(s1["token"]).read_text())["last_seen"], 100)
                got = auth.get_session(s1["token"], now=102.5)  # Touch nach >= 2 s
                self.assertIsNotNone(got)
                self.assertEqual(json.loads(auth._session_path(s1["token"]).read_text())["last_seen"], 102.5)
                self.assertIsNone(auth.get_session(s1["token"], now=113))  # Idle-Timeout
                self.assertFalse(auth._session_path(s1["token"]).exists())

                s2 = auth.create_session("admin", now=200)
                for t in (208, 216, 224, 232, 240, 248):
                    self.assertIsNotNone(auth.get_session(s2["token"], now=t), t)
                self.assertIsNone(auth.get_session(s2["token"], now=251))  # > 50 s absolut

                old = auth.create_session("admin", now=10)
                auth.create_session("admin", now=1000)  # räumt abgelaufene Sitzungen auf
                self.assertFalse(auth._session_path(old["token"]).exists())

            s3 = auth.create_session("admin")
            auth.revoke_session(s3["token"])
            self.assertIsNone(auth.get_session(s3["token"]))
            s4 = auth.create_session("admin")
            s5 = auth.create_session("admin")
            auth.revoke_user_sessions("admin", keep_token=s4["token"])
            self.assertIsNotNone(auth.get_session(s4["token"]))
            self.assertIsNone(auth.get_session(s5["token"]))
            auth.revoke_all_sessions()
            self.assertEqual(list(auth.SESSIONS_DIR.glob("*.json")), [])
            self.assertFalse(auth._token_ok(""))
            # Ungültige Sitzungsdateien werden ignoriert.
            path.write_text("kein json", encoding="utf-8")
            self.assertIsNone(auth.get_session(s["token"]))

    def test_rate_limit_window(self):
        with isolated_data():
            self.assertEqual(auth.check_login_allowed("1.2.3.4", "admin", now=0), (True, 0))
            for i in range(auth.MAX_USER_FAILURES):
                auth.record_login_failure("1.2.3.4", "admin", now=i)
            allowed, retry = auth.check_login_allowed("1.2.3.4", "admin", now=10)
            self.assertFalse(allowed)
            self.assertGreater(retry, 0)
            # Anderer Benutzer von derselben IP bleibt zunächst möglich.
            self.assertTrue(auth.check_login_allowed("1.2.3.4", "bob", now=10)[0])
            self.assertTrue(auth.check_login_allowed("5.6.7.8", "admin", now=10)[0])
            auth.record_login_success("1.2.3.4", "admin")
            self.assertTrue(auth.check_login_allowed("1.2.3.4", "admin", now=10)[0])
            for i in range(auth.MAX_IP_FAILURES):
                auth.record_login_failure("9.9.9.9", f"user{i}", now=i)
            self.assertFalse(auth.check_login_allowed("9.9.9.9", "neu", now=20)[0])
            self.assertTrue(auth.check_login_allowed("9.9.9.9", "neu", now=400)[0])


class ServerAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.Server(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self._iso = isolated_data()
        self.tmp = self._iso.__enter__()
        self._p_user = mock.patch.object(server, "AUTH_USER", "")
        self._p_pass = mock.patch.object(server, "AUTH_PASS", "")
        self._p_user.start()
        self._p_pass.start()
        auth.reset_rate_limits()

    def tearDown(self):
        self._p_pass.stop()
        self._p_user.stop()
        self._iso.__exit__(None, None, None)

    def request(self, method, path, payload=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            body = None
            hdrs = dict(headers or {})
            if payload is not None:
                body = json.dumps(payload).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            raw = r.read()
            return r.status, dict(r.getheaders()), raw
        finally:
            conn.close()

    def post_json(self, path, payload=None, cookie="", csrf="", headers=None):
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        if csrf:
            h["X-CSRF-Token"] = csrf
        status, hdrs, raw = self.request("POST", path, payload if payload is not None else {}, h)
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            data = None
        return status, hdrs, data

    def enable_login(self, username="admin", password=PW, headers=None):
        status, hdrs, data = self.post_json("/api/auth_setup",
                                            {"username": username, "password": password}, headers=headers)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"], data)
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        return cookie, data["csrf"], hdrs

    def test_default_remains_accessible_without_login(self):
        status, _, raw = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"DNS-Tools", raw)
        status, _, data = self.post_json("/api/auth_status")
        self.assertEqual(status, 200)
        self.assertFalse(data["enabled"])
        self.assertTrue(data["authenticated"])
        status, _, data = self.post_json("/api/auth_state")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["users"], [])
        # Aktivieren mit ungültigen Angaben bleibt deaktiviert.
        status, _, data = self.post_json("/api/auth_setup", {"username": "admin", "password": "zu-kurz"})
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertIn("12", data["error"])
        self.assertFalse(auth.login_active())

    def test_setup_protects_routes_and_serves_login_assets(self):
        cookie, csrf, hdrs = self.enable_login()
        self.assertIn("HttpOnly", hdrs["Set-Cookie"])
        self.assertIn("SameSite=Lax", hdrs["Set-Cookie"])
        self.assertNotIn("Secure", hdrs["Set-Cookie"])
        self.assertTrue((self.tmp / "users.json").exists())
        self.assertEqual(stat.S_IMODE((self.tmp / "users.json").stat().st_mode), 0o600)
        # Mit der bei der Einrichtung erzeugten Sitzung ist die Oberfläche erreichbar.
        status, _, raw = self.request("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"authPanel", raw)

        # Ohne Sitzung: Weiterleitung auf Login, nur Login-Seite/-Assets öffentlich.
        status, h, _ = self.request("GET", "/")
        self.assertEqual((status, h.get("Location")), (302, "/login"))
        status, _, raw = self.request("GET", "/login")
        self.assertEqual(status, 200)
        self.assertIn(b"Anmeldung", raw)
        for public in ("/static/style.css", "/static/login.js"):
            self.assertEqual(self.request("GET", public)[0], 200)
        for private in ("/static/boot.js", "/static/core.js", "/static/auth.js", "/static/index.html"):
            self.assertEqual(self.request("GET", private, headers={"Host": "127.0.0.1"})[0], 403, private)
        self.assertEqual(self.request("GET", "/index.html")[0], 302)
        self.assertEqual(self.request("GET", "/healthz")[0], 200)

        status, hdrs, raw = self.request("POST", "/api/settings_get", {},
                                         headers={"Content-Type": "application/json"})
        self.assertEqual(status, 401)
        self.assertTrue(json.loads(raw.decode())["auth_required"])
        # Öffentliche Auth-Endpunkte ohne Sitzung.
        status, _, data = self.post_json("/api/auth_status")
        self.assertEqual(status, 200)
        self.assertTrue(data["enabled"])
        self.assertFalse(data["authenticated"])
        self.assertEqual(data["csrf"], "")

    def test_login_logout_wrong_credentials_cookie_flags_and_rate_limit(self):
        self.enable_login()
        # Falsches Passwort: generische Meldung, keine Sitzung.
        for _ in range(4):
            status, hdrs, data = self.post_json("/api/auth_login",
                                                {"username": "admin", "password": "falsch-falsch"})
            self.assertEqual(status, 401)
            self.assertFalse(data["ok"])
            self.assertEqual(data["error"], "Benutzername oder Passwort ist falsch.")
            self.assertNotIn("Set-Cookie", hdrs)
        # Erfolgreiche Anmeldung setzt das Zeitfenster zurück.
        status, hdrs, data = self.post_json("/api/auth_login",
                                            {"username": "ADMIN", "password": PW, "next": "/?tab=records"})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["redirect"], "/?tab=records")
        self.assertTrue(data["csrf"])
        self.assertIn("HttpOnly", hdrs["Set-Cookie"])
        self.assertIn("SameSite=Lax", hdrs["Set-Cookie"])
        self.assertNotIn("Secure", hdrs["Set-Cookie"])
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        status, _, raw = self.request("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", "/login", headers={"Cookie": cookie})
        self.assertEqual(status, 302)

        # HTTPS-Erkennung setzt Secure (X-Forwarded-Proto und erzwungene Umgebungsvariable).
        status, hdrs, data = self.post_json("/api/auth_login", {"username": "admin", "password": PW},
                                            headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(status, 200)
        self.assertIn("Secure", hdrs["Set-Cookie"])
        with mock.patch.dict(os.environ, {"NETCUPTOOL_SECURE_COOKIES": "1"}):
            status, hdrs, data = self.post_json("/api/auth_login", {"username": "admin", "password": PW})
            self.assertEqual(status, 200)
            self.assertIn("Secure", hdrs["Set-Cookie"])

        # Unsichere Weiterleitungen werden auf / begrenzt.
        for target in ("//evil.example", "https://evil.example", "/\\evil", "javascript:alert(1)"):
            status, _, data = self.post_json("/api/auth_login",
                                             {"username": "admin", "password": PW, "next": target})
            self.assertEqual(status, 200)
            self.assertEqual(data["redirect"], "/", target)

        # Fünf Fehlversuche -> Rate-Limit 429 mit Retry-After.
        auth.reset_rate_limits()
        for _ in range(auth.MAX_USER_FAILURES):
            status, _, _ = self.post_json("/api/auth_login", {"username": "admin", "password": "falsch-falsch"})
            self.assertEqual(status, 401)
        status, hdrs, data = self.post_json("/api/auth_login", {"username": "admin", "password": PW})
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", hdrs)
        self.assertIn("Zu viele", data["error"])

        # Abmelden widerruft die Sitzung und löscht das Cookie.
        auth.reset_rate_limits()
        status, hdrs, data = self.post_json("/api/auth_login", {"username": "admin", "password": PW})
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        csrf = data["csrf"]
        status, hdrs, data = self.post_json("/api/auth_logout", {}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertIn("Max-Age=0", hdrs["Set-Cookie"])
        self.assertEqual(self.request("GET", "/", headers={"Cookie": cookie})[0], 302)
        self.assertIsNone(auth.get_session(cookie.split("=", 1)[1]))

        # Keine Passwörter in Logs.
        logged = " ".join(str(e.get("msg", "")) for e in LOG.entries)
        self.assertNotIn(PW, logged)
        self.assertNotIn("falsch-falsch", logged)

    def test_csrf_protection_and_legacy_basic_compatibility(self):
        cookie, csrf, _ = self.enable_login()
        for bad_csrf in ("", "falsch"):
            status, _, data = self.post_json("/api/auth_state", {}, cookie=cookie, csrf=bad_csrf)
            self.assertEqual(status, 403)
            self.assertFalse(data["ok"])
            self.assertIn("CSRF", data["error"])
        status, _, data = self.post_json("/api/auth_state", {}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["username"], "admin")
        self.assertEqual(data["csrf"], csrf)

        # Zustandsändernder Endpunkt ohne Token wird abgelehnt, mit Token akzeptiert.
        status, _, data = self.post_json("/api/auth_user_add",
                                         {"username": "bob", "password": PW}, cookie=cookie)
        self.assertEqual(status, 403)
        self.assertFalse(auth.user_exists("bob"))
        status, _, data = self.post_json("/api/auth_user_add",
                                         {"username": "bob", "password": PW}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(auth.user_exists("bob"))

        # Bestehender HTTP-Basic-Login bleibt parallel nutzbar (ohne CSRF).
        with mock.patch.object(server, "AUTH_USER", "basicuser"), \
             mock.patch.object(server, "AUTH_PASS", "basic-pass-123"):
            header = "Basic " + base64.b64encode(b"basicuser:basic-pass-123").decode("ascii")
            status, _, raw = self.request("GET", "/", headers={"Authorization": header})
            self.assertEqual(status, 200)
            status, _, data = self.post_json("/api/auth_state", {}, headers={"Authorization": header})
            self.assertEqual(status, 200)
            self.assertTrue(data["ok"])
            self.assertEqual(data["username"], "basicuser")
            # Falsches Basic-Passwort ohne Sitzung führt zur Login-Weiterleitung.
            bad = "Basic " + base64.b64encode(b"basicuser:falsch").decode("ascii")
            status, hdrs, _ = self.request("GET", "/", headers={"Authorization": bad})
            self.assertEqual((status, hdrs.get("Location")), (302, "/login"))

    def test_password_change_rotates_session_and_revokes_others(self):
        cookie, csrf, _ = self.enable_login()
        other = auth.create_session("admin")
        self.assertIsNotNone(auth.get_session(other["token"]))
        status, _, data = self.post_json("/api/auth_password",
                                         {"current_password": "falsches-passwort", "new_password": PW + "neu"},
                                         cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertIn("aktuelle Passwort", data["error"])
        self.assertIsNotNone(auth.get_session(other["token"]))

        new_pw = "Noch-sichereres-Passwort-456!"
        status, hdrs, data = self.post_json("/api/auth_password",
                                            {"current_password": PW, "new_password": new_pw},
                                            cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        new_cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        new_csrf = data["csrf"]
        self.assertIsNone(auth.get_session(other["token"]))
        self.assertEqual(self.request("GET", "/", headers={"Cookie": cookie})[0], 302)
        self.assertEqual(self.request("GET", "/", headers={"Cookie": new_cookie})[0], 200)
        self.assertTrue(new_csrf and new_csrf != csrf)

        status, _, data = self.post_json("/api/auth_login", {"username": "admin", "password": PW})
        self.assertEqual(status, 401)
        status, hdrs, data = self.post_json("/api/auth_login", {"username": "admin", "password": new_pw})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

    def test_user_management_delete_and_disable(self):
        cookie, csrf, _ = self.enable_login()
        status, _, data = self.post_json("/api/auth_user_add",
                                         {"username": "bob", "password": PW}, cookie=cookie, csrf=csrf)
        self.assertTrue(data["ok"])
        status, hdrs, data = self.post_json("/api/auth_login", {"username": "bob", "password": PW})
        self.assertEqual(status, 200)
        bob_cookie = hdrs["Set-Cookie"].split(";", 1)[0]

        # Aktives Konto und letzter Benutzer können nicht gelöscht werden.
        data = self.post_json("/api/auth_user_delete", {"username": "admin"},
                              cookie=cookie, csrf=csrf)[2]
        self.assertFalse(data["ok"])
        self.assertIn("aktive Benutzerkonto", data["error"])
        data = self.post_json("/api/auth_user_delete", {"username": "bob"},
                              cookie=cookie, csrf=csrf)[2]
        self.assertTrue(data["ok"])
        self.assertEqual([u["username"] for u in data["users"]], ["admin"])
        self.assertEqual(self.request("GET", "/", headers={"Cookie": bob_cookie})[0], 302)
        with self.assertRaises(UserError):
            auth.delete_user("admin")

        # Deaktivieren widerruft alle Sitzungen und öffnet das Tool wieder ohne Login.
        status, hdrs, data = self.post_json("/api/auth_disable", {}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertIn("Max-Age=0", hdrs["Set-Cookie"])
        self.assertFalse(auth.login_active())
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(self.request("GET", "/", headers={"Cookie": cookie})[0], 200)
        self.assertEqual(list(auth.SESSIONS_DIR.glob("*.json")), [])
        self.assertTrue((self.tmp / "users.json").exists())

        # Erneutes Aktivieren legt den Benutzer an bzw. aktualisiert das Passwort.
        new_pw = "Wieder-aktiviertes-Passwort-789!"
        status, _, data = self.post_json("/api/auth_setup", {"username": "admin", "password": new_pw})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(auth.authenticate("admin", new_pw))
        self.assertEqual(auth.authenticate("admin", PW), "")

    def test_enabled_flag_without_users_does_not_block_server(self):
        config.write_env(dict(config.SETTINGS_DEFAULTS, login_enabled="1"))
        self.assertEqual(self.request("GET", "/")[0], 200)
        status, _, data = self.post_json("/api/auth_state")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["users"], [])
        # Einrichtung repariert den Zustand.
        self.enable_login()
        self.assertEqual(self.request("GET", "/")[0], 302)


class BackupAuthTests(unittest.TestCase):
    def test_users_in_backup_sessions_excluded_and_import_invalidates_sessions(self):
        with isolated_data() as tmp:
            auth.setup_login("admin", PW)
            session = auth.create_session("admin")
            self.assertTrue((tmp / "sessions").is_dir())
            # Sicherungskopie vor einem Import enthält users.json, aber keine Sitzungen.
            safety = backup._safety_copy("work")
            self.assertTrue((safety / "users.json").is_file())
            self.assertFalse((safety / "sessions").exists())
            self.assertNotIn(session["token"], json.dumps(
                [str(p) for p in safety.rglob("*")]))
            for p in safety.rglob("*"):
                if p.is_file():
                    self.assertNotIn(session["token"], p.read_text(encoding="utf-8", errors="ignore"))

            raw = backup.build_backup(PW, include_extra=False)
            summary = backup.inspect_backup(raw, PW)
            self.assertTrue(summary["sections"]["auth"])
            zf, files, manifest = backup._open_zip(raw, PW)
            try:
                names = list(files)
                self.assertIn("users.json", names)
                self.assertFalse(any(n.startswith("sessions/") for n in names))
                users_raw = zf.read(files["users.json"]).decode("utf-8")
                self.assertNotIn(PW, users_raw)
                self.assertIn('"hash"', users_raw)
                self.assertNotIn(session["token"], zf.read(files[".env"]).decode("utf-8"))
            finally:
                zf.close()

            # Import ersetzt die Instanz; alte Sitzungen sind danach ungültig.
            extra = auth.create_session("admin")
            self.assertIsNotNone(auth.get_session(extra["token"]))
            result = backup.import_instance(raw, PW)
            self.assertTrue(result["imported"])
            self.assertTrue((tmp / "users.json").is_file())
            self.assertIsNone(auth.get_session(session["token"]))
            self.assertIsNone(auth.get_session(extra["token"]))
            self.assertEqual(list((tmp / "sessions").glob("*.json")) if (tmp / "sessions").is_dir() else [], [])
            self.assertTrue(auth.authenticate("admin", PW))
            import_dirs = list((tmp / "import-backups").iterdir())
            self.assertTrue(import_dirs)
            for d in import_dirs:
                self.assertFalse((d / "sessions").exists())


if __name__ == "__main__":
    unittest.main()
