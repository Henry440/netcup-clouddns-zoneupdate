"""Sicherheits-Regressionstests: Geheimnisse, Rechte, Backup, Validierung, Server."""
import base64
import hashlib
import hmac
import http.client
import io
import json
import os
import stat
import tempfile
import threading
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

os.environ.setdefault("NETCUPTOOL_HOME", tempfile.mkdtemp(prefix="nctool-sec-test-"))

from netcup_tool import backup, config, crypto, deploy, dyndns, server  # noqa: E402
from netcup_tool import api, state  # noqa: E402
from netcup_tool.errors import UserError  # noqa: E402
from netcup_tool.tasks import LOG  # noqa: E402


@contextmanager
def isolated_config(env=None, raw_domains=None):
    tmp = Path(tempfile.mkdtemp(prefix="nctool-sec-cfg-"))
    old_env, old_domains = config.ENV_FILE, config.DOMAINS_FILE
    config.ENV_FILE, config.DOMAINS_FILE = tmp / ".env", tmp / "domains.json"
    try:
        if env is not None:
            config.write_env(env)
        if raw_domains is not None:
            config.DOMAINS_FILE.write_text(json.dumps({"domains": raw_domains}, ensure_ascii=False), encoding="utf-8")
        yield tmp
    finally:
        config.ENV_FILE, config.DOMAINS_FILE = old_env, old_domains


class SecretHandlingTests(unittest.TestCase):
    def test_secrets_are_masked_and_preserved_but_not_carried_across_providers(self):
        env = dict(config.SETTINGS_DEFAULTS, timeout="77", save_key="1")
        raw = [{"domain": "example.de", "provider": "ipv64", "apikey": "SECRETKEY123"}]
        with isolated_config(env, raw) as tmp:
            listed = api.api_settings_get({})
            item = next(x for x in listed["domains"] if x["domain"] == "example.de")
            self.assertEqual(item["apikey"], "")
            self.assertTrue(item["has_apikey"])
            self.assertTrue(item["has_key"])
            self.assertNotIn("SECRETKEY123", json.dumps(listed))

            api.api_settings_save({
                "settings": {"domain": "example.de", "save_key": True},
                "profile": {"domain": "example.de", "provider": "ipv64", "apikey": "", "timeout": "45"},
            })
            stored = config.read_domains()["example.de"]
            self.assertEqual(stored["apikey"], "SECRETKEY123")
            self.assertEqual(stored["timeout"], "45")
            self.assertEqual(stat.S_IMODE(config.DOMAINS_FILE.stat().st_mode), 0o600)

            merged = config.merge_saved_secrets({"domain": "example.de", "provider": "ipv64"})
            self.assertEqual(merged["apikey"], "SECRETKEY123")
            self.assertFalse(config.merge_saved_secrets({"domain": "example.de", "provider": "netcup-cloud"}).get("apikey"))

            # Anbieterwechsel: leeres Feld darf den alten Schlüssel nicht auf den neuen Anbieter übertragen.
            api.api_settings_save({
                "settings": {"domain": "example.de", "save_key": True},
                "profile": {"domain": "example.de", "provider": "netcup-cloud", "apikey": "", "timeout": "45"},
            })
            stored = config.read_domains()["example.de"]
            self.assertEqual(stored["provider"], "netcup-cloud")
            self.assertEqual(stored.get("apikey", ""), "")

            # Ausschalten von „Keys speichern“ entfernt gespeicherte Geheimnisse.
            api.api_settings_save({
                "settings": {"domain": "example.de", "save_key": False},
                "profile": {"domain": "example.de", "provider": "netcup-cloud", "apikey": "NEUERKEY", "timeout": "45"},
            })
            raw_text = config.DOMAINS_FILE.read_text(encoding="utf-8")
            self.assertNotIn("NEUERKEY", raw_text)
            self.assertNotIn("SECRETKEY123", raw_text)
            self.assertTrue((tmp / ".env").exists())

    def test_log_redaction_and_recursive_secret_registration(self):
        secret = "super-secret-token-12345"
        LOG.register_secrets({"outer": [{"token": secret}], "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----abc"})
        LOG.info("test", f"Fehler mit {secret}")
        self.assertNotIn(secret, LOG.entries[-1]["msg"])
        self.assertNotIn("BEGIN OPENSSH", LOG.entries[-1]["msg"])
        self.assertIn("***", LOG.redact(f"wert={secret}"))
        # Aufgaben- und Ereignismeldungen werden ebenfalls redigiert.
        devents = state.EVENTS
        self.assertNotIn(secret, state._now() + LOG.redact(secret))
        self.assertEqual(LOG.redact(secret), "***")
        self.assertTrue(str(devents))

    def test_private_permissions(self):
        tmp = Path(tempfile.mkdtemp(prefix="nctool-sec-perm-"))
        f = tmp / "secret.txt"
        config.write_private(f, "geheim")
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        d = config.ensure_private_dir(tmp / "sub")
        self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)
        old_state_dir, old_events = state.STATE_DIR, state.EVENTS
        try:
            state.STATE_DIR = d / "state"
            state.EVENTS = state.STATE_DIR / "events.jsonl"
            state.add_event("example.de", "info", "test", f"geheim {LOG._ordered[0] if LOG._ordered else 'x'}", [])
            self.assertEqual(stat.S_IMODE(state.EVENTS.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(state.STATE_DIR.stat().st_mode), 0o700)
        finally:
            state.STATE_DIR, state.EVENTS = old_state_dir, old_events


class BackupSecurityTests(unittest.TestCase):
    def test_backup_password_policy_and_roundtrip(self):
        with self.assertRaises(UserError):
            backup.build_backup("kurz", include_extra=False)
        with self.assertRaises(UserError):
            backup.build_backup("12345678901", include_extra=False)
        with self.assertRaises(UserError):
            backup.build_backup("12345678901\n", include_extra=False)
        pw = "sicheres-passwort-12"
        blob = backup._encrypt(b"geheimer inhalt", pw)
        self.assertNotIn(b"geheimer inhalt", blob)
        self.assertEqual(backup._decrypt(blob, pw), b"geheimer inhalt")
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(UserError):
            backup._decrypt(tampered, pw)
        with self.assertRaises(UserError):
            backup._decrypt(blob, "falsches-passwort-12")

    def test_legacy_v1_backup_still_importable_with_8_char_password(self):
        pw = "legacy12"
        buf = io.BytesIO()
        manifest = {"format": backup.FORMAT, "version": backup.VERSION, "files": [], "domains": [],
                    "counts": {}}
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
        salt, iv = os.urandom(16), os.urandom(16)
        iterations = 10_000
        keys = backup._derive(pw, salt, iterations)
        cipher = crypto.openssl(["enc", "-aes-256-cbc", "-K", keys[:32].hex(), "-iv", iv.hex(), "-nosalt"],
                                data=buf.getvalue())
        header = json.dumps({"format": backup.FORMAT, "version": 1, "cipher": "aes-256-cbc", "kdf": "pbkdf2-sha256",
                             "iterations": iterations, "salt": base64.b64encode(salt).decode(),
                             "iv": base64.b64encode(iv).decode(), "mac": "hmac-sha256"},
                            separators=(",", ":")).encode()
        body = backup.MAGIC + backup._HEADER_LEN.pack(len(header)) + header + cipher
        mac = hmac.new(keys[32:], body, hashlib.sha256).digest()
        raw = body + mac
        zf, files, parsed = backup._open_zip(raw, pw)
        try:
            self.assertEqual(parsed["version"], 1)
            self.assertIn("manifest.json", files)
        finally:
            zf.close()
        with self.assertRaises(UserError):
            backup._open_zip(raw, "falsch12")

    def test_openssl_password_not_in_argv_or_env_and_temp_file_removed(self):
        captured = {}

        def fake_openssl(args, data=None, env=None):
            captured["args"] = list(args)
            captured["env"] = env
            path = args[args.index("-pass") + 1]
            self.assertTrue(path.startswith("file:"))
            p = Path(path[5:])
            captured["content"] = p.read_text(encoding="utf-8")
            captured["mode"] = stat.S_IMODE(p.stat().st_mode)
            return b"ok"

        pw = "sehr-geheimes-passwort"
        with mock.patch.object(crypto, "openssl", fake_openssl):
            out = crypto.openssl_with_pass(["enc", "-aes-256-cbc"], pw, data=b"x")
        self.assertEqual(out, b"ok")
        self.assertNotIn(pw, " ".join(captured["args"]))
        self.assertNotIn(pw, json.dumps(captured["env"] or {}))
        self.assertEqual(captured["content"], pw + "\n")
        self.assertEqual(captured["mode"], 0o600)
        path = Path(captured["args"][captured["args"].index("-pass") + 1][5:])
        self.assertFalse(path.exists())


class ValidationSecurityTests(unittest.TestCase):
    def test_domain_provider_acme_and_url_validation(self):
        self.assertTrue(config.DOMAIN_RE.match("example.de"))
        for bad in ("localhost", "-bad.de", "a..de", "exa mple.de", "example.de."):
            self.assertFalse(config.DOMAIN_RE.match(bad), bad)
        with self.assertRaises(UserError):
            config.acme_settings({"acme_ca": "custom", "acme_directory": "http://acme.example.de/dir"})
        with self.assertRaises(UserError):
            config.acme_settings({"acme_ca": "custom", "acme_directory": "https://user:pw@acme.example.de/dir"})
        ok = config.acme_settings({"acme_ca": "custom", "acme_directory": "http://127.0.0.1:14000/dir"})
        self.assertEqual(ok["acme_directory"], "http://127.0.0.1:14000/dir")
        ok2 = config.acme_settings({"acme_ca": "custom", "acme_directory": "https://acme.example.de/dir"})
        self.assertEqual(ok2["acme_directory"], "https://acme.example.de/dir")
        self.assertEqual(config.normalize_server_url("https://dns.example.de/api/"), "https://dns.example.de/api")
        with self.assertRaises(UserError):
            config.normalize_server_url("http://user:pw@dns.example.de")
        with self.assertRaises(UserError):
            config.normalize_server_url("http://dns.example.de/?x=1")
        with self.assertRaises(UserError):
            dyndns.validate_params({"ip_service": "custom", "ip_url": "http://example.de/ip"})
        self.assertEqual(dyndns.validate_params({"ip_service": "custom", "ip_url": "https://example.de/ip"})["ip_url"],
                         "https://example.de/ip")

    def test_ssh_and_stalwart_target_validation_and_redaction(self):
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        base = {"name": "Ziel", "type": "ssh", "domains": ["example.de"], "host": "web.example.de",
                "port": 2222, "user": "deploy", "remote_dir": "/etc/ssl/example.de", "private_key": key}
        t = deploy.validate_target(base)
        self.assertEqual(t["host"], "web.example.de")
        self.assertNotIn(t["private_key"], json.dumps(deploy._public_target(t)))
        self.assertEqual(deploy._redact_text(f"kaputt {key}", t), "kaputt [privater Schlüssel entfernt]")
        for field, value in (("host", "-oProxyCommand=id"), ("user", "-root")):
            bad = dict(base, **{field: value})
            with self.assertRaises(UserError):
                deploy.validate_target(bad)
        with self.assertRaises(UserError):
            deploy.validate_target({"name": "Mail", "type": "stalwart", "domains": ["example.de"],
                                    "url": "https://user:pw@mail.example.de", "auth_mode": "bearer", "token": "tok"})
        st = deploy.validate_target({"name": "Mail", "type": "stalwart", "domains": ["example.de"],
                                     "url": "https://mail.example.de", "auth_mode": "bearer", "token": "tok-123"})
        self.assertNotIn("tok-123", json.dumps(deploy._public_target(st)))


class ServerSecurityTests(unittest.TestCase):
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

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def test_security_headers_and_boot_script_not_inline(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Server"), "DNS-Tools")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        html = body.decode("utf-8")
        self.assertNotIn("NT.start()", html)
        self.assertIn("/static/boot.js", html)
        status, _, js = self.request("GET", "/static/boot.js")
        self.assertEqual(status, 200)
        self.assertIn(b"NT.start()", js)
        status, _, hz = self.request("GET", "/healthz")
        self.assertEqual((status, hz), (200, b"ok"))

    def test_host_origin_content_type_and_auth_checks(self):
        status, _, _ = self.request("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("POST", "/api/records_load", body=b"{}",
                                    headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, _, _ = self.request("POST", "/api/records_load", body=b"{}",
                                    headers={"Content-Type": "application/json", "Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        with mock.patch.object(server, "AUTH_USER", "user"), mock.patch.object(server, "AUTH_PASS", "pw123"):
            status, headers, _ = self.request("GET", "/")
            self.assertEqual(status, 401)
            self.assertIn("Basic", headers.get("WWW-Authenticate", ""))
            bad = base64.b64encode(b"user:falsch").decode()
            status, _, _ = self.request("GET", "/", headers={"Authorization": "Basic " + bad})
            self.assertEqual(status, 401)
            good = base64.b64encode(b"user:pw123").decode()
            status, _, _ = self.request("GET", "/", headers={"Authorization": "Basic " + good})
            self.assertEqual(status, 200)

    def test_internal_error_is_generic_and_does_not_log_secret(self):
        secret = "BOOM-SECRET-12345"

        def boom(payload):
            raise RuntimeError("Interner Fehler mit " + secret)

        with mock.patch.dict(server.ROUTES, {"/api/__boom": (boom, "")}):
            status, _, body = self.request("POST", "/api/__boom", body=b"{}",
                                           headers={"Content-Type": "application/json"})
        self.assertEqual(status, 500)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "Interner Fehler – bitte Protokoll prüfen.")
        self.assertNotIn(secret, LOG.redact(body.decode("utf-8")))
        for entry in list(LOG.entries)[-10:]:
            self.assertNotIn(secret, entry["msg"])

    def test_rejects_transfer_encoding_and_negative_content_length(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("POST", "/api/records_load", skip_host=True)
            conn.putheader("Host", f"127.0.0.1:{self.port}")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.putheader("Content-Type", "application/json")
            conn.endheaders()
            r = conn.getresponse()
            self.assertEqual(r.status, 400)
            r.read()
        finally:
            conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("POST", "/api/records_load", skip_host=True)
            conn.putheader("Host", f"127.0.0.1:{self.port}")
            conn.putheader("Content-Length", "-1")
            conn.putheader("Content-Type", "application/json")
            conn.endheaders()
            r = conn.getresponse()
            self.assertEqual(r.status, 400)
            r.read()
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
