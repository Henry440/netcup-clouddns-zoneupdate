"""Tests für die Zertifikatsbereitstellung (Ziele, SSH/SCP, Stalwart JMAP, Automatik)."""
import base64
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("NETCUPTOOL_HOME", tempfile.mkdtemp(prefix="nctool-deploy-test-"))

from netcup_tool import acme, api, backup, config, deploy, state  # noqa: E402
from netcup_tool.errors import NetcupError, UserError  # noqa: E402
from netcup_tool.tasks import LOG  # noqa: E402

SSH_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nMIIBVwIBAAKCAQEA\n-----END OPENSSH PRIVATE KEY-----\n"
SSH_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@example"


def ssh_target(**over):
    t = {
        "name": "Webserver", "type": "ssh", "enabled": True, "domains": ["example.de"],
        "host": "web.example.de", "port": 2222, "user": "deploy",
        "remote_dir": "/etc/ssl/example.de", "private_key": SSH_KEY, "public_key": SSH_PUB,
        "files": {"fullchain": "full.pem", "privkey": "key.pem", "cert": "cert.pem", "chain": ""},
    }
    t.update(over)
    return t


def stalwart_target(**over):
    t = {
        "name": "Mailserver", "type": "stalwart", "enabled": True, "domains": ["example.de"],
        "url": "https://mail.example.de", "auth_mode": "bearer", "username": "",
        "password": "", "token": "SUPERSECRETTOKEN", "insecure": False, "reload": True,
    }
    t.update(over)
    return t


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nctool-deploy-"))
        # Eigene Pfade pro Test, damit weder echte .netcuptool-Daten noch andere Tests berührt werden.
        patches = [
            (config, "DATA_DIR", self.tmp), (config, "ENV_FILE", self.tmp / ".env"),
            (config, "DOMAINS_FILE", self.tmp / "domains.json"),
            (deploy, "DATA_DIR", self.tmp), (deploy, "TARGETS_FILE", self.tmp / "targets.json"),
            (deploy, "KNOWN_HOSTS_FILE", self.tmp / "deploy_known_hosts"),
            (acme, "DATA_DIR", self.tmp),
            (backup, "DATA_DIR", self.tmp),
            (state, "STATE_DIR", self.tmp / "state"), (state, "EVENTS", self.tmp / "state" / "events.jsonl"),
        ]
        for obj, name, val in patches:
            old = getattr(obj, name)
            setattr(obj, name, val)
            self.addCleanup(setattr, obj, name, old)
        LOG.entries.clear()

    def make_cert(self, domain="example.de", rid="20260101-120000", marker=None, latest=True,
                  not_after="2030-01-01T00:00:00Z"):
        d = self.tmp / "certs" / domain / rid
        d.mkdir(parents=True, exist_ok=True)
        marker = marker or rid
        (d / "privkey.pem").write_text("PRIVATE KEY " + marker + "\n", encoding="utf-8")
        (d / "cert.pem").write_text("CERT " + marker + "\n", encoding="utf-8")
        (d / "chain.pem").write_text("CHAIN " + marker + "\n", encoding="utf-8")
        (d / "fullchain.pem").write_text("FULLCHAIN " + marker + "\n", encoding="utf-8")
        (d / "meta.json").write_text(json.dumps({
            "domain": domain, "id": rid, "names": [domain, "*." + domain],
            "not_after": not_after, "key_type": "ec256",
        }), encoding="utf-8")
        if latest:
            (self.tmp / "certs" / domain / "latest.txt").write_text(rid, encoding="utf-8")
        return d

    def save_target(self, target):
        return deploy.api_deploy_target_save({"target": target})

    # ---------------- Ziele / Speicher / Maskierung ----------------

    def test_target_validation_masking_secrets_and_permissions(self):
        out = self.save_target(ssh_target())
        self.assertEqual(len(out["targets"]), 1)
        pub = out["targets"][0]
        self.assertTrue(pub["has_private_key"])
        self.assertNotIn("private_key", pub)
        self.assertEqual(pub["domains"], ["example.de"])
        self.assertEqual(pub["files"]["privkey"], "key.pem")
        raw = json.loads(deploy.TARGETS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(raw["targets"][0]["private_key"], SSH_KEY.strip())
        self.assertEqual(stat.S_IMODE(deploy.TARGETS_FILE.stat().st_mode), 0o600)

        # Bearbeiten ohne Schlüssel behält den gespeicherten Schlüssel; neuer Name wird übernommen.
        tid = pub["id"]
        edited = ssh_target(id=tid, name="Webserver 2", private_key="", public_key="")
        out2 = self.save_target(edited)
        self.assertEqual(out2["targets"][0]["name"], "Webserver 2")
        self.assertTrue(out2["targets"][0]["has_private_key"])
        raw = json.loads(deploy.TARGETS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(raw["targets"][0]["private_key"], SSH_KEY.strip())

        st = self.save_target(stalwart_target(name="Mail"))
        sp = next(t for t in st["targets"] if t["type"] == "stalwart")
        self.assertTrue(sp["has_token"])
        self.assertNotIn("token", sp)
        self.assertNotIn("password", sp)
        self.assertEqual(stat.S_IMODE(deploy.TARGETS_FILE.stat().st_mode), 0o600)

        # Passwort bleibt beim Bearbeiten ohne erneute Eingabe erhalten.
        basic = self.save_target(stalwart_target(name="Mail-PW", auth_mode="basic", username="admin",
                                                 password="pw-secret", token=""))
        bp = next(t for t in basic["targets"] if t["name"] == "Mail-PW")
        self.assertTrue(bp["has_password"])
        self.assertNotIn("password", bp)
        basic2 = self.save_target(stalwart_target(id=bp["id"], name="Mail-PW2", auth_mode="basic",
                                                  username="admin", password="", token=""))
        self.assertEqual(next(t for t in basic2["targets"] if t["id"] == bp["id"])["name"], "Mail-PW2")
        raw = json.loads(deploy.TARGETS_FILE.read_text(encoding="utf-8"))
        stored = next(t for t in raw["targets"] if t["id"] == bp["id"])
        self.assertEqual(stored["password"], "pw-secret")

        bad = [
            ssh_target(name=""),
            ssh_target(host="user@host"),
            ssh_target(remote_dir="relative/path"),
            ssh_target(remote_dir="/etc/../ssl"),
            ssh_target(private_key="kein Schlüssel"),
            ssh_target(private_key="-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----\n"),
            ssh_target(files={"fullchain": "x.pem", "privkey": "x.pem"}),
            ssh_target(user=""),
            stalwart_target(url="ftp://mail.example.de"),
            stalwart_target(url="https://user:pw@mail.example.de"),
            stalwart_target(auth_mode="basic", username="", password=""),
            stalwart_target(token=""),
            stalwart_target(type="unbekannt"),
        ]
        for target in bad:
            with self.assertRaises(UserError, msg=str(target)):
                self.save_target(target)

    def test_delete_target_removes_it_and_status(self):
        out = self.save_target(stalwart_target())
        tid = out["targets"][0]["id"]
        store = deploy.read_store()
        store["status"]["example.de|" + tid] = {"ts": 1, "ok": False, "message": "kaputt"}
        deploy._write_store(store)
        out2 = deploy.api_deploy_target_delete({"id": tid})
        self.assertEqual(out2["targets"], [])
        self.assertNotIn("example.de|" + tid, out2["status"])
        with self.assertRaises(UserError):
            deploy.api_deploy_target_delete({"id": tid})

    # ---------------- SSH/SCP ----------------

    def test_only_latest_certificate_and_ssh_transfer(self):
        self.make_cert("example.de", "20260101-120000", marker="OLD")
        self.make_cert("example.de", "20260102-120000", marker="NEW")
        out = self.save_target(ssh_target())
        tid = out["targets"][0]["id"]
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = list(cmd)
            seen["kw"] = kw
            sep = cmd.index("--")
            locals_ = cmd[sep + 1:-1]
            target = cmd[-1]
            seen["target"] = target
            seen["contents"] = {Path(p).name: Path(p).read_text(encoding="utf-8") for p in locals_}
            seen["modes"] = {Path(p).name: stat.S_IMODE(Path(p).stat().st_mode) for p in locals_}
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(deploy.shutil, "which", return_value="/usr/bin/scp"), \
                mock.patch.object(deploy.subprocess, "run", side_effect=fake_run):
            # Älteres Zertifikat wird abgelehnt; es wird nichts übertragen.
            with self.assertRaises(UserError) as cm:
                deploy.deploy_domain("example.de", cert_id="20260101-120000")
            self.assertIn("Nur das aktuellste Zertifikat", str(cm.exception))
            self.assertEqual(seen, {})

            res = deploy.api_deploy_run({"domain": "example.de", "cert_id": "20260102-120000", "target_id": tid})
        self.assertTrue(res["ok_all"], res)
        self.assertIn("1 von 1", res["info"])
        item = res["results"][0]
        self.assertTrue(item["ok"])
        self.assertEqual(item["cert_id"], "20260102-120000")
        self.assertIn("SCP", item["message"])

        cmd = seen["cmd"]
        self.assertEqual(cmd[0], "/usr/bin/scp")
        self.assertIn("BatchMode=yes", cmd)
        self.assertIn("StrictHostKeyChecking=accept-new", cmd)
        self.assertIn("UserKnownHostsFile=" + str(deploy.KNOWN_HOSTS_FILE), cmd)
        self.assertIn("IdentitiesOnly=yes", cmd)
        self.assertIn("PreferredAuthentications=publickey", cmd)
        self.assertIn("-P", cmd)
        self.assertIn("2222", cmd)
        self.assertEqual(seen["target"], "deploy@web.example.de:/etc/ssl/example.de/")
        self.assertFalse(any("ssh" == str(x) or str(x).endswith("/ssh") for x in cmd[:1]))
        self.assertFalse(any(x in ("systemctl", "reload", "restart") for x in cmd))
        self.assertEqual(set(seen["contents"]), {"full.pem", "key.pem", "cert.pem"})
        self.assertEqual(seen["contents"]["full.pem"], "FULLCHAIN NEW\n")
        self.assertEqual(seen["contents"]["key.pem"], "PRIVATE KEY NEW\n")
        self.assertEqual(seen["contents"]["cert.pem"], "CERT NEW\n")
        self.assertEqual(seen["modes"]["key.pem"], 0o600)
        self.assertEqual(seen["modes"]["full.pem"], 0o644)
        self.assertTrue(deploy.KNOWN_HOSTS_FILE.exists())
        self.assertEqual(stat.S_IMODE(deploy.KNOWN_HOSTS_FILE.stat().st_mode), 0o600)

        view = deploy.api_deploy_view({})
        st = view["status"]["example.de|" + tid]
        self.assertTrue(st["ok"])
        self.assertEqual(st["cert_id"], "20260102-120000")

    def test_ssh_error_mapping_and_missing_scp(self):
        self.make_cert()
        out = self.save_target(ssh_target())
        with mock.patch.object(deploy.shutil, "which", return_value="/usr/bin/scp"), \
                mock.patch.object(deploy.subprocess, "run", return_value=subprocess.CompletedProcess(
                    ["scp"], 1, "", "REMOTE HOST IDENTIFICATION HAS CHANGED!\n")):
            res = deploy.deploy_domain("example.de")
        self.assertFalse(res[0]["ok"])
        self.assertIn("Hostschlüssel hat sich geändert", res[0]["message"])
        self.assertIn(str(deploy.KNOWN_HOSTS_FILE), res[0]["message"])
        # Fehler ist im Status und als Ereignis sichtbar.
        view = deploy.api_deploy_view({})
        st = view["status"]["example.de|" + out["targets"][0]["id"]]
        self.assertFalse(st["ok"])
        events = state.read_events(10)
        self.assertTrue(any(e["kind"] == "deploy" and e["level"] == "bad" for e in events))

        with mock.patch.object(deploy.shutil, "which", return_value=None):
            res2 = deploy.deploy_domain("example.de")
        self.assertFalse(res2[0]["ok"])
        self.assertIn("OpenSSH-Client", res2[0]["message"])

        # Ohne zugeordnete aktive Ziele: klare Meldung.
        deploy.api_deploy_target_delete({"id": out["targets"][0]["id"]})
        with self.assertRaises(UserError) as cm:
            deploy.deploy_domain("example.de")
        self.assertIn("keine aktiven Bereitstellungsziele", str(cm.exception))

    # ---------------- Stalwart JMAP ----------------

    def test_stalwart_jmap_create_update_reload_and_replacement(self):
        self.make_cert("example.de", "20260101-120000", marker="OLD")
        self.make_cert("example.de", "20260102-120000", marker="NEW")
        out = self.save_target(stalwart_target())
        tid = out["targets"][0]["id"]
        calls = []
        known = {"cert-1"}
        ids = iter(["cert-1", "cert-2"])

        def fake_post(t, method_calls):
            calls.append((t, method_calls))
            method, args, cid = method_calls[0]
            if method == "x:Certificate/set":
                if "create" in args:
                    rid = next(ids)
                    return {"methodResponses": [[method, {"created": {"netcuptool": {"id": rid}}}, cid]]}
                rid = next(iter(args["update"]))
                if rid in known:
                    return {"methodResponses": [[method, {"updated": {rid: None}}, cid]]}
                return {"methodResponses": [[method, {"notUpdated": {rid: {"type": "notFound"}}}, cid]]}
            if method == "x:Action/set":
                return {"methodResponses": [[method, {"created": {"reload": {"id": "action-1"}}}, cid]]}
            raise AssertionError(method)

        with mock.patch.object(deploy, "_jmap_post", side_effect=fake_post):
            res1 = deploy.deploy_domain("example.de")
            self.assertTrue(res1[0]["ok"], res1)
            self.assertIn("angelegt", res1[0]["message"])
            self.assertIn("neu geladen", res1[0]["message"])
            self.assertEqual(len(calls), 2)
            create_call = calls[0][1][0]
            payload = create_call[1]["create"]["netcuptool"]
            self.assertEqual(payload["certificate"], {"@type": "Text", "value": "FULLCHAIN NEW\n"})
            self.assertEqual(payload["privateKey"], {"@type": "Text", "secret": "PRIVATE KEY NEW\n"})
            self.assertEqual(calls[1][1][0][0], "x:Action/set")
            self.assertEqual(calls[1][1][0][1]["create"]["reload"]["@type"], "ReloadTlsCertificates")
            self.assertEqual(deploy.read_store()["remote"][tid]["example.de"], "cert-1")

            # Zweiter Lauf aktualisiert dasselbe Stalwart-Objekt.
            calls.clear()
            res2 = deploy.deploy_domain("example.de")
            self.assertTrue(res2[0]["ok"], res2)
            self.assertIn("aktualisiert", res2[0]["message"])
            self.assertIn("cert-1", calls[0][1][0][1]["update"])
            self.assertEqual(len(calls), 2)

            # Objekt wurde in Stalwart gelöscht -> notFound, dann neu anlegen.
            known.clear()
            calls.clear()
            res3 = deploy.deploy_domain("example.de")
            self.assertTrue(res3[0]["ok"], res3)
            self.assertIn("angelegt", res3[0]["message"])
            self.assertIn("cert-2", res3[0]["message"])
            self.assertEqual(deploy.read_store()["remote"][tid]["example.de"], "cert-2")
            self.assertEqual([c[1][0][0] for c in calls], ["x:Certificate/set", "x:Certificate/set", "x:Action/set"])

            # Reload deaktivierbar; gespeicherter Token bleibt beim Bearbeiten erhalten.
            known.add("cert-2")
            edit = stalwart_target(id=tid, name="Mailserver 2", token="", reload=False)
            saved = deploy.api_deploy_target_save({"target": edit})
            self.assertFalse(next(t for t in saved["targets"] if t["id"] == tid)["reload"])
            raw = json.loads(deploy.TARGETS_FILE.read_text(encoding="utf-8"))
            self.assertEqual(next(t for t in raw["targets"] if t["id"] == tid)["token"], "SUPERSECRETTOKEN")
            calls.clear()
            with mock.patch.object(deploy, "_jmap_post", side_effect=fake_post):
                res4 = deploy.deploy_domain("example.de")
            self.assertTrue(res4[0]["ok"], res4)
            self.assertIn("deaktiviert", res4[0]["message"])
            self.assertEqual([c[1][0][0] for c in calls], ["x:Certificate/set"])

    def test_stalwart_jmap_http_endpoint_auth_payload_and_redaction(self):
        self.make_cert()
        out = self.save_target(stalwart_target(url="https://mail.example.de/jmap/"))
        tid = out["targets"][0]["id"]
        raw_store = deploy.read_store()
        target = raw_store["targets"][0]

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"methodResponses": []}'

        with mock.patch.object(deploy.urllib.request, "urlopen", return_value=FakeResp()) as uo:
            deploy._jmap_post(target, [["x:Certificate/set", {}, "c1"]])
        req = uo.call_args[0][0]
        self.assertEqual(req.full_url, "https://mail.example.de/jmap/")
        self.assertEqual(req.get_header("Authorization"), "Bearer SUPERSECRETTOKEN")
        body = json.loads(req.data.decode("utf-8"))
        self.assertEqual(body["using"], ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"])
        self.assertEqual(body["methodCalls"], [["x:Certificate/set", {}, "c1"]])

        # Basic-Auth und Endpunkt ohne /jmap-Pfad
        basic = dict(target, auth_mode="basic", username="admin", password="pw-geheim")
        with mock.patch.object(deploy.urllib.request, "urlopen", return_value=FakeResp()) as uo:
            deploy._jmap_post(basic, [])
        req = uo.call_args[0][0]
        self.assertEqual(req.full_url, "https://mail.example.de/jmap/")
        self.assertEqual(req.get_header("Authorization"),
                         "Basic " + base64.b64encode(b"admin:pw-geheim").decode("ascii"))

        # Fehlerantworten werden ausgewertet und Secrets/PEM-Blöcke nicht an den Benutzer weitergegeben.
        def fake_post(t, calls):
            return {"methodResponses": [["error", {"type": "forbidden", "description": "kein Recht"}, "c1"]]}
        with mock.patch.object(deploy, "_jmap_post", side_effect=fake_post):
            res = deploy.deploy_domain("example.de")
        self.assertFalse(res[0]["ok"])
        self.assertIn("kein Recht", res[0]["message"])
        self.assertEqual(deploy.read_store()["status"]["example.de|" + tid]["ok"], False)

        text = deploy._redact_text(
            "token=SUPERSECRETTOKEN pw-geheim " + SSH_KEY + ' "secret": "SOGEHEIM"',
            {"token": "SUPERSECRETTOKEN", "password": "pw-geheim", "private_key": SSH_KEY})
        self.assertNotIn("SUPERSECRETTOKEN", text)
        self.assertNotIn("pw-geheim", text)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", text)
        self.assertNotIn("SOGEHEIM", text)

    # ---------------- Automatik / Backup ----------------

    def test_auto_deploy_selection_and_error_visibility(self):
        self.make_cert()
        ok_id = self.save_target(ssh_target(name="Aktiv", domains=["example.de"]))["targets"][0]["id"]
        self.save_target(ssh_target(name="Pausiert", enabled=False, domains=["example.de"]))
        self.save_target(ssh_target(name="Andere Domain", domains=["other.de"]))
        tried = []

        def fake_one(t, domain, cert_dir, meta):
            tried.append(t["name"])
            if t["id"] == ok_id:
                return "ok"
            raise NetcupError("Ziel nicht erreichbar")

        with mock.patch.object(deploy, "_deploy_one", side_effect=fake_one):
            res = deploy.auto_deploy("example.de")
        self.assertEqual(tried, ["Aktiv"])
        self.assertEqual(len(res), 1)
        self.assertTrue(res[0]["ok"])

        # Fehler bei der Automatik werden als Ergebnis + Ereignis + Status sichtbar, nicht geworfen.
        with mock.patch.object(deploy, "_deploy_one", side_effect=NetcupError("Ziel nicht erreichbar")):
            res2 = deploy.auto_deploy("example.de")
        self.assertEqual(len(res2), 1)
        self.assertFalse(res2[0]["ok"])
        self.assertIn("Ziel nicht erreichbar", res2[0]["message"])
        view = deploy.api_deploy_view({})
        st = view["status"]["example.de|" + ok_id]
        self.assertFalse(st["ok"])
        self.assertIn("Ziel nicht erreichbar", st["message"])
        self.assertTrue(any(e["kind"] == "deploy" and e["level"] == "bad" and "Ziel nicht erreichbar" in e["text"]
                            for e in state.read_events(20)))

    def test_issue_triggers_auto_deploy_and_failure_does_not_break_certificate(self):
        pem = (b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
               b"-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n")

        class FakeBackend:
            def load(self): return [], "Test"
            def close(self): pass

        class FakeAcmeKey:
            jwk = {"kty": "EC"}
            thumb = "thumb"
            def __init__(self, path):
                self.path = str(path)

        class FakeAcme:
            def __init__(self, directory, key):
                self.directory = {"newAccount": "https://acme.test/new-account",
                                  "newOrder": "https://acme.test/new-order",
                                  "newNonce": "https://acme.test/nonce"}
                self.dir = self.directory
                self.kid = None
                self.key = key

            def post(self, url, payload, jwk=False):
                if url == self.directory["newAccount"]:
                    self.kid = "https://acme.test/acct/1"
                    return 201, {"location": self.kid}, b""
                if url == self.directory["newOrder"]:
                    return 201, {"location": "https://acme.test/order/1"}, json.dumps(
                        {"authorizations": [], "finalize": "https://acme.test/finalize/1"}).encode()
                if url == "https://acme.test/finalize/1":
                    return 200, {}, b""
                if url == "https://acme.test/order/1":
                    return 200, {}, json.dumps({"status": "valid",
                                                "certificate": "https://acme.test/cert/1"}).encode()
                if url == "https://acme.test/cert/1":
                    return 200, {}, pem
                raise AssertionError(url)

        def fake_openssl(args, data=None):
            if args[0] == "req":
                return b"csr-der"
            if args[0] == "x509":
                return b"notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Apr  1 00:00:00 2026 GMT\nserial=123\n"
            raise AssertionError(args)

        def fake_gen_key(path, kind):
            Path(path).write_text("mock-key", encoding="utf-8")

        p = {
            "domain": "example.de", "names": ["example.de"],
            "s": {"acme_email": "", "acme_ca": "letsencrypt", "acme_directory": "", "key_type": "ec256",
                  "acme_ttl": "300", "dns_check": "wait", "dns_wait": "0", "dns_interval": "2"},
            "payload": {"provider": "ipv64"}, "insecure": False, "timeout": 30,
        }
        patches = [
            mock.patch.object(acme, "opened", lambda pl: FakeBackend()),
            mock.patch.object(acme, "gen_key", fake_gen_key),
            mock.patch.object(acme, "AcmeKey", FakeAcmeKey),
            mock.patch.object(acme, "Acme", FakeAcme),
            mock.patch.object(acme, "openssl", fake_openssl),
        ]
        for pch in patches:
            pch.start()
            self.addCleanup(pch.stop)

        auto = mock.Mock(return_value=[{"ok": True, "target_name": "Mailserver", "message": "gespeichert"}])
        with mock.patch.object(deploy, "auto_deploy", auto):
            job = {"state": "running", "log": [], "result": None, "error": None, "domain": "example.de"}
            acme.run_issue(job, p)
        self.assertEqual(job["state"], "ok", job)
        rid = job["result"]["id"]
        self.assertTrue((self.tmp / "certs" / "example.de" / rid / "fullchain.pem").is_file())
        auto.assert_called_once_with("example.de", cert_id=rid)
        self.assertEqual(job["deploy"][0]["ok"], True)
        self.assertTrue(any("Bereitstellung an Mailserver" in line for line in job["log"]))

        # Fehler der automatischen Bereitstellung brechen die Ausstellung nicht ab.
        other = dict(p, domain="other.de", names=["other.de"])
        auto2 = mock.Mock(side_effect=RuntimeError("Deployment kaputt"))
        with mock.patch.object(deploy, "auto_deploy", auto2):
            job2 = {"state": "running", "log": [], "result": None, "error": None, "domain": "other.de"}
            acme.run_issue(job2, other)
        self.assertEqual(job2["state"], "ok", job2)
        self.assertIsNotNone(job2["result"])
        self.assertFalse(job2["deploy"][0]["ok"])
        self.assertEqual(job2["deploy"][0]["message"], "Interner Fehler – bitte Protokoll prüfen.")
        self.assertNotIn("Deployment kaputt", "\n".join(job2["log"]))
        self.assertTrue(any("fehlgeschlagen" in line for line in job2["log"]))

    def test_backup_includes_target_configuration(self):
        self.save_target(stalwart_target())
        deploy.KNOWN_HOSTS_FILE.write_text("mail.example.de ssh-ed25519 AAAA\n", encoding="utf-8")
        names = [rel for rel, _ in backup._collect_files(False)]
        self.assertIn("targets.json", names)
        self.assertIn("deploy_known_hosts", names)
        self.assertTrue(backup._allowed_path("targets.json"))
        self.assertTrue(backup._allowed_path("deploy_known_hosts"))


if __name__ == "__main__":
    unittest.main()
