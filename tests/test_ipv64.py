"""Tests für Multi-Provider-Basis und IPv64.net-Backend (ohne echtes Netz)."""
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

os.environ["NETCUPTOOL_HOME"] = tempfile.mkdtemp(prefix="nctool-test-")

from netcup_tool import acme, api, backends, config, ipv64_api, providers, schedule, state  # noqa: E402
from netcup_tool.errors import ApiError  # noqa: E402
from netcup_tool.ipv64_api import Ipv64Backend  # noqa: E402
from netcup_tool.records import normalize_record  # noqa: E402
from netcup_tool.zonefile import txt_rdata  # noqa: E402


class MockState:
    def __init__(self):
        self.records = []
        self.calls = []
        self.fail_once = set()
        self.fail_always = set()
        self.stale_delete = set()
        self.next_id = 100


STATE = MockState()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, obj=None):
        raw = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(status)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def _auth(self):
        if self.headers.get("Authorization") != "Bearer secret":
            self._json(401, {"detail": "Unauthorized"})
            return False
        return True

    def _parts(self):
        u = urllib.parse.urlparse(self.path)
        return u.path, urllib.parse.parse_qs(u.query)

    def _domain_records(self, path):
        return path.startswith("/api/v2/domains/example.de/records")

    def do_GET(self):
        if not self._auth():
            return
        path, _ = self._parts()
        if self._domain_records(path):
            return self._json(200, {"data": [dict(r) for r in STATE.records]})
        self._json(404, {"detail": "Not Found"})

    def do_POST(self):
        if not self._auth():
            return
        path, _ = self._parts()
        if not self._domain_records(path):
            return self._json(404, {"detail": "Not Found"})
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        STATE.calls.append(("POST", body))
        content = body.get("content", "")
        if content in STATE.fail_once:
            STATE.fail_once.discard(content)
            return self._json(422, {"detail": "vorübergehend abgelehnt"})
        if content in STATE.fail_always:
            return self._json(422, {"detail": "dauerhaft abgelehnt"})
        prefix = body.get("prefix", "")
        typ = body.get("type", "")
        if any(r["prefix"] == prefix and r["type"] == typ and r["content"] == content for r in STATE.records):
            return self._json(409, {"detail": "dns record already there", "code": "record_exists"})
        if any(r["prefix"] == prefix and ((r["type"] == "CNAME") != (typ == "CNAME")) for r in STATE.records):
            return self._json(409, {"detail": "cname conflict", "code": "cname_conflict"})
        rec = {"id": STATE.next_id, "prefix": prefix, "type": typ, "content": content,
               "ttl": 60, "state": "active"}
        STATE.next_id += 1
        STATE.records.append(rec)
        self._json(201, {"data": rec})

    def do_DELETE(self):
        if not self._auth():
            return
        path, q = self._parts()
        STATE.calls.append(("DELETE", path, q))
        if path.startswith("/api/v2/records/"):
            rid = int(path.rsplit("/", 1)[1])
            if rid in STATE.fail_once:
                STATE.fail_once.discard(rid)
                return self._json(422, {"detail": "Löschen vorübergehend abgelehnt"})
            if rid in STATE.fail_always:
                return self._json(422, {"detail": "Löschen dauerhaft abgelehnt"})
            if rid in STATE.stale_delete:
                STATE.stale_delete.discard(rid)
                return self._json(204)   # Erfolg gemeldet, Record bleibt (z. B. verzoegerte Sicht)
            old = len(STATE.records)
            STATE.records = [r for r in STATE.records if r["id"] != rid]
            return self._json(204) if len(STATE.records) < old else self._json(404, {"detail": "Not Found"})
        if self._domain_records(path):
            typ = (q.get("type") or [""])[0]
            prefix = (q.get("prefix") or [""])[0]
            content = (q.get("content") or [""])[0]
            before = len(STATE.records)
            STATE.records = [r for r in STATE.records if not (
                r["type"] == typ and r["prefix"] == prefix and r["content"] == content)]
            return self._json(204) if len(STATE.records) < before else self._json(404, {"detail": "Not Found"})
        self._json(404, {"detail": "Not Found"})


@contextmanager
def isolated_config(env=None, raw_domains=None):
    tmp = Path(tempfile.mkdtemp(prefix="nctool-cfg-"))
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


class Ipv64Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.old_api = ipv64_api.IPV64_API
        ipv64_api.IPV64_API = f"http://127.0.0.1:{cls.server.server_address[1]}/api/v2"

    @classmethod
    def tearDownClass(cls):
        ipv64_api.IPV64_API = cls.old_api
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        STATE.records = [
            {"id": 1, "prefix": "", "type": "A", "content": "192.0.2.1", "ttl": 60, "state": "active"},
            {"id": 2, "prefix": "www", "type": "TXT", "content": "hello", "ttl": 60, "state": "active"},
            {"id": 3, "prefix": "cdn", "type": "CNAME", "content": "cdn.example.net", "ttl": 60, "state": "cdn_record"},
        ]
        STATE.calls = []
        STATE.fail_once = set()
        STATE.fail_always = set()
        STATE.stale_delete = set()
        STATE.next_id = 100

    def backend(self, key="secret"):
        be = Ipv64Backend({"apikey": key})
        be.open("example.de")
        return be

    def test_provider_metadata_and_profile_migration(self):
        self.assertEqual(providers.normalize_provider(None, "cloud"), "netcup-cloud")
        self.assertEqual(providers.normalize_provider("legacy"), "netcup-legacy")
        self.assertEqual(providers.normalize_provider("ipv64"), "ipv64")
        meta = providers.provider_meta("ipv64")
        self.assertFalse(meta["ttl_matters"])
        self.assertFalse(meta["atomic"])
        self.assertNotIn("DS", meta["supported"])
        self.assertIn("TLSA", meta["supported"])
        tmp = Path(tempfile.mkdtemp()) / "domains.json"
        old_file = config.DOMAINS_FILE
        try:
            config.DOMAINS_FILE = tmp
            tmp.write_text(json.dumps({"domains": [
                {"domain": "example.de", "api": "legacy", "customer": "123", "apikey": "K", "apipassword": "P"}]}))
            doms = config.read_domains()
            self.assertEqual(doms["example.de"]["provider"], "netcup-legacy")
            self.assertEqual(doms["example.de"]["customer"], "123")
            config.write_domains(doms, save_key=False)
            raw = json.loads(tmp.read_text())
            self.assertEqual(raw["domains"][0]["provider"], "netcup-legacy")
            self.assertEqual(raw["domains"][0]["customer"], "123")
            self.assertNotIn("apikey", raw["domains"][0])
            self.assertNotIn("apipassword", raw["domains"][0])
        finally:
            config.DOMAINS_FILE = old_file

    def test_load_normalizes_records_and_locks_cdn(self):
        STATE.records.append({"id": 4, "prefix": "quoted", "type": "TXT", "content": '"schon-quotiert"',
                              "ttl": 60, "state": "active"})
        be = self.backend()
        recs, info = be.load()
        self.assertEqual(len(recs), 4)
        self.assertIn("TTL fest 60", info)
        by_type = {(r["name"], r["type"]): r for r in recs}
        self.assertIn(("@", "A"), by_type)
        self.assertEqual(by_type[("www", "TXT")]["rdata"], '"hello"')
        self.assertEqual(by_type[("quoted", "TXT")]["rdata"], '"schon-quotiert"')
        self.assertTrue(by_type[("cdn", "CNAME")].get("immutable"))

    def test_variants(self):
        be = self.backend()
        self.assertEqual(be.variants({"type": "TXT", "rdata": '"abc"'})[0], "abc")
        self.assertEqual(be.variants({"type": "CNAME", "rdata": "ziel.example.net."}),
                         ["ziel.example.net", "ziel.example.net."])
        self.assertEqual(be.variants({"type": "MX", "rdata": "10 mail.example.net."}),
                         ["10 mail.example.net", "10 mail.example.net."])
        self.assertEqual(be.variants({"type": "SRV", "rdata": "1 2 443 ziel.example.net."})[0],
                         "1 2 443 ziel.example.net")

    def test_create_conflict_no_variant_and_delete_by_id(self):
        be = self.backend()
        rec = normalize_record({"hostname": "_acme-challenge", "type": "TXT", "ttl": 300,
                                "rdata": "token123"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "ok", info)
        post = [c for c in STATE.calls if c[0] == "POST"][0][1]
        self.assertEqual(post, {"type": "TXT", "prefix": "_acme-challenge", "content": "token123"})
        # erneutes Anlegen trifft auf 409: kein quotierter Varianten-Zweitschrift, keine Duplikate
        STATE.calls = []
        be2 = self.backend()
        results2, _ = backends.apply_changes(be2, [rec], [])
        self.assertEqual(len([c for c in STATE.calls if c[0] == "POST"]), 1)
        self.assertEqual(len([r for r in STATE.records if r["prefix"] == "_acme-challenge"]), 1)
        self.assertEqual(results2[0]["status"], "ok")   # Soll-Zustand ist bereits erreicht
        # CNAME-Konflikt bleibt eine offene Differenz -> Fehler pro Zeile mit HTTP 409
        STATE.calls = []
        be3 = self.backend()
        conflict = normalize_record({"hostname": "cdn", "type": "A", "ttl": 60, "rdata": "203.0.113.9"}, "example.de")
        results3, info3 = backends.apply_changes(be3, [conflict], [])
        self.assertEqual(results3[0]["status"], "error")
        self.assertIn("HTTP 409", results3[0]["message"])
        posts3 = [c[1] for c in STATE.calls if c[0] == "POST"]
        self.assertEqual(len(posts3), 2)   # erster Versuch + einmaliges Nachziehen, jeweils ohne Varianten-Fallback
        self.assertEqual([p["content"] for p in posts3], ["203.0.113.9", "203.0.113.9"])
        self.assertFalse(any(r["prefix"] == "cdn" and r["type"] == "A" for r in STATE.records))
        self.assertIn("0 von 1", info3)
        # löschen über geladene ID
        be4 = self.backend()
        recs, _ = be4.load()
        target = [r for r in recs if r["name"] == "_acme-challenge"][0]
        STATE.calls = []
        res, info = backends.apply_changes(be4, [], [target])
        self.assertEqual(res, [])
        self.assertFalse(any(r["prefix"] == "_acme-challenge" for r in STATE.records))
        self.assertIn("1 Einträge gelöscht", info)
        self.assertEqual(len([c for c in STATE.calls if c[0] == "DELETE"]), 1)

    def test_txt_variant_fallback_and_load_equivalence(self):
        STATE.fail_once.add("fallback-txt")
        be = self.backend()
        rec = normalize_record({"hostname": "_acme-challenge", "type": "TXT", "ttl": 300,
                                "rdata": "fallback-txt"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "ok", info)
        posts = [c[1] for c in STATE.calls if c[0] == "POST"]
        self.assertEqual([p["content"] for p in posts], ["fallback-txt", '"fallback-txt"'])
        self.assertEqual(be.last_errors, [])

    def test_auto_reconcile_retries_failed_create_once(self):
        STATE.fail_once.add("203.0.113.5")
        be = self.backend()
        rec = normalize_record({"hostname": "retry", "type": "A", "ttl": 300,
                                "rdata": "203.0.113.5"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "ok", info)
        posts = [c[1] for c in STATE.calls if c[0] == "POST"]
        self.assertEqual([p["content"] for p in posts], ["203.0.113.5", "203.0.113.5"])
        self.assertTrue(any(r["rdata"] == "203.0.113.5" and r["name"] == "retry" for r in be.last_loaded))
        self.assertEqual(be.last_errors, [])

    def test_auto_reconcile_does_not_repeat_successful_step(self):
        STATE.fail_once.add("203.0.113.8")
        be = self.backend()
        good = normalize_record({"hostname": "good", "type": "A", "ttl": 300, "rdata": "203.0.113.7"}, "example.de")
        bad = normalize_record({"hostname": "bad", "type": "A", "ttl": 300, "rdata": "203.0.113.8"}, "example.de")
        results, info = backends.apply_changes(be, [good, bad], [])
        self.assertEqual([r["status"] for r in results], ["ok", "ok"], info)
        posts = [c[1] for c in STATE.calls if c[0] == "POST"]
        self.assertEqual([p["prefix"] for p in posts], ["good", "bad", "bad"])
        self.assertEqual(len([r for r in STATE.records if r["prefix"] == "good"]), 1)
        self.assertEqual(len([r for r in STATE.records if r["prefix"] == "bad"]), 1)

    def test_auto_reconcile_reports_remaining_create_error(self):
        STATE.fail_always.add("203.0.113.10")
        be = self.backend()
        rec = normalize_record({"hostname": "broken", "type": "A", "ttl": 300, "rdata": "203.0.113.10"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "error")
        self.assertIn("HTTP 422", results[0]["message"])
        self.assertEqual(len([c for c in STATE.calls if c[0] == "POST"]), 2)
        self.assertFalse(any(r["name"] == "broken" for r in be.last_loaded))
        self.assertIn("0 von 1", info)

    def test_auto_reconcile_reports_remaining_delete_error(self):
        STATE.fail_always.add(1)
        be = self.backend()
        recs, _ = be.load()
        target = [r for r in recs if r["id"] == 1][0]
        results, info = backends.apply_changes(be, [], [target])
        self.assertEqual(results, [])
        self.assertTrue(be.last_errors)
        self.assertIn("Löschen fehlgeschlagen", be.last_errors[0])
        self.assertTrue(any(r["id"] == 1 for r in be.last_loaded))
        self.assertEqual(len([c for c in STATE.calls if c[0] == "DELETE"]), 2)

    def test_auto_reconcile_retries_failed_delete(self):
        STATE.fail_once.add(1)
        be = self.backend()
        recs, _ = be.load()
        target = [r for r in recs if r["id"] == 1][0]
        backends.apply_changes(be, [], [target])
        self.assertEqual(be.last_errors, [])
        self.assertFalse(any(r["id"] == 1 for r in STATE.records))

    def test_api_settings_lists_provider_and_masks_keys(self):
        old_file = config.DOMAINS_FILE
        tmp = Path(tempfile.mkdtemp())
        try:
            config.DOMAINS_FILE = tmp / "domains.json"
            config.DOMAINS_FILE.write_text(json.dumps({"domains": [
                {"domain": "example.de", "api": "legacy", "customer": "123", "apikey": "K", "apipassword": "P"}]}))
            data = api.api_settings_get({})
            ids = [p["id"] for p in data["providers"]]
            self.assertEqual(ids, ["netcup-cloud", "netcup-legacy", "ipv64", "technitium"])
            ipv = next(p for p in data["providers"] if p["id"] == "ipv64")
            self.assertFalse(ipv["ttl_matters"])
            self.assertFalse(ipv["atomic"])
            self.assertEqual([f["key"] for f in ipv["fields"]], ["apikey"])
            self.assertTrue(ipv["fields"][0]["secret"])
            dom = data["domains"][0]
            self.assertEqual(dom["provider"], "netcup-legacy")
            self.assertTrue(dom["has_key"])
            self.assertEqual(dom["customer"], "123")
            self.assertEqual(dom["apikey"], "")   # save_key aus -> kein Geheimnis an das Frontend
        finally:
            config.DOMAINS_FILE = old_file

    def test_api_records_check_uses_provider_types(self):
        out = api.api_records_check({"provider": "ipv64", "domain": "example.de", "records": [
            {"hostname": "www", "type": "A", "ttl": 60, "rdata": "192.0.2.1"},
            {"hostname": "_dmarc", "type": "TXT", "ttl": 60, "rdata": "v=DMARC1; p=none"},
            {"hostname": "x", "type": "DS", "ttl": 60, "rdata": "1 2 3 4"},
            {"hostname": "_sip._tcp", "type": "SRV", "ttl": 60, "rdata": "1 2 443 sip.example.de"},
            {"hostname": "www", "type": "CAA", "ttl": 60, "rdata": '0 issue "letsencrypt.org"'},
        ]})
        errs = [r["error"] for r in out["records"]]
        self.assertEqual(errs[0], "")
        self.assertEqual(errs[1], "")
        self.assertIn("nicht unterstützt", errs[2])
        self.assertEqual(errs[3], "")
        self.assertEqual(errs[4], "")

    def test_api_records_apply_observes_final_state(self):
        STATE.fail_once.add("203.0.113.30")
        domain = "example.de"
        payload = {
            "provider": "ipv64", "apikey": "secret", "domain": domain,
            "base": [{"hostname": "@", "type": "A", "ttl": 60, "rdata": "192.0.2.1"}],
            "records": [
                {"hostname": "@", "type": "A", "ttl": 60, "rdata": "192.0.2.1"},
                {"hostname": "fresh", "type": "A", "ttl": 999, "rdata": "203.0.113.30"},
            ],
        }
        res = api.api_records_apply(payload)
        self.assertEqual([r["status"] for r in res["results"]], ["same", "ok"], res)
        self.assertEqual(res["errors"], [])
        self.assertEqual(res["created"], 1)
        self.assertIn("1 Einträge angelegt", res["info"])
        snap = state._read(domain)["snapshot"]
        self.assertTrue(any(r["name"] == "fresh" and r["type"] == "A" and r["rdata"] == "203.0.113.30"
                            for r in snap), snap)
        self.assertEqual(len([r for r in STATE.records if r["prefix"] == "fresh"]), 1)

    def test_auto_reconcile_does_not_repeat_successful_delete(self):
        STATE.stale_delete.add(1)
        be = self.backend()
        recs, _ = be.load()
        target = [r for r in recs if r["id"] == 1][0]
        backends.apply_changes(be, [], [target])
        # genau ein DELETE-Versuch; der offen gebliebene Record wird als Differenz gemeldet
        self.assertEqual(len([c for c in STATE.calls if c[0] == "DELETE"]), 1)
        self.assertTrue(be.last_errors)
        self.assertTrue(any(r["id"] == 1 for r in be.last_loaded))

    def test_per_domain_settings_roundtrip_and_global_fallback(self):
        env = dict(config.SETTINGS_DEFAULTS, timeout="77", default_ttl="600", insecure="0",
                   acme_email="global@example.de", acme_ca="staging", key_type="rsa2048",
                   acme_ttl="600", dns_check="wait", dns_wait="450", dns_interval="5", save_key="1")
        with isolated_config(env, [{"domain": "example.de", "provider": "ipv64", "apikey": "K"}]):
            old = config.read_domains()["example.de"]
            self.assertEqual(old["timeout"], "77")
            self.assertEqual(old["acme_email"], "global@example.de")
            self.assertEqual(old["acme_ca"], "staging")
            prof_a = {"domain": "example.de", "provider": "ipv64", "apikey": "K", "timeout": "45",
                      "default_ttl": "1200", "insecure": "1", "acme_email": "a@example.de",
                      "acme_ca": "custom", "acme_directory": "https://acme.example.test/directory",
                      "key_type": "ec384", "acme_ttl": "120", "dns_check": "wait", "dns_wait": "300",
                      "dns_interval": "3"}
            prof_b = {"domain": "other.de", "provider": "netcup-cloud", "apikey": "K2",
                      "timeout": "90", "acme_email": "b@example.de", "acme_ca": "letsencrypt",
                      "key_type": "rsa3072"}
            api.api_settings_save({"settings": {"domain": "example.de", "save_key": True}, "profile": prof_a})
            api.api_settings_save({"settings": {"domain": "other.de", "save_key": True}, "profile": prof_b})
            doms = config.read_domains()
            self.assertEqual(doms["example.de"]["acme_email"], "a@example.de")
            self.assertEqual(doms["example.de"]["acme_ca"], "custom")
            self.assertEqual(doms["example.de"]["timeout"], "45")
            self.assertEqual(doms["example.de"]["insecure"], "1")
            self.assertEqual(doms["other.de"]["acme_email"], "b@example.de")
            self.assertEqual(doms["other.de"]["acme_ca"], "letsencrypt")
            self.assertEqual(doms["other.de"]["timeout"], "90")
            self.assertEqual(doms["other.de"]["default_ttl"], "600")   # fehlt im Profil -> globaler Wert bleibt
            self.assertEqual(config.read_env()["timeout"], "77")       # globale Werte unverändert
            self.assertEqual(config.read_env()["acme_email"], "global@example.de")
            listed = {x["domain"]: x for x in api.api_settings_get({})["domains"]}
            self.assertEqual(listed["example.de"]["acme_email"], "a@example.de")
            self.assertEqual(listed["example.de"]["default_ttl"], "1200")
            self.assertEqual(listed["other.de"]["timeout"], "90")
            self.assertEqual(listed["other.de"]["acme_directory"], "")

    def test_legacy_env_migration_preserves_global_settings_per_domain(self):
        with isolated_config(None, None):
            config.ENV_FILE.write_text("\n".join([
                "NCTOOL_DOMAIN=legacy.de", "NCTOOL_API=legacy", "NCTOOL_CUSTOMER=123",
                "NCTOOL_APIKEY=K", "NCTOOL_APIPASSWORD=P", "NCTOOL_SAVE_KEY=1",
                "NCTOOL_TIMEOUT=66", "NCTOOL_DEFAULT_TTL=4321", "NCTOOL_INSECURE=1",
                "NCTOOL_ACME_EMAIL=legacy@example.de", "NCTOOL_ACME_CA=staging",
                "NCTOOL_KEY_TYPE=rsa3072", "NCTOOL_ACME_TTL=900", "NCTOOL_DNS_CHECK=wait",
                "NCTOOL_DNS_WAIT=700", "NCTOOL_DNS_INTERVAL=7",
            ]) + "\n", encoding="utf-8")
            data = api.api_settings_get({})
            self.assertEqual([d["domain"] for d in data["domains"]], ["legacy.de"])
            dom = data["domains"][0]
            self.assertEqual(dom["provider"], "netcup-legacy")
            self.assertEqual(dom["customer"], "123")
            self.assertEqual(dom["apikey"], "")
            self.assertEqual(dom["apipassword"], "")
            self.assertTrue(dom["has_apikey"])
            self.assertTrue(dom["has_apipassword"])
            self.assertTrue(dom["has_key"])
            self.assertEqual(dom["timeout"], "66")
            self.assertEqual(dom["default_ttl"], "4321")
            self.assertEqual(dom["insecure"], "1")
            self.assertEqual(dom["acme_email"], "legacy@example.de")
            self.assertEqual(dom["acme_ca"], "staging")
            self.assertEqual(dom["key_type"], "rsa3072")
            self.assertEqual(dom["acme_ttl"], "900")
            self.assertEqual(dom["dns_check"], "wait")
            self.assertEqual(dom["dns_wait"], "700")
            self.assertEqual(dom["dns_interval"], "7")
            stored = json.loads(config.DOMAINS_FILE.read_text(encoding="utf-8"))["domains"][0]
            self.assertEqual(stored["acme_email"], "legacy@example.de")
            self.assertEqual(stored["timeout"], "66")
            self.assertEqual(stored["apikey"], "K")
            self.assertEqual(stored["apipassword"], "P")

    def test_schedule_and_acme_use_domain_settings_with_global_fallback(self):
        env = dict(config.SETTINGS_DEFAULTS, timeout="77", default_ttl="600", insecure="0",
                   acme_email="global@example.de", acme_ca="staging", key_type="rsa2048",
                   acme_ttl="600", dns_check="wait", dns_wait="450", dns_interval="5", save_key="1")
        raw = [{"domain": "example.de", "provider": "ipv64", "apikey": "K", "timeout": "33",
                "default_ttl": "1800", "insecure": "1", "acme_email": "a@example.de",
                "acme_ca": "custom", "acme_directory": "https://acme.example.test/directory",
                "key_type": "ec384", "acme_ttl": "120", "dns_check": "wait", "dns_wait": "321",
                "dns_interval": "4"}]
        with isolated_config(env, raw):
            c = schedule.conn("example.de")
            self.assertEqual(c["timeout"], "33")
            self.assertTrue(c["insecure"])
            self.assertEqual(c["default_ttl"], "1800")
            self.assertEqual(c["acme_email"], "a@example.de")
            self.assertEqual(c["acme_ca"], "custom")
            self.assertEqual(c["acme_directory"], "https://acme.example.test/directory")
            schedule.set_transport("example.de")
            self.assertTrue(schedule.STATE.insecure)
            self.assertEqual(schedule.STATE.timeout, 33)
            schedule.set_transport()
            self.assertFalse(schedule.STATE.insecure)
            self.assertEqual(schedule.STATE.timeout, 77)
            info = api.api_acme_info({"domain": "example.de"})
            self.assertEqual(info["directory"], "https://acme.example.test/directory")
            tpl = api.api_caa_template({"domain": "example.de", "name": "iodef"})
            self.assertEqual(tpl["rows"][0]["value"], "mailto:a@example.de")
            with mock.patch.object(acme.shutil, "which", return_value="/usr/bin/openssl"):
                p = acme.cert_params({"domain": "example.de", "apex": True, "wildcard": False,
                                      "extra": "", "provider": "ipv64"})
                self.assertEqual(p["s"]["acme_email"], "a@example.de")
                self.assertEqual(p["s"]["acme_ca"], "custom")
                self.assertEqual(p["s"]["acme_directory"], "https://acme.example.test/directory")
                self.assertEqual(p["s"]["key_type"], "ec384")
                self.assertEqual(p["s"]["dns_wait"], "321")
                self.assertTrue(p["insecure"])
                self.assertEqual(p["timeout"], "33")
                p2 = acme.cert_params({"domain": "example.de", "provider": "ipv64", "timeout": "88",
                                       "insecure": False, "acme": {"acme_email": "ui@example.de",
                                       "acme_ca": "letsencrypt"}})
                self.assertEqual(p2["s"]["acme_email"], "ui@example.de")
                self.assertEqual(p2["s"]["acme_ca"], "letsencrypt")
                self.assertEqual(p2["s"]["key_type"], "ec384")
                self.assertFalse(p2["insecure"])
                self.assertEqual(p2["timeout"], "88")

    def test_error_mapping(self):
        with self.assertRaises(ApiError) as cm:
            self.backend("wrong").load()
        self.assertEqual(cm.exception.status, 401)
        self.assertIn("API-Key prüfen", str(cm.exception))

    def test_missing_key_message(self):
        with self.assertRaises(Exception) as cm:
            Ipv64Backend({})
        self.assertIn("IPv64.net-API-Key", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
