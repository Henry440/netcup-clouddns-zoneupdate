"""Tests für den Technitium-DNS-Backend (ohne echtes Netz)."""
import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("NETCUPTOOL_HOME", tempfile.mkdtemp(prefix="nctool-tech-test-"))

from netcup_tool import api, backends, config, providers, schedule  # noqa: E402
from netcup_tool.errors import ApiError, UserError  # noqa: E402
from netcup_tool.records import normalize_record  # noqa: E402
from netcup_tool.technitium_api import TechnitiumBackend, _enum_num  # noqa: E402


def b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class MockState:
    def __init__(self):
        self.zones = {}
        self.calls = []
        self.token = "secret"
        self.reject_add = set()
        self.fail_add_once = set()


STATE = MockState()


def default_records():
    return [
        {"name": "example.de", "type": "SOA", "ttl": 3600, "rData": {
            "primaryNameServer": "ns1.example.de", "responsiblePerson": "hostmaster.example.de",
            "serial": 2024010101, "refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 3600}},
        {"name": "example.de", "type": "NS", "ttl": 3600, "rData": {"nameServer": "ns1.example.de"}},
        {"name": "example.de", "type": "A", "ttl": 3600, "rData": {"ipAddress": "192.0.2.1"}},
        {"name": "www.example.de", "type": "CNAME", "ttl": 600, "rData": {"cname": "example.de"}},
        {"name": "example.de", "type": "MX", "ttl": 3600, "rData": {"preference": 10, "exchange": "mail.example.de"}},
        {"name": "_acme-challenge.example.de", "type": "TXT", "ttl": 300, "rData": {
            "text": "token123", "characterStrings": ["token123"], "characterStringsBase64": [b64("token123")]}},
        {"name": "_sip._tcp.example.de", "type": "SRV", "ttl": 600, "rData": {
            "priority": 10, "weight": 5, "port": 5060, "target": "sip.example.de"}},
        {"name": "example.de", "type": "CAA", "ttl": 3600, "rData": {
            "flags": 0, "tag": "issue", "value": "letsencrypt.org"}},
        {"name": "_443._tcp.example.de", "type": "TLSA", "ttl": 3600, "rData": {
            "certificateUsage": "DANE-EE", "selector": "SPKI", "matchingType": "SHA2-256",
            "certificateAssociationData": "AABB"}},
        {"name": "disabled.example.de", "type": "A", "ttl": 300, "disabled": True,
         "rData": {"ipAddress": "203.0.113.2"}},
        {"name": "example.de", "type": "RRSIG", "ttl": 300, "rData": {"typeCovered": "A", "signature": "xx"}},
    ]


def _query_value(q, key, default=""):
    vals = q.get(key)
    if vals is None or vals == "":
        return default
    if isinstance(vals, str):
        return vals
    return vals[0]


def _norm_enum(value, mapping):
    return _enum_num(value, mapping)


def _value_key(typ, rd):
    if typ in ("A", "AAAA"):
        return str(rd.get("ipAddress", ""))
    if typ == "CNAME":
        return "*"
    if typ == "MX":
        return (int(rd.get("preference", 0)), str(rd.get("exchange", "")).lower().rstrip("."))
    if typ == "TXT":
        return tuple(rd.get("characterStringsBase64") or [])
    if typ == "SRV":
        return (int(rd.get("priority", 0)), int(rd.get("weight", 0)), int(rd.get("port", 0)),
                str(rd.get("target", "")).lower().rstrip("."))
    if typ == "CAA":
        return (int(rd.get("flags", 0)), str(rd.get("tag", "")).lower(), str(rd.get("value", "")))
    if typ == "TLSA":
        return (_norm_enum(rd.get("certificateUsage"), {"pkixta": "0", "pkixee": "1", "daneta": "2",
                                                        "daneee": "3", "privcert": "255"}),
                _norm_enum(rd.get("selector"), {"cert": "0", "spki": "1", "privsel": "255"}),
                _norm_enum(rd.get("matchingType"), {"full": "0", "sha2256": "1", "sha2512": "2",
                                                    "privmatch": "255"}),
                str(rd.get("certificateAssociationData", "")).upper())
    return str(rd)


def _record_from_query(q):
    typ = _query_value(q, "type").upper()
    name = _query_value(q, "domain").lower().rstrip(".")
    rec = {"name": name, "type": typ, "ttl": int(_query_value(q, "ttl", "3600")), "rData": {}}
    if typ in ("A", "AAAA"):
        rec["rData"] = {"ipAddress": _query_value(q, "ipAddress")}
    elif typ == "CNAME":
        rec["rData"] = {"cname": _query_value(q, "cname")}
    elif typ == "MX":
        rec["rData"] = {"preference": int(_query_value(q, "preference", "0")),
                        "exchange": _query_value(q, "exchange")}
    elif typ == "TXT":
        raw_b64 = _query_value(q, "characterStringsBase64")
        if raw_b64:
            chunks_b64 = [x for x in raw_b64.split(",") if x]
            chunks = [base64.b64decode(x).decode("utf-8") for x in chunks_b64]
        else:
            text = _query_value(q, "text")
            chunks = [text[i:i + 255] for i in range(0, len(text), 255)] or [""]
            chunks_b64 = [b64(c) for c in chunks]
        rec["rData"] = {"text": "".join(chunks), "characterStrings": chunks,
                        "characterStringsBase64": chunks_b64}
    elif typ == "SRV":
        rec["rData"] = {"priority": int(_query_value(q, "priority", "0")),
                        "weight": int(_query_value(q, "weight", "0")),
                        "port": int(_query_value(q, "port", "0")),
                        "target": _query_value(q, "target")}
    elif typ == "CAA":
        rec["rData"] = {"flags": int(_query_value(q, "flags", "0")), "tag": _query_value(q, "tag"),
                        "value": _query_value(q, "value")}
    elif typ == "TLSA":
        rec["rData"] = {"certificateUsage": _query_value(q, "tlsaCertificateUsage"),
                        "selector": _query_value(q, "tlsaSelector"),
                        "matchingType": _query_value(q, "tlsaMatchingType"),
                        "certificateAssociationData": _query_value(q, "tlsaCertificateAssociationData")}
    elif typ == "DS":
        rec["rData"] = {"keyTag": int(_query_value(q, "keyTag", "0")),
                        "algorithmNumber": int(_query_value(q, "algorithm", "0")),
                        "digestTypeNumber": int(_query_value(q, "digestType", "0")),
                        "digest": _query_value(q, "digest")}
    elif typ == "SSHFP":
        rec["rData"] = {"algorithm": _query_value(q, "sshfpAlgorithm"),
                        "fingerprintType": _query_value(q, "sshfpFingerprintType"),
                        "fingerprint": _query_value(q, "sshfpFingerprint")}
    return rec


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _ok(self, response=None):
        obj = {"server": "tech.test", "status": "ok"}
        if response is not None:
            obj["response"] = response
        self._json(obj)

    def _error(self, msg):
        self._json({"server": "tech.test", "status": "error", "errorMessage": msg})

    def _parts(self):
        u = urllib.parse.urlparse(self.path)
        return u.path, urllib.parse.parse_qs(u.query)

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + STATE.token:
            self._json({"server": "tech.test", "status": "invalid-token",
                        "errorMessage": "Invalid token or session expired."})
            return
        path, q = self._parts()
        if path == "/api/zones/list":
            STATE.calls.append(("LIST", q))
            return self._ok({"zones": []})
        q1 = {k: v[0] for k, v in q.items()}
        zone = str(q1.get("zone") or q1.get("domain") or "").strip(".").lower()
        if path == "/api/zones/records/get":
            STATE.calls.append(("GET", zone, q))
            if zone not in STATE.zones:
                return self._error(f"No such zone was found for: {q1.get('domain', '')}")
            return self._ok({"zone": {"name": zone}, "records": STATE.zones[zone]})
        if path == "/api/zones/records/add":
            STATE.calls.append(("ADD", zone, q))
            if zone not in STATE.zones:
                return self._error(f"No such zone was found for: {q1.get('domain', '')}")
            rec = _record_from_query(q1)
            value = _value_key(rec["type"], rec["rData"])
            if value in STATE.reject_add:
                return self._error("Invalid value: rejected by test")
            if value in STATE.fail_add_once:
                STATE.fail_add_once.discard(value)
                return self._error("Temporary failure")
            for old in STATE.zones[zone]:
                if old["name"] == rec["name"] and old["type"] == rec["type"]:
                    if rec["type"] == "CNAME" or _value_key(old["type"], old["rData"]) == value:
                        return self._error("Cannot add record: record already exists.")
            STATE.zones[zone].append(rec)
            return self._ok({"addedRecord": rec})
        if path == "/api/zones/records/delete":
            STATE.calls.append(("DELETE", zone, q))
            if zone not in STATE.zones:
                return self._error(f"No such zone was found for: {q1.get('domain', '')}")
            probe = _record_from_query({**q1, "ttl": "0"})
            value = _value_key(probe["type"], probe["rData"])
            for i, old in enumerate(STATE.zones[zone]):
                if old["name"] == probe["name"] and old["type"] == probe["type"] \
                        and _value_key(old["type"], old["rData"]) == value:
                    del STATE.zones[zone][i]
                    return self._ok()
            return self._error("Cannot delete record: no such record exists.")
        self.send_response(404)
        self.end_headers()


@contextmanager
def isolated_config(env=None, raw_domains=None):
    tmp = Path(tempfile.mkdtemp(prefix="nctool-tech-cfg-"))
    old_env, old_domains = config.ENV_FILE, config.DOMAINS_FILE
    config.ENV_FILE, config.DOMAINS_FILE = tmp / ".env", tmp / "domains.json"
    try:
        if env is not None:
            config.write_env(env)
        if raw_domains is not None:
            config.DOMAINS_FILE.write_text(json.dumps({"domains": raw_domains}, ensure_ascii=False),
                                          encoding="utf-8")
        yield tmp
    finally:
        config.ENV_FILE, config.DOMAINS_FILE = old_env, old_domains


class TechnitiumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        STATE.zones = {"example.de": default_records(), "other.de": [
            {"name": "other.de", "type": "A", "ttl": 300, "rData": {"ipAddress": "192.0.2.50"}},
        ]}
        STATE.calls = []
        STATE.token = "secret"
        STATE.reject_add = set()
        STATE.fail_add_once = set()

    def backend(self, token="secret", domain="example.de", url=None):
        be = TechnitiumBackend({"url": url or (self.url + "/"), "apikey": token})
        be.open(domain)
        return be

    def test_provider_metadata_and_url_validation(self):
        self.assertEqual(providers.normalize_provider("technitium"), "technitium")
        meta = providers.provider_meta("technitium")
        self.assertTrue(meta["ttl_matters"])
        self.assertFalse(meta["atomic"])
        self.assertEqual(providers.provider_field_keys("technitium"), ["url", "apikey"])
        self.assertIn("TLSA", meta["supported"])
        self.assertIn("DS", meta["supported"])
        self.assertIn("SSHFP", meta["supported"])
        self.assertEqual(providers.normalize_server_url(" http://192.168.1.10:5380/ "),
                         "http://192.168.1.10:5380")
        for bad in ("ftp://host", "http://user:pass@host:5380", "http://host:5380?x=1",
                    "http://host:abc", "http://host:5380/#x"):
            with self.assertRaises(UserError, msg=bad):
                providers.normalize_server_url(bad)
        prof = config.validate_profile({"domain": "example.de", "provider": "technitium",
                                        "url": "http://192.168.1.10:5380/", "apikey": "tok"}, save_key=True)
        self.assertEqual(prof["url"], "http://192.168.1.10:5380")
        self.assertEqual(prof["apikey"], "tok")
        prof2 = config.validate_profile({"domain": "example.de", "provider": "technitium",
                                         "url": "http://192.168.1.10:5380", "apikey": "tok"}, save_key=False)
        self.assertNotIn("apikey", prof2)
        self.assertEqual(prof2["url"], "http://192.168.1.10:5380")
        with self.assertRaises(UserError):
            TechnitiumBackend({"apikey": "tok"})
        with self.assertRaises(UserError):
            TechnitiumBackend({"url": self.url})

    def test_settings_api_masks_token_and_schedule_conn_checks_url(self):
        env = dict(config.SETTINGS_DEFAULTS, save_key="0")
        raw = [{"domain": "example.de", "provider": "technitium", "url": self.url, "apikey": "tok"}]
        with isolated_config(env, raw):
            data = api.api_settings_get({})
            tech = next(p for p in data["providers"] if p["id"] == "technitium")
            self.assertEqual([f["key"] for f in tech["fields"]], ["url", "apikey"])
            self.assertTrue(tech["fields"][1]["secret"])
            self.assertFalse(tech["fields"][0].get("secret", False))
            dom = data["domains"][0]
            self.assertEqual(dom["provider"], "technitium")
            self.assertEqual(dom["url"], self.url)
            self.assertEqual(dom["apikey"], "")   # save_key aus -> Token nicht ans Frontend
            self.assertTrue(dom["has_key"])
        env2 = dict(config.SETTINGS_DEFAULTS, save_key="1")
        with isolated_config(env2, raw):
            c = schedule.conn("example.de")
            self.assertEqual(c["provider"], "technitium")
            self.assertEqual(c["url"], self.url)
            self.assertEqual(c["apikey"], "tok")
            api.api_settings_save({"settings": {"domain": "example.de", "save_key": False},
                                   "profile": {"domain": "example.de", "provider": "technitium",
                                               "url": self.url, "apikey": "tok"}})
            stored = json.loads(config.DOMAINS_FILE.read_text(encoding="utf-8"))["domains"][0]
            self.assertEqual(stored["url"], self.url)
            self.assertNotIn("apikey", stored)
        raw_missing_url = [{"domain": "example.de", "provider": "technitium", "apikey": "tok"}]
        with isolated_config(env2, raw_missing_url):
            with self.assertRaises(UserError):
                schedule.conn("example.de")
            dom = api.api_settings_get({})["domains"][0]
            self.assertFalse(dom["has_key"])

    def test_load_maps_records_and_protects_system_entries(self):
        be = self.backend()
        recs, info = be.load()
        self.assertIn("Zone example.de", info)
        by = {(r["name"], r["type"]): r for r in recs}
        self.assertEqual(by[("@", "A")]["rdata"], "192.0.2.1")
        self.assertEqual(by[("@", "A")]["ttl"], 3600)
        self.assertEqual(by[("www", "CNAME")]["rdata"], "example.de")
        self.assertEqual(by[("@", "MX")]["rdata"], "10 mail.example.de")
        self.assertEqual(by[("_acme-challenge", "TXT")]["rdata"], '"token123"')
        self.assertEqual(by[("_acme-challenge", "TXT")]["_txt_b64"], [b64("token123")])
        self.assertEqual(by[("_sip._tcp", "SRV")]["rdata"], "10 5 5060 sip.example.de")
        self.assertEqual(by[("@", "CAA")]["rdata"], '0 issue "letsencrypt.org"')
        self.assertEqual(by[("_443._tcp", "TLSA")]["rdata"], "3 1 1 AABB")
        self.assertTrue(by[("@", "SOA")]["immutable"])
        self.assertTrue(by[("@", "NS")]["immutable"])
        self.assertTrue(by[("disabled", "A")]["immutable"])
        self.assertTrue(by[("@", "RRSIG")]["immutable"])
        self.assertFalse(by[("@", "A")].get("immutable", False))
        self.assertFalse(any(c[0] == "LIST" for c in STATE.calls))   # nie die Zonenliste abrufen

    def test_apply_create_update_delete_and_txt_chunks(self):
        be = self.backend()
        recs, _ = be.load()
        txt = next(r for r in recs if r["type"] == "TXT")
        new_a = normalize_record({"hostname": "new", "type": "A", "ttl": 300,
                                  "rdata": "203.0.113.5"}, "example.de")
        results, info = backends.apply_changes(be, [new_a], [txt])
        self.assertEqual(results[0]["status"], "ok", info)
        self.assertEqual(be.last_errors, [])
        self.assertTrue(any(r["name"] == "new.example.de" and r["rData"]["ipAddress"] == "203.0.113.5"
                            for r in STATE.zones["example.de"]))
        self.assertFalse(any(r["name"] == "_acme-challenge.example.de" for r in STATE.zones["example.de"]))
        delete_call = [c for c in STATE.calls if c[0] == "DELETE"][0]
        self.assertEqual(delete_call[2]["characterStringsBase64"], [b64("token123")])
        self.assertTrue(all(c[1] == "example.de" for c in STATE.calls))

        # TTL eines vorhandenen A-Eintrags ändern: erst scheitert das Anlegen (Duplikat),
        # nach dem Löschen gelingt das Nachziehen.
        old_a = next(r for r in STATE.zones["example.de"] if r["name"] == "example.de" and r["type"] == "A")
        loaded, _ = be.load()
        old_loaded = next(r for r in loaded if r["name"] == "@" and r["type"] == "A")
        self.assertEqual(old_loaded["ttl"], old_a["ttl"])
        wanted = normalize_record({"hostname": "@", "type": "A", "ttl": 120,
                                   "rdata": "192.0.2.1"}, "example.de")
        STATE.calls = []
        results, info = backends.apply_changes(be, [wanted], [old_loaded])
        self.assertEqual(results[0]["status"], "ok", info)
        self.assertEqual(be.last_errors, [])
        apex = [r for r in STATE.zones["example.de"] if r["name"] == "example.de" and r["type"] == "A"]
        self.assertEqual(len(apex), 1)
        self.assertEqual(apex[0]["ttl"], 120)
        kinds = [c[0] for c in STATE.calls]
        self.assertGreaterEqual(kinds.count("ADD"), 2)   # Fehlversuch (409) + Nachziehen
        self.assertEqual(kinds.count("DELETE"), 1)

        # CNAME durch A ersetzen: CNAME wird vor dem Anlegen gelöscht.
        loaded, _ = be.load()
        cname = next(r for r in loaded if r["name"] == "www" and r["type"] == "CNAME")
        www_a = normalize_record({"hostname": "www", "type": "A", "ttl": 600,
                                  "rdata": "203.0.113.9"}, "example.de")
        STATE.calls = []
        results, info = backends.apply_changes(be, [www_a], [cname])
        self.assertEqual(results[0]["status"], "ok", info)
        self.assertEqual(be.last_errors, [])
        www = [r for r in STATE.zones["example.de"] if r["name"] == "www.example.de"]
        self.assertEqual([r["type"] for r in www], ["A"])
        order = [c[0] for c in STATE.calls if c[0] in ("ADD", "DELETE")]
        self.assertEqual(order[0], "DELETE")
        self.assertTrue(all(c[1] == "example.de" for c in STATE.calls))

    def test_tlsa_ds_sshfp_roundtrip_and_check(self):
        be = self.backend()
        tlsa = normalize_record({"hostname": "_443._tcp", "type": "TLSA", "ttl": 3600,
                                 "rdata": "3 1 1 CCDD"}, "example.de")
        ds = normalize_record({"hostname": "@", "type": "DS", "ttl": 3600,
                               "rdata": "12345 13 2 AABBCC"}, "example.de")
        sshfp = normalize_record({"hostname": "@", "type": "SSHFP", "ttl": 3600,
                                  "rdata": "3 2 DDEEFF"}, "example.de")
        results, info = backends.apply_changes(be, [tlsa, ds, sshfp], [])
        self.assertEqual([r["status"] for r in results], ["ok", "ok", "ok"], info)
        loaded, _ = be.load()
        by = {(r["name"], r["type"]): r for r in loaded}
        self.assertEqual(by[("_443._tcp", "TLSA")]["rdata"], "3 1 1 CCDD")
        self.assertEqual(by[("@", "DS")]["rdata"], "12345 13 2 AABBCC")
        self.assertEqual(by[("@", "SSHFP")]["rdata"], "3 2 DDEEFF")
        # beide TLSA-Einträge (Testeintrag mit AABB und neuer mit CCDD) lassen sich löschen
        before = len(STATE.zones["example.de"])
        for rec in loaded:
            if rec["type"] == "TLSA":
                backends.apply_changes(be, [], [rec])
        self.assertFalse(any(r["type"] == "TLSA" for r in STATE.zones["example.de"]))
        self.assertLessEqual(len(STATE.zones["example.de"]), before - 2)
        out = api.api_records_check({"provider": "technitium", "domain": "example.de", "records": [
            {"hostname": "_443._tcp", "type": "TLSA", "ttl": 60, "rdata": "3 1 1 CCDD"},
            {"hostname": "@", "type": "DS", "ttl": 60, "rdata": "12345 13 2 AABBCC"},
            {"hostname": "@", "type": "SSHFP", "ttl": 60, "rdata": "3 2 DDEEFF"},
        ]})
        self.assertEqual([r["error"] for r in out["records"]], ["", "", ""])

    def test_zone_not_found_invalid_token_and_record_errors(self):
        with self.assertRaises(ApiError) as cm:
            self.backend(domain="missing.de").load()
        self.assertEqual(cm.exception.status, 404)
        self.assertIn("missing.de", str(cm.exception))
        self.assertIn("nicht gefunden", str(cm.exception))
        with self.assertRaises(ApiError) as cm:
            self.backend(token="wrong").load()
        self.assertEqual(cm.exception.status, 401)
        self.assertIn("API-Token", str(cm.exception))

        STATE.reject_add = {"203.0.113.77"}
        be = self.backend()
        rec = normalize_record({"hostname": "bad", "type": "A", "ttl": 300,
                                "rdata": "203.0.113.77"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "error")
        self.assertIn("HTTP 422", results[0]["message"])
        self.assertIn("Invalid value", results[0]["message"])
        self.assertIn("0 von 1", info)
        self.assertEqual(len([c for c in STATE.calls if c[0] == "ADD"]), 2)   # einmal nachgezogen

        STATE.reject_add = set()
        with self.assertRaises(ApiError) as cm:
            be._delete({"name": "nope", "type": "A", "rdata": "198.51.100.1"})
        self.assertEqual(cm.exception.status, 404)
        self.assertIn("no such record", str(cm.exception))

    def test_transient_add_error_is_reconciled(self):
        STATE.fail_add_once.add("203.0.113.60")
        be = self.backend()
        rec = normalize_record({"hostname": "retry", "type": "A", "ttl": 300,
                                "rdata": "203.0.113.60"}, "example.de")
        results, info = backends.apply_changes(be, [rec], [])
        self.assertEqual(results[0]["status"], "ok", info)
        self.assertEqual(be.last_errors, [])
        self.assertTrue(any(r["name"] == "retry.example.de" and r["rData"]["ipAddress"] == "203.0.113.60"
                            for r in STATE.zones["example.de"]))
        self.assertEqual(len([c for c in STATE.calls if c[0] == "ADD"]), 2)
        self.assertTrue(all(c[1] == "example.de" for c in STATE.calls))

    def test_two_domains_use_only_their_own_zone(self):
        be1 = self.backend(domain="example.de")
        be2 = self.backend(domain="other.de")
        r1, _ = be1.load()
        r2, _ = be2.load()
        self.assertTrue(any(r["name"] == "@" and r["type"] == "MX" for r in r1))
        self.assertEqual([r["type"] for r in r2], ["A"])
        self.assertNotIn("example.de", STATE.zones["other.de"][0]["name"])
        self.assertTrue(all(c[1] in ("example.de", "other.de") for c in STATE.calls))
        self.assertFalse(any(c[0] == "LIST" for c in STATE.calls))


if __name__ == "__main__":
    unittest.main()
