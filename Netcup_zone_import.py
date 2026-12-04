#!/usr/bin/env python3
"""
Netcup Zonendatei-Import (CloudDNS REST-API)
============================================
Liest eine BIND-Zonendatei ein und legt die Einträge über die neue netcup
CloudDNS-REST-API (https://api.netcup.com/v1, Bearer-API-Key) an.

Start:   python netcup_zone_import.py            (Port 8080)
         python netcup_zone_import.py 9000       (anderer Port)
Browser: http://127.0.0.1:8080

Keine Abhängigkeiten – nur Python-Standardbibliothek (3.8+).
Der API-Key wird nur durchgereicht und nirgends gespeichert.
"""

import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API = os.environ.get("NETCUP_API", "https://api.netcup.com/v1").rstrip("/")
LEGACY_API = os.environ.get("NETCUP_LEGACY_API",
                            "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON")
# Optional: eigene CA-Datei (z. B. Zertifikat der Firewall mit TLS-Inspektion): set NETCUP_CA_BUNDLE=C:\pfad\ca.pem
CA_BUNDLE = os.environ.get("NETCUP_CA_BUNDLE")
STATE = threading.local()  # pro Anfrage: STATE.insecure
# Typen laut OpenAPI-Spezifikation (SOA ist nicht enthalten)
SUPPORTED = {"A", "AAAA", "CAA", "CNAME", "DS", "MX", "NS", "OPENPGPKEY", "SRV",
             "SMIMEA", "SSHFP", "TLSA", "TXT"}
CLASSES = {"IN", "CH", "HS"}
TTL_RE = re.compile(r"(\d+[smhdwSMHDW]?)+")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z0-9-]{2,}$")
DEFAULT_TTL = 86400      # 24 Stunden
DEFAULT_TIMEOUT = 120    # 2 Minuten
MODES = ('add', 'replace', 'all')


class UserError(Exception):
    """Fehler mit verständlicher Meldung für die Oberfläche."""


class Locked(ValueError):
    """Eintrag ist nicht übertragbar und nicht bearbeitbar (SOA, Apex-NS, Typ nicht unterstützt)."""


# --------------------------------------------------------------------------
# Zonendatei-Parser
# --------------------------------------------------------------------------

def logical_lines(text):
    """Zerlegt die Zonendatei in logische Zeilen: [(beginnt_mit_leerraum, [(text, quoted)])].
    Berücksichtigt Kommentare (;), Anführungszeichen und mehrzeilige Klammern."""
    out, toks = [], []
    depth, lead, at_start = 0, False, True
    cur, has_cur = "", False
    i, n = 0, len(text)

    def push():
        nonlocal cur, has_cur
        if has_cur:
            toks.append((cur, False))
            cur, has_cur = "", False

    while i < n:
        c = text[i]
        if c == '"':
            push()
            j, s = i + 1, ""
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    s += text[j + 1]
                    j += 2
                else:
                    s += text[j]
                    j += 1
            if j >= n:
                raise UserError("Zonendatei: Ein Anführungszeichen (\") wird nicht geschlossen "
                                f"(Text beginnt bei: \"{s[:40]}...).")
            toks.append((s, True))
            i, at_start = j + 1, False
        elif c == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif c in " \t\r":
            if at_start and depth == 0:
                lead = True
            push()
            i += 1
        elif c == "\n":
            push()
            if depth == 0:
                if toks:
                    out.append((lead, toks))
                toks, lead = [], False
            at_start = True
            i += 1
        elif c in "()":
            push()
            depth = depth + 1 if c == "(" else max(0, depth - 1)
            at_start = False
            i += 1
        else:
            cur += c
            has_cur = True
            at_start = False
            i += 1
    push()
    if toks:
        out.append((lead, toks))
    return out


def ttl_seconds(text):
    units = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * units[u.lower()] for n, u in re.findall(r"(\d+)([smhdwSMHDW]?)", text))


def txt_rdata(text):
    """TXT in Zonendatei-Schreibweise: in "..."-Blöcke à max. 255 Zeichen gesplittet."""
    chunks = [text[i:i + 255] for i in range(0, len(text), 255)] or [""]
    return " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"') + '"' for c in chunks)


def parse_zone(text, domain, default_ttl=DEFAULT_TTL):
    """Gibt (records, warnings) zurück. Jeder Record ist ein dict mit
    hostname, type, rdata, ttl (Sekunden), supported, note."""
    domain = domain.lower().rstrip(".")
    origin = domain
    last_owner = "@"
    records, warnings = [], []

    def absolute(name):
        if name == "@":
            return origin + "."
        if name.endswith("."):
            return name.lower()
        return f"{name.lower()}.{origin}."

    def hostname_of(owner):
        full = absolute(owner).rstrip(".")
        if full == domain:
            return "@"
        if full.endswith("." + domain):
            return full[: -len(domain) - 1]
        return None

    for lead, toks in logical_lines(text):
        first = toks[0][0]
        if not lead and not toks[0][1] and first.startswith("$"):
            d = first.upper()
            if d == "$ORIGIN" and len(toks) > 1:
                o = toks[1][0]
                origin = o.rstrip(".").lower() if o.endswith(".") else f"{o.lower()}.{origin}"
            elif d == "$TTL" and len(toks) > 1 and TTL_RE.fullmatch(toks[1][0]):
                default_ttl = ttl_seconds(toks[1][0])
            else:
                warnings.append(f"Direktive {first} wird nicht unterstützt und wurde ignoriert.")
            continue

        idx = 0
        if lead:
            owner = last_owner
        else:
            owner = first
            last_owner = owner
            idx = 1
        ttl = default_ttl
        while idx < len(toks) - 1 and not toks[idx][1]:
            t = toks[idx][0]
            if t.upper() in CLASSES:
                idx += 1
            elif TTL_RE.fullmatch(t):
                ttl = ttl_seconds(t)
                idx += 1
            else:
                break
        if idx >= len(toks):
            warnings.append(f"Zeile für '{owner}' ohne Record-Typ übersprungen.")
            continue
        rtype = toks[idx][0].upper()
        texts = [t for t, _ in toks[idx + 1:]]

        rec = {"hostname": "", "type": rtype, "rdata": "", "ttl": ttl,
               "supported": True, "note": "", "locked": False}
        host = hostname_of(owner)
        if host is None:
            rec.update(hostname=owner, supported=False, rdata=" ".join(texts), locked=True,
                       note=f"Gehört nicht zur Zone {domain}")
            records.append(rec)
            continue
        rec["hostname"] = host

        try:
            if rtype == "SOA":
                raise Locked("SOA wird von netcup verwaltet")
            if rtype not in SUPPORTED:
                raise Locked(f"Typ {rtype} wird von der netcup-API nicht unterstützt")
            if rtype == "NS" and host == "@":
                raise Locked("NS-Einträge der Hauptdomain verwaltet netcup selbst")
            if ttl < 1:
                raise ValueError("TTL muss mindestens 1 Sekunde betragen")
            if rtype == "A":
                rec["rdata"] = str(ipaddress.IPv4Address(texts[0]))
            elif rtype == "AAAA":
                rec["rdata"] = str(ipaddress.IPv6Address(texts[0]))
            elif rtype in ("CNAME", "NS"):
                rec["rdata"] = absolute(texts[0])
            elif rtype == "MX":
                rec["rdata"] = f"{int(texts[0])} {absolute(texts[1])}"
            elif rtype == "TXT":
                rec["rdata"] = txt_rdata("".join(texts))
            elif rtype == "SRV":
                p, w, port = int(texts[0]), int(texts[1]), int(texts[2])
                rec["rdata"] = f"{p} {w} {port} {absolute(texts[3])}"
            elif rtype == "CAA":
                rec["rdata"] = f'{int(texts[0])} {texts[1].lower()} "{texts[2]}"'
            else:
                rec["rdata"] = " ".join(texts)
                if not rec["rdata"]:
                    raise ValueError("Eintrag hat keine Daten")
        except IndexError:
            rec.update(supported=False, rdata=" ".join(texts),
                       note=f"Unvollständiger {rtype}-Eintrag (Felder fehlen)")
        except ValueError as e:
            msg = str(e)
            known = ("netcup" in msg or "TTL" in msg or "Eintrag" in msg)
            rec.update(supported=False, rdata=rec["rdata"] or " ".join(texts), locked=isinstance(e, Locked),
                       note=msg if known else f"Ungültige Daten für {rtype}: {msg}")
        records.append(rec)

    return records, warnings


# --------------------------------------------------------------------------
# netcup CloudDNS REST-API
# --------------------------------------------------------------------------

class NetcupError(Exception):
    pass


class ApiError(NetcupError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def describe_error(what, status, obj, raw):
    if isinstance(obj, dict) and obj.get("errors"):
        detail = "; ".join(f"{e.get('message', '?')} [{e.get('code', '?')}]"
                           for e in obj["errors"] if isinstance(e, dict))
    else:
        detail = raw[:150].decode("utf-8", "replace").strip() or "keine Fehlerdetails"
    hint = ""
    low = detail.lower()
    if status in (401, 403) or "authentication" in low or "token" in low:
        hint = ("API-Key prüfen: Es wird ein CloudDNS-API-Key benötigt (CCP → Stammdaten → API → "
                "„API Keys“, nicht die alten „Legacy API Keys“). Bei IP-Beschränkung muss die "
                "Absender-IP freigegeben sein.")
    elif status == 404:
        hint = "Ressource nicht gefunden."
    elif status == 422:
        hint = "Die Daten wurden von netcup abgelehnt – Wert und Format des Eintrags prüfen."
    elif status == 429:
        hint = "Zu viele Anfragen – kurz warten und erneut versuchen."
    return f"{what} fehlgeschlagen (HTTP {status}): {detail}. {hint}".strip()


def transport(req, what):
    """HTTP-Aufruf mit Timeout/TLS-Einstellungen. Gibt (status, raw) zurück."""
    if getattr(STATE, "insecure", False):
        ctx = ssl._create_unverified_context()  # bewusst vom Benutzer aktiviert
    elif CA_BUNDLE:
        ctx = ssl.create_default_context(cafile=CA_BUNDLE)
    else:
        ctx = None
    timeout = getattr(STATE, "timeout", DEFAULT_TIMEOUT)
    timeout_msg = (f"{what}: Zeitüberschreitung nach {timeout} s bei der netcup-API. "
                   "Timeout in den Einstellungen erhöhen und erneut versuchen.")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise NetcupError(timeout_msg)
        if isinstance(e.reason, ssl.SSLError):
            raise NetcupError(
                f"{what}: TLS-Zertifikat der netcup-API konnte nicht geprüft werden ({e.reason}). "
                "Häufige Ursache: TLS-Inspektion durch Firewall/Proxy oder fehlende Stamm-Zertifikate in Python. "
                "Lösungen: Option „Zertifikatsfehler ignorieren“ aktivieren (unsicher) oder das CA-Zertifikat "
                "der Firewall per Umgebungsvariable NETCUP_CA_BUNDLE angeben.")
        raise NetcupError(f"{what}: netcup-API nicht erreichbar ({e.reason}). "
                          "Internetverbindung/Firewall prüfen.")
    except (TimeoutError, socket.timeout):
        raise NetcupError(timeout_msg)


def request(method, path, key, what, body=None, query=None):
    url = API + path + ("?" + urllib.parse.urlencode(query) if query else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + key, "Accept": "application/json",
        "Content-Type": "application/json"})
    status, raw = transport(req, what)
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    if status >= 400 or not (isinstance(obj, dict) and obj.get("success")):
        raise ApiError(describe_error(what, status, obj, raw), status)
    return obj


def list_all(path, key, what, query=None):
    """Alle Seiten einer Listen-Abfrage (meta.pagination.nextPage)."""
    out, page = [], 1
    while True:
        q = dict(query or {})
        if page > 1:
            q["page"] = page
        try:
            obj = request("GET", path, key, what, query=q or None)
        except ApiError as e:
            if e.status == 404 and page == 1:  # leere Liste = 404 resourceDoesNotExist
                return []
            raise
        out += obj.get("result") or []
        nxt = ((obj.get("meta") or {}).get("pagination") or {}).get("nextPage") or 0
        if not nxt or nxt <= page or nxt > 10000:
            return out
        page = nxt


def find_domain(key, fqdn):
    for d in list_all("/domain", key, "Domain-Suche", {"fqdn": fqdn}):
        if str(d.get("fqdn", "")).lower().rstrip(".") == fqdn:
            if d.get("isDnsManaged") is False:
                raise NetcupError(f"Die Domain {fqdn} wird bei netcup nicht über CloudDNS verwaltet "
                                  "(isDnsManaged = false). Prüfen, ob die netcup-Nameserver/CloudDNS "
                                  "für die Domain aktiv sind.")
            return d["id"]
    raise NetcupError(f"Domain {fqdn} wurde im netcup-Account zu diesem API-Key nicht gefunden. "
                      "Nur die Zone angeben (z. B. beispiel.de) und prüfen, ob der Key zum richtigen "
                      "Account gehört.")


def pick_revision(revs):
    """Die API nennt keinen 'live'-Marker: bevorzugt state=active, sonst höchste Serial."""
    if not revs:
        raise NetcupError("Für die Domain wurde keine DNS-Revision gefunden.")
    active = [r for r in revs if str(r.get("state", "")).lower() == "active"]
    pool = active or [r for r in revs if r.get("serial") is not None] or revs
    return max(pool, key=lambda r: (r.get("serial") or 0, str(r.get("modifiedAt") or "")))


def current_records(key, did):
    rev = pick_revision(list_all(f"/domain/{did}/dns/revision", key, "Revisionen laden"))
    recs = list_all(f"/domain/{did}/dns/revision/{rev['identifier']}/record", key, "Records laden")
    return rev, recs


def norm_txt(rdata):
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', rdata)
    return "".join(re.sub(r"\\(.)", r"\1", p) for p in parts)


def norm(rtype, rdata):
    """Normalisiert rdata für Vergleiche (Quotes, Trailing-Dot, Groß/Klein)."""
    s = str(rdata).strip()
    if rtype == "TXT":
        return norm_txt(s) if s.startswith('"') else s
    s = " ".join(s.split())
    return s if rtype == "CAA" else s.lower().rstrip(".")


def rec_key(name, rtype, rdata):
    return (str(name).lower(), rtype, norm(rtype, rdata))


def variants(r):
    """Alternative rdata-Schreibweisen, falls netcup die erste ablehnt."""
    out = [r["rdata"]]
    if r["type"] == "TXT":
        out.append(norm_txt(r["rdata"]))
    elif r["type"] in ("CNAME", "NS", "MX", "SRV") and r["rdata"].endswith("."):
        out.append(r["rdata"].rstrip("."))
    return list(dict.fromkeys(out))


def changeset(key, did, creates, deletes):
    """Ein atomarer, sofort aktiver Changeset (autoCommit) mit create- und delete-Listen."""
    body = {"autoCommit": True, "strict": True}
    if creates:
        body["create"] = creates
    if deletes:
        body["delete"] = deletes
    return request("POST", f"/domain/{did}/changeset", key, "Changeset", body=body).get("result") or {}


def mk(r, n=0):
    """DnsRecordInput für einen Zonendatei-Record; n wählt die rdata-Schreibweise (Fallback)."""
    v = variants(r)
    return {"name": r["hostname"], "type": r["type"], "rdata": v[min(n, len(v) - 1)], "ttl": r["ttl"]}


def fetch_existing(key, did):
    rev, recs = current_records(key, did)
    out = []
    for e in recs:
        try:
            ttl = int(e.get("ttl"))
        except (TypeError, ValueError):
            ttl = None
        out.append({"name": str(e.get("name", "")), "type": str(e.get("type", "")).upper(),
                    "rdata": str(e.get("rdata", "")), "ttl": ttl, "immutable": bool(e.get("immutable"))})
    return rev, out


def make_plan(recs, existing, mode, ttl_matters=True):
    """Vergleicht Zonendatei-Auswahl (recs) mit den vorhandenen Einträgen.
    mode: add = nur neue | replace = Record-Sätze (Name+Typ) ersetzen | all = Zone komplett neu."""
    ekey = lambda e: rec_key(e["name"], e["type"], e["rdata"])
    bad = {i: check_record(r) for i, r in enumerate(recs)}
    groups = {(r["hostname"].lower(), r["type"]) for i, r in enumerate(recs) if not bad[i]}
    items, creates, deletes, matched = [], [], [], set()
    del_reason = {}
    for i, r in enumerate(recs):
        if bad[i]:
            items.append({"state": "invalid", "message": bad[i]})
            continue
        k = rec_key(r["hostname"], r["type"], r["rdata"])
        hits = [j for j, e in enumerate(existing) if ekey(e) == k]
        if not hits:
            items.append({"state": "create", "message": "Neu – wird angelegt"})
            creates.append(i)
            continue
        matched.update(hits)
        e = existing[hits[0]]
        if not ttl_matters or e["ttl"] == r["ttl"]:
            items.append({"state": "unchanged", "message": "Bereits identisch vorhanden"})
        elif mode == "add":
            items.append({"state": "exists", "message": f"Vorhanden mit TTL {e['ttl']} (bleibt unverändert)"})
        elif e["immutable"]:
            items.append({"state": "exists", "message": "Systemeintrag – TTL nicht änderbar"})
        else:
            items.append({"state": "update", "message": f"TTL {e['ttl']} → {r['ttl']} (wird ersetzt)"})
            creates.append(i)
            deletes.append(hits[0])
    for j, e in enumerate(existing):
        if j in matched or e["immutable"]:
            continue
        if mode == "replace" and (e["name"].lower(), e["type"]) in groups:
            del_reason[j] = "Wird durch die Zonendatei ersetzt (gleicher Name + Typ)"
        elif mode == "all":
            del_reason[j] = "Zone wird neu angelegt – nicht in der Auswahl"
    deletes += list(del_reason)
    others = []
    for j, e in enumerate(existing):
        if j in matched:
            continue
        if j in del_reason:
            action, reason = "delete", del_reason[j]
        else:
            action = "keep"
            reason = "Systemeintrag, bleibt" if e["immutable"] else "bleibt unverändert"
        others.append({**e, "action": action, "reason": reason})
    states = [it["state"] for it in items]
    counts = {"new": states.count("create"), "update": states.count("update"),
              "unchanged": states.count("unchanged"), "exists": states.count("exists"),
              "invalid": states.count("invalid"),
              "delete_total": len(deletes), "delete_other": len(del_reason)}
    return {"items": items, "others": others, "counts": counts, "creates": creates, "deletes": deletes}


# --------------------------------------------------------------------------
# API-Funktionen der Oberfläche
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Backends: neue CloudDNS-REST-API und alte CCP-API (Legacy)
# Gemeinsame Schnittstelle: open(domain), close(), load() -> (existing, info),
#                           apply(creates[(rec, n)], deletes[existing]), variants(rec)
# --------------------------------------------------------------------------

class CloudBackend:
    ttl_matters = True

    def __init__(self, payload):
        self.key = get_key(payload, "den CloudDNS-API-Key")

    def open(self, domain):
        self.did = find_domain(self.key, domain)

    def close(self):
        pass

    def load(self):
        rev, existing = fetch_existing(self.key, self.did)
        return existing, f"Revision {rev.get('state', '?')}, Serial {rev.get('serial')}"

    def variants(self, r):
        return variants(r)

    def apply(self, creates, deletes):
        changeset(self.key, self.did, [mk(r, n) for r, n in creates],
                  [{"name": e["name"], "type": e["type"], "rdata": e["rdata"],
                    "ttl": e["ttl"] or DEFAULT_TTL} for e in deletes])


LEGACY_HINTS = {
    "login": "Kundennummer, API-Key und API-Passwort prüfen (CCP → Stammdaten → API). "
             "Ist der API-Zugriff auf bestimmte IP-Adressen beschränkt?",
    "infoDnsRecords": "Domain nicht gefunden? Nur die Zone angeben (z. B. beispiel.de) und prüfen, ob sie zu "
                      "diesem Account gehört und die netcup-Nameserver nutzt.",
    "updateDnsRecords": "Die Legacy-API hat den Eintrag abgelehnt – Hostname, Typ und Wert prüfen.",
}


def legacy_call(action, param):
    req = urllib.request.Request(LEGACY_API, data=json.dumps({"action": action, "param": param}).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    status, raw = transport(req, f"Legacy-API {action}")
    try:
        obj = json.loads(raw)
    except ValueError:
        raise NetcupError(f"Legacy-API {action}: ungültige Antwort (HTTP {status}): "
                          f"{raw[:120].decode('utf-8', 'replace')!r}")
    if not isinstance(obj, dict) or obj.get("status") != "success":
        obj = obj if isinstance(obj, dict) else {}
        msg = " – ".join(x for x in (obj.get("shortmessage"), obj.get("longmessage")) if x)
        # 422 = Eintrag abgelehnt (löst Fallbacks aus), 401 = Zugang/Zone (bricht ab)
        raise ApiError(f"Legacy-API {action} fehlgeschlagen (HTTP {status}): {msg or 'unbekannter Fehler'} "
                       f"(Code {obj.get('statuscode', '?')}). {LEGACY_HINTS.get(action, '')}".strip(),
                       422 if action == "updateDnsRecords" else 401)
    return obj.get("responsedata") or {}


class LegacyBackend:
    """Alte CCP-API: Kundennummer + API-Key + API-Passwort, Session, keine TTL pro Eintrag."""
    ttl_matters = False

    def __init__(self, payload):
        self.c = {"customernumber": str(payload.get("customer", "")).strip(),
                  "apikey": get_key(payload, "den API-Key"),
                  "apipassword": str(payload.get("apipassword", "")).strip()}
        if not self.c["customernumber"]:
            raise UserError("Bitte die Kundennummer eingeben (Legacy-API).")
        if not self.c["apipassword"]:
            raise UserError("Bitte das API-Passwort eingeben (Legacy-API).")
        self.sid = None

    def open(self, domain):
        self.domain = domain
        data = legacy_call("login", self.c)
        self.sid = data.get("apisessionid")
        if not self.sid:
            raise NetcupError("Login ohne Session-ID beantwortet – Zugangsdaten prüfen.")

    def close(self):
        if self.sid:
            try:
                self.call("logout", {})
            except NetcupError:
                pass

    def call(self, action, extra):
        return legacy_call(action, {"customernumber": self.c["customernumber"], "apikey": self.c["apikey"],
                                    "apisessionid": self.sid, **extra})

    def load(self):
        recs = self.call("infoDnsRecords", {"domainname": self.domain}).get("dnsrecords") or []
        out = []
        for e in recs:
            t, host = str(e.get("type", "")).upper(), str(e.get("hostname", ""))
            prio, dest = str(e.get("priority") or "0"), str(e.get("destination", ""))
            out.append({"name": host, "type": t, "ttl": None,
                        "rdata": f"{prio} {dest}" if t in ("MX", "SRV") else dest,
                        "immutable": t in ("NS", "SOA") and host == "@",
                        "id": e.get("id"), "prio": prio, "dest": dest})
        return out, "Legacy-API, TTL wird pro Zone gesetzt und nicht verglichen"

    def variants(self, r):
        rd, t = r["rdata"], r["type"]
        if t == "TXT":  # Legacy erwartet i. d. R. rohen Text; quotiert als Fallback
            raw = norm_txt(rd) if rd.startswith('"') else rd
            return list(dict.fromkeys([raw, txt_rdata(raw)]))
        if t in ("CNAME", "NS", "MX", "SRV") and rd.endswith("."):
            return [rd, rd.rstrip(".")]
        return [rd]

    def apply(self, creates, deletes):
        records = [{"id": e["id"], "hostname": e["name"], "type": e["type"], "priority": e["prio"],
                    "destination": e["dest"], "deleterecord": True, "state": "yes"} for e in deletes]
        for r, n in creates:
            v = self.variants(r)
            rd = v[min(n, len(v) - 1)]
            prio, dest = rd.split(" ", 1) if r["type"] in ("MX", "SRV") and " " in rd else ("0", rd)
            records.append({"id": "", "hostname": r["hostname"], "type": r["type"], "priority": prio,
                            "destination": dest, "deleterecord": False, "state": "yes"})
        self.call("updateDnsRecords", {"domainname": self.domain, "dnsrecordset": {"dnsrecords": records}})


def get_backend(payload):
    api = payload.get("api") or "cloud"
    if api == "cloud":
        return CloudBackend(payload)
    if api == "legacy":
        return LegacyBackend(payload)
    raise UserError(f"Unbekannte API '{api}'.")


# --------------------------------------------------------------------------
# Bearbeitbare Einträge: Normalisieren + Prüfen
# --------------------------------------------------------------------------

HOST_RE = re.compile(r"^(?:\*|[a-z0-9_-]{1,63})(?:\.[a-z0-9_-]{1,63})*$")
TARGET_RE = re.compile(r"^[a-z0-9_*-]{1,63}(?:\.[a-z0-9_*-]{1,63})*\.?$")


def fqdn(target, domain):
    t = str(target).strip().lower()
    if t == "@":
        return domain + "." if domain else t
    if not t or t.endswith("."):
        return t
    if "." in t:
        return t + "."
    return f"{t}.{domain}." if domain else t


def normalize_record(r, domain=""):
    """Vereinheitlicht einen (ggf. von Hand bearbeiteten) Eintrag. Wirft nie."""
    rtype = str(r.get("type", "")).strip().upper()
    host = str(r.get("hostname", "")).strip().lower()
    if host != "@":
        host = host.rstrip(".")
        if domain and host == domain:
            host = "@"
        elif domain and host.endswith("." + domain):
            host = host[: -len(domain) - 1]
    host = host or "@"
    try:
        ttl = int(str(r.get("ttl", "")).strip())
    except ValueError:
        ttl = None
    rd = " ".join(str(r.get("rdata", "")).split()) if rtype != "TXT" else str(r.get("rdata", "")).strip()
    if rtype == "TXT":
        if rd and not rd.startswith('"'):
            rd = txt_rdata(rd)
    elif rtype in ("CNAME", "NS") and rd:
        rd = fqdn(rd, domain)
    elif rtype == "MX":
        p = rd.split(" ", 1)
        if len(p) == 2:
            rd = f"{p[0]} {fqdn(p[1], domain)}"
    elif rtype == "SRV":
        p = rd.split(" ", 3)
        if len(p) == 4:
            rd = f"{p[0]} {p[1]} {p[2]} {fqdn(p[3], domain)}"
    return {"hostname": host, "type": rtype, "ttl": ttl, "rdata": rd}


def check_record(n):
    """Gibt eine Fehlermeldung zurück oder '' wenn der (normalisierte) Eintrag gültig ist."""
    h, t, rd = n["hostname"], n["type"], n["rdata"]
    if h != "@" and not HOST_RE.match(h):
        return f"Ungültiger Hostname '{h}' (nur relativ zur Zone, ohne Domain; erlaubt: a-z 0-9 _ - . und * am Anfang)"
    if t not in SUPPORTED:
        return f"Typ '{t}' wird nicht unterstützt"
    if n["ttl"] is None or not (1 <= n["ttl"] <= 2147483647):
        return "TTL muss eine ganze Zahl von mindestens 1 Sekunde sein"
    if not rd:
        return "Wert fehlt"
    try:
        if t == "A":
            ipaddress.IPv4Address(rd)
        elif t == "AAAA":
            ipaddress.IPv6Address(rd)
        elif t == "CNAME":
            if h == "@":
                return "CNAME auf der Hauptdomain (@) ist nicht erlaubt"
            if not TARGET_RE.match(rd):
                return f"Ungültiges CNAME-Ziel '{rd}'"
        elif t == "NS":
            if not TARGET_RE.match(rd):
                return f"Ungültiger Nameserver '{rd}'"
        elif t == "MX":
            p = rd.split(" ")
            if len(p) != 2 or not p[0].isdigit() or int(p[0]) > 65535 or not TARGET_RE.match(p[1]):
                return "MX-Wert muss lauten: <Priorität 0-65535> <Mailserver>, z. B. 10 mail.beispiel.de."
        elif t == "SRV":
            p = rd.split(" ")
            if len(p) != 4 or not all(x.isdigit() for x in p[:3]) or not TARGET_RE.match(p[3]):
                return "SRV-Wert muss lauten: <Priorität> <Gewicht> <Port> <Ziel>"
        elif t == "CAA":
            if not re.fullmatch(r'\d+ [a-z0-9]+ ".*"', rd):
                return 'CAA-Wert muss lauten: <Flag> <Tag> "<Wert>", z. B. 0 issue "letsencrypt.org"'
        elif t == "TXT":
            if not re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"\s*)+', rd):
                return "TXT-Wert ist ungültig (Anführungszeichen prüfen)"
    except ValueError:
        return f"Ungültiger Wert für {t}: '{rd}'"
    return ""


# --------------------------------------------------------------------------
# Smart-Features: SPF · DKIM · DMARC · BIMI
# --------------------------------------------------------------------------

def issue(level, text):
    return {"level": level, "text": text}


def txt_text(r):
    rd = str(r["rdata"]).strip()
    return norm_txt(rd) if rd.startswith('"') else rd


def parse_tags(text):
    """'v=X; p=y; ...' -> (dict mit Kleinbuchstaben-Keys, Reihenfolge-Liste)."""
    tags, order = {}, []
    for part in text.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k.strip():
            k = k.strip().lower()
            if k not in tags:
                order.append(k)
            tags[k] = v.strip()
    return tags, order


SPF_LOOKUP = {"a", "mx", "ptr", "include", "exists", "redirect"}


def spf_mech_error(m):
    mm = re.fullmatch(r"([+\-~?]?)(a|mx|ptr|include|exists|ip4|ip6|redirect|exp)([:=/].*)?", m, re.I)
    if not mm:
        return f"'{m}' ist kein gültiger SPF-Mechanismus"
    name, rest = mm.group(2).lower(), mm.group(3) or ""
    if name in ("ip4", "ip6"):
        net = ipaddress.IPv4Network if name == "ip4" else ipaddress.IPv6Network
        try:
            if not rest.startswith(":"):
                raise ValueError
            net(rest[1:], strict=False)
        except ValueError:
            return f"'{m}': ungültige IP-Adresse/Netz (Beispiel: {name}:192.0.2.0/24)"
    if name in ("include", "exists") and not rest.startswith(":"):
        return f"'{m}': Domain fehlt (Beispiel: include:_spf.beispiel.de)"
    if name in ("redirect", "exp") and not rest.startswith("="):
        return f"'{m}': Domain fehlt (Beispiel: redirect=_spf.beispiel.de)"
    return ""


def spf_parse(text):
    toks = text.split()
    mechs, all_q = [], ""
    for m in toks[1:]:
        if re.fullmatch(r"[+\-~?]?all", m, re.I):
            all_q = (m if m[0] in "+-~?" else "+" + m).lower()
        else:
            mechs.append(m)
    lookups = 0
    for m in mechs:
        mm = re.match(r"[+\-~?]?([a-z0-9]+)", m, re.I)
        if mm and mm.group(1).lower() in SPF_LOOKUP:
            lookups += 1
    return {"mechanisms": mechs, "all": all_q, "lookups": lookups}


def spf_issues(info, count):
    out = []
    if count > 1:
        out.append(issue("error", "Mehr als ein SPF-Record in der Zonendatei – erlaubt ist nur einer (sonst permerror)."))
    a = info["all"]
    has_redirect = any(m.lower().startswith("redirect=") for m in info["mechanisms"])
    if not a and not has_redirect:
        out.append(issue("warn", "Kein „all“-Abschluss: nicht aufgeführte Absender werden neutral bewertet."))
    elif a == "+all":
        out.append(issue("error", "+all erlaubt jedem Absender, in Ihrem Namen zu senden – SPF ist damit wirkungslos."))
    elif a == "?all":
        out.append(issue("warn", "?all (neutral) schützt nicht. Empfohlen: ~all oder -all."))
    elif a == "~all":
        out.append(issue("info", "~all (Softfail). Mit -all (Reject) werden fremde Absender strikt abgelehnt – "
                                 "erst umstellen, wenn alle legitimen Absender erfasst sind."))
    elif a == "-all":
        out.append(issue("ok", "-all (Fail/Reject): strikte Richtlinie."))
    n = info["lookups"]
    if n > 10:
        out.append(issue("error", f"{n} DNS-Lookups (a, mx, include, ptr, exists, redirect) – erlaubt sind maximal 10, sonst permerror."))
    elif n >= 8:
        out.append(issue("warn", f"{n} von 10 erlaubten DNS-Lookups; verschachtelte Includes werden hier nicht aufgelöst."))
    if any(re.match(r"[+\-~?]?ptr", m, re.I) for m in info["mechanisms"]):
        out.append(issue("warn", "ptr ist veraltet und sollte nicht verwendet werden."))
    for m in info["mechanisms"]:
        e = spf_mech_error(m)
        if e:
            out.append(issue("error", e))
    return out


def spf_build(form):
    mechs = str(form.get("mechanisms", "")).split()
    all_q = str(form.get("all", "")).strip().lower()
    issues = []
    if all_q not in ("-all", "~all", "?all", ""):
        raise UserError("Ungültiger all-Wert (erlaubt: -all, ~all, ?all oder leer).")
    mechs = [m for m in mechs if not re.fullmatch(r"[+\-~?]?all", m, re.I)]
    text = " ".join(["v=spf1"] + mechs + ([all_q] if all_q else []))
    info = spf_parse(text)
    issues += spf_issues(info, 1)
    return {"hostname": "@", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


DMARC_POLICIES = ("none", "quarantine", "reject")
DMARC_KNOWN = ["v", "p", "sp", "np", "t", "pct", "rua", "ruf", "adkim", "aspf", "fo"]
DMARC_DROPPED = ("rf", "ri")  # mit RFC 9989 (DMARCbis) entfallen


def dmarc_issues(tags, count):
    out = []
    if count > 1:
        out.append(issue("error", "Mehr als ein DMARC-Record in der Zonendatei – erlaubt ist nur einer."))
    p = tags.get("p", "").lower()
    if p not in DMARC_POLICIES:
        out.append(issue("error", "Pflicht-Tag p= fehlt oder ist ungültig (none, quarantine oder reject)."))
    elif p == "none":
        out.append(issue("info", "p=none: nur Beobachtung, kein Schutz. Erst Berichte (rua) auswerten, dann auf quarantine, später reject stellen."))
    elif p == "quarantine":
        out.append(issue("ok", "p=quarantine: fehlschlagende Mails landen im Spam."))
    else:
        out.append(issue("ok", "p=reject: fehlschlagende Mails werden abgelehnt."))
    for k in ("sp", "np"):
        if tags.get(k) and tags[k].lower() not in DMARC_POLICIES:
            out.append(issue("error", f"{k}= hat einen ungültigen Wert (none, quarantine, reject)."))
    if p in ("quarantine", "reject") and tags.get("sp", "").lower() == "none":
        out.append(issue("warn", "sp=none: Subdomains bleiben trotz Policy ungeschützt."))
    if "pct" in tags:
        out.append(issue("info", "pct wurde mit RFC 9989 (DMARCbis) entfernt, wird von vielen Empfängern aber weiter ausgewertet. "
                                 "Für BIMI muss pct fehlen oder 100 sein."))
        if not re.fullmatch(r"\d{1,3}", tags["pct"]) or int(tags["pct"]) > 100:
            out.append(issue("error", "pct muss eine Zahl von 0 bis 100 sein."))
    if any(k in tags for k in DMARC_DROPPED):
        out.append(issue("info", "rf und ri sind mit RFC 9989 entfallen und werden beim Umbau entfernt."))
    if not tags.get("rua"):
        out.append(issue("warn", "Keine Aggregate-Berichte (rua) – ohne sie sehen Sie nicht, wer in Ihrem Namen sendet."))
    elif p in ("quarantine", "reject") and not tags.get("np"):
        out.append(issue("info", "np=reject (neu in RFC 9989) schützt zusätzlich vor Mails von nicht existierenden Subdomains."))
    for k, vals, hint in (("adkim", "rs", "r oder s"), ("aspf", "rs", "r oder s")):
        if tags.get(k) and tags[k].lower() not in vals:
            out.append(issue("error", f"{k}= muss {hint} sein."))
    if tags.get("t") and tags["t"].lower() not in ("y", "n"):
        out.append(issue("error", "t= muss y oder n sein."))
    return out


def fix_report_uris(value, domain, label):
    """rua/ruf: 'a@b.de, c@d.de' -> 'mailto:a@b.de,mailto:c@d.de' + Hinweise."""
    uris, issues = [], []
    for part in re.split(r"[,\s]+", value.strip()):
        if not part:
            continue
        u = part if part.lower().startswith("mailto:") else "mailto:" + part
        addr = u[7:].split("!")[0]
        if not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+", addr):
            issues.append(issue("error", f"{label}: '{part}' ist keine gültige E-Mail-Adresse."))
            continue
        d = addr.rsplit("@", 1)[1].lower()
        if domain and d != domain and not d.endswith("." + domain):
            issues.append(issue("warn", f"{label}: {d} liegt in einer anderen Domain – dort muss ein Eintrag "
                                        f"{domain}._report._dmarc.{d} (TXT „v=DMARC1“) die Berichte erlauben."))
        uris.append("mailto:" + addr + ("!" + u[7:].split("!", 1)[1] if "!" in u[7:] else ""))
    return ",".join(uris), issues


def dmarc_build(form, domain):
    tags = {k: str(form.get(k, "")).strip() for k in DMARC_KNOWN if k != "v"}
    extra = form.get("extra") or {}
    issues = []
    for k in ("rua", "ruf"):
        if tags[k]:
            tags[k], iss = fix_report_uris(tags[k], domain, k)
            issues += iss
    tags = {k: v for k, v in tags.items() if v}
    if tags.get("p", "").lower() not in DMARC_POLICIES:
        raise UserError("Bitte eine Policy (p) wählen: none, quarantine oder reject.")
    for k in ("p", "sp", "np", "adkim", "aspf", "t"):
        if k in tags:
            tags[k] = tags[k].lower()
    parts = ["v=DMARC1"] + [f"{k}={tags[k]}" for k in DMARC_KNOWN if k in tags and k != "v"]
    for k, v in extra.items():  # unbekannte Tags unverändert behalten
        k = str(k).lower()
        if k not in DMARC_KNOWN and k not in DMARC_DROPPED and re.fullmatch(r"[a-z0-9_]+", k):
            parts.append(f"{k}={v}")
    text = "; ".join(parts)
    issues += dmarc_issues(parse_tags(text)[0], 1)
    return {"hostname": "_dmarc", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


def bimi_build(form):
    sel = str(form.get("selector", "default")).strip().lower() or "default"
    l, a = str(form.get("l", "")).strip(), str(form.get("a", "")).strip()
    issues = []
    if not re.fullmatch(r"[a-z0-9_-]{1,63}", sel):
        raise UserError("Ungültiger BIMI-Selector (erlaubt: a-z 0-9 _ -; Standard: default).")
    if not l:
        issues.append(issue("error", "Die Logo-URL (l=) fehlt."))
    elif not l.lower().startswith("https://"):
        issues.append(issue("error", "Die Logo-URL muss mit https:// beginnen."))
    elif not l.lower().split("?")[0].endswith(".svg"):
        issues.append(issue("warn", "Die Logo-URL sollte auf eine .svg-Datei im Format SVG Tiny PS zeigen."))
    if a:
        if not a.lower().startswith("https://"):
            issues.append(issue("error", "Die Zertifikats-URL (a=) muss mit https:// beginnen."))
        elif not a.lower().split("?")[0].endswith(".pem"):
            issues.append(issue("warn", "Die Zertifikats-URL (a=) sollte auf eine .pem-Datei (VMC/CMC) zeigen."))
    else:
        issues.append(issue("info", "Ohne a= (VMC/CMC) zeigen nur Anbieter ohne Zertifikatspflicht das Logo; Gmail verlangt ein Zertifikat."))
    text = "v=BIMI1; " + "; ".join(x for x in (f"l={l}" if l else "", f"a={a}" if a else "") if x)
    return {"hostname": f"{sel}._bimi", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


def smart_analyze(records, domain):
    """Erkennt SPF/DKIM/DMARC/BIMI in der aktuellen Auswahl (supported + selected)."""
    act = [(i, r) for i, r in enumerate(records) if r.get("supported") and r.get("selected")]
    txt = [(i, r["hostname"], txt_text(r)) for i, r in act if r["type"] == "TXT"]

    spf_l = [(i, t) for i, h, t in txt if h == "@" and re.match(r"v=spf1(\s|$)", t, re.I)]
    dm_l = [(i, t) for i, h, t in txt if h == "_dmarc" and re.match(r"v=dmarc1\b", t, re.I)]
    bi_l = [(i, h, t) for i, h, t in txt if h.endswith("._bimi") and re.match(r"v=bimi1\b", t, re.I)]
    dk_sel = sorted({r["hostname"][: -len("._domainkey")] for i, r in act
                     if r["hostname"].endswith("._domainkey") and (
                         r["type"] == "CNAME" or (r["type"] == "TXT" and re.search(r"v=dkim1|p=", txt_text(r), re.I)))})
    dk_revoked = [r["hostname"] for i, r in act if r["type"] == "TXT" and r["hostname"].endswith("._domainkey")
                  and re.search(r"(^|;)\s*p=\s*(;|$)", txt_text(r), re.I)]

    out = {}
    if spf_l:
        i, t = spf_l[0]
        info = spf_parse(t)
        out["spf"] = {"found": True, "index": i, "text": t, **info, "issues": spf_issues(info, len(spf_l))}
    else:
        out["spf"] = {"found": False, "index": None, "text": "", "mechanisms": ["mx"], "all": "~all", "lookups": 1,
                      "issues": [issue("warn", "Kein SPF-Record (TXT auf @ mit v=spf1) in der Zonendatei.")]}
    dk_issues = [issue("ok", "DKIM-Selektor(en) gefunden: " + ", ".join(dk_sel))] if dk_sel else \
                [issue("info", "Kein DKIM-Eintrag (<selector>._domainkey) in der Zonendatei. Den Schlüssel liefert Ihr Mailserver/Provider.")]
    for h in dk_revoked:
        dk_issues.append(issue("warn", f"{h}: leerer p=-Schlüssel – der DKIM-Schlüssel ist widerrufen."))
    out["dkim"] = {"found": bool(dk_sel), "selectors": dk_sel, "issues": dk_issues}
    if dm_l:
        i, t = dm_l[0]
        tags, order = parse_tags(t)
        extra = {k: tags[k] for k in order if k not in DMARC_KNOWN and k not in DMARC_DROPPED}
        out["dmarc"] = {"found": True, "index": i, "text": t, "tags": tags, "extra": extra,
                        "issues": dmarc_issues(tags, len(dm_l))}
    else:
        out["dmarc"] = {"found": False, "index": None, "text": "", "tags": {"p": "none"}, "extra": {},
                        "issues": [issue("warn", "Kein DMARC-Record (_dmarc) in der Zonendatei.")]}
    # BIMI
    dm = out["dmarc"]
    blockers = []
    if not dm["found"]:
        blockers.append("DMARC fehlt")
    else:
        p, t = dm["tags"].get("p", "").lower(), dm["tags"]
        if p not in ("quarantine", "reject"):
            blockers.append("DMARC-Policy muss quarantine oder reject sein (bei p=none wird BIMI übersprungen)")
        if t.get("pct") and t["pct"] != "100":
            blockers.append("pct muss fehlen oder 100 sein")
        if t.get("sp", "").lower() == "none":
            blockers.append("sp darf nicht none sein")
    ready = out["spf"]["found"] and out["dkim"]["found"] and dm["found"]
    missing = [n for n, ok in (("SPF", out["spf"]["found"]), ("DKIM", out["dkim"]["found"]), ("DMARC", dm["found"])) if not ok]
    if bi_l:
        i, h, t = bi_l[0]
        tags, _ = parse_tags(t)
        b = bimi_build({"selector": h[: -len("._bimi")], "l": tags.get("l", ""), "a": tags.get("a", "")})
        out["bimi"] = {"found": True, "index": i, "text": t, "selector": h[: -len("._bimi")],
                       "l": tags.get("l", ""), "a": tags.get("a", ""), "issues": b["issues"],
                       "blockers": blockers, "show": True, "missing": missing}
    else:
        out["bimi"] = {"found": False, "index": None, "text": "", "selector": "default", "l": "", "a": "",
                       "issues": [], "blockers": blockers, "show": ready, "missing": missing}
    return out


def clean_domain(payload):
    d = str(payload.get("domain", "")).strip().lower().rstrip(".")
    if not d:
        raise UserError("Bitte eine Domain eingeben.")
    if not DOMAIN_RE.match(d):
        raise UserError(f"'{d}' ist keine gültige Domain (Beispiel: beispiel.de).")
    return d


def get_key(payload, label="den API-Key"):
    key = str(payload.get("apikey", "")).strip()
    if not key:
        raise UserError(f"Bitte {label} eingeben.")
    return key


def domain_hint(payload):
    d = str(payload.get("domain", "")).strip().lower().rstrip(".")
    return d if DOMAIN_RE.match(d) else ""


def get_records(payload, allow_empty=False, strict=True):
    domain = domain_hint(payload)
    recs = []
    for r in payload.get("records") or []:
        n = normalize_record(r, domain)
        err = check_record(n)
        if err and strict:
            raise UserError(f"Eintrag '{n['hostname']}' ({n['type']}): {err}.")
        recs.append(n)
    if not recs and not allow_empty:
        raise UserError("Es ist kein Eintrag ausgewählt.")
    return recs


def get_mode(payload):
    mode = payload.get("mode") or "add"
    if mode not in MODES:
        raise UserError(f"Unbekannter Modus '{mode}'.")
    return mode


def get_existing(payload):
    out = []
    for e in payload.get("existing") or []:
        try:
            ttl = int(e.get("ttl"))
        except (TypeError, ValueError):
            ttl = None
        out.append({"name": str(e.get("name", "")), "type": str(e.get("type", "")).upper(),
                    "rdata": str(e.get("rdata", "")), "ttl": ttl, "immutable": bool(e.get("immutable"))})
    return out


def api_parse(payload):
    domain = clean_domain(payload)
    text = str(payload.get("zone", ""))
    if not text.strip():
        raise UserError("Bitte eine Zonendatei einfügen.")
    try:
        default_ttl = int(payload.get("default_ttl") or DEFAULT_TTL)
    except (TypeError, ValueError):
        raise UserError("Die Standard-TTL muss eine ganze Zahl (Sekunden) sein.")
    if default_ttl < 1:
        raise UserError("Die Standard-TTL muss mindestens 1 Sekunde betragen.")
    records, warnings = parse_zone(text, domain, default_ttl)
    if not records:
        raise UserError("In der Zonendatei wurden keine Einträge gefunden. "
                        "Erwartet wird das BIND-Format, z. B.: www IN A 192.0.2.1")
    return {"records": records, "warnings": warnings}


def opened(payload):
    """Backend gemäß Auswahl (cloud/legacy) erzeugen und für die Domain öffnen."""
    domain = clean_domain(payload)
    be = get_backend(payload)
    be.open(domain)
    return be


def api_load(payload):
    be = opened(payload)
    try:
        existing, info = be.load()
    finally:
        be.close()
    return {"existing": existing, "info": f"{len(existing)} vorhandene Einträge geladen ({info})."}


def api_plan(payload):
    ttl_matters = (payload.get("api") or "cloud") != "legacy"
    plan = make_plan(get_records(payload, allow_empty=True, strict=False), get_existing(payload),
                     get_mode(payload), ttl_matters)
    return {k: plan[k] for k in ("items", "others", "counts")}


def api_check(payload):
    """Normalisiert und prüft bearbeitete Einträge (ohne Netcup-Zugriff)."""
    domain = domain_hint(payload)
    out = []
    for r in payload.get("records") or []:
        n = normalize_record(r, domain)
        out.append({**n, "error": check_record(n)})
    return {"records": out}


def api_smart(payload):
    domain = domain_hint(payload)
    recs = []
    for r in payload.get("records") or []:
        n = normalize_record(r, domain)
        recs.append({**n, "supported": bool(r.get("supported")), "selected": bool(r.get("selected"))})
    return smart_analyze(recs, domain)


def api_smart_build(payload):
    kind, form, domain = payload.get("kind"), payload.get("form") or {}, domain_hint(payload)
    if kind == "spf":
        b = spf_build(form)
    elif kind == "dmarc":
        b = dmarc_build(form, domain)
    elif kind == "bimi":
        b = bimi_build(form)
    else:
        raise UserError(f"Unbekannte Smart-Funktion '{kind}'.")
    return {**b, "rdata": txt_rdata(b["text"])}


def api_push(payload):
    recs, mode = get_records(payload), get_mode(payload)
    be = opened(payload)
    try:
        return push(be, recs, mode)
    finally:
        be.close()


def push(be, recs, mode):
    existing, _ = be.load()  # immer frisch laden
    plan = make_plan(recs, existing, mode, be.ttl_matters)
    cidx = plan["creates"]
    dels = [existing[j] for j in plan["deletes"]]
    results = [None if it["state"] in ("create", "update") else
               {"status": "skipped", "message": it["message"]} for it in plan["items"]]
    done = {i: ("Aktualisiert" if plan["items"][i]["state"] == "update" else "Angelegt") for i in cidx}
    if not cidx and not dels:
        return {"results": results, "info": "Nichts zu tun – die Zone entspricht bereits der Auswahl."}

    if dels:
        # Löschen + Anlegen nur in einem Schritt: schlägt etwas fehl, bleibt die Zone unverändert.
        err = None
        for n in (0, 1):  # 2. Versuch mit alternativer rdata-Schreibweise (TXT/Hostnamen)
            if n == 1 and not any(len(be.variants(recs[i])) > 1 for i in cidx):
                break
            try:
                be.apply([(recs[i], n) for i in cidx], dels)
                err = None
                break
            except ApiError as e:
                if e.status not in (400, 422):
                    raise
                err = err or e
        if err:
            msg = f"{err} Es wurde nichts geändert (atomarer Schritt)."
            if not cidx:
                raise NetcupError(msg)
            for i in cidx:
                results[i] = {"status": "error", "message": msg}
            return {"results": results, "info": "Änderung abgelehnt – Zone unverändert."}
        for i in cidx:
            results[i] = {"status": "ok", "message": done[i]}
        return {"results": results, "info": f"{len(dels)} Einträge gelöscht/ersetzt."}

    try:  # nur Anlegen: erst alles zusammen, bei Fehler einzeln, um den Übeltäter zu finden
        be.apply([(recs[i], 0) for i in cidx], [])
        for i in cidx:
            results[i] = {"status": "ok", "message": done[i]}
    except ApiError as e:
        if e.status not in (400, 422):
            raise
        for i in cidx:
            first_err = None
            for n in range(len(be.variants(recs[i]))):
                try:
                    be.apply([(recs[i], n)], [])
                    results[i] = {"status": "ok", "message": done[i]}
                    break
                except ApiError as e2:
                    if e2.status not in (400, 422):
                        raise
                    first_err = first_err or str(e2)
            else:
                results[i] = {"status": "error", "message": first_err}
    return {"results": results, "info": ""}


def api_verify(payload):
    recs = get_records(payload)
    be = opened(payload)
    try:
        existing, info = be.load()
    finally:
        be.close()
    keys = {rec_key(e["name"], e["type"], e["rdata"]) for e in existing}
    results = [{"found": rec_key(r["hostname"], r["type"], r["rdata"]) in keys} for r in recs]
    return {"results": results, "info": f"Geprüft gegen {len(existing)} Einträge der Zone ({info})."}


ROUTES = {"/api/parse": api_parse, "/api/check": api_check, "/api/smart": api_smart,
          "/api/smart_build": api_smart_build, "/api/load": api_load, "/api/plan": api_plan,
          "/api/push": api_push, "/api/verify": api_verify}


# --------------------------------------------------------------------------
# Webserver
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "NetcupZoneImport"

    def host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def send_bytes(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        if not self.host_ok():
            return self.send_bytes(403, b"Forbidden", "text/plain")
        if self.path in ("/", "/index.html"):
            self.send_bytes(200, HTML.encode(), "text/html; charset=utf-8")
        else:
            self.send_bytes(404, b"Not found", "text/plain")

    def do_POST(self):
        if not self.host_ok():
            return self.send_json(403, {"ok": False, "error": "Zugriff nur über localhost erlaubt."})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 2_000_000:
                raise UserError("Anfrage zu groß (max. 2 MB).")
            fn = ROUTES.get(self.path)
            if not fn:
                return self.send_json(404, {"ok": False, "error": "Unbekannter Endpunkt."})
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise UserError("Ungültige Anfrage (kein gültiges JSON).")
            STATE.insecure = bool(payload.get("insecure"))
            try:
                STATE.timeout = min(max(int(payload.get("timeout") or DEFAULT_TIMEOUT), 5), 600)
            except (TypeError, ValueError):
                raise UserError("Der Timeout muss eine ganze Zahl in Sekunden sein (5–600).")
            self.send_json(200, {"ok": True, **fn(payload)})
        except (UserError, NetcupError) as e:
            self.send_json(200, {"ok": False, "error": str(e)})
        except Exception as e:  # unerwartet
            traceback.print_exc()
            self.send_json(500, {"ok": False, "error": f"Interner Fehler: {e}"})


HTML = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Netcup Zonendatei-Import</title>
<style>
  :root { color-scheme: dark; --bg:#0a1020; --panel:#111a30; --line:#1f2d4d; --text:#dbe4f5;
          --muted:#8798bb; --accent:#3b82f6; --accent2:#2563eb; --ok:#34d399; --err:#f87171; --warn:#fbbf24; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:15px/1.5 system-ui,Segoe UI,sans-serif; }
  main { max-width:1100px; margin:0 auto; padding:14px; }
  h1 { font-size:1.3rem; margin:6px 0 14px; }
  h2 { font-size:1rem; margin:0 0 10px; color:var(--accent); }
  h3 { font-size:.9rem; margin:16px 0 6px; color:var(--muted); }
  section { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; margin-bottom:14px; }
  .grid { display:grid; gap:10px; grid-template-columns:1fr; }
  label { display:block; font-size:.85rem; color:var(--muted); margin-bottom:3px; }
  input, textarea, select { width:100%; background:#0b1326; color:var(--text); border:1px solid var(--line);
          border-radius:6px; padding:9px 10px; font:inherit; }
  textarea { min-height:200px; font-family:ui-monospace,Consolas,monospace; font-size:.85rem; resize:vertical; }
  input:focus, textarea:focus, select:focus { outline:2px solid var(--accent); border-color:transparent; }
  input[type=checkbox], input[type=radio] { width:auto; }
  .row { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; align-items:center; }
  button { background:var(--accent2); color:#fff; border:0; border-radius:6px; padding:10px 16px;
           font:inherit; font-weight:600; cursor:pointer; flex:1 1 100%; }
  button.secondary { background:#1b2a4d; }
  button:hover:not(:disabled) { background:var(--accent); }
  button:disabled { opacity:.45; cursor:not-allowed; }
  .msg { padding:10px 12px; border-radius:6px; margin-bottom:14px; white-space:pre-wrap; display:none; border:1px solid; }
  .msg.error { display:block; color:var(--err); border-color:var(--err); background:#2a1218; }
  .msg.success { display:block; color:var(--ok); border-color:var(--ok); background:#0d2a22; }
  .msg.info { display:block; color:var(--warn); border-color:var(--warn); background:#2a2410; }
  .tablewrap { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:.85rem; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { color:var(--muted); font-weight:600; white-space:nowrap; }
  td.dest { font-family:ui-monospace,Consolas,monospace; word-break:break-all; min-width:180px; }
  tr.disabled td { color:var(--muted); }
  .st-ok, .st-create { color:var(--ok); } .st-error, .st-delete { color:var(--err); }
  .st-skipped, .st-note, .st-update, .st-exists { color:var(--warn); } .st-unchanged, .st-keep { color:var(--muted); }
  .small { font-size:.8rem; color:var(--muted); }
  .hint { margin-top:8px; }
  .mode { display:flex; gap:8px; align-items:flex-start; padding:8px 10px; border:1px solid var(--line);
          border-radius:8px; margin-bottom:8px; color:var(--text); cursor:pointer; }
  .mode input { margin-top:4px; }
  .mode.on { border-color:var(--accent); background:#0f2040; }
  .modewarn { display:none; margin:6px 0 4px; padding:10px 12px; border:1px solid var(--err); border-radius:6px;
              background:#2a1218; color:var(--err); }
  .modewarn.show { display:block; }
  #cmp { margin:10px 0 4px; }
  input.cell, select.cell { padding:4px 6px; font-size:.85rem; min-width:60px; }
  td.dest input.cell { min-width:260px; font-family:ui-monospace,Consolas,monospace; }
  input.cell.host { min-width:90px; } input.cell.ttl { width:92px; min-width:72px; }
  button.icon { flex:0 0 auto; padding:2px 8px; font-size:.85rem; margin:0 4px 2px 0; }
  .cards { display:grid; gap:12px; grid-template-columns:1fr; }
  .card { border:1px solid var(--line); border-radius:8px; padding:12px; background:#0d1730; }
  .ctitle { display:flex; gap:8px; align-items:center; margin-bottom:6px; }
  .chip { font-size:.75rem; padding:1px 8px; border-radius:99px; border:1px solid; }
  .chip.ok { color:var(--ok); border-color:var(--ok); } .chip.warn { color:var(--warn); border-color:var(--warn); }
  .iss { font-size:.82rem; margin:3px 0; } .iss.ok { color:var(--ok); } .iss.info { color:var(--muted); }
  .iss.warn { color:var(--warn); } .iss.error { color:var(--err); }
  code.out { display:block; padding:8px 10px; background:#0b1326; border:1px solid var(--line); border-radius:6px;
             word-break:break-all; font-size:.8rem; min-height:2.2em; margin:4px 0; }
  .presets { display:flex; flex-wrap:wrap; gap:6px; margin:6px 0; }
  .presets button { flex:0 0 auto; padding:5px 10px; font-size:.8rem; }
  .fgrid { display:grid; gap:8px; grid-template-columns:1fr 1fr; margin-bottom:8px; }
  .card label { margin-top:6px; }
  @media (min-width: 900px) { .cards { grid-template-columns:1fr 1fr; } }
  @media (min-width: 720px) {
    main { padding:24px; }
    .grid.two { grid-template-columns:1fr 1fr; }
    button { flex:0 0 auto; }
  }
</style>
</head>
<body>
<main>
  <h1>Netcup Zonendatei-Import</h1>
  <div id="msg" class="msg" role="alert"></div>

  <section>
    <h2>1. Domain &amp; Zugangsdaten</h2>
    <div class="grid two">
      <div style="grid-column:1/-1"><label for="api">netcup-API</label>
        <select id="api">
          <option value="cloud">CloudDNS-REST-API (neu, empfohlen)</option>
          <option value="legacy">Legacy-API (CCP: Kundennummer + API-Key + API-Passwort)</option>
        </select></div>
      <div><label for="domain">Domain (Zone)</label>
        <input id="domain" placeholder="beispiel.de" autocomplete="off" spellcheck="false"></div>
      <div><label for="apikey" id="apikeyLabel">CloudDNS-API-Key</label>
        <input id="apikey" type="password" autocomplete="off"></div>
      <div id="legacyCustomer" style="display:none"><label for="customer">Kundennummer</label>
        <input id="customer" inputmode="numeric" autocomplete="off"></div>
      <div id="legacyPassword" style="display:none"><label for="apipassword">API-Passwort</label>
        <input id="apipassword" type="password" autocomplete="off"></div>
      <div><label for="timeout">Timeout je API-Aufruf (Sekunden, Standard 120 = 2 Min.)</label>
        <input id="timeout" type="number" min="5" max="600" value="120" inputmode="numeric"></div>
      <div><label for="defttl">Standard-TTL (Sekunden, Standard 86400 = 24 Std.; gilt, wenn die Zonendatei keine angibt)</label>
        <input id="defttl" type="number" min="1" value="86400" inputmode="numeric"></div>
    </div>
    <label style="display:flex;gap:8px;align-items:flex-start;margin-top:10px;color:var(--text)">
      <input type="checkbox" id="insecure" style="margin-top:4px">
      <span>Zertifikatsfehler ignorieren <span class="small">(unsicher – nur nutzen, wenn dein Netz TLS
        inspiziert; der API-Key geht dann ungeprüft über die Leitung)</span></span></label>
    <p class="small hint" id="apiHint"></p>
  </section>

  <section>
    <h2>2. Zonendatei</h2>
    <label for="zone">BIND-Zonendatei einfügen</label>
    <textarea id="zone" spellcheck="false" placeholder="$ORIGIN beispiel.de.&#10;@ IN A 192.0.2.1&#10;www IN CNAME @&#10;@ IN MX 10 mail.beispiel.de."></textarea>
    <div class="row"><button id="btnParse" class="secondary">Einträge analysieren</button></div>
  </section>

  <section id="previewBox" style="display:none">
    <h2>3. Modus &amp; Vergleich mit netcup</h2>

    <label class="mode on" id="m_add"><input type="radio" name="mode" value="add" checked>
      <span><b>Nur neue Einträge anlegen</b> <span class="small">(Standard)</span><br>
      <span class="small">Vorhandene Einträge bleiben unangetastet, es werden nur fehlende ergänzt.</span></span></label>
    <label class="mode" id="m_replace"><input type="radio" name="mode" value="replace">
      <span><b>Vorhandene Einträge überschreiben</b><br>
      <span class="small">Für jeden Namen + Typ aus der Zonendatei (z. B. alle A-Records von „www“) werden die vorhandenen
      Einträge durch die der Zonendatei ersetzt, abweichende TTLs werden angepasst. Alle anderen Einträge bleiben.</span></span></label>
    <label class="mode" id="m_all"><input type="radio" name="mode" value="all">
      <span><b>Zone komplett neu anlegen</b><br>
      <span class="small">Alle vorhandenen Einträge, die nicht in deiner Auswahl stehen, werden gelöscht und durch die
      Zonendatei ersetzt.</span></span></label>
    <div id="modeWarn" class="modewarn"><b>Achtung:</b> Löscht alle vorhandenen Einträge außer systemseitigen (z. B. NS) –
      auch Einträge, die du hier abwählst, werden nicht angelegt. Die Änderung wirkt sofort (kein Entwurf) und betrifft
      Mail, Web und alles andere, was in der Zone hängt. Sichere vorher die vorhandenen Einträge mit „Backup speichern“
      und prüfe die Liste „Nur bei netcup vorhanden“ unten.</div>

    <div class="row">
      <button id="btnLoad">Vorhandene Einträge laden &amp; vergleichen</button>
      <button id="btnBackup" class="secondary">Backup der vorhandenen speichern</button>
    </div>
    <div id="cmp" class="small"></div>

    <h3>Einträge aus der Zonendatei <span class="small">(alle Felder sind bearbeitbar)</span></h3>
    <div id="warnings" class="small"></div>
    <label style="display:flex;gap:8px;align-items:center;margin:8px 0;color:var(--text)">
      <input type="checkbox" id="selAll" checked> Alle auswählen
      <span id="count" class="small"></span></label>
    <div class="tablewrap">
      <table>
        <thead><tr><th></th><th>Host</th><th>Typ</th><th>TTL</th><th>Wert (rdata)</th><th>Status / Vergleich</th><th></th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="row"><button id="btnAddRow" class="secondary">＋ Eintrag hinzufügen</button></div>

    <div id="othersBox" style="display:none">
      <h3 id="othersTitle"></h3>
      <div class="tablewrap">
        <table>
          <thead><tr><th>Host</th><th>Typ</th><th>TTL</th><th>Wert (rdata)</th><th>Aktion</th></tr></thead>
          <tbody id="othersRows"></tbody>
        </table>
      </div>
    </div>

    <div id="smartBox" style="display:none">
      <h3>Smart-Features: E-Mail-Authentifizierung (SPF · DKIM · DMARC · BIMI)</h3>
      <p class="small">Erkennt die Einträge in der aktuellen Auswahl und baut sie auf Wunsch um. „Übernehmen“ schreibt
        das Ergebnis in die Tabelle oben (dort lässt es sich mit ↺ zurücksetzen oder per Haken abwählen).</p>
      <div class="cards">

        <div class="card"><div class="ctitle"><b>SPF</b> <span id="spfChip" class="chip"></span></div>
          <div id="spfIssues"></div>
          <label for="spf_mech">Mechanismen (ohne „all“, durch Leerzeichen getrennt)</label>
          <textarea id="spf_mech" rows="2" spellcheck="false" style="min-height:60px"></textarea>
          <label for="spf_all">Abschluss</label>
          <select id="spf_all">
            <option value="-all">-all – Fail/Reject (strikt)</option>
            <option value="~all">~all – Softfail</option>
            <option value="?all">?all – Neutral</option>
            <option value="">kein „all“</option>
          </select>
          <label>Ergebnis</label><code id="spfOut" class="out"></code><div id="spfBuildIssues"></div>
          <div class="row"><button id="spfApply" class="secondary"></button></div></div>

        <div class="card"><div class="ctitle"><b>DMARC</b> <span id="dmarcChip" class="chip"></span></div>
          <div id="dmarcIssues"></div>
          <label>Richtlinie schnell umstellen</label>
          <div class="presets">
            <button class="secondary" data-p="none">Beobachten (none)</button>
            <button class="secondary" data-p="quarantine">Quarantäne</button>
            <button class="secondary" data-p="reject">Reject</button></div>
          <div class="fgrid">
            <div><label for="d_p">p – Richtlinie</label><select id="d_p">
              <option value="none">none</option><option value="quarantine">quarantine</option><option value="reject">reject</option></select></div>
            <div><label for="d_sp">sp – Subdomains</label><select id="d_sp">
              <option value="">wie p</option><option value="none">none</option><option value="quarantine">quarantine</option><option value="reject">reject</option></select></div>
            <div><label for="d_np">np – nicht existierende Subdomains (neu)</label><select id="d_np">
              <option value="">nicht setzen</option><option value="none">none</option><option value="quarantine">quarantine</option><option value="reject">reject</option></select></div>
            <div><label for="d_t">t – Testmodus (neu)</label><select id="d_t">
              <option value="">nicht setzen</option><option value="y">y (Test)</option><option value="n">n (scharf)</option></select></div>
            <div><label for="d_adkim">adkim – DKIM-Alignment</label><select id="d_adkim">
              <option value="">Standard (r)</option><option value="r">relaxed</option><option value="s">strict</option></select></div>
            <div><label for="d_aspf">aspf – SPF-Alignment</label><select id="d_aspf">
              <option value="">Standard (r)</option><option value="r">relaxed</option><option value="s">strict</option></select></div>
          </div>
          <label for="d_rua">rua – Aggregate-Berichte an (E-Mail, mehrere mit Komma)</label>
          <input id="d_rua" placeholder="dmarc@beispiel.de" spellcheck="false">
          <label for="d_ruf">ruf – Forensik-Berichte an (optional)</label>
          <input id="d_ruf" spellcheck="false">
          <div class="fgrid" style="margin-top:6px">
            <div><label for="d_fo">fo – Fehlerberichte (z. B. 1 oder 0:d:s)</label><input id="d_fo" spellcheck="false"></div>
            <div><label for="d_pct">pct – veraltet (optional, 0–100)</label><input id="d_pct" inputmode="numeric"></div>
          </div>
          <label>Ergebnis</label><code id="dmarcOut" class="out"></code><div id="dmarcBuildIssues"></div>
          <div class="row"><button id="dmarcApply" class="secondary"></button></div></div>

        <div class="card"><div class="ctitle"><b>DKIM</b> <span id="dkimChip" class="chip"></span></div>
          <div id="dkimIssues"></div>
          <p class="small">DKIM wird nur erkannt (Selektoren unter <code>&lt;selector&gt;._domainkey</code>). Den öffentlichen Schlüssel
            erzeugt Ihr Mailserver bzw. Provider.</p></div>

        <div class="card"><div class="ctitle"><b>BIMI</b> <span id="bimiChip" class="chip"></span></div>
          <div id="bimiIssues"></div>
          <div id="bimiInfo" class="small"></div>
          <div id="bimiForm">
            <div id="bimiBlock"></div>
            <p class="small">BIMI zeigt Ihr Logo im Postfach des Empfängers. Das Logo muss als SVG Tiny PS per HTTPS erreichbar
              sein; Gmail verlangt zusätzlich ein Zertifikat (VMC/CMC, als .pem).</p>
            <label for="b_l">l – Logo-URL (https, SVG Tiny PS)</label>
            <input id="b_l" placeholder="https://beispiel.de/bimi/logo.svg" spellcheck="false">
            <label for="b_a">a – Zertifikat-URL (VMC/CMC, .pem, optional)</label>
            <input id="b_a" placeholder="https://beispiel.de/bimi/zertifikat.pem" spellcheck="false">
            <label for="b_sel">Selector</label>
            <input id="b_sel" value="default" spellcheck="false">
            <label>Ergebnis</label><code id="bimiOut" class="out"></code><div id="bimiBuildIssues"></div>
            <div class="row"><button id="bimiApply" class="secondary"></button></div>
          </div></div>

      </div>
    </div>

    <p class="small">Fehlt in der Zonendatei eine TTL (auch per $TTL), gilt die oben eingestellte Standard-TTL – sie wirkt
      beim Analysieren. Änderungen werden in einem atomaren Schritt übertragen: schlägt etwas fehl, bleibt die Zone
      unverändert. Übertragen ist erst nach „Vorhandene Einträge laden &amp; vergleichen“ möglich.</p>
    <div class="row">
      <button id="btnPush">Zu Netcup übertragen</button>
      <button id="btnVerify" class="secondary">Prüfen, ob Einträge gesetzt sind</button>
    </div>
  </section>
</main>

<script>
const $ = id => document.getElementById(id);
let records = [], existing = null, others = [], counts = null, working = false, planTimer = null;

const MARK = {create:'＋ ', update:'↻ ', unchanged:'＝ ', exists:'～ ', delete:'✗ ', keep:''};

function setMsg(kind, text) {
  const m = $('msg');
  m.className = 'msg' + (kind ? ' ' + kind : '');
  m.textContent = text || '';
  if (kind) m.scrollIntoView({behavior:'smooth', block:'nearest'});
}

async function api(path, payload) {
  let res;
  try {
    res = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'},
                             body: JSON.stringify(payload)});
  } catch (e) {
    throw new Error('Lokaler Server nicht erreichbar – läuft netcup_zone_import.py noch?');
  }
  let data;
  try { data = await res.json(); }
  catch (e) { throw new Error('Ungültige Antwort vom lokalen Server (HTTP ' + res.status + ').'); }
  if (!data.ok) throw new Error(data.error || 'Unbekannter Fehler.');
  return data;
}

function creds() {
  return {api: $('api').value, domain: $('domain').value, apikey: $('apikey').value,
          customer: $('customer').value, apipassword: $('apipassword').value,
          insecure: $('insecure').checked, timeout: $('timeout').value};
}
function mode() { return document.querySelector('input[name=mode]:checked').value; }
function selected() { return records.filter(r => r.supported && r.selected); }

// Timeout und Standard-TTL merken (kein API-Key!)
['timeout', 'defttl'].forEach(id => {
  try { const v = localStorage.getItem('nzi2_' + id); if (v) $(id).value = v; } catch (e) {}
  $(id).addEventListener('change', () => { try { localStorage.setItem('nzi2_' + id, $(id).value); } catch (e) {} });
});

const API_HINT = {
  cloud: 'Verwendet die neue netcup CloudDNS-API (api.netcup.com/v1). Den Key gibt es im CCP unter Stammdaten → API → ' +
         '„API Keys“ (nicht „Legacy API Keys“). Er wird nur für die Aufrufe verwendet und nicht gespeichert.',
  legacy: 'Verwendet die alte CCP-API mit Kundennummer, API-Key und API-Passwort (CCP → Stammdaten → API → „Legacy API Keys“). ' +
          'Die Legacy-API kennt nur eine TTL pro Zone: TTL-Werte der Einträge werden weder übertragen noch verglichen. ' +
          'Achtung: Für Domains, die bei netcup bereits auf CloudDNS laufen, kann die Legacy-API „Erfolg“ melden, ohne dass ' +
          'die Änderung in der ausgelieferten Zone ankommt – dann die neue API verwenden. Zugangsdaten werden nicht gespeichert.'
};
function applyApi() {
  const legacy = $('api').value === 'legacy';
  $('legacyCustomer').style.display = legacy ? '' : 'none';
  $('legacyPassword').style.display = legacy ? '' : 'none';
  $('apikeyLabel').textContent = legacy ? 'API-Key (Legacy)' : 'CloudDNS-API-Key';
  $('apiHint').textContent = API_HINT[$('api').value];
}
try { const v = localStorage.getItem('nzi2_api'); if (v) $('api').value = v; } catch (e) {}
$('api').addEventListener('change', () => {
  try { localStorage.setItem('nzi2_api', $('api').value); } catch (e) {}
  applyApi();
  resetCompare(); render();   // vorhandene Einträge stammen von der anderen API -> neu laden
});
applyApi();

function updateButtons() {
  const n = selected().length, total = records.filter(r => r.supported).length;
  $('count').textContent = '(' + n + ' von ' + total + ' ausgewählt)';
  $('btnParse').disabled = working;
  $('btnLoad').disabled = working || !records.length;
  $('btnBackup').disabled = working || !existing;
  $('btnPush').disabled = working || n === 0 || !existing;
  $('btnVerify').disabled = working || n === 0;
}
function busy(on) { working = on; updateButtons(); }

function td(text, cls) {
  const c = document.createElement('td');
  c.textContent = text;
  if (cls) c.className = cls;
  return c;
}

const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS', 'TLSA', 'DS', 'SSHFP', 'OPENPGPKEY', 'SMIMEA'];
const FIELDS = ['hostname', 'type', 'ttl', 'rdata'];

function markEdited(r) {
  r.edited = !r.added && !!r.orig && FIELDS.some(k => String(r[k]) !== String(r.orig[k]));
}

function cellInput(cls, value, onInput) {
  const i = document.createElement('input');
  i.className = 'cell ' + cls; i.value = value; i.spellcheck = false;
  i.addEventListener('input', () => { onInput(i.value); scheduleRefresh(450); });
  i.addEventListener('change', () => scheduleRefresh(0));
  return i;
}

function rowEl(r) {
  const tr = document.createElement('tr');
  const v = {tr};
  Object.defineProperty(r, '_v', {value: v, enumerable: false, writable: true, configurable: true});
  const c0 = document.createElement('td');
  v.cb = document.createElement('input'); v.cb.type = 'checkbox';
  v.cb.addEventListener('change', () => { r.selected = v.cb.checked; updateButtons(); scheduleRefresh(0); });
  c0.appendChild(v.cb); tr.appendChild(c0);
  const cell = (key, cls) => {
    const c = document.createElement('td');
    if (key === 'rdata') c.className = 'dest';
    if (r.locked) { c.textContent = r[key]; return c; }
    v[key] = cellInput(cls, String(r[key] === undefined || r[key] === null ? '' : r[key]),
                       val => { r[key] = val; markEdited(r); });
    c.appendChild(v[key]);
    return c;
  };
  tr.appendChild(cell('hostname', 'host'));
  const ct = document.createElement('td');
  if (r.locked) ct.textContent = r.type;
  else {
    v.type = document.createElement('select'); v.type.className = 'cell';
    (TYPES.includes(r.type) ? TYPES : TYPES.concat([r.type])).forEach(t => {
      const o = document.createElement('option'); o.value = o.textContent = t; v.type.appendChild(o);
    });
    v.type.value = r.type;
    v.type.addEventListener('change', () => { r.type = v.type.value; markEdited(r); scheduleRefresh(0); });
    ct.appendChild(v.type);
  }
  tr.appendChild(ct);
  tr.appendChild(cell('ttl', 'ttl'));
  tr.appendChild(cell('rdata', 'rd'));
  v.st = document.createElement('td'); tr.appendChild(v.st);
  v.act = document.createElement('td'); tr.appendChild(v.act);
  return tr;
}

function buildRows() {
  const body = $('rows');
  body.innerHTML = '';
  records.forEach(r => body.appendChild(rowEl(r)));
  updateRows();
}

function iconBtn(text, title, fn) {
  const b = document.createElement('button');
  b.className = 'secondary icon'; b.textContent = text; b.title = title;
  b.addEventListener('click', fn);
  return b;
}

function updateRows() {
  records.forEach(r => {
    const v = r._v;
    if (!v) return;
    markEdited(r);
    v.tr.className = (r.locked && !r.supported) ? 'disabled' : '';
    v.cb.checked = !!(r.supported && r.selected); v.cb.disabled = !r.supported;
    FIELDS.forEach(k => {
      const inp = v[k], val = String(r[k] === undefined || r[k] === null ? '' : r[k]);
      if (inp && document.activeElement !== inp && inp.value !== val) inp.value = val;
    });
    let st = '', cls = '';
    if (r.statusText) { st = r.statusText; cls = r.statusCls; }
    else if (!r.locked && r.error) { st = '✗ ' + r.error; cls = 'st-error'; }
    else if (r.planText) { st = r.planText; cls = r.planCls; }
    else if (!r.supported) { st = r.note || ''; cls = 'st-note'; }
    v.st.textContent = st + (r.edited ? '  ✎ geändert' : '') + (r.added ? '  ＋ hinzugefügt' : '');
    v.st.className = cls;
    v.act.innerHTML = '';
    if (r.edited) v.act.appendChild(iconBtn('↺', 'Auf den Wert aus der Zonendatei zurücksetzen', () => {
      Object.assign(r, r.orig); updateRows(); scheduleRefresh(0);
    }));
    if (r.added) v.act.appendChild(iconBtn('✕', 'Eintrag entfernen', () => {
      records.splice(records.indexOf(r), 1); buildRows(); scheduleRefresh(0);
    }));
  });
  $('selAll').checked = records.filter(r => r.supported).every(r => r.selected);
  renderOthers();
  updateButtons();
}

function renderOthers() {
  const box = $('othersBox'), ob = $('othersRows');
  ob.innerHTML = '';
  if (!existing) { box.style.display = 'none'; return; }
  box.style.display = '';
  $('othersTitle').textContent = others.length
    ? 'Nur bei netcup vorhanden (nicht in der Auswahl): ' + others.length
    : 'Nur bei netcup vorhanden (nicht in der Auswahl): keine';
  others.forEach(o => {
    const tr = document.createElement('tr');
    tr.appendChild(td(o.name)); tr.appendChild(td(o.type));
    tr.appendChild(td(o.ttl === null ? '' : o.ttl)); tr.appendChild(td(o.rdata, 'dest'));
    tr.appendChild(td(MARK[o.action] + o.reason, 'st-' + o.action));
    ob.appendChild(tr);
  });
}

function render() { updateRows(); }

function showSummary() {
  if (!counts) { $('cmp').textContent = ''; return; }
  const c = counts;
  $('cmp').textContent = 'Vergleich: ' + c.new + ' neu, ' + c.update + ' mit TTL-Änderung, ' + c.unchanged +
    ' identisch, ' + c.exists + ' vorhanden (bleibt), ' + c.delete_total + ' werden gelöscht/ersetzt.';
}

async function replan() {
  if (!existing) {
    records.forEach(r => { r.planText = ''; r.planCls = ''; });
    updateRows();
    return;
  }
  const sel = selected();
  try {
    const d = await api('/api/plan', {records: sel, existing: existing, mode: mode(), api: $('api').value,
                                      domain: $('domain').value});
    records.forEach(r => { r.planText = ''; r.planCls = ''; });
    sel.forEach((r, i) => { r.planText = MARK[d.items[i].state] + d.items[i].message; r.planCls = 'st-' + d.items[i].state; });
    others = d.others; counts = d.counts;
    showSummary();
  } catch (e) { setMsg('error', e.message); }
  updateRows();
}

// Prüfen (normalisieren/validieren) -> Vergleich -> Smart-Analyse, entprellt und gegen Überholen gesichert
let refreshTimer = null, refreshSeq = 0;
function scheduleRefresh(ms) { clearTimeout(refreshTimer); refreshTimer = setTimeout(refresh, ms === undefined ? 150 : ms); }
function scheduleReplan() { scheduleRefresh(150); }

async function refresh() {
  if (!records.length) return;
  const my = ++refreshSeq;
  const snap = records.map(r => JSON.stringify(FIELDS.map(k => r[k])));
  try {
    const c = await api('/api/check', {domain: $('domain').value,
      records: records.map(r => ({hostname: r.hostname, type: r.type, ttl: r.ttl, rdata: r.rdata}))});
    if (my !== refreshSeq) return;
    c.records.forEach((n, i) => {
      const r = records[i];
      if (!r || r.locked) return;
      if (snap[i] === JSON.stringify(FIELDS.map(k => r[k]))) {   // nur übernehmen, wenn nicht inzwischen weiter bearbeitet
        FIELDS.forEach(k => {
          const inp = r._v && r._v[k];
          if (n[k] !== null && (!inp || document.activeElement !== inp)) r[k] = n[k];
        });
      }
      const was = r.supported;
      r.error = n.error;
      r.supported = !n.error;
      r.note = n.error || '';
      if (!was && r.supported) r.selected = true;
    });
    updateRows();
    await replan();
    if (my !== refreshSeq) return;
    await smartRefresh();
  } catch (e) { setMsg('error', e.message); }
}

function resetCompare() {
  existing = null; others = []; counts = null;
  records.forEach(r => { r.planText = ''; r.planCls = ''; });
  showSummary();
}

$('selAll').addEventListener('change', e => {
  records.forEach(r => { if (r.supported) r.selected = e.target.checked; });
  render(); scheduleReplan();
});

document.querySelectorAll('input[name=mode]').forEach(rb => rb.addEventListener('change', () => {
  ['add', 'replace', 'all'].forEach(m => $('m_' + m).classList.toggle('on', mode() === m));
  $('modeWarn').classList.toggle('show', mode() === 'all');
  scheduleReplan();
}));

$('btnParse').addEventListener('click', async () => {
  setMsg('', '');
  busy(true);
  try {
    const d = await api('/api/parse', {domain: $('domain').value, zone: $('zone').value,
                                       default_ttl: $('defttl').value});
    records = d.records.map(r => ({...r, selected: r.supported,
      orig: {hostname: r.hostname, type: r.type, ttl: r.ttl, rdata: r.rdata}}));
    resetCompare();
    $('previewBox').style.display = '';
    $('warnings').textContent = d.warnings.join('\n');
    buildRows();
    scheduleRefresh(0);
    const skipped = records.filter(r => !r.supported).length;
    setMsg(skipped ? 'info' : 'success',
      records.length + ' Einträge gefunden' + (skipped ? ', davon ' + skipped + ' nicht übertragbar (siehe Status).' : '.') +
      ' Als Nächstes die vorhandenen Einträge laden und vergleichen.');
  } catch (e) { setMsg('error', e.message); }
  busy(false);
});

$('btnLoad').addEventListener('click', async () => {
  setMsg('', '');
  busy(true);
  try {
    const d = await api('/api/load', creds());
    existing = d.existing;
    records.forEach(r => { r.statusText = ''; r.statusCls = ''; });
    await replan();
    setMsg('success', d.info);
  } catch (e) { setMsg('error', e.message); }
  busy(false);
});

$('btnAddRow').addEventListener('click', () => {
  const r = {hostname: '', type: 'A', ttl: Number($('defttl').value) || 86400, rdata: '', supported: false,
             selected: true, note: 'Bitte ausfüllen', locked: false, added: true, orig: null};
  records.push(r);
  buildRows();
  r._v.hostname.focus();
  scheduleRefresh(0);
});

// ---------------- Smart-Features ----------------
let smartData = null, smartSeq = 0;
const built = {}, smartKeys = {}, previewTimers = {};
const LVL = {ok: '✓ ', info: 'ℹ ', warn: '⚠ ', error: '✗ '};

function showIssues(id, list) {
  const box = $(id);
  box.innerHTML = '';
  (list || []).forEach(i => {
    const d = document.createElement('div');
    d.className = 'iss ' + i.level; d.textContent = LVL[i.level] + i.text;
    box.appendChild(d);
  });
}

function chip(id, found, yes, no) {
  const c = $(id);
  c.textContent = found ? (yes || '✓ in Zonendatei') : (no || '✗ nicht in Zonendatei');
  c.className = 'chip ' + (found ? 'ok' : 'warn');
}

function getForm(kind) {
  if (kind === 'spf') return {mechanisms: $('spf_mech').value, all: $('spf_all').value};
  if (kind === 'dmarc') {
    const f = {extra: smartData ? smartData.dmarc.extra : {}};
    ['p', 'sp', 'np', 't', 'adkim', 'aspf', 'rua', 'ruf', 'fo', 'pct'].forEach(k => f[k] = $('d_' + k).value);
    return f;
  }
  return {selector: $('b_sel').value, l: $('b_l').value, a: $('b_a').value};
}

async function preview(kind) {
  try {
    const b = await api('/api/smart_build', {kind: kind, form: getForm(kind), domain: $('domain').value});
    built[kind] = b;
    $(kind + 'Out').textContent = b.hostname + '   TXT   ' + b.text;
    showIssues(kind + 'BuildIssues', b.issues);
    $(kind + 'Apply').disabled = !b.ok;
  } catch (e) {
    built[kind] = null;
    $(kind + 'Out').textContent = '';
    showIssues(kind + 'BuildIssues', [{level: 'error', text: e.message}]);
    $(kind + 'Apply').disabled = true;
  }
}
function schedulePreview(kind, ms) {
  clearTimeout(previewTimers[kind]);
  previewTimers[kind] = setTimeout(() => preview(kind), ms === undefined ? 250 : ms);
}

function fillIfChanged(kind, data, fill) {   // Formular nur neu füllen, wenn sich der zugrunde liegende Record geändert hat
  const key = JSON.stringify([data.found, data.index, data.text]);
  if (smartKeys[kind] !== key) { smartKeys[kind] = key; fill(); schedulePreview(kind, 0); }
}

async function smartRefresh() {
  const my = ++smartSeq;
  const d = await api('/api/smart', {domain: $('domain').value,
    records: records.map(r => ({hostname: r.hostname, type: r.type, ttl: r.ttl, rdata: r.rdata,
                                supported: r.supported, selected: r.selected}))});
  if (my !== smartSeq) return;
  smartData = d;
  renderSmart();
}

function renderSmart() {
  const d = smartData;
  $('smartBox').style.display = records.length ? '' : 'none';

  chip('spfChip', d.spf.found); showIssues('spfIssues', d.spf.issues);
  $('spfApply').textContent = d.spf.found ? 'In Tabelle übernehmen' : 'Als neuen Eintrag hinzufügen';
  fillIfChanged('spf', d.spf, () => {
    $('spf_mech').value = d.spf.mechanisms.join(' ');
    $('spf_all').value = ['-all', '~all', '?all'].includes(d.spf.all) ? d.spf.all : '';
  });

  chip('dmarcChip', d.dmarc.found); showIssues('dmarcIssues', d.dmarc.issues);
  $('dmarcApply').textContent = d.dmarc.found ? 'In Tabelle übernehmen' : 'Als neuen Eintrag hinzufügen';
  fillIfChanged('dmarc', d.dmarc, () => {
    ['p', 'sp', 'np', 't', 'adkim', 'aspf'].forEach(k => { $('d_' + k).value = (d.dmarc.tags[k] || '').toLowerCase(); });
    if (!$('d_p').value) $('d_p').value = 'none';
    ['rua', 'ruf', 'fo', 'pct'].forEach(k => { $('d_' + k).value = d.dmarc.tags[k] || ''; });
  });

  chip('dkimChip', d.dkim.found); showIssues('dkimIssues', d.dkim.issues);

  const b = d.bimi;
  chip('bimiChip', b.found);
  const issues = b.issues.slice();
  if (!b.found && b.show) issues.unshift({level: 'info', text: 'SPF, DKIM und DMARC sind gesetzt – ein BIMI-Eintrag (Logo im Postfach) fehlt noch.'});
  showIssues('bimiIssues', issues);
  $('bimiForm').style.display = b.show ? '' : 'none';
  $('bimiInfo').textContent = b.show ? '' :
    'BIMI lässt sich erst sinnvoll einrichten, wenn SPF, DKIM und DMARC gesetzt sind – es fehlt: ' + b.missing.join(', ') + '.';
  showIssues('bimiBlock', b.blockers.map(t => ({level: 'warn', text: 'Voraussetzung nicht erfüllt: ' + t + '.'})));
  $('bimiApply').textContent = b.found ? 'In Tabelle übernehmen' : 'Als neuen Eintrag hinzufügen';
  fillIfChanged('bimi', b, () => { $('b_sel').value = b.selector || 'default'; $('b_l').value = b.l || ''; $('b_a').value = b.a || ''; });
}

function applySmart(kind) {
  const b = built[kind], d = smartData && smartData[kind];
  if (!b || !b.ok || !d) return;
  if (d.found && d.index !== null && records[d.index]) {
    const r = records[d.index];
    r.hostname = b.hostname; r.type = 'TXT'; r.rdata = b.rdata;
  } else {
    records.push({hostname: b.hostname, type: 'TXT', ttl: Number($('defttl').value) || 86400, rdata: b.rdata,
                  supported: false, selected: true, note: '', locked: false, added: true, orig: null});
    d.found = true; d.index = records.length - 1;   // Doppel-Klick darf keinen zweiten Eintrag anlegen
    buildRows();
  }
  updateRows();
  scheduleRefresh(0);
  setMsg('success', kind.toUpperCase() + '-Eintrag in die Tabelle übernommen. Mit „Übertragen“ wird er zu netcup geschrieben.');
}

const SMART_FIELDS = {spf: ['spf_mech', 'spf_all'],
  dmarc: ['d_p', 'd_sp', 'd_np', 'd_t', 'd_adkim', 'd_aspf', 'd_rua', 'd_ruf', 'd_fo', 'd_pct'],
  bimi: ['b_sel', 'b_l', 'b_a']};
Object.keys(SMART_FIELDS).forEach(kind => {
  SMART_FIELDS[kind].forEach(id => {
    $(id).addEventListener('input', () => schedulePreview(kind));
    $(id).addEventListener('change', () => schedulePreview(kind));
  });
  $(kind + 'Apply').addEventListener('click', () => applySmart(kind));
});
document.querySelectorAll('.presets button').forEach(b => b.addEventListener('click', () => {
  $('d_p').value = b.dataset.p; schedulePreview('dmarc', 0);
}));

function txtq(v) { return v.startsWith('"') ? v : '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }

$('btnBackup').addEventListener('click', () => {
  if (!existing) return;
  const dom = $('domain').value.trim().toLowerCase();
  const lines = ['; Backup der Zone ' + dom + ' vom ' + new Date().toISOString(), '; Quelle: netcup CloudDNS'];
  existing.forEach(e => lines.push(e.name + '\t' + (e.ttl === null ? '' : e.ttl) + '\tIN\t' + e.type + '\t' +
    (e.type === 'TXT' ? txtq(e.rdata) : e.rdata) + (e.immutable ? '\t; systemseitig' : '')));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], {type: 'text/plain'}));
  a.download = 'zone-backup-' + (dom || 'domain') + '.txt';
  a.click();
  URL.revokeObjectURL(a.href);
  setMsg('success', existing.length + ' Einträge als Datei gesichert.');
});

$('btnPush').addEventListener('click', async () => {
  const sel = selected();
  if (!sel.length) return setMsg('error', 'Es ist kein Eintrag ausgewählt.');
  const c = counts || {new: 0, update: 0, delete_total: 0};
  const dom = $('domain').value.trim();
  let text = 'Änderungen an ' + dom + ' bei netcup:\n• ' + c.new + ' Einträge neu anlegen\n• ' + c.update +
             ' Einträge per TTL-Änderung ersetzen\n• ' + c.delete_total + ' Einträge löschen (inkl. ersetzte)\n\nJetzt übertragen?';
  if (mode() === 'all' && c.delete_total > 0) {
    const a = prompt('ZONE NEU ANLEGEN: ' + c.delete_total + ' vorhandene Einträge werden gelöscht.\n' +
                     'Zur Bestätigung NEU eintippen:');
    if (a === null || a.trim().toUpperCase() !== 'NEU') return setMsg('info', 'Abgebrochen – nichts geändert.');
  } else if (!confirm(text)) return;
  setMsg('', '');
  busy(true);
  try {
    const d = await api('/api/push', {...creds(), records: sel, mode: mode()});
    let ok = 0, skip = 0, err = 0;
    d.results.forEach((res, i) => {
      sel[i].statusText = (res.status === 'ok' ? '✓ ' : res.status === 'skipped' ? '↷ ' : '✗ ') + res.message;
      sel[i].statusCls = 'st-' + res.status;
      if (res.status === 'ok') ok++; else if (res.status === 'skipped') skip++; else err++;
    });
    resetCompare();  // Vergleich ist veraltet -> vor dem nächsten Übertragen neu laden
    render();
    setMsg(err ? 'error' : 'success',
      ok + ' übertragen, ' + skip + ' unverändert, ' + err + ' fehlgeschlagen. ' + (d.info || '') +
      (err ? ' Details in der Spalte „Status“.' : ' Mit „Prüfen“ kannst du das Ergebnis kontrollieren.'));
  } catch (e) { setMsg('error', e.message); }
  busy(false);
});

$('btnVerify').addEventListener('click', async () => {
  const sel = selected();
  if (!sel.length) return setMsg('error', 'Es ist kein Eintrag ausgewählt.');
  setMsg('', '');
  busy(true);
  try {
    const d = await api('/api/verify', {...creds(), records: sel});
    let found = 0;
    d.results.forEach((res, i) => {
      sel[i].statusText = res.found ? '✓ bei netcup vorhanden' : '✗ bei netcup nicht gefunden';
      sel[i].statusCls = res.found ? 'st-ok' : 'st-error';
      if (res.found) found++;
    });
    render();
    const miss = sel.length - found;
    setMsg(miss ? 'error' : 'success',
      (miss ? found + ' von ' + sel.length + ' Einträgen gefunden – ' + miss + ' fehlen (siehe Status). '
            : 'Alle ' + sel.length + ' ausgewählten Einträge sind bei netcup gesetzt. ') + (d.info || ''));
  } catch (e) { setMsg('error', e.message); }
  busy(false);
});
</script>
</body>
</html>
"""


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}"
    print(f"Netcup Zonendatei-Import läuft auf {url}  (Beenden mit Strg+C)")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBeendet.")


if __name__ == "__main__":
    main()
