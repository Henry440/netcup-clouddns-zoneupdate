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
               "supported": True, "note": ""}
        host = hostname_of(owner)
        if host is None:
            rec.update(hostname=owner, supported=False, rdata=" ".join(texts),
                       note=f"Gehört nicht zur Zone {domain}")
            records.append(rec)
            continue
        rec["hostname"] = host

        try:
            if rtype == "SOA":
                raise ValueError("SOA wird von netcup verwaltet")
            if rtype not in SUPPORTED:
                raise ValueError(f"Typ {rtype} wird von der netcup-API nicht unterstützt")
            if rtype == "NS" and host == "@":
                raise ValueError("NS-Einträge der Hauptdomain verwaltet netcup selbst")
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
            rec.update(supported=False, rdata=rec["rdata"] or " ".join(texts),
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
    groups = {(r["hostname"].lower(), r["type"]) for r in recs}
    items, creates, deletes, matched = [], [], [], set()
    del_reason = {}
    for i, r in enumerate(recs):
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


def get_records(payload, allow_empty=False):
    recs = []
    for r in payload.get("records") or []:
        rtype = str(r.get("type", "")).upper()
        if rtype not in SUPPORTED:
            raise UserError(f"Eintragstyp '{rtype}' wird nicht unterstützt.")
        try:
            ttl = int(r.get("ttl") or DEFAULT_TTL)
        except (TypeError, ValueError):
            raise UserError(f"Ungültige TTL bei {r.get('hostname')} ({rtype}).")
        recs.append({"hostname": str(r.get("hostname", "")).strip() or "@", "type": rtype,
                     "rdata": str(r.get("rdata", "")).strip(), "ttl": ttl})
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
    plan = make_plan(get_records(payload, allow_empty=True), get_existing(payload), get_mode(payload), ttl_matters)
    return {k: plan[k] for k in ("items", "others", "counts")}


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


ROUTES = {"/api/parse": api_parse, "/api/load": api_load, "/api/plan": api_plan,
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

    <h3>Einträge aus der Zonendatei</h3>
    <div id="warnings" class="small"></div>
    <label style="display:flex;gap:8px;align-items:center;margin:8px 0;color:var(--text)">
      <input type="checkbox" id="selAll" checked> Alle auswählen
      <span id="count" class="small"></span></label>
    <div class="tablewrap">
      <table>
        <thead><tr><th></th><th>Host</th><th>Typ</th><th>TTL</th><th>Wert (rdata)</th><th>Status / Vergleich</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>

    <div id="othersBox" style="display:none">
      <h3 id="othersTitle"></h3>
      <div class="tablewrap">
        <table>
          <thead><tr><th>Host</th><th>Typ</th><th>TTL</th><th>Wert (rdata)</th><th>Aktion</th></tr></thead>
          <tbody id="othersRows"></tbody>
        </table>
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

function render() {
  const body = $('rows');
  body.innerHTML = '';
  records.forEach(r => {
    const tr = document.createElement('tr');
    if (!r.supported) tr.className = 'disabled';
    const c0 = document.createElement('td');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = r.supported && r.selected; cb.disabled = !r.supported;
    cb.addEventListener('change', () => { r.selected = cb.checked; updateButtons(); scheduleReplan(); });
    c0.appendChild(cb); tr.appendChild(c0);
    tr.appendChild(td(r.hostname));
    tr.appendChild(td(r.type));
    tr.appendChild(td(r.ttl));
    tr.appendChild(td(r.rdata, 'dest'));
    let st = '', cls = '';
    if (r.statusText) { st = r.statusText; cls = r.statusCls; }
    else if (r.planText) { st = r.planText; cls = r.planCls; }
    else if (!r.supported) { st = r.note; cls = 'st-note'; }
    tr.appendChild(td(st, cls));
    body.appendChild(tr);
  });
  $('selAll').checked = records.filter(r => r.supported).every(r => r.selected);

  const box = $('othersBox'), ob = $('othersRows');
  ob.innerHTML = '';
  if (!existing) { box.style.display = 'none'; }
  else {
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
  updateButtons();
}

function showSummary() {
  if (!counts) { $('cmp').textContent = ''; return; }
  const c = counts;
  $('cmp').textContent = 'Vergleich: ' + c.new + ' neu, ' + c.update + ' mit TTL-Änderung, ' + c.unchanged +
    ' identisch, ' + c.exists + ' vorhanden (bleibt), ' + c.delete_total + ' werden gelöscht/ersetzt.';
}

async function replan() {
  if (!existing) { render(); return; }
  const sel = selected();
  try {
    const d = await api('/api/plan', {records: sel, existing: existing, mode: mode(), api: $('api').value});
    records.forEach(r => { r.planText = ''; r.planCls = ''; });
    sel.forEach((r, i) => { r.planText = MARK[d.items[i].state] + d.items[i].message; r.planCls = 'st-' + d.items[i].state; });
    others = d.others; counts = d.counts;
    showSummary();
  } catch (e) { setMsg('error', e.message); }
  render();
}
function scheduleReplan() { clearTimeout(planTimer); planTimer = setTimeout(replan, 150); }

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
    records = d.records.map(r => ({...r, selected: r.supported}));
    resetCompare();
    $('previewBox').style.display = '';
    $('warnings').textContent = d.warnings.join('\n');
    render();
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
