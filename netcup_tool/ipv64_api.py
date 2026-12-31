"""IPv64.net API v2: Records laden, anlegen und löschen."""
import json
import re
import urllib.parse
import urllib.request

from .common import get_key
from .config import IPV64_API
from .errors import ApiError, NetcupError
from .records import norm_txt
from .transport import transport
from .zonefile import txt_rdata


def _parse_error(status, obj, raw):
    detail, code = "", ""
    if isinstance(obj, dict):
        code = str(obj.get("code") or "")
        detail = obj.get("detail") or obj.get("message") or obj.get("title") or ""
        if not detail and obj.get("errors"):
            detail = "; ".join(str(x.get("detail") or x.get("message") or x.get("title") or "?")
                               for x in obj["errors"] if isinstance(x, dict))
        elif not detail and obj.get("error"):
            detail = str(obj["error"])
    if not detail:
        detail = raw[:200].decode("utf-8", "replace").strip() or "keine Fehlerdetails"
    hint = ""
    if status == 401:
        hint = "API-Key prüfen (IPv64.net Account → API); abgelaufene Keys werden abgelehnt."
    elif status == 403:
        hint = "Der API-Key hat keinen Zugriff auf diese Domain bzw. den Record (Rechte/Account-Freigabe prüfen)."
    elif status == 404:
        hint = "Domain oder Record nicht gefunden – die Domain muss im IPv64.net-Account angelegt sein."
    elif status == 409:
        if code == "record_locked":
            hint = "Der Record wird von CDN oder DNS-Failover verwaltet und kann hier nicht geändert oder gelöscht werden."
        elif code == "record_exists":
            hint = "Diesen Record gibt es bereits."
        elif code == "cname_conflict":
            hint = "Auf demselben Präfix besteht ein CNAME-Konflikt – zuerst den anderen Eintrag entfernen."
        else:
            hint = "Konflikt mit dem aktuellen Zonenstand – Record vorhanden, gesperrt oder gerade in Änderung."
    elif status == 422:
        hint = "Der Eintrag wurde von IPv64.net abgelehnt – Typ, Präfix und Inhalt prüfen."
    elif status == 429:
        hint = "Zu viele Anfragen – kurz warten und erneut versuchen."
    return f"{detail}. {hint}".strip()


def _request(method, path, key, what, body=None, query=None):
    url = IPV64_API + path + ("?" + urllib.parse.urlencode(query) if query else "")
    headers = {"Authorization": "Bearer " + key, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    status, raw = transport(req, what)
    obj = None
    if raw and raw.strip():
        try:
            obj = json.loads(raw)
        except ValueError:
            if status >= 400:
                obj = None
            else:
                raise NetcupError(f"{what}: ungültige Antwort von IPv64.net (HTTP {status}).")
    if status >= 400:
        msg = _parse_error(status, obj, raw)
        # 400/422 = Eintrag abgelehnt (Varianten-Fallback und Fehler pro Zeile).
        # 409 = Konflikt (Duplikat, CNAME-Konflikt, gesperrt): kein Varianten-Fallback, sonst entstünden Duplikate.
        err_status = 422 if status in (400, 422) else status
        raise ApiError(f"{what} fehlgeschlagen (HTTP {status}): {msg}", err_status)
    return obj


class Ipv64Backend:
    """IPv64.net API v2 (eigene Domains/Subdomänen), TTL fest 60 s, keine atomaren Changesets."""
    atomic = False
    ttl_matters = False

    def __init__(self, payload):
        self.key = get_key(payload, "den IPv64.net-API-Key").strip()
        self.domain = ""

    def open(self, domain):
        self.domain = domain

    def close(self):
        pass

    def _records_path(self):
        return "/domains/" + urllib.parse.quote(self.domain, safe="") + "/records"

    @staticmethod
    def _txt_rdata(content):
        """API-Inhalt in Zonendatei-Schreibweise; bereits quotierte Werte (z. B. Fallback) nicht doppelt quotieren."""
        if not content:
            return ""
        if re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"\s*)+', content):
            return content
        return txt_rdata(content)

    def load(self):
        obj = _request("GET", self._records_path(), self.key, "Records laden")
        items = obj.get("data") if isinstance(obj, dict) else obj
        if items is None:
            items = []
        if not isinstance(items, list):
            raise NetcupError("IPv64.net lieferte beim Laden der Records ein unerwartetes Format.")
        out = []
        for e in items:
            if not isinstance(e, dict):
                continue
            rtype = str(e.get("type") or "").upper()
            prefix = str(e.get("prefix") or "").strip()
            name = "@" if prefix in ("", "@") else prefix.rstrip(".").lower()
            content = str(e.get("content") or "")
            rdata = self._txt_rdata(content) if rtype == "TXT" else content
            try:
                ttl = int(e.get("ttl"))
            except (TypeError, ValueError):
                ttl = None
            state = str(e.get("state") or "").lower()
            locked = state.startswith("cdn_") or state.startswith("failover_")
            rec = {"name": name, "type": rtype, "rdata": rdata, "ttl": ttl}
            if e.get("id") is not None:
                rec["id"] = e["id"]
            if e.get("token"):
                rec["token"] = str(e["token"])
            if locked:
                rec["immutable"] = True
            out.append(rec)
        return out, "IPv64.net, TTL fest 60 s (wird nicht verglichen)"

    def variants(self, r):
        rd, t = r["rdata"], r["type"]
        if t == "TXT":
            raw = norm_txt(rd)
            return list(dict.fromkeys([raw, txt_rdata(raw)]))
        if t in ("CNAME", "NS") and rd.endswith("."):
            return [rd[:-1], rd]
        if t == "MX":
            parts = rd.split(" ", 1)
            if len(parts) == 2 and parts[1].endswith("."):
                return [parts[0] + " " + parts[1][:-1], rd]
        if t == "SRV":
            parts = rd.split(" ")
            if len(parts) == 4 and parts[3].endswith("."):
                return [" ".join(parts[:3] + [parts[3][:-1]]), rd]
        return [rd]

    def _delete(self, e):
        if e.get("id") is not None:
            path = "/records/" + urllib.parse.quote(str(e["id"]), safe="")
            _request("DELETE", path, self.key, "Record löschen")
            return
        prefix = "" if str(e["name"]) == "@" else str(e["name"])
        vals = self.variants({"type": e["type"], "rdata": e["rdata"]})
        query = {"type": e["type"], "prefix": prefix, "content": vals[0]}
        _request("DELETE", self._records_path(), self.key, "Record löschen", query=query)

    def apply(self, creates, deletes):
        for e in deletes:
            self._delete(e)
        for r, n in creates:
            vals = self.variants(r)
            content = vals[min(n, len(vals) - 1)]
            body = {"type": r["type"], "prefix": "" if r["hostname"] == "@" else r["hostname"], "content": content}
            _request("POST", self._records_path(), self.key, "Record anlegen", body=body)
