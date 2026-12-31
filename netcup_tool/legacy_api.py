"""netcup Legacy-API (CCP)."""
import json
import urllib.request

from .config import LEGACY_API
from .common import get_key
from .errors import ApiError, NetcupError, UserError
from .records import norm_txt
from .zonefile import txt_rdata
from .transport import transport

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
    atomic = True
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

    def zone_ttl(self):
        """Die Legacy-API kennt keine TTL pro Eintrag, nur die der Zone (infoDnsZone)."""
        try:
            return int(str(self.call("infoDnsZone", {"domainname": self.domain}).get("ttl") or "").strip())
        except (NetcupError, ValueError):
            return None

    @staticmethod
    def rdata_of(t, prio, dest):
        d = " ".join(dest.split())
        if t == "MX":
            return f"{prio} {dest}"
        if t == "SRV":   # netcup liefert SRV im Ziel bereits vollständig: "Priorität Gewicht Port Ziel"
            tok = d.split(" ")
            return d if len(tok) >= 4 and tok[0].isdigit() else f"{prio} {d}"
        if t == "TXT":   # einheitlich in Zonendatei-Schreibweise (eindeutig, auch wenn der Text selbst " enthält)
            return txt_rdata(dest)
        return dest

    def load(self):
        recs = self.call("infoDnsRecords", {"domainname": self.domain}).get("dnsrecords") or []
        ttl = self.zone_ttl()
        out = []
        for e in recs:
            t, host = str(e.get("type", "")).upper(), str(e.get("hostname", ""))
            prio, dest = str(e.get("priority") or "0"), str(e.get("destination", ""))
            out.append({"name": host, "type": t, "ttl": ttl,
                        "rdata": self.rdata_of(t, prio, dest),
                        "immutable": t in ("NS", "SOA") and host == "@",
                        "id": e.get("id"), "prio": prio, "dest": dest})
        return out, ("Legacy-API: Die TTL gilt für die ganze Zone" + (f" ({ttl} s)" if ttl else "")
                     + " und kann pro Eintrag weder gelesen noch gesetzt werden – sie wird nicht verglichen")

    def variants(self, r):
        rd, t = r["rdata"], r["type"]
        if t == "TXT":  # Legacy erwartet rohen Text (netcup setzt die Anführungszeichen selbst); quotiert als Fallback
            raw = norm_txt(rd)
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
            if r["type"] == "SRV" and len(rd.split()) >= 4:
                prio, dest = rd.split()[0], " ".join(rd.split())      # Ziel = "Priorität Gewicht Port Ziel"
            elif r["type"] == "MX" and " " in rd:
                prio, dest = rd.split(" ", 1)
            else:
                prio, dest = "0", rd
            records.append({"id": "", "hostname": r["hostname"], "type": r["type"], "priority": prio,
                            "destination": dest, "deleterecord": False, "state": "yes"})
        self.call("updateDnsRecords", {"domainname": self.domain, "dnsrecordset": {"dnsrecords": records}})
