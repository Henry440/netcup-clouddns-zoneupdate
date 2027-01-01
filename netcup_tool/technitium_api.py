"""Technitium DNS-Server API: genau eine Zone laden, anlegen und löschen (TTL pro Eintrag)."""
import base64
import json
import re
import urllib.parse
import urllib.request

from .common import get_key
from .errors import ApiError, NetcupError, UserError
from .providers import normalize_server_url, supported_types
from .records import norm_txt
from .transport import transport
from .zonefile import txt_rdata

_TLSA_USAGE = {"pkixta": "0", "pkixee": "1", "daneta": "2", "daneee": "3", "privcert": "255"}
_TLSA_SELECTOR = {"cert": "0", "spki": "1", "privsel": "255"}
_TLSA_MATCHING = {"full": "0", "sha2256": "1", "sha2512": "2", "privmatch": "255"}
_DS_ALGORITHM = {
    "rsamd5": "1", "dh": "2", "dsa": "3", "rsasha1": "5", "dsansec3sha1": "6",
    "rsasha1nsec3sha1": "7", "rsasha256": "8", "rsasha512": "10", "eccgost": "12",
    "ecdsap256sha256": "13", "ecdsap384sha384": "14", "ed25519": "15", "ed448": "16",
}
_DS_DIGEST = {"sha1": "1", "sha256": "2", "gost": "3", "sha384": "4"}
_SSHFP_ALGORITHM = {"reserved": "0", "rsa": "1", "dsa": "2", "ecdsa": "3", "ed25519": "4", "ed448": "6"}
_SSHFP_FINGERPRINT = {"reserved": "0", "sha1": "1", "sha256": "2"}


def _enum_num(value, mapping):
    """Enum-Name (z. B. DANE-EE) oder Zahl in die API-Schreibweise (Zahl) bringen."""
    s = str(value if value is not None else "").strip()
    key = re.sub(r"[-_\s]", "", s.lower())
    if key in mapping:
        return mapping[key]
    if s.isdigit():
        return s
    return s


def _quote(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _unquote(value):
    return re.sub(r"\\(.)", r"\1", value)


def _parse_caa(rd):
    m = re.fullmatch(r'\s*(\d+)\s+([A-Za-z0-9]+)\s+"((?:[^"\\]|\\.)*)"\s*', str(rd))
    if not m:
        raise ValueError("CAA-Wert muss lauten: <Flag> <Tag> \"<Wert>\"")
    return m.group(1), m.group(2), _unquote(m.group(3))


def _parse_parts(rd, count, label):
    parts = str(rd).split()
    if len(parts) != count:
        raise ValueError(f"{label}-Wert hat eine unerwartete Anzahl Felder")
    return parts


def _target(value):
    """Zielname für die API: Wurzel bleibt '.', sonst ohne abschließenden Punkt."""
    v = str(value or "").strip().rstrip(".")
    return v or "."


class TechnitiumBackend:
    """Technitium DNS Server: eine Zone je Domain-Eintrag, keine Zonenliste, keine atomaren Changesets."""
    atomic = False
    ttl_matters = True

    def __init__(self, payload):
        self.base = normalize_server_url(payload.get("url", ""))
        if not self.base:
            raise UserError("Bitte die Server-URL des Technitium DNS-Servers angeben "
                            "(Beispiel: http://192.168.1.10:5380).")
        self.token = get_key(payload, "den API-Token").strip()
        self.domain = ""

    def open(self, domain):
        self.domain = domain

    def close(self):
        pass

    # ---------------- HTTP ----------------

    def _error(self, what, http_status, obj, raw):
        detail = ""
        inner = ""
        state = ""
        if isinstance(obj, dict):
            state = str(obj.get("status") or "")
            detail = str(obj.get("errorMessage") or "").strip()
            inner = str(obj.get("innerErrorMessage") or "").strip()
        if not detail and not inner:
            detail = raw[:200].decode("utf-8", "replace").strip()
        text = (detail + " " + inner).lower()
        if state == "invalid-token":
            return ApiError(
                f"{what} fehlgeschlagen (HTTP 401): Ungültiger oder abgelaufener API-Token. Bitte den API-Token "
                "prüfen (Technitium → Administration → Sessions/API-Token) und die Server-URL kontrollieren.", 401)
        if state == "2fa-required":
            return ApiError(
                f"{what} fehlgeschlagen (HTTP 403): Für diesen Zugang ist eine Zwei-Faktor-Anmeldung nötig. "
                "Bitte in Technitium einen API-Token (Administration → Sessions/API-Token) verwenden.", 403)
        if "no such zone" in text:
            return ApiError(
                f"{what} fehlgeschlagen (HTTP 404): Zone '{self.domain}' wurde auf dem Technitium DNS-Server "
                "nicht gefunden. Bitte prüfen, ob die Zone dort angelegt ist und die Server-URL stimmt "
                "(je Zone ein eigener Domain-Eintrag).", 404)
        if "access was denied" in text or "access denied" in text:
            return ApiError(
                f"{what} fehlgeschlagen (HTTP 403): Zugriff verweigert – der API-Token/Benutzer hat für die Zone "
                f"'{self.domain}' keine ausreichenden Rechte (Anzeigen/Ändern/Löschen).", 403)
        if "already exists" in text:
            return ApiError(f"{what} fehlgeschlagen (HTTP 409): {detail or 'Der Eintrag existiert bereits.'}", 409)
        if "no such record" in text:
            return ApiError(f"{what} fehlgeschlagen (HTTP 404): {detail or 'Der Eintrag existiert nicht.'}", 404)
        if http_status == 401:
            return ApiError(f"{what} fehlgeschlagen (HTTP 401): {detail or 'Nicht angemeldet – API-Token prüfen.'}", 401)
        if http_status in (403, 404, 409, 422):
            return ApiError(f"{what} fehlgeschlagen (HTTP {http_status}): {detail or 'Anfrage abgelehnt.'}", http_status)
        if http_status >= 400:
            return NetcupError(f"{what} fehlgeschlagen (HTTP {http_status}): {detail or 'Serverfehler.'}")
        return ApiError(f"{what} fehlgeschlagen (HTTP 422): {detail or 'Die Anfrage wurde vom Technitium DNS-Server abgelehnt.'}", 422)

    def _request(self, method, path, what, query=None):
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        req = urllib.request.Request(url, method=method, headers={
            "Authorization": "Bearer " + self.token,
            "Accept": "application/json",
        })
        status, raw = transport(req, what)
        obj = None
        if raw and raw.strip():
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = None
        if status >= 400:
            raise self._error(what, status, obj, raw)
        if not isinstance(obj, dict):
            raise NetcupError(f"{what}: ungültige Antwort vom Technitium DNS-Server (Server-URL prüfen: {self.base}).")
        state = str(obj.get("status") or "")
        if state == "ok":
            response = obj.get("response")
            return response if isinstance(response, dict) else obj
        if state in ("invalid-token", "2fa-required", "error"):
            raise self._error(what, status, obj, raw)
        raise NetcupError(f"{what}: unerwartete Antwort vom Technitium DNS-Server (Status '{state or '?'}').")

    # ---------------- Mapping ----------------

    def _fqdn(self, name):
        n = str(name or "").strip().lower().rstrip(".")
        if not n or n == "@":
            return self.domain
        return n if n == self.domain or n.endswith("." + self.domain) else f"{n}.{self.domain}"

    def _relative(self, full):
        f = str(full or "").strip().lower().rstrip(".")
        if f == self.domain:
            return "@"
        if f.endswith("." + self.domain):
            return f[: -len(self.domain) - 1]
        return f

    @staticmethod
    def _rdata_from_api(rtype, rdata):
        """Technitium-rData (Objekt) in die interne Zonendatei-Schreibweise umwandeln."""
        if not isinstance(rdata, dict):
            return str(rdata or "")
        if rtype in ("A", "AAAA"):
            return str(rdata.get("ipAddress") or "")
        if rtype == "CNAME":
            return str(rdata.get("cname") or "")
        if rtype == "NS":
            return str(rdata.get("nameServer") or ".")
        if rtype == "MX":
            return f"{rdata.get('preference', 0)} {rdata.get('exchange') or '.'}"
        if rtype == "TXT":
            text = rdata.get("text")
            if text is None:
                text = "".join(str(x) for x in (rdata.get("characterStrings") or []))
            return txt_rdata(str(text))
        if rtype == "SRV":
            return (f"{rdata.get('priority', 0)} {rdata.get('weight', 0)} "
                    f"{rdata.get('port', 0)} {rdata.get('target') or '.'}")
        if rtype == "CAA":
            return f"{rdata.get('flags', 0)} {str(rdata.get('tag') or '').lower()} {_quote(rdata.get('value', ''))}"
        if rtype == "TLSA":
            usage = _enum_num(rdata.get("certificateUsage"), _TLSA_USAGE)
            selector = _enum_num(rdata.get("selector"), _TLSA_SELECTOR)
            matching = _enum_num(rdata.get("matchingType"), _TLSA_MATCHING)
            return f"{usage} {selector} {matching} {rdata.get('certificateAssociationData') or ''}".strip()
        if rtype == "DS":
            alg = rdata.get("algorithmNumber")
            if alg is None:
                alg = _enum_num(rdata.get("algorithm"), _DS_ALGORITHM)
            dig = rdata.get("digestTypeNumber")
            if dig is None:
                dig = _enum_num(rdata.get("digestType"), _DS_DIGEST)
            return f"{rdata.get('keyTag', 0)} {alg} {dig} {rdata.get('digest') or ''}".strip()
        if rtype == "SSHFP":
            alg = _enum_num(rdata.get("algorithm"), _SSHFP_ALGORITHM)
            fp = _enum_num(rdata.get("fingerprintType"), _SSHFP_FINGERPRINT)
            return f"{alg} {fp} {rdata.get('fingerprint') or ''}".strip()
        if rtype == "SOA":
            keys = ("primaryNameServer", "responsiblePerson", "serial", "refresh",
                    "retry", "expire", "minimum")
            return " ".join(str(rdata[k]) for k in keys if rdata.get(k) is not None)
        if rdata.get("data") is not None:
            return str(rdata.get("data"))
        return " ".join(str(v) for k, v in rdata.items() if not k.endswith("Idn") and v is not None)

    @staticmethod
    def _type_params(rtype, rd):
        """Typabhängige API-Parameter für Anlegen und Löschen (ohne domain/zone/type/ttl)."""
        rd = str(rd or "").strip()
        if rtype in ("A", "AAAA"):
            return {"ipAddress": rd}
        if rtype == "CNAME":
            return {"cname": _target(rd)}
        if rtype == "NS":
            return {"nameServer": _target(rd)}
        if rtype == "MX":
            p = _parse_parts(rd, 2, "MX")
            return {"preference": str(int(p[0])), "exchange": _target(p[1])}
        if rtype == "TXT":
            return {"text": norm_txt(rd)}
        if rtype == "SRV":
            p = _parse_parts(rd, 4, "SRV")
            return {"priority": str(int(p[0])), "weight": str(int(p[1])),
                    "port": str(int(p[2])), "target": _target(p[3])}
        if rtype == "CAA":
            flags, tag, value = _parse_caa(rd)
            return {"flags": flags, "tag": tag, "value": value}
        if rtype == "TLSA":
            p = _parse_parts(rd, 4, "TLSA")
            return {"tlsaCertificateUsage": _enum_num(p[0], _TLSA_USAGE),
                    "tlsaSelector": _enum_num(p[1], _TLSA_SELECTOR),
                    "tlsaMatchingType": _enum_num(p[2], _TLSA_MATCHING),
                    "tlsaCertificateAssociationData": p[3]}
        if rtype == "DS":
            p = _parse_parts(rd, 4, "DS")
            return {"keyTag": str(int(p[0])), "algorithm": _enum_num(p[1], _DS_ALGORITHM),
                    "digestType": _enum_num(p[2], _DS_DIGEST), "digest": p[3]}
        if rtype == "SSHFP":
            p = _parse_parts(rd, 3, "SSHFP")
            return {"sshfpAlgorithm": _enum_num(p[0], _SSHFP_ALGORITHM),
                    "sshfpFingerprintType": _enum_num(p[1], _SSHFP_FINGERPRINT),
                    "sshfpFingerprint": p[2]}
        raise ValueError(f"Typ {rtype} wird bei Technitium nicht unterstützt")

    # ---------------- Backend-Schnittstelle ----------------

    def load(self):
        resp = self._request("GET", "/api/zones/records/get", "Records laden", query={
            "domain": self.domain, "zone": self.domain, "listZone": "true",
        })
        items = resp.get("records") if isinstance(resp, dict) else None
        if items is None:
            items = []
        if not isinstance(items, list):
            raise NetcupError("Technitium lieferte beim Laden der Records ein unerwartetes Format.")
        allowed = supported_types("technitium")
        out = []
        for e in items:
            if not isinstance(e, dict):
                continue
            rtype = str(e.get("type") or "").upper()
            full = str(e.get("name") or "").strip().lower().rstrip(".")
            in_zone = full == self.domain or full.endswith("." + self.domain)
            name = self._relative(full)
            rdata = e.get("rData") if isinstance(e.get("rData"), dict) else {}
            try:
                ttl = int(e.get("ttl"))
            except (TypeError, ValueError):
                ttl = None
            rec = {"name": name, "type": rtype,
                   "rdata": self._rdata_from_api(rtype, rdata), "ttl": ttl}
            if e.get("disabled") or rtype in ("SOA", "NS") or rtype not in allowed or not name or not in_zone:
                rec["immutable"] = True
            if rtype == "TXT":
                chunks = rdata.get("characterStringsBase64")
                if isinstance(chunks, list) and chunks:
                    rec["_txt_b64"] = [str(x) for x in chunks]
                else:
                    texts = rdata.get("characterStrings")
                    if isinstance(texts, list) and texts:
                        rec["_txt_b64"] = [base64.b64encode(str(x).encode("utf-8")).decode("ascii")
                                           for x in texts]
            out.append(rec)
        return out, f"Technitium, Zone {self.domain}, TTL pro Eintrag"

    def variants(self, r):
        # Werte werden beim Senden aus dem internen Format übersetzt; eine Zweitschreibweise bringt keinen Vorteil.
        return [r["rdata"]]

    def _delete(self, e):
        rtype = str(e["type"]).upper()
        rd = str(e.get("rdata") or "")
        query = {"domain": self._fqdn(e["name"]), "zone": self.domain, "type": rtype}
        if rtype == "TXT" and e.get("_txt_b64"):
            query["characterStringsBase64"] = ",".join(str(x) for x in e["_txt_b64"])
        else:
            try:
                query.update(self._type_params(rtype, rd))
            except ValueError as ex:
                raise ApiError(f"Record löschen fehlgeschlagen (HTTP 422): {ex}", 422)
        self._request("GET", "/api/zones/records/delete", "Record löschen", query=query)

    def _add(self, r):
        rtype = str(r["type"]).upper()
        rd = str(r.get("rdata") or "")
        try:
            params = self._type_params(rtype, rd)
        except ValueError as ex:
            raise ApiError(f"Record anlegen fehlgeschlagen (HTTP 422): {ex}", 422)
        query = {"domain": self._fqdn(r["hostname"]), "zone": self.domain, "type": rtype,
                 "ttl": str(int(r["ttl"]))}
        query.update(params)
        self._request("GET", "/api/zones/records/add", "Record anlegen", query=query)

    def apply(self, creates, deletes):
        for e in deletes:
            self._delete(e)
        for r, _n in creates:
            self._add(r)
