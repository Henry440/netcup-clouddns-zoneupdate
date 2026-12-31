"""netcup CloudDNS-REST-API (neu)."""
import json
import urllib.parse
import urllib.request

from .config import API, DEFAULT_TTL
from .common import get_key
from .errors import ApiError, NetcupError
from .records import mk, variants
from .transport import transport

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


_DOMAIN_IDS = {}


def find_domain(key, fqdn):
    ck = (key, fqdn)
    if ck in _DOMAIN_IDS:  # Domain-ID ändert sich nicht – spart die Suche bei jedem Zugriff
        return _DOMAIN_IDS[ck]
    _DOMAIN_IDS[ck] = _find_domain(key, fqdn)
    return _DOMAIN_IDS[ck]


def _find_domain(key, fqdn):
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


def changeset(key, did, creates, deletes):
    """Ein atomarer, sofort aktiver Changeset (autoCommit) mit create- und delete-Listen."""
    body = {"autoCommit": True, "strict": True}
    if creates:
        body["create"] = creates
    if deletes:
        body["delete"] = deletes
    return request("POST", f"/domain/{did}/changeset", key, "Changeset", body=body).get("result") or {}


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


class CloudBackend:
    atomic = True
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
