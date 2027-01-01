"""DynDNS: hält A- (und optional AAAA-)Records mit der aktuellen öffentlichen IP synchron."""
import ipaddress
import json
import urllib.parse
import urllib.request

from . import state
from .backends import apply_changes, opened
from .common import clean_domain
from .config import DATA_DIR, ensure_private_dir, write_private
from .errors import UserError
from .records import HOST_RE, normalize_record
from .version import user_agent

# Feste, kostenlose Dienste (kein Konto/Key nötig), jeweils reine IPv4- bzw. IPv6-Endpunkte
SERVICES = {"ipify": ("ipify.org", "https://api4.ipify.org", "https://api6.ipify.org"),
            "icanhazip": ("icanhazip.com (Cloudflare)", "https://ipv4.icanhazip.com", "https://ipv6.icanhazip.com"),
            "ident": ("ident.me", "https://v4.ident.me", "https://v6.ident.me")}
DEFAULT_SERVICE = "ipify"
STATE_DIR = DATA_DIR / "state"


def _urls(version, service, extra_url=""):
    if service == "custom" and extra_url:
        return [extra_url]
    if service in SERVICES:
        first = [SERVICES[service][1 if version == 4 else 2]]
    else:
        first = []
    allv = [v[1 if version == 4 else 2] for v in SERVICES.values()]
    return first + [u for u in allv if u not in first] if service in ("auto", "") else first


def detect_ip(version, extra_url="", service=DEFAULT_SERVICE):
    """Öffentliche IP über einen festen kostenlosen Dienst ermitteln („auto“ probiert alle der Reihe nach)."""
    errs = []
    for url in _urls(version, service, extra_url):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": user_agent("DynDNS")})
            with urllib.request.urlopen(req, timeout=10) as r:
                txt = r.read(200).decode("ascii", "ignore").strip()
            ip = ipaddress.ip_address(txt)
            if ip.version != version:
                raise ValueError(f"IPv{ip.version} statt IPv{version}")
            if not ip.is_global:
                raise ValueError("keine öffentliche Adresse")
            return str(ip)
        except Exception as e:
            errs.append(f"{url}: {e}")
    raise UserError(f"Öffentliche IPv{version}-Adresse nicht ermittelbar ({'; '.join(errs)[:300]})")


def clean_hosts(value):
    raw = value if isinstance(value, list) else str(value or "@").replace(";", ",").split(",")
    out = []
    for h in raw:
        h = str(h).strip().lower()
        if not h:
            continue
        if h != "@" and (not HOST_RE.match(h) or h.startswith("*")):
            raise UserError(f"Ungültiger Hostname „{h}“ (erlaubt: @ oder z. B. home, vpn.lab).")
        if h not in out:
            out.append(h)
    return out or ["@"]


def validate_params(p):
    mode = p.get("mode", "on_change")
    if mode not in ("on_change", "always"):
        raise UserError("Unbekannter DynDNS-Modus.")
    service = p.get("ip_service") or DEFAULT_SERVICE
    if service not in SERVICES and service not in ("auto", "custom"):
        raise UserError("Unbekannter IP-Dienst.")
    url = str(p.get("ip_url") or "").strip()
    if service == "custom":
        try:
            u = urllib.parse.urlsplit(url)
            _ = u.port
        except ValueError:
            raise UserError("Die eigene IP-Abfrage-URL ist ungültig.")
        if (not url or len(url) > 2048 or any(c.isspace() for c in url) or u.scheme != "https"
                or not u.hostname or u.username is not None or u.password is not None):
            raise UserError("Die eigene IP-Abfrage-URL muss mit https:// beginnen, darf keine Zugangsdaten "
                            "enthalten und höchstens 2048 Zeichen lang sein.")
    else:
        url = ""
    try:
        ttl = int(p.get("ttl") or 300)
    except (TypeError, ValueError):
        raise UserError("TTL muss eine Zahl sein.")
    if not 60 <= ttl <= 604800:
        raise UserError("TTL für DynDNS: 60–604800 Sekunden.")
    return {"hosts": clean_hosts(p.get("hosts")), "mode": mode, "ipv6": bool(p.get("ipv6", False)), "ttl": ttl,
            "ip_url": url, "ip_service": service, "verify": bool(p.get("verify", False))}


def _state(domain):
    try:
        return json.loads((STATE_DIR / f"dyndns_{domain}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(domain, st):
    ensure_private_dir(STATE_DIR)
    write_private(STATE_DIR / f"dyndns_{domain}.json", json.dumps(st))


def run(task, c):
    """→ (status, Text, Details)"""
    domain, p = task["domain"], task["params"]
    svc = p.get("ip_service") or DEFAULT_SERVICE
    want = {"A": detect_ip(4, p.get("ip_url", ""), svc)}
    if p.get("ipv6"):
        want["AAAA"] = detect_ip(6, "", "auto" if svc == "custom" else svc)
    st = _state(domain)
    last = st.get("last", {})
    key = lambda: "|".join(p["hosts"])
    if p["mode"] == "on_change" and not p.get("verify") and last.get("hosts") == key() and last.get("ips") == want:
        return "ok", f"IP unverändert ({', '.join(want.values())}) – keine API-Anfrage nötig.", []
    be = opened(c)
    final_records = None
    try:
        recs, _ = be.load()
        tm = be.ttl_matters
        creates, deletes, lines = [], [], []
        for h in p["hosts"]:
            for typ, ip in want.items():
                same = [e for e in recs if e["name"].lower() == h and e["type"] == typ]
                other = [e for e in recs if e["name"].lower() == h and e["type"] == "CNAME"]
                if other:
                    return "error", f"{h}: Es existiert ein CNAME – dort kann kein {typ}-Record gesetzt werden.", []
                if len(same) > 1:
                    return "error", f"{h}: {len(same)} {typ}-Records vorhanden – DynDNS pflegt nur genau einen. Bitte überzählige entfernen.", []
                if same and same[0]["rdata"].strip().lower() == ip.lower():
                    lines.append(f"{h} {typ}: bereits {ip}")
                    continue
                deletes += same
                creates.append(normalize_record({"hostname": h, "type": typ, "ttl": p["ttl"], "rdata": ip}, domain))
                lines.append(f"{h} {typ}: {same[0]['rdata'] if same else '(neu)'} → {ip}")
        if creates:
            results, info = apply_changes(be, creates, deletes)
            final_records = getattr(be, "last_loaded", None)
            errs = [r["message"] for r in results if r and r["status"] == "error"]
            errs += list(getattr(be, "last_errors", []) or [])
            if errs:
                if final_records is not None:   # finalen Ist-Stand auch bei offenen Differenzen merken
                    state.observe(domain, final_records, tm)
                return "error", f"Aktualisierung fehlgeschlagen: {errs[0]}", lines
    finally:
        be.close()
    _save(domain, {"last": {"hosts": key(), "ips": want}})
    if not creates:
        return "ok", f"Records stimmen bereits mit der IP überein ({', '.join(want.values())}).", lines
    if final_records is not None:
        now_set = final_records
    else:
        gone = {id(e) for e in deletes}
        now_set = [e for e in recs if id(e) not in gone] + [{"name": n["hostname"], "type": n["type"], "rdata": n["rdata"], "ttl": n["ttl"]} for n in creates]
    state.observe(domain, now_set, tm)     # eigene Änderung nicht als „fremde Änderung“ melden
    msg = "DynDNS aktualisiert: " + ", ".join(f"{n['hostname']} {n['type']}→{n['rdata']}" for n in creates)
    state.add_event(domain, "info", "dyndns", msg, lines)
    return "ok", msg, lines


def api_dyndns_ip(payload):
    """Aktuelle öffentliche IP anzeigen (Hilfe im Formular)."""
    svc = payload.get("ip_service") or DEFAULT_SERVICE
    out = {"ipv4": detect_ip(4, str(payload.get("ip_url") or ""), svc)}
    try:
        out["ipv6"] = detect_ip(6, "", "auto" if svc == "custom" else svc)
    except UserError:
        out["ipv6"] = ""
    return out


def api_dyndns_now(payload):
    """Einmalig sofort aktualisieren (ohne Aufgabe)."""
    from .schedule import conn
    domain = clean_domain(payload)
    p = validate_params({**payload, "mode": "always"})
    st, msg, lines = run({"domain": domain, "params": p, "name": "DynDNS"}, conn(domain))
    return {"status": st, "message": msg, "lines": lines}
