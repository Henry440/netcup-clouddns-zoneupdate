"""Prüfung des TLS-Zertifikats der netcup-API-Hosts: gültig (vertrauenswürdig, passender Name, nicht abgelaufen)
oder wird weiterhin ein falsches Zertifikat ausgeliefert?"""
import json
import socket
import ssl
from urllib.parse import urlparse

from . import config, mailcheck, state
from .config import DATA_DIR, ensure_private_dir, write_private
from .errors import UserError

STATE_FILE = DATA_DIR / "state" / "api_tls.json"
TIMEOUT = 10


def api_hosts():
    out = []
    for label, url in (("REST (CloudDNS)", config.API), ("Legacy (CCP)", config.LEGACY_API)):
        u = urlparse(url)
        if u.hostname and u.scheme == "https" and not any(h["host"] == u.hostname and h["port"] == (u.port or 443) for h in out):
            out.append({"label": label, "host": u.hostname, "port": u.port or 443})
    return out


def _fetch(host, port, verify):
    if verify:
        # immer echt prüfen – unabhängig von „Zertifikatsfehler ignorieren“, aber mit NETCUP_CA_BUNDLE
        ctx = ssl.create_default_context(cafile=config.CA_BUNDLE) if config.CA_BUNDLE else ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.getpeercert(True), s.version()


def check_host(h):
    """Ergebnis für einen Host: status ok|bad|warn, message, cert-Infos."""
    r = dict(h, status="ok", message="", cert=None, tls=None, verify_error=None)
    try:
        der, tls = _fetch(h["host"], h["port"], True)
        r["tls"] = tls
        r["message"] = "Zertifikat wird von der Vertrauenskette akzeptiert (Name passt, nicht abgelaufen)."
    except ssl.SSLCertVerificationError as e:
        r["status"], r["verify_error"] = "bad", getattr(e, "verify_message", None) or str(e)
        try:
            der, r["tls"] = _fetch(h["host"], h["port"], False)
        except (OSError, ssl.SSLError) as e2:
            r["message"] = f"Zertifikat fehlerhaft ({r['verify_error']}) und nicht abrufbar: {e2}"
            return r
    except (OSError, ssl.SSLError) as e:
        r.update(status="warn", message=f"Verbindung nicht möglich: {e}")
        return r
    try:
        c = mailcheck.parse_cert(der)
    except UserError as e:
        r["message"] += f" (Details nicht lesbar: {e})"
        return r
    r["cert"] = {k: c.get(k) for k in ("subject", "issuer", "san", "not_after", "days_left", "fingerprint")}
    probs = []
    if not any(mailcheck.name_matches(s, h["host"]) for s in c["san"]):
        probs.append(f"Name {h['host']} steht nicht im Zertifikat (enthält: {', '.join(c['san'][:5]) or 'keine Namen'})")
    if c["days_left"] < 0:
        probs.append(f"Zertifikat ist seit {-c['days_left']} Tagen abgelaufen")
    elif c["days_left"] < 14 and r["status"] == "ok":
        r["status"] = "warn"
        probs.append(f"läuft in {c['days_left']} Tagen ab")
    if probs:
        if r["status"] != "warn" or any("nicht im" in p or "abgelaufen" in p for p in probs):
            r["status"] = "bad"
        r["message"] = (f"Zertifikatsproblem: {r['verify_error']}. " if r["verify_error"] else "") + "; ".join(probs) + "."
    elif r["verify_error"]:
        r["message"] = (f"Zertifikat wird nicht als vertrauenswürdig akzeptiert: {r['verify_error']}. "
                        "Häufig: TLS-Inspektion der Firewall oder fehlende CA – ggf. NETCUP_CA_BUNDLE setzen.")
    return r


def check():
    hosts = api_hosts()
    if not hosts:
        raise UserError("Keine HTTPS-API-Adresse konfiguriert.")
    results = [check_host(h) for h in hosts]
    worst = "bad" if any(r["status"] == "bad" for r in results) else "warn" if any(r["status"] == "warn" for r in results) else "ok"
    return {"status": worst, "results": results}


def _remember(status):
    try:
        old = json.loads(STATE_FILE.read_text(encoding="utf-8")).get("status")
    except (OSError, ValueError):
        old = None
    ensure_private_dir(STATE_FILE.parent)
    write_private(STATE_FILE, json.dumps({"status": status, "ts": state._now()}))
    return old


def summarize(res):
    return "; ".join(f"{r['host']}: " + ("gültig" if r["status"] == "ok" and not r["verify_error"] else r["message"]) for r in res["results"])


def run_scheduled():
    """Für die Aufgabenplanung: (status, Text, Details). Meldet Statuswechsel als Ereignis."""
    res = check()
    old = _remember(res["status"])
    details = [f"{r['label']} {r['host']}:{r['port']} – {r['status'].upper()}: {r['message']}" for r in res["results"]]
    if res["status"] == "ok":
        msg = "TLS-Zertifikat der API ist gültig."
        if old == "bad":
            msg += " Es war zuvor fehlerhaft – „Zertifikatsfehler ignorieren“ kann jetzt ausgeschaltet werden."
            state.add_event("API", "info", "api_tls", msg, details)
        return "ok", msg, details
    msg = "TLS-Zertifikat der API ist weiterhin fehlerhaft." if old == "bad" else ("TLS-Zertifikat der API ist fehlerhaft." if res["status"] == "bad" else "TLS-Prüfung der API mit Warnung.")
    if res["status"] != old:
        state.add_event("API", "bad" if res["status"] == "bad" else "warn", "api_tls", msg, details)
    return ("error" if res["status"] == "bad" else "warn"), msg, details


def api_api_tls(payload):
    res = check()
    _remember(res["status"])
    res["summary"] = summarize(res)
    return res
