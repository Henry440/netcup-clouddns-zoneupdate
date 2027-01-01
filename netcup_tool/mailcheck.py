"""Mailserver-Prüfung: Welches TLS-Zertifikat liefern SMTP/IMAP/POP3 aus – und ist es das selbst erzeugte?"""
import datetime
import json
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .acme import doh
from .common import clean_domain
from .config import DATA_DIR
from .crypto import openssl
from .errors import UserError

# Name -> (Port, Verfahren)
PORTS = {
    "smtp25": (25, "smtp-starttls", "SMTP (25, STARTTLS)"),
    "smtps465": (465, "tls", "SMTPS (465, TLS)"),
    "submission587": (587, "smtp-starttls", "Submission (587, STARTTLS)"),
    "imaps993": (993, "tls", "IMAPS (993, TLS)"),
    "imap143": (143, "imap-starttls", "IMAP (143, STARTTLS)"),
    "pop3s995": (995, "tls", "POP3S (995, TLS)"),
    "pop3110": (110, "pop3-starttls", "POP3 (110, STARTTLS)"),
}
DEFAULT_PORTS = ["smtp25", "smtps465", "submission587", "imaps993"]
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
TIMEOUT = 8


def mx_hosts(domain):
    out = []
    for d in doh(domain, "MX"):
        parts = d.split()
        if len(parts) == 2 and parts[1].strip(".") not in ("",):
            out.append((int(parts[0]) if parts[0].isdigit() else 0, parts[1].rstrip(".").lower()))
    out.sort()
    return [h for _, h in out if h != "."]


def _line(f):
    return f.readline(4096).decode(errors="replace").strip()


def _starttls(sock, kind, host):
    """Führt das Protokoll bis zum STARTTLS-Befehl aus. Gibt (Banner, Fehlertext) zurück."""
    f = sock.makefile("rwb")
    banner = _line(f)
    if kind == "smtp-starttls":
        if not banner.startswith("220"):
            return banner, f"Unerwartetes SMTP-Banner: {banner[:80]}"
        f.write(b"EHLO mailcheck.local\r\n"); f.flush()
        caps = []
        while True:
            l = _line(f)
            caps.append(l)
            if not l or l[3:4] != "-":
                break
        if not any("STARTTLS" in c.upper() for c in caps):
            return banner, "Server bietet kein STARTTLS an."
        f.write(b"STARTTLS\r\n"); f.flush()
        r = _line(f)
        if not r.startswith("220"):
            return banner, f"STARTTLS abgelehnt: {r[:80]}"
    elif kind == "imap-starttls":
        f.write(b"a1 STARTTLS\r\n"); f.flush()
        r = _line(f)
        while r.startswith("*"):
            r = _line(f)
        if "OK" not in r.upper():
            return banner, f"STARTTLS abgelehnt: {r[:80]}"
    elif kind == "pop3-starttls":
        f.write(b"STLS\r\n"); f.flush()
        r = _line(f)
        if not r.startswith("+OK"):
            return banner, f"STLS abgelehnt: {r[:80]}"
    return banner, ""


def _handshake(host, port, kind, verify):
    """Eine Verbindung. Gibt (DER, TLS-Version, Cipher, Banner, verify_error) zurück."""
    ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=TIMEOUT)
    try:
        raw.settimeout(TIMEOUT)
        banner = ""
        if kind != "tls":
            banner, err = _starttls(raw, kind, host)
            if err:
                raise UserError(err)
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.getpeercert(True), s.version(), (s.cipher() or ("", "", 0))[0], banner
    finally:
        try:
            raw.close()
        except OSError:
            pass


def parse_cert(der):
    """Zertifikat (DER) mit der openssl-CLI auslesen – nur Optionen, die auch LibreSSL (macOS) kennt."""
    with tempfile.TemporaryDirectory(prefix="nct-") as d:
        p = Path(d) / "c.der"
        p.write_bytes(der)
        out = openssl(["x509", "-inform", "DER", "-in", str(p), "-noout", "-subject", "-issuer", "-serial",
                       "-dates", "-fingerprint", "-sha256", "-text"]).decode(errors="replace")
    info = {"san": []}
    for l in out.splitlines():
        m = re.match(r"^(subject|issuer|serial|notBefore|notAfter|SHA256 Fingerprint)\s*=\s*(.*)$", l.strip(), re.I)
        if m:
            k, v = m.group(1).lower(), m.group(2).strip()
            if k == "sha256 fingerprint":
                info["fingerprint"] = v.replace(":", "").lower()
            else:
                info[k] = v.lstrip("/ ") if k in ("subject", "issuer") and v.startswith("/") else v
    m = re.search(r"Subject Alternative Name:[^\n]*\n\s*([^\n]+)", out)
    if m:
        info["san"] = [x.strip()[4:].lower() for x in m.group(1).split(",") if x.strip().startswith("DNS:")]
    if not info["san"]:   # Zertifikat ohne SAN: Common Name als Notlösung
        cn = re.search(r"CN\s*=\s*([^,/\n]+)", info.get("subject", ""))
        info["san"] = [cn.group(1).strip().lower()] if cn else []
    na = datetime.datetime.strptime(re.sub(r"\s+", " ", info["notafter"]).replace(" GMT", ""), "%b %d %H:%M:%S %Y")
    info["not_after"] = na.isoformat() + "Z"
    info["days_left"] = (na - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days
    return info


def name_matches(pattern, host):
    pattern, host = pattern.lower(), host.lower()
    if pattern.startswith("*."):
        return "." in host and host.split(".", 1)[1] == pattern[2:]
    return pattern == host


def local_certs(domain):
    """Die selbst erzeugten Zertifikate der Domain (neueste zuerst) mit SHA-256-Fingerabdruck."""
    out = []
    for meta in sorted((DATA_DIR / "certs" / domain).glob("*/meta.json"), reverse=True):
        try:
            m = json.loads(meta.read_text(encoding="utf-8"))
            pem = (meta.parent / "cert.pem").read_bytes()
            fp = openssl(["x509", "-noout", "-fingerprint", "-sha256"], pem).decode().split("=", 1)[1].strip()
        except (OSError, ValueError, UserError):
            continue
        out.append({"id": m.get("id", meta.parent.name), "fingerprint": fp.replace(":", "").lower(),
                    "serial": m.get("serial", ""), "not_after": m.get("not_after", "")})
    return out


def probe(host, key, local):
    port, kind, label = PORTS[key]
    res = {"host": host, "port": port, "label": label, "status": "error", "findings": []}
    t0 = time.time()
    trust_err = ""
    try:
        try:
            der, ver, cipher, banner = _handshake(host, port, kind, True)
        except ssl.SSLCertVerificationError as e:
            trust_err = getattr(e, "verify_message", "") or str(e)
            der, ver, cipher, banner = _handshake(host, port, kind, False)
    except UserError as e:
        res["message"] = str(e)
        return res
    except socket.timeout:
        res["message"] = f"Zeitüberschreitung ({TIMEOUT} s) – Port gefiltert oder Dienst antwortet nicht."
        return res
    except ConnectionRefusedError:
        res["message"] = "Verbindung abgelehnt – dort lauscht kein Dienst."
        return res
    except (OSError, ssl.SSLError) as e:
        res["message"] = f"{type(e).__name__}: {e}"
        return res
    c = parse_cert(der)
    res.update({"ms": int((time.time() - t0) * 1000), "tls": ver, "cipher": cipher, "banner": banner[:120], "cert": c})
    f = res["findings"]
    match = next((l for l in local if l["fingerprint"] == c["fingerprint"]), None)
    if match:
        newest = local[0]["id"]
        if match["id"] == newest:
            f.append(("ok", f"Es ist das zuletzt erzeugte Zertifikat ({match['id']})."))
        else:
            f.append(("warn", f"Es ist ein älteres selbst erzeugtes Zertifikat ({match['id']}); neuestes ist {newest} – "
                              "Mailserver neu laden bzw. neues Zertifikat einbinden."))
    elif local:
        f.append(("bad", "Der Server liefert NICHT eines der selbst erzeugten Zertifikate aus "
                         f"(Aussteller: {c.get('issuer', '?')})."))
    else:
        f.append(("info", "Für diese Domain wurde hier noch kein Zertifikat erzeugt – kein Vergleich möglich."))
    if any(name_matches(p, host) for p in c["san"]):
        f.append(("ok", f"Zertifikat gilt für {host}."))
    else:
        f.append(("bad", f"Zertifikat gilt NICHT für {host} (enthält: {', '.join(c['san']) or 'keine Namen'})."))
    if trust_err:
        f.append(("bad", f"Zertifikatskette nicht vertrauenswürdig: {trust_err}"))
    else:
        f.append(("ok", "Zertifikatskette ist vertrauenswürdig."))
    d = c["days_left"]
    f.append(("bad" if d < 0 else "warn" if d < 14 else "ok",
              f"Abgelaufen seit {-d} Tagen." if d < 0 else f"Läuft in {d} Tagen ab ({c['not_after'][:10]})."))
    if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        f.append(("warn", f"Veraltete TLS-Version {ver} ausgehandelt."))
    res["status"] = "bad" if any(k == "bad" for k, _ in f) else "warn" if any(k == "warn" for k, _ in f) else "ok"
    return res


def api_mail_tls(payload):
    domain = clean_domain(payload)
    keys = [k for k in (payload.get("ports") or DEFAULT_PORTS) if k in PORTS]
    if not keys:
        raise UserError("Bitte mindestens einen Port auswählen.")
    hosts, src = [], ""
    for h in re.split(r"[,\s]+", str(payload.get("hosts") or "").lower()):
        h = h.strip().rstrip(".")
        if h:
            if not HOST_RE.match(h) and h != "localhost" and not re.match(r"^[\d.]+$", h):
                raise UserError(f"'{h}' ist kein gültiger Hostname.")
            hosts.append(h)
    if hosts:
        src = "manuell angegeben"
    else:
        hosts, src = mx_hosts(domain), "MX-Einträge von " + domain
        if not hosts:
            raise UserError(f"Für {domain} wurden keine MX-Einträge gefunden (oder DNS-über-HTTPS ist nicht erreichbar). "
                            "Mailserver-Namen unter „Weitere Hosts“ manuell eintragen.")
    local = local_certs(domain)
    jobs = [(h, k) for h in hosts for k in keys]
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda a: probe(a[0], a[1], local), jobs))
    return {"domain": domain, "source": src, "hosts": hosts, "results": results,
            "local": [{"id": l["id"], "not_after": l["not_after"]} for l in local[:3]]}
