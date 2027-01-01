"""Zertifikatsbereitstellung: Ziele verwalten und das neueste Zertifikat einer Domain übertragen.

Ziele und Zuordnungen stehen in .netcuptool/targets.json (Dateirechte 0600).
Unterstützt werden:
- SSH/SCP: Übertragung der PEM-Dateien mit vom Anwender bereitgestellten Schlüsseln.
  Der SSH-Hostschlüssel wird beim ersten Kontakt gelernt (Trust on First Use, OpenSSH
  StrictHostKeyChecking=accept-new) und danach in deploy_known_hosts festgehalten.
  Es werden keine weiteren Befehle auf dem Zielsystem ausgeführt (kein Reload/Neustart).
- Stalwart Mailserver: Ablage als Certificate-Objekt über die JMAP-Verwaltungs-API
  (x:Certificate/set, optional x:Action/set ReloadTlsCertificates).

Es wird immer nur das aktuellste Zertifikat einer Domain übertragen.
"""
import base64
import datetime
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import acme, state
from .config import CA_BUNDLE, DATA_DIR, DOMAIN_RE, ensure_private_dir, read_domains, write_private
from .errors import NetcupError, UserError
from .tasks import LOG
from .transport import STATE

TARGETS_FILE = DATA_DIR / "targets.json"
KNOWN_HOSTS_FILE = DATA_DIR / "deploy_known_hosts"
TYPES = {"ssh": "SSH/SCP (Dateien)", "stalwart": "Stalwart Mailserver (JMAP)"}
SECRET_FIELDS = ("private_key", "password", "token")
MAX_JMAP_RESPONSE = 5 * 1024 * 1024
FILE_NAMES = {"fullchain": "fullchain.pem", "privkey": "privkey.pem", "cert": "cert.pem", "chain": "chain.pem"}
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
USER_RE = re.compile(r"^(?!-)[A-Za-z0-9._-]{1,64}$")
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9._:\[\]-]{1,253}$")
REMOTE_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]*$")
_LOCK = threading.RLock()
_SSH_LOCK = threading.Lock()


# ---------------- Speicher ----------------

def _store_default():
    return {"targets": [], "status": {}, "remote": {}}


def read_store():
    try:
        raw = TARGETS_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _store_default()
    except OSError:
        raise UserError("targets.json konnte nicht gelesen werden. Bitte Datei und Rechte prüfen.")
    try:
        data = json.loads(raw)
    except ValueError:
        raise UserError("targets.json ist beschädigt (ungültiges JSON). Bitte die Datei prüfen oder aus dem Backup wiederherstellen.")
    if not isinstance(data, dict):
        raise UserError("targets.json hat ein unerwartetes Format.")
    out = _store_default()
    out["targets"] = [t for t in data.get("targets", []) if isinstance(t, dict) and t.get("id")] \
        if isinstance(data.get("targets"), list) else []
    out["status"] = data.get("status", {}) if isinstance(data.get("status"), dict) else {}
    out["remote"] = data.get("remote", {}) if isinstance(data.get("remote"), dict) else {}
    for t in out["targets"]:
        for key in SECRET_FIELDS:
            LOG.register_secret(t.get(key))
    return out


def _write_store(store):
    ensure_private_dir(TARGETS_FILE.parent)
    write_private(TARGETS_FILE, json.dumps(store, indent=2, ensure_ascii=False) + "\n")


def _public_target(t):
    out = {k: v for k, v in t.items() if k not in SECRET_FIELDS}
    out["has_private_key"] = bool(t.get("private_key"))
    out["has_password"] = bool(t.get("password"))
    out["has_token"] = bool(t.get("token"))
    return out


def _mask_target(t):
    out = _public_target(t)
    return out


# ---------------- Prüfung ----------------

def _bool(v, default=False):
    if v is None:
        return default
    return v is True or str(v).lower() in ("1", "true", "yes", "on")


def _int(v, lo, hi, label, default):
    if v in (None, ""):
        v = default
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        raise UserError(f"{label} muss eine ganze Zahl sein.")
    if not lo <= n <= hi:
        raise UserError(f"{label} muss zwischen {lo} und {hi} liegen.")
    return n


def _clean_domains(value):
    if value in (None, ""):
        return []
    if isinstance(value, str):
        value = [x.strip().lower().rstrip(".") for x in value.split(",") if x.strip()]
    if not isinstance(value, list):
        raise UserError("Die Domain-Zuordnung ist ungültig.")
    out = []
    for d in value:
        dom = str(d or "").strip().lower().rstrip(".")
        if not DOMAIN_RE.match(dom):
            raise UserError(f"Ungültige Domain in der Zuordnung: '{dom}'.")
        if dom not in out:
            out.append(dom)
    return sorted(out)


def _clean_file(value, label, required=False):
    name = str(value or "").strip()
    if not name:
        if required:
            raise UserError(f"{label} darf nicht leer sein.")
        return ""
    if not FILE_RE.match(name) or name in (".", "..") or name.startswith("."):
        raise UserError(f"{label}: ungültiger Dateiname (nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich).")
    return name


def _validate_url(value):
    url = str(value or "").strip().rstrip("/")
    if not url:
        raise UserError("Bitte die Stalwart-URL angeben.")
    if len(url) > 2048 or any(c.isspace() or ord(c) < 32 for c in url):
        raise UserError("Die Stalwart-URL ist ungültig oder zu lang (maximal 2048 Zeichen).")
    try:
        p = urllib.parse.urlparse(url)
        _ = p.port
    except ValueError:
        raise UserError("Die Stalwart-URL ist ungültig (Host/Port prüfen).")
    if p.scheme not in ("http", "https") or not p.netloc or not p.hostname or p.query or p.fragment:
        raise UserError("Die Stalwart-URL muss mit http:// oder https:// beginnen und darf keine Parameter enthalten.")
    if p.username is not None or p.password is not None:
        raise UserError("Zugangsdaten bitte in den dafür vorgesehenen Feldern angeben, nicht in der URL.")
    return url


def validate_target(d, old=None):
    old = old or {}
    typ = str(d.get("type") or old.get("type") or "").strip()
    if typ not in TYPES:
        raise UserError("Bitte einen Bereitstellungstyp wählen.")
    name = str(d.get("name") or old.get("name") or "").strip()
    if not name:
        raise UserError("Bitte einen Namen für das Ziel angeben.")
    if len(name) > 100:
        raise UserError("Der Name des Ziels darf höchstens 100 Zeichen lang sein.")
    domains = _clean_domains(d.get("domains", old.get("domains", [])))
    base = {"id": old.get("id") or os.urandom(6).hex(), "name": name, "type": typ,
            "enabled": _bool(d.get("enabled", old.get("enabled", True)), True), "domains": domains}
    if typ == "ssh":
        host = str(d.get("host", old.get("host", "")) or "").strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if (not host or host.startswith("-") or not HOST_RE.match(host)
                or "/" in host or "@" in host or any(c.isspace() for c in host)):
            raise UserError("Bitte einen gültigen SSH-Hostnamen oder eine IP-Adresse angeben "
                            "(darf nicht mit '-' beginnen).")
        port = _int(d.get("port", old.get("port")), 1, 65535, "Der SSH-Port", 22)
        user = str(d.get("user", old.get("user", "")) or "").strip()
        if user.startswith("-") or not USER_RE.match(user):
            raise UserError("Bitte einen gültigen SSH-Benutzernamen angeben (darf nicht mit '-' beginnen).")
        remote_dir = str(d.get("remote_dir", old.get("remote_dir", "")) or "").strip()
        if not remote_dir or not REMOTE_DIR_RE.match(remote_dir):
            raise UserError("Der Zielordner muss ein absoluter Pfad sein (z. B. /etc/ssl/meindomain) und darf nur übliche Pfadzeichen enthalten.")
        parts = remote_dir.split("/")
        if any(x in (".", "..") for x in parts):
            raise UserError("Der Zielordner darf keine '..'- oder '.'-Bestandteile enthalten.")
        if len(remote_dir) > 512:
            raise UserError("Der Zielordner ist zu lang.")
        key = str(d.get("private_key") or "").strip()
        if not key and old.get("type") == "ssh":
            key = str(old.get("private_key") or "")
        if not key:
            raise UserError("Bitte den privaten SSH-Schlüssel des Anwenders angeben (das Tool erzeugt keine Schlüssel).")
        if "PRIVATE KEY-----" not in key:
            raise UserError("Der private SSH-Schlüssel sieht nicht wie ein PEM-/OpenSSH-Schlüssel aus.")
        if "ENCRYPTED" in key:
            raise UserError("Der private SSH-Schlüssel ist passwortgeschützt. Bitte einen unverschlüsselten Schlüssel verwenden (das Tool fragt keine Passphrase ab).")
        if len(key) > 100_000:
            raise UserError("Der private SSH-Schlüssel ist zu groß.")
        pub = str(d.get("public_key", old.get("public_key", "")) or "").strip()
        if len(pub) > 20_000:
            raise UserError("Der öffentliche SSH-Schlüssel ist zu groß.")
        fsrc = d.get("files") if isinstance(d.get("files"), dict) else {}
        ofiles = old.get("files") if isinstance(old.get("files"), dict) else {}
        def pick(k, label, required=False):
            if k in fsrc:
                return _clean_file(fsrc.get(k), label, required)
            if k in ofiles:
                return _clean_file(ofiles.get(k), label, required)
            return FILE_NAMES[k] if required else ""
        files = {
            "fullchain": pick("fullchain", "Dateiname für fullchain.pem", True),
            "privkey": pick("privkey", "Dateiname für privkey.pem", True),
            "cert": pick("cert", "Dateiname für cert.pem", False),
            "chain": pick("chain", "Dateiname für chain.pem", False),
        }
        active = [v for v in files.values() if v]
        if len(set(active)) != len(active):
            raise UserError("Die Dateinamen für die Zertifikatsdateien müssen unterschiedlich sein.")
        LOG.register_secret(key)
        base.update({"host": host, "port": port, "user": user, "remote_dir": remote_dir,
                     "private_key": key, "public_key": pub, "files": files})
    else:
        url = _validate_url(d.get("url", old.get("url", "")))
        mode = str(d.get("auth_mode") or old.get("auth_mode") or "basic").strip().lower()
        if mode not in ("basic", "bearer"):
            raise UserError("Unbekannte Anmeldeart für Stalwart.")
        username = str(d.get("username", old.get("username", "")) or "").strip()
        password = str(d.get("password") or "")
        token = str(d.get("token") or "")
        if mode == "basic":
            if not username:
                raise UserError("Für die Anmeldung mit Benutzer/Passwort bitte den Benutzernamen angeben.")
            if not password and old.get("type") == "stalwart" and old.get("auth_mode") == "basic":
                password = str(old.get("password") or "")
            if not password:
                raise UserError("Bitte das Passwort des Stalwart-Benutzers angeben.")
            token = ""
        else:
            if not token and old.get("type") == "stalwart" and old.get("auth_mode") == "bearer":
                token = str(old.get("token") or "")
            if not token:
                raise UserError("Bitte das Bearer-Token für Stalwart angeben.")
            password = ""
        LOG.register_secret(password)
        LOG.register_secret(token)
        insecure = _bool(d.get("insecure", old.get("insecure", False)))
        if url.lower().startswith("http://"):
            LOG.warn("deploy", f"Ziel „{name}“ nutzt unverschlüsseltes http:// für die Stalwart-API – Zugangsdaten "
                               "und Zertifikat können mitgelesen werden. Besser https:// verwenden.")
        if insecure:
            LOG.warn("deploy", f"Ziel „{name}“ deaktiviert die TLS-Zertifikatsprüfung für Stalwart (nur bei "
                               "selbstsigniertem Zertifikat im vertrauenswürdigen Netz verwenden).")
        base.update({"url": url, "auth_mode": mode, "username": username,
                     "password": password, "token": token,
                     "insecure": insecure,
                     "reload": _bool(d.get("reload", old.get("reload", True)), True)})
    return base


# ---------------- Ansicht / API ----------------

def _cert_overview():
    """Pro Domain nur das aktuellste Zertifikat (das einzige, das bereitgestellt werden darf)."""
    base = DATA_DIR / "certs"
    out = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for domain_dir in sorted(base.glob("*")):
        domain = domain_dir.name
        if not DOMAIN_RE.match(domain):
            continue
        latest = acme.latest_cert_id(domain)
        if not latest:
            continue
        try:
            meta = json.loads((domain_dir / latest / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        not_after = str(meta.get("not_after") or "")
        days = None
        try:
            exp = datetime.datetime.strptime(not_after[:19], "%Y-%m-%dT%H:%M:%S")
            days = (exp - now).days
        except ValueError:
            pass
        out.append({"domain": domain, "id": latest, "names": meta.get("names") or [domain],
                    "not_after": not_after, "days_left": days})
    out.sort(key=lambda x: x["domain"])
    return out


def view():
    store = read_store()
    for t in store["targets"]:
        for key in SECRET_FIELDS:
            LOG.register_secret(t.get(key))
    certs = _cert_overview()
    domains = set(read_domains()) | {c["domain"] for c in certs}
    return {
        "targets": [_mask_target(t) for t in store["targets"]],
        "status": store["status"],
        "types": TYPES,
        "file": str(TARGETS_FILE),
        "known_hosts": str(KNOWN_HOSTS_FILE),
        "ssh_available": bool(shutil.which("scp")),
        "domains": sorted(domains),
        "certs": certs,
    }


def api_deploy_view(payload):
    return view()


def api_deploy_target_save(payload):
    data = payload.get("target") if isinstance(payload.get("target"), dict) else payload
    with _LOCK:
        store = read_store()
        old = next((t for t in store["targets"] if t.get("id") == data.get("id")), None) if data.get("id") else None
        if data.get("id") and not old:
            raise UserError("Bereitstellungsziel nicht gefunden.")
        t = validate_target(data, old)
        if old:
            store["targets"][store["targets"].index(old)] = t
        else:
            store["targets"].append(t)
        _write_store(store)
    return {**view(), "saved": t["id"]}


def api_deploy_target_delete(payload):
    tid = str(payload.get("id") or "")
    if not tid:
        raise UserError("Ziel-ID fehlt.")
    with _LOCK:
        store = read_store()
        old = next((t for t in store["targets"] if t.get("id") == tid), None)
        if not old:
            raise UserError("Bereitstellungsziel nicht gefunden.")
        store["targets"] = [t for t in store["targets"] if t.get("id") != tid]
        store["status"] = {k: v for k, v in store["status"].items() if not k.endswith("|" + tid)}
        store["remote"].pop(tid, None)
        _write_store(store)
    return view()


def api_deploy_run(payload):
    domain = str(payload.get("domain") or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise UserError("Bitte eine gültige Domain angeben.")
    target_id = str(payload.get("target_id") or "") or None
    cert_id = str(payload.get("cert_id") or "") or None
    results = deploy_domain(domain, target_id=target_id, cert_id=cert_id)
    failed = [r for r in results if not r.get("ok")]
    info = f"{len(results) - len(failed)} von {len(results)} Ziel(en) erfolgreich bereitgestellt."
    if failed:
        info += " Fehler: " + "; ".join(f"{r['target_name']}: {r['message']}" for r in failed)
    return {**view(), "results": results, "ok_all": not failed, "info": info}


# ---------------- Übertragung ----------------

def _certificate(domain, cert_id=None):
    latest = acme.latest_cert_id(domain)
    if not latest:
        raise UserError(f"Für {domain} ist noch kein Zertifikat vorhanden.")
    if cert_id and str(cert_id) != latest:
        raise UserError(f"Nur das aktuellste Zertifikat von {domain} ({latest}) darf bereitgestellt werden.")
    d = acme.cert_path(domain, latest)
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise UserError("Die Zertifikat-Metadaten konnten nicht gelesen werden.")
    for f in ("fullchain.pem", "privkey.pem"):
        if not (d / f).is_file():
            raise UserError(f"Die Zertifikatsdatei {f} fehlt.")
    return latest, d, meta


def _host_spec(t):
    host = t["host"]
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    return host


def _deploy_ssh(t, domain, cert_dir, meta):
    scp = shutil.which("scp")
    if not scp:
        raise UserError("OpenSSH-Client 'scp' wurde nicht gefunden. Bitte openssh-client installieren.")
    tmp = Path(tempfile.mkdtemp(prefix="nct-deploy-"))
    try:
        try:
            os.chmod(tmp, 0o700)
        except OSError:
            pass
        keyfile = tmp / "id_key"
        write_private(keyfile, t["private_key"] + ("\n" if not t["private_key"].endswith("\n") else ""))
        try:
            os.chmod(keyfile, 0o600)
        except OSError:
            pass
        local_files = []
        for kind in ("fullchain", "privkey", "cert", "chain"):
            name = (t.get("files") or {}).get(kind) or ""
            if not name:
                continue
            src = cert_dir / (kind + ".pem")
            if not src.exists():
                if kind == "chain":
                    continue
                raise UserError(f"Zertifikatsdatei {src.name} fehlt.")
            dst = tmp / name
            data = src.read_bytes()
            mode = 0o600 if kind == "privkey" else 0o644
            fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            try:
                os.chmod(dst, mode)
            except OSError:
                pass
            local_files.append(str(dst))
        known = KNOWN_HOSTS_FILE
        ensure_private_dir(known.parent)
        if not known.exists():
            write_private(known, "")
        try:
            os.chmod(known, 0o600)
        except OSError:
            pass
        timeout = max(10, min(int(getattr(STATE, "timeout", 120) or 120), 600))
        target = f"{t['user']}@{_host_spec(t)}:{t['remote_dir'].rstrip('/')}/"
        cmd = [scp, "-q", "-p", "-P", str(t["port"]), "-i", str(keyfile),
               "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
               "-o", f"UserKnownHostsFile={known}", "-o", "IdentitiesOnly=yes",
               "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
               "-o", "PreferredAuthentications=publickey", "-o", f"ConnectTimeout={min(timeout, 30)}",
               "--", *local_files, target]
        with _SSH_LOCK:
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                raise NetcupError(f"SSH/SCP zu {t['host']}: Zeitüberschreitung nach {timeout} s.")
        if p.returncode != 0:
            err = (p.stderr or p.stdout or "").strip()
            low = err.lower()
            if "remote host identification has changed" in low or "host key verification failed" in low:
                msg = ("SSH-Hostschlüssel hat sich geändert oder ist ungültig. Bitte den Eintrag in "
                       f"{KNOWN_HOSTS_FILE} prüfen und nur bei beabsichtigtem Wechsel entfernen.")
            elif "permission denied" in low:
                msg = "SSH-Anmeldung fehlgeschlagen (Schlüssel/Benutzer oder Passphrase wird nicht akzeptiert)."
            elif "no such file or directory" in low:
                msg = "Zielordner oder Datei auf dem SSH-Ziel nicht gefunden (Ordner muss bereits existieren)."
            elif "connection refused" in low:
                msg = "SSH-Verbindung abgelehnt (Host/Port/Firewall prüfen)."
            elif "timed out" in low or "connection timed out" in low:
                msg = "SSH-Verbindung Zeitüberschreitung (Host/Port/Firewall prüfen)."
            else:
                msg = _redact_text(err[-600:], t) or f"scp exit code {p.returncode}"
            raise NetcupError(msg)
        names = ", ".join((t.get("files") or {}).get(k) for k in ("fullchain", "privkey", "cert", "chain")
                          if (t.get("files") or {}).get(k))
        return f"Dateien ({names}) per SCP nach {t['user']}@{t['host']}:{t['remote_dir']} übertragen."
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _jmap_error_text(obj):
    if isinstance(obj, dict):
        desc = obj.get("description") or obj.get("message") or obj.get("type") or obj.get("error")
        if isinstance(desc, str) and desc:
            return desc
        return json.dumps(obj, ensure_ascii=False)[:400]
    return str(obj)[:400]


def _redact_text(text, t=None):
    """Secrets und PEM-Blöcke aus Fehlermeldungen entfernen, bevor sie in UI/Log erscheinen."""
    text = str(text or "")
    text = re.sub(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "[privater Schlüssel entfernt]", text, flags=re.S)
    if isinstance(t, dict):
        for key in SECRET_FIELDS:
            val = str(t.get(key) or "")
            if len(val) >= 4:
                text = text.replace(val, "***")
    # Typische secret-Werte aus JMAP-Fehlern entfernen (auch ohne Zielkontext).
    text = re.sub(r'("(?:secret|password|token)"\s*:\s*")[^"]*(")', r'\1***\2', text)
    return text


def _read_limited(resp, limit=MAX_JMAP_RESPONSE):
    try:
        data = resp.read(limit + 1)
    except TypeError:   # Test-Doubles ohne Größenargument
        data = resp.read()
    if len(data) > limit:
        raise NetcupError(f"Antwort des Servers ist zu groß (maximal {limit // (1024 * 1024)} MB).")
    return data


def _jmap_post(t, calls):
    endpoint = t["url"].rstrip("/")
    if not endpoint.endswith("/jmap"):
        endpoint += "/jmap/"
    elif not endpoint.endswith("/jmap/"):
        endpoint += "/"
    body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"], "methodCalls": calls},
                      ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if t.get("auth_mode") == "bearer":
        headers["Authorization"] = "Bearer " + t.get("token", "")
    else:
        raw = (t.get("username", "") + ":" + t.get("password", "")).encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    timeout = max(5, min(int(getattr(STATE, "timeout", 120) or 120), 600))
    if t.get("insecure"):
        ctx = ssl._create_unverified_context()
    elif CA_BUNDLE:
        try:
            ctx = ssl.create_default_context(cafile=CA_BUNDLE)
        except OSError:
            raise NetcupError("CA-Datei NETCUP_CA_BUNDLE konnte nicht geladen werden (Pfad/Rechte prüfen).")
    else:
        ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = _read_limited(resp)
    except urllib.error.HTTPError as e:
        raw = _read_limited(e)
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
            detail = data.get("error") or data.get("detail") or data
            if isinstance(detail, dict):
                detail = detail.get("message") or detail.get("detail") or detail
        except (ValueError, AttributeError):
            detail = raw.decode("utf-8", "replace")[:400]
        detail = _redact_text(detail, t)
        if e.code == 401:
            raise NetcupError("Stalwart-Anmeldung fehlgeschlagen (Benutzer/Passwort bzw. Token und Anmeldeart prüfen).")
        if e.code == 403:
            raise NetcupError(f"Stalwart verweigert die Berechtigung (HTTP 403): {detail}")
        raise NetcupError(f"Stalwart meldet HTTP {e.code}: {detail}")
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            raise NetcupError(f"TLS-Zertifikat des Stalwart-Servers konnte nicht geprüft werden ({e.reason}). "
                              "Bei berechtigtem self-signed Zertifikat kann „TLS-Zertifikat nicht prüfen“ aktiviert werden.")
        if isinstance(e.reason, (TimeoutError,)):
            raise NetcupError(f"Stalwart: Zeitüberschreitung nach {timeout} s.")
        raise NetcupError(f"Stalwart nicht erreichbar ({e.reason}). URL/Netzwerk prüfen.")
    except (TimeoutError, OSError) as e:
        raise NetcupError(f"Stalwart nicht erreichbar ({type(e).__name__}).")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise NetcupError("Stalwart hat keine gültige JSON-Antwort geliefert (falscher Endpunkt/Proxy?).")


def _jmap_call(t, method, args, cid="c1"):
    resp = _jmap_post(t, [[method, args, cid]])
    if isinstance(resp, dict) and resp.get("error"):
        raise NetcupError("Stalwart: " + _redact_text(_jmap_error_text(resp["error"] if isinstance(resp["error"], dict) else resp), t))
    mrs = resp.get("methodResponses") if isinstance(resp, dict) else None
    if not isinstance(mrs, list) or not mrs:
        raise NetcupError("Stalwart hat eine unerwartete JMAP-Antwort geliefert.")
    mr = next((x for x in mrs if isinstance(x, list) and len(x) >= 3 and x[2] == cid), mrs[0])
    if not isinstance(mr, list) or len(mr) < 2:
        raise NetcupError("Stalwart hat eine unerwartete JMAP-Antwort geliefert.")
    if mr[0] == "error":
        err = mr[1]
        if isinstance(err, dict):
            text = err.get("description") or err.get("type") or _jmap_error_text(err)
        else:
            text = str(err)
        raise NetcupError("Stalwart: " + _redact_text(text, t))
    result = mr[1] if len(mr) > 1 else {}
    if not isinstance(result, dict):
        result = {}
    return result


def _deploy_stalwart(t, domain, cert_dir, meta):
    payload = {
        "certificate": {"@type": "Text", "value": (cert_dir / "fullchain.pem").read_text(encoding="utf-8")},
        "privateKey": {"@type": "Text", "secret": (cert_dir / "privkey.pem").read_text(encoding="utf-8")},
    }
    with _LOCK:
        store = read_store()
        remote = store["remote"].get(t["id"])
        if not isinstance(remote, dict):
            remote = {}
        remote_id = str(remote.get(domain) or "")
    updated = False
    rid = remote_id
    if remote_id:
        res = _jmap_call(t, "x:Certificate/set", {"update": {remote_id: payload}})
        upd = res.get("updated") if isinstance(res.get("updated"), dict) else {}
        if remote_id in upd:
            updated = True
        else:
            nu = res.get("notUpdated") if isinstance(res.get("notUpdated"), dict) else {}
            info = nu.get(remote_id) or {}
            if not (isinstance(info, dict) and info.get("type") == "notFound"):
                raise NetcupError("Stalwart: Zertifikat konnte nicht aktualisiert werden: " + _redact_text(_jmap_error_text(info or res), t))
            rid = ""
    if not updated:
        res = _jmap_call(t, "x:Certificate/set", {"create": {"netcuptool": payload}})
        created = res.get("created") if isinstance(res.get("created"), dict) else {}
        obj = created.get("netcuptool") if isinstance(created.get("netcuptool"), dict) else {}
        rid = str(obj.get("id") or "")
        if not rid:
            nc = res.get("notCreated") if isinstance(res.get("notCreated"), dict) else {}
            raise NetcupError("Stalwart: Zertifikat konnte nicht angelegt werden: " + _redact_text(_jmap_error_text(nc.get("netcuptool") or nc or res), t))
    with _LOCK:
        store = read_store()
        rem = store["remote"].setdefault(t["id"], {})
        if not isinstance(rem, dict):
            rem = {}
            store["remote"][t["id"]] = rem
        rem[domain] = rid
        _write_store(store)
    reload_note = ""
    if t.get("reload", True):
        res = _jmap_call(t, "x:Action/set", {"create": {"reload": {"@type": "ReloadTlsCertificates"}}})
        created = res.get("created") if isinstance(res.get("created"), dict) else {}
        if "reload" not in created:
            nc = res.get("notCreated") if isinstance(res.get("notCreated"), dict) else {}
            raise NetcupError("Stalwart: Zertifikat wurde gespeichert, aber das Neuladen der TLS-Zertifikate ist fehlgeschlagen: "
                              + _redact_text(_jmap_error_text(nc.get("reload") or nc or res), t))
        reload_note = " TLS-Zertifikate über Stalwart-Action neu geladen."
    else:
        reload_note = " Hinweis: Neuladen in Stalwart ist deaktiviert; wirksam erst nach Reload/Neustart."
    how = "aktualisiert" if updated else "angelegt"
    return f"Zertifikat in Stalwart {how} (ID {rid}).{reload_note}"


def _deploy_one(t, domain, cert_dir, meta):
    if t["type"] == "ssh":
        return _deploy_ssh(t, domain, cert_dir, meta)
    if t["type"] == "stalwart":
        return _deploy_stalwart(t, domain, cert_dir, meta)
    raise UserError("Unbekannter Bereitstellungstyp.")


def _record_status(domain, t, cert_id, ok, message, cert_meta):
    now = time.time()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    item = {"ts": now, "time": stamp, "domain": domain, "target_id": t["id"], "target_name": t["name"],
            "target_type": t["type"], "cert_id": cert_id,
            "not_after": str((cert_meta or {}).get("not_after") or ""),
            "ok": bool(ok), "message": message}
    with _LOCK:
        store = read_store()
        store["status"][f"{domain}|{t['id']}"] = item
        if len(store["status"]) > 500:
            old = sorted(store["status"].items(), key=lambda kv: float((kv[1] or {}).get("ts") or 0))
            store["status"] = dict(old[-500:])
        _write_store(store)
    return item


def deploy_domain(domain, target_id=None, cert_id=None, auto=False):
    domain = str(domain or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise UserError("Ungültige Domain.")
    cert_id, cert_dir, meta = _certificate(domain, cert_id)
    with _LOCK:
        store = read_store()
        targets = list(store["targets"])
    if target_id:
        t = next((x for x in targets if x.get("id") == target_id), None)
        if not t:
            raise UserError("Bereitstellungsziel nicht gefunden.")
        if domain not in (t.get("domains") or []):
            raise UserError(f"Das Ziel „{t.get('name')}“ ist der Domain {domain} nicht zugeordnet.")
        if not t.get("enabled", True):
            raise UserError(f"Das Ziel „{t.get('name')}“ ist deaktiviert.")
        chosen = [t]
    else:
        chosen = [t for t in targets if t.get("enabled", True) and domain in (t.get("domains") or [])]
        if not chosen:
            raise UserError(f"Für {domain} sind keine aktiven Bereitstellungsziele konfiguriert (Tab „Bereitstellung“).")
    out = []
    for t in chosen:
        for key in SECRET_FIELDS:
            LOG.register_secret(t.get(key))
        try:
            msg = _deploy_one(t, domain, cert_dir, meta)
            ok = True
        except (UserError, NetcupError) as e:
            msg, ok = _redact_text(str(e), t), False
        except Exception as e:
            LOG.error("deploy", f"Interner Fehler bei {domain} → {t.get('name')} ({type(e).__name__})")
            msg, ok = "Interner Fehler – bitte Protokoll prüfen.", False
        item = _record_status(domain, t, cert_id, ok, msg, meta)
        item["target_name"] = t.get("name") or t.get("id")
        item["ok"] = ok
        item["message"] = msg
        out.append(item)
        lvl = "info" if ok else "error"
        LOG.add(lvl, "deploy", f"{domain} → {item['target_name']} ({t.get('type')}): {msg}"
                + (f" [Zertifikat {cert_id}]" if cert_id else ""))
        if not ok:
            state.add_event(domain, "bad", "deploy", f"Bereitstellung an „{item['target_name']}“ fehlgeschlagen: {msg}")
    if out and all(x.get("ok") for x in out):
        state.add_event(domain, "info", "deploy",
                        f"Zertifikat {cert_id} an {len(out)} Ziel(e) bereitgestellt: "
                        + ", ".join(str(x.get("target_name")) for x in out))
    return out


def auto_deploy(domain, cert_id=None):
    """Nach Ausstellung/Erneuerung automatisch an alle zugeordneten aktiven Ziele übertragen.
    Fehler werden protokolliert, dürfen die Zertifikatsausstellung aber nicht abbrechen."""
    try:
        store = read_store()
        targets = [t for t in store["targets"] if t.get("enabled", True) and domain in (t.get("domains") or [])]
        if not targets:
            return []
        return deploy_domain(domain, cert_id=cert_id, auto=True)
    except (UserError, NetcupError) as e:
        message = LOG.redact(str(e))
        LOG.error("deploy", f"Automatische Bereitstellung für {domain} fehlgeschlagen: {message}")
        state.add_event(domain, "bad", "deploy", f"Automatische Bereitstellung fehlgeschlagen: {message}")
        return [{"ok": False, "target_name": "Automatische Bereitstellung", "message": message}]
    except Exception as e:
        LOG.error("deploy", f"Automatische Bereitstellung für {domain}: unerwarteter Fehler ({type(e).__name__})")
        msg = "Interner Fehler – bitte Protokoll prüfen."
        return [{"ok": False, "target_name": "Automatische Bereitstellung", "message": msg}]
