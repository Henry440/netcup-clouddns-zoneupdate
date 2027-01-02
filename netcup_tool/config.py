"""Konstanten, Datenordner (.netcuptool) und Einstellungen (.env)."""
import json
import os
import re
import tempfile
import urllib.parse
from pathlib import Path

from .errors import UserError
from .providers import (SUPPORTED, all_secret_fields, normalize_provider, normalize_server_url,
                        provider_field_keys, provider_fields, secret_fields)
from .tasks import LOG

API = os.environ.get("NETCUP_API", "https://api.netcup.com/v1").rstrip("/")


LEGACY_API = os.environ.get("NETCUP_LEGACY_API",
                            "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON")

IPV64_API = os.environ.get("IPV64_API", "https://ipv64.net/api/v2").rstrip("/")


# Optional: eigene CA-Datei (z. B. Zertifikat der Firewall mit TLS-Inspektion): set NETCUP_CA_BUNDLE=C:\pfad\ca.pem
CA_BUNDLE = os.environ.get("NETCUP_CA_BUNDLE")




CLASSES = {"IN", "CH", "HS"}


TTL_RE = re.compile(r"(\d+[smhdwSMHDW]?)+")


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


DEFAULT_TTL = 86400      # 24 Stunden


DEFAULT_TIMEOUT = 120    # 2 Minuten


DATA_DIR = Path(os.environ.get("NETCUPTOOL_HOME") or (Path(__file__).resolve().parent.parent / ".netcuptool"))


ENV_FILE = DATA_DIR / ".env"


DOMAINS_FILE = DATA_DIR / "domains.json"


APP = {"first_run": False}


ACME_CAS = {
    "letsencrypt": ("Let's Encrypt (Produktion)", "https://acme-v02.api.letsencrypt.org/directory", "letsencrypt.org"),
    "staging": ("Let's Encrypt Staging (Test – Zertifikate sind nicht vertrauenswürdig)",
                "https://acme-staging-v02.api.letsencrypt.org/directory", "letsencrypt.org"),
    "custom": ("Eigene ACME-Directory-URL", "", ""),
}


KEY_TYPES = ("ec256", "ec384", "rsa2048", "rsa3072", "rsa4096")


SECRETS = ("apikey", "apipassword")


SETTINGS_DEFAULTS = {
    "domain": "", "timeout": str(DEFAULT_TIMEOUT), "default_ttl": str(DEFAULT_TTL),
    "insecure": "0",
    "acme_email": "", "acme_ca": "letsencrypt", "acme_directory": "", "key_type": "ec256",
    "acme_ttl": "300", "dns_check": "auto", "dns_wait": "900", "dns_interval": "2",
    "save_key": "0", "login_enabled": "0",
}
LEGACY_ENV_KEYS = ("api", "customer", "apikey", "apipassword")   # früher in der .env, jetzt je Domain in domains.json
DOMAIN_SETTING_KEYS = ("timeout", "default_ttl", "insecure", "acme_email", "acme_ca", "acme_directory",
                       "key_type", "acme_ttl", "dns_check", "dns_wait", "dns_interval")
ACME_SETTING_KEYS = ("acme_email", "acme_ca", "acme_directory", "key_type", "acme_ttl",
                     "dns_check", "dns_wait", "dns_interval")


ENV_PREFIX = "NCTOOL_"


README_TEXT = """Datenordner von DNS-Tools
==========================================
.env                         Einstellungen (ohne API-Key, solange „Key in .env speichern“ aus ist)
domains.json                 Domains mit DNS-Anbieter und Zugangsdaten (Schlüssel nur, wenn „Key speichern“ an ist)
acme/<CA>/account.key        ACME-Konto-Schlüssel (geheim!)  +  account.json (Konto-URL)
certs/<domain>/<Zeitstempel>/  privkey.pem (geheim!), cert.pem, chain.pem, fullchain.pem, meta.json
certs/<domain>/latest.txt    Zeitstempel der neuesten Ausstellung
targets.json                 Bereitstellungsziele und Domain-Zuordnungen (enthält SSH-/Stalwart-Zugangsdaten, Dateirechte 0600)
deploy_known_hosts           bekannte SSH-Hostschlüssel (Trust on First Use)
users.json                   Benutzerkonten für das optionale Benutzerlogin (Passwort-Hashes, Rechte 0600)
sessions/                    aktive Anmeldesitzungen (nur Laufzeit, nicht im Backup)
instance-backups/*.nctbackup  verschlüsselte automatische Instanz-Backups (Aufgabe „Instanz-Backup erstellen“)
import-backups/vor-import-*  unverschlüsselte Sicherungskopie vor einem Instanz-Import (danach löschen, wenn nicht mehr benötigt)

Diesen Ordner nicht weitergeben und nicht in ein Repository einchecken.
"""


def ensure_private_dir(path):
    """Verzeichnis anlegen (falls nötig) und auf Rechte 0700 setzen."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def ensure_dirs():
    for d in (DATA_DIR, DATA_DIR / "acme", DATA_DIR / "certs", DATA_DIR / "state", DATA_DIR / "dkim",
              DATA_DIR / "backups", DATA_DIR / "instance-backups", DATA_DIR / "import-backups"):
        ensure_private_dir(d)
    readme = DATA_DIR / "README.txt"
    if not readme.exists():
        write_private(readme, README_TEXT)


def _env_unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return re.sub(r'\\(["\\])', r"\1", v[1:-1])
    return v


def _env_quote(v):
    return v if re.fullmatch(r"[A-Za-z0-9_.:/@+,=-]*", v) else '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def read_env():
    s = dict(SETTINGS_DEFAULTS)
    try:
        text = ENV_FILE.read_text(encoding="utf-8")
    except OSError:
        return s
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith(ENV_PREFIX) and k[len(ENV_PREFIX):].lower() in s:
            s[k[len(ENV_PREFIX):].lower()] = _env_unquote(v)
    return s


def write_private(path, data):
    """Datei atomar mit Rechten 0600 schreiben (Schlüssel, .env)."""
    path = Path(path)
    raw = data if isinstance(data, bytes) else str(data).encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(raw)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def write_env(s):
    lines = ["# DNS-Tools – Einstellungen (wird vom Tool geschrieben, manuelles Editieren ist möglich)",
             "# Zugangsdaten je Domain stehen in domains.json (API-Key nur bei NCTOOL_SAVE_KEY=1)."]
    for k in SETTINGS_DEFAULTS:
        lines.append(f"{ENV_PREFIX}{k.upper()}={_env_quote(str(s.get(k, '')))}")
    write_private(ENV_FILE, "\n".join(lines) + "\n")


def _int(v, lo, hi, label):
    try:
        n = int(str(v).strip())
    except ValueError:
        raise UserError(f"{label} muss eine ganze Zahl sein.")
    if not lo <= n <= hi:
        raise UserError(f"{label} muss zwischen {lo} und {hi} liegen.")
    return n


def acme_settings(d):
    """ACME-Einstellungen prüfen und normalisieren (Strings, wie in der .env)."""
    out = {}
    ca = str(d.get("acme_ca") or "letsencrypt")
    if ca not in ACME_CAS:
        raise UserError(f"Unbekannte Zertifizierungsstelle '{ca}'.")
    out["acme_ca"] = ca
    url = str(d.get("acme_directory") or "").strip()
    if ca == "custom":
        try:
            u = urllib.parse.urlsplit(url)
            _ = u.port
        except ValueError:
            raise UserError("Die eigene ACME-Directory-URL ist ungültig.")
        loopback = (u.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")
        if (not url or len(url) > 2048 or any(c.isspace() for c in url) or not u.hostname
                or u.username is not None or u.password is not None
                or not (u.scheme == "https" or (u.scheme == "http" and loopback))):
            raise UserError("Die eigene ACME-Directory-URL muss mit https:// beginnen, darf keine Zugangsdaten "
                            "enthalten und höchstens 2048 Zeichen lang sein.")
    out["acme_directory"] = url if ca == "custom" else ""
    email = str(d.get("acme_email") or "").strip()
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise UserError(f"'{email}' ist keine gültige E-Mail-Adresse.")
    out["acme_email"] = email
    kt = str(d.get("key_type") or "ec256")
    if kt not in KEY_TYPES:
        raise UserError(f"Unbekannter Schlüsseltyp '{kt}'.")
    out["key_type"] = kt
    out["acme_ttl"] = str(_int(d.get("acme_ttl") or 300, 1, 86400, "Die TTL der Challenge-Einträge"))
    dc = str(d.get("dns_check") or "auto")
    if dc not in ("auto", "wait"):
        raise UserError("DNS-Prüfung: unbekannter Wert.")
    out["dns_check"] = dc
    out["dns_wait"] = str(_int(d.get("dns_wait") if d.get("dns_wait") not in (None, "") else 900, 0, 3600,
                               "Die Wartezeit für DNS"))
    out["dns_interval"] = str(_int(d.get("dns_interval") or 2, 1, 30, "Das DNS-Prüfintervall"))
    return out


def validate_settings(d):
    out = acme_settings(d)
    dom = str(d.get("domain") or "").strip().lower().rstrip(".")
    if dom and not DOMAIN_RE.match(dom):
        raise UserError(f"'{dom}' ist keine gültige Domain.")
    out["domain"] = dom
    out["timeout"] = str(_int(d.get("timeout") or DEFAULT_TIMEOUT, 5, 600, "Der Timeout"))
    out["default_ttl"] = str(_int(d.get("default_ttl") or DEFAULT_TTL, 1, 2147483647, "Die Standard-TTL"))
    out["insecure"] = "1" if d.get("insecure") in (True, "1", 1, "true") else "0"
    out["save_key"] = "1" if d.get("save_key") in (True, "1", 1, "true") else "0"
    out["login_enabled"] = "1" if d.get("login_enabled") in (True, "1", 1, "true") else "0"
    return out


# ---------------- Domains (je Domain eigene API und eigener Zugang) ----------------

def domain_settings(d, fallback=None):
    """Einstellungen einer Domain (inkl. ACME) prüfen; fehlende Werte aus fallback/.env übernehmen."""
    base = dict(SETTINGS_DEFAULTS)
    if fallback:
        for key in DOMAIN_SETTING_KEYS:
            if key in fallback and fallback[key] is not None:
                base[key] = fallback[key]
    src = dict(base)
    for key in DOMAIN_SETTING_KEYS:
        if key in d and d[key] is not None:
            src[key] = d[key]
    out = validate_settings(src)
    return {key: out[key] for key in DOMAIN_SETTING_KEYS}


def validate_profile(d, save_key, fallback=None):
    dom = str(d.get("domain") or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(dom):
        raise UserError(f"'{dom}' ist keine gültige Domain.")
    provider = normalize_provider(d.get("provider"), d.get("api"))
    fields = {}
    for f in provider_fields(provider):
        key = f["key"]
        val = str(d.get(key) or "")
        if key == "customer":
            val = val.strip()
            if val and not val.isdigit():
                raise UserError("Die Kundennummer darf nur aus Ziffern bestehen.")
        if key == "url":
            val = normalize_server_url(val)
        if save_key or not f.get("secret", False):
            fields[key] = val
    p = {"domain": dom, "provider": provider}
    p.update(fields)
    p.update(domain_settings(d, fallback))
    return p


def _normalize_stored_profile(p, defaults=None):
    provider = normalize_provider(p.get("provider"), p.get("api"))
    out = {"domain": str(p["domain"]), "provider": provider}
    for key in provider_field_keys(provider):
        if key in p:
            out[key] = str(p.get(key, ""))
    try:
        out.update(domain_settings(p, defaults))
    except UserError:
        out.update(domain_settings({}, defaults))
    return out


def read_domains():
    """{domain: Profil}. Schlüssel sind nur enthalten, wenn sie gespeichert wurden.
    Jedes Profil enthält auch die eigenen allgemeinen Einstellungen und ACME-Daten der Domain."""
    try:
        data = json.loads(DOMAINS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    env = read_env()
    out = {}
    for p in data.get("domains", []) if isinstance(data, dict) else []:
        if isinstance(p, dict) and DOMAIN_RE.match(str(p.get("domain", ""))):
            try:
                prof = _normalize_stored_profile(p, env)
                out[p["domain"]] = prof
                for key in all_secret_fields():
                    if prof.get(key):
                        LOG.register_secret(prof.get(key))
            except UserError:
                continue
    return out


def merge_saved_secrets(payload):
    """Leere Geheimnisfelder einer Anfrage mit gespeicherten Zugangsdaten derselben Domain/Anbieters füllen.
    Gespeicherte Schlüssel werden nie an das Frontend zurückgegeben, müssen aber für Aktionen nutzbar bleiben."""
    out = dict(payload or {})
    dom = str(out.get("domain") or "").strip().lower().rstrip(".")
    if not dom:
        return out
    prof = read_domains().get(dom)
    if not prof:
        return out
    try:
        wanted = normalize_provider(out.get("provider"), out.get("api"))
        stored = normalize_provider(prof.get("provider"), prof.get("api"))
    except UserError:
        return out
    if wanted != stored:
        return out
    for key in secret_fields(stored):
        if not str(out.get(key) or "").strip() and prof.get(key):
            out[key] = prof.get(key)
    return out


def settings_for_domain(domain):
    """Wirksame Einstellungen einer Domain: Profil der Domain, sonst globale Werte aus .env."""
    env = read_env()
    out = {key: env.get(key, SETTINGS_DEFAULTS[key]) for key in DOMAIN_SETTING_KEYS}
    dom = str(domain or "").strip().lower().rstrip(".")
    if dom:
        prof = read_domains().get(dom)
        if prof:
            for key in DOMAIN_SETTING_KEYS:
                if prof.get(key) is not None:
                    out[key] = prof[key]
    return out


def acme_input(domain=None, supplied=None):
    """ACME-Eingaben für eine Domain zusammenführen (Domain-Profil/-.env, dann explizit übergebene Werte)."""
    src = settings_for_domain(domain)
    if isinstance(supplied, dict):
        for key in ACME_SETTING_KEYS:
            if key in supplied and supplied[key] is not None:
                src[key] = supplied[key]
    return {key: src[key] for key in ACME_SETTING_KEYS}


def write_domains(doms, save_key):
    items = []
    secrets = set(all_secret_fields())
    for dom in sorted(doms):
        p = dict(doms[dom])
        provider = normalize_provider(p.get("provider"), p.get("api"))
        p["provider"] = provider
        p.pop("api", None)
        if not save_key:
            for key in secrets:
                p.pop(key, None)
        items.append(p)
    for p in items:
        for key in all_secret_fields():
            if p.get(key):
                LOG.register_secret(p.get(key))
    write_private(DOMAINS_FILE, json.dumps({"domains": items}, indent=2, ensure_ascii=False))


def migrate_legacy_env():
    """Frühere Versionen speicherten API/Kundennummer/Key für genau eine Domain in der .env."""
    if DOMAINS_FILE.exists():
        return
    raw = {}
    try:
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                k = k.strip()
                if k.startswith(ENV_PREFIX):
                    raw[k[len(ENV_PREFIX):].lower()] = _env_unquote(v)
    except OSError:
        return
    dom = raw.get("domain", "")
    if DOMAIN_RE.match(dom):
        keep = raw.get("save_key") == "1"
        try:
            prof = {"domain": dom, "api": raw.get("api"), "customer": raw.get("customer"),
                    "apikey": raw.get("apikey"), "apipassword": raw.get("apipassword")}
            write_domains({dom: validate_profile(prof, keep, fallback=raw)}, keep)
        except UserError:
            pass


def ca_info(s):
    label, url, ca_domain = ACME_CAS[s["acme_ca"]]
    return (s["acme_directory"] if s["acme_ca"] == "custom" else url), ca_domain


def acme_dir(directory):
    u = urllib.parse.urlparse(directory)
    return DATA_DIR / "acme" / re.sub(r"[^a-z0-9]+", "-", (u.netloc + u.path).lower()).strip("-")


def read_account(directory):
    try:
        return json.loads((acme_dir(directory) / "account.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
