"""Konstanten, Datenordner (.netcuptool) und Einstellungen (.env)."""
import json
import os
import re
import urllib.parse
from pathlib import Path

from .errors import UserError

API = os.environ.get("NETCUP_API", "https://api.netcup.com/v1").rstrip("/")


LEGACY_API = os.environ.get("NETCUP_LEGACY_API",
                            "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON")


# Optional: eigene CA-Datei (z. B. Zertifikat der Firewall mit TLS-Inspektion): set NETCUP_CA_BUNDLE=C:\pfad\ca.pem
CA_BUNDLE = os.environ.get("NETCUP_CA_BUNDLE")


# Typen laut OpenAPI-Spezifikation (SOA ist nicht enthalten)
SUPPORTED = {"A", "AAAA", "CAA", "CNAME", "DS", "MX", "NS", "OPENPGPKEY", "SRV",
             "SMIMEA", "SSHFP", "TLSA", "TXT"}


CLASSES = {"IN", "CH", "HS"}


TTL_RE = re.compile(r"(\d+[smhdwSMHDW]?)+")


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z0-9-]{2,}$")


DEFAULT_TTL = 86400      # 24 Stunden


DEFAULT_TIMEOUT = 120    # 2 Minuten


DATA_DIR = Path(os.environ.get("NETCUPTOOL_HOME") or (Path(__file__).resolve().parent.parent / ".netcuptool"))


ENV_FILE = DATA_DIR / ".env"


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
    "api": "cloud", "domain": "", "timeout": str(DEFAULT_TIMEOUT), "default_ttl": str(DEFAULT_TTL),
    "insecure": "0", "customer": "",
    "acme_email": "", "acme_ca": "letsencrypt", "acme_directory": "", "key_type": "ec256",
    "acme_ttl": "300", "dns_check": "auto", "dns_wait": "900", "dns_interval": "2",
    "save_key": "0", "apikey": "", "apipassword": "",
}


ENV_PREFIX = "NCTOOL_"


README_TEXT = """Datenordner des netcup Zonen-Import-Tools
==========================================
.env                         Einstellungen (ohne API-Key, solange „Key in .env speichern“ aus ist)
acme/<CA>/account.key        ACME-Konto-Schlüssel (geheim!)  +  account.json (Konto-URL)
certs/<domain>/<Zeitstempel>/  privkey.pem (geheim!), cert.pem, chain.pem, fullchain.pem, meta.json
certs/<domain>/latest.txt    Zeitstempel der neuesten Ausstellung

Diesen Ordner nicht weitergeben und nicht in ein Repository einchecken.
"""


def ensure_dirs():
    for d in (DATA_DIR, DATA_DIR / "acme", DATA_DIR / "certs"):
        d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    readme = DATA_DIR / "README.txt"
    if not readme.exists():
        readme.write_text(README_TEXT, encoding="utf-8")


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
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
    os.replace(str(tmp), str(path))


def write_env(s):
    lines = ["# netcup Zonen-Import – Einstellungen (wird vom Tool geschrieben, manuelles Editieren ist möglich)",
             "# Der API-Key steht hier nur, wenn NCTOOL_SAVE_KEY=1 gesetzt ist (Klartext!)."]
    for k in SETTINGS_DEFAULTS:
        if k in SECRETS and s.get("save_key") != "1":
            continue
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
        if not re.match(r"^https://[^\s]+$|^http://(127\.0\.0\.1|localhost)(:\d+)?/[^\s]*$", url):
            raise UserError("Die eigene ACME-Directory-URL muss mit https:// beginnen.")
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
    api = str(d.get("api") or "cloud")
    if api not in ("cloud", "legacy"):
        raise UserError(f"Unbekannte API '{api}'.")
    out["api"] = api
    dom = str(d.get("domain") or "").strip().lower().rstrip(".")
    if dom and not DOMAIN_RE.match(dom):
        raise UserError(f"'{dom}' ist keine gültige Domain.")
    out["domain"] = dom
    out["timeout"] = str(_int(d.get("timeout") or DEFAULT_TIMEOUT, 5, 600, "Der Timeout"))
    out["default_ttl"] = str(_int(d.get("default_ttl") or DEFAULT_TTL, 1, 2147483647, "Die Standard-TTL"))
    out["insecure"] = "1" if d.get("insecure") in (True, "1", 1, "true") else "0"
    cust = str(d.get("customer") or "").strip()
    if cust and not cust.isdigit():
        raise UserError("Die Kundennummer darf nur aus Ziffern bestehen.")
    out["customer"] = cust
    out["save_key"] = "1" if d.get("save_key") in (True, "1", 1, "true") else "0"
    for k in SECRETS:
        out[k] = str(d.get(k) or "") if out["save_key"] == "1" else ""
    return out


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
