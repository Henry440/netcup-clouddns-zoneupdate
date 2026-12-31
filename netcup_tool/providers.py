"""Provider-Registry: Metadaten und Fähigkeiten der DNS-Anbieter."""
from .errors import UserError

SUPPORTED = frozenset({"A", "AAAA", "CAA", "CNAME", "DS", "MX", "NS", "OPENPGPKEY", "SRV",
                       "SMIMEA", "SSHFP", "TLSA", "TXT"})

PROVIDERS = {
    "netcup-cloud": {
        "label": "netcup CloudDNS",
        "short": "CloudDNS",
        "hint": "CloudDNS-API: Der API-Key stammt aus dem netcup Customer Control Panel "
                "(Stammdaten → API). Änderungen werden atomar als Changeset übertragen.",
        "fields": [
            {"key": "apikey", "label": "API-Key", "type": "password", "secret": True},
        ],
        "secret_fields": ("apikey",),
        "ttl_matters": True,
        "atomic": True,
        "badge": "ok",
        "supported": SUPPORTED,
    },
    "netcup-legacy": {
        "label": "netcup Legacy",
        "short": "Legacy",
        "hint": "Legacy-API (CCP): Kundennummer, API-Key und API-Passwort (CCP → Stammdaten → API). "
                "Die Legacy-API kennt keine TTL pro Eintrag und keine atomaren Änderungen.",
        "fields": [
            {"key": "apikey", "label": "API-Key", "type": "password", "secret": True},
            {"key": "customer", "label": "Kundennummer (Legacy)", "type": "text"},
            {"key": "apipassword", "label": "API-Passwort (Legacy)", "type": "password"},
        ],
        "secret_fields": ("apikey", "apipassword"),
        "ttl_matters": False,
        "atomic": True,
        "badge": "warn",
        "supported": SUPPORTED,
    },
    "ipv64": {
        "label": "IPv64.net",
        "short": "IPv64",
        "hint": "IPv64.net API v2: API-Key aus Account → API. Die TTL ist fest 60 Sekunden und wird nicht pro "
                "Eintrag verglichen. Änderungen werden einzeln übertragen und danach mit der Zone abgeglichen.",
        "fields": [
            {"key": "apikey", "label": "API-Key (IPv64.net)", "type": "password", "secret": True},
        ],
        "secret_fields": ("apikey",),
        "ttl_matters": False,
        "atomic": False,
        "badge": "ok",
        "supported": frozenset({"A", "AAAA", "CAA", "CNAME", "MX", "NS", "SRV", "TLSA", "TXT"}),
    },
}

PROVIDER_ORDER = tuple(PROVIDERS)
PROVIDER_ALIASES = {"cloud": "netcup-cloud", "legacy": "netcup-legacy"}
ALL_FIELDS = ("apikey", "customer", "apipassword")


def normalize_provider(provider=None, api=None):
    """Provider-ID aus neuem Feld 'provider' oder altem Feld 'api' ermitteln."""
    raw = str(provider or "").strip().lower()
    if not raw:
        raw = str(api or "cloud").strip().lower() or "cloud"
    raw = PROVIDER_ALIASES.get(raw, raw)
    if raw not in PROVIDERS:
        raise UserError(f"Unbekannter DNS-Anbieter '{raw}'.")
    return raw


def provider_meta(provider):
    return PROVIDERS[normalize_provider(provider)]


def provider_label(provider):
    return provider_meta(provider)["label"]


def provider_fields(provider):
    return provider_meta(provider)["fields"]


def provider_field_keys(provider):
    return [f["key"] for f in provider_fields(provider)]


def secret_fields(provider):
    return tuple(provider_meta(provider)["secret_fields"])


def all_secret_fields():
    out = []
    for pid in PROVIDER_ORDER:
        for key in secret_fields(pid):
            if key not in out:
                out.append(key)
    return tuple(out)


def supported_types(provider):
    return set(provider_meta(provider)["supported"])


def provider_list():
    """Serialisierbare Provider-Metadaten für die Oberfläche."""
    out = []
    for pid in PROVIDER_ORDER:
        m = PROVIDERS[pid]
        out.append({
            "id": pid, "label": m["label"], "short": m["short"], "hint": m["hint"],
            "fields": [dict(f) for f in m["fields"]],
            "ttl_matters": bool(m["ttl_matters"]),
            "atomic": bool(m["atomic"]),
            "badge": m["badge"], "supported": sorted(m["supported"]),
        })
    return out
