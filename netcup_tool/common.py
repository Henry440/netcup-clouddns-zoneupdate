"""Gemeinsame Helfer für Anfragedaten."""
from .config import DOMAIN_RE
from .errors import UserError


def clean_domain(payload):
    d = str(payload.get("domain", "")).strip().lower().rstrip(".")
    if not d:
        raise UserError("Bitte eine Domain eingeben.")
    if not DOMAIN_RE.match(d):
        raise UserError(f"'{d}' ist keine gültige Domain (Beispiel: beispiel.de).")
    return d


def get_key(payload, label="den API-Key"):
    key = str(payload.get("apikey", "")).strip()
    if not key:
        raise UserError(f"Bitte {label} eingeben.")
    return key


def domain_hint(payload):
    d = str(payload.get("domain", "")).strip().lower().rstrip(".")
    return d if DOMAIN_RE.match(d) else ""
