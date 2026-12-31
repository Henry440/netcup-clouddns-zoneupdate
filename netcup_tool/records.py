"""Einträge: Normalisieren, Prüfen, Vergleichen."""
import ipaddress
import re

from .config import SUPPORTED
from .zonefile import txt_rdata

HOST_RE = re.compile(r"^(?:\*|[a-z0-9_-]{1,63})(?:\.[a-z0-9_-]{1,63})*$")


TARGET_RE = re.compile(r"^[a-z0-9_*-]{1,63}(?:\.[a-z0-9_*-]{1,63})*\.?$")


def fqdn(target, domain):
    t = str(target).strip().lower()
    if t == "@":
        return domain + "." if domain else t
    if not t or t.endswith("."):
        return t
    if "." in t:
        return t + "."
    return f"{t}.{domain}." if domain else t


def normalize_record(r, domain=""):
    """Vereinheitlicht einen (ggf. von Hand bearbeiteten) Eintrag. Wirft nie."""
    rtype = str(r.get("type", "")).strip().upper()
    host = str(r.get("hostname", "")).strip().lower()
    if host != "@":
        host = host.rstrip(".")
        if domain and host == domain:
            host = "@"
        elif domain and host.endswith("." + domain):
            host = host[: -len(domain) - 1]
    host = host or "@"
    try:
        ttl = int(str(r.get("ttl", "")).strip())
    except ValueError:
        ttl = None
    rd = " ".join(str(r.get("rdata", "")).split()) if rtype != "TXT" else str(r.get("rdata", "")).strip()
    if rtype == "TXT":
        if rd and not rd.startswith('"'):
            rd = txt_rdata(rd)
    elif rtype in ("CNAME", "NS") and rd:
        rd = fqdn(rd, domain)
    elif rtype == "MX":
        p = rd.split(" ", 1)
        if len(p) == 2:
            rd = f"{p[0]} {fqdn(p[1], domain)}"
    elif rtype == "SRV":
        p = rd.split(" ", 3)
        if len(p) == 4:
            rd = f"{p[0]} {p[1]} {p[2]} {fqdn(p[3], domain)}"
    return {"hostname": host, "type": rtype, "ttl": ttl, "rdata": rd}


def check_record(n, supported=None):
    """Gibt eine Fehlermeldung zurück oder '' wenn der (normalisierte) Eintrag gültig ist."""
    allowed = SUPPORTED if supported is None else set(supported)
    h, t, rd = n["hostname"], n["type"], n["rdata"]
    if h != "@" and not HOST_RE.match(h):
        return f"Ungültiger Hostname '{h}' (nur relativ zur Zone, ohne Domain; erlaubt: a-z 0-9 _ - . und * am Anfang)"
    if t not in allowed:
        return f"Typ '{t}' wird von diesem Anbieter nicht unterstützt"
    if n["ttl"] is None or not (1 <= n["ttl"] <= 2147483647):
        return "TTL muss eine ganze Zahl von mindestens 1 Sekunde sein"
    if not rd:
        return "Wert fehlt"
    try:
        if t == "A":
            ipaddress.IPv4Address(rd)
        elif t == "AAAA":
            ipaddress.IPv6Address(rd)
        elif t == "CNAME":
            if h == "@":
                return "CNAME auf der Hauptdomain (@) ist nicht erlaubt"
            if not TARGET_RE.match(rd):
                return f"Ungültiges CNAME-Ziel '{rd}'"
        elif t == "NS":
            if not TARGET_RE.match(rd):
                return f"Ungültiger Nameserver '{rd}'"
        elif t == "MX":
            p = rd.split(" ")
            if len(p) != 2 or not p[0].isdigit() or int(p[0]) > 65535 or not TARGET_RE.match(p[1]):
                return "MX-Wert muss lauten: <Priorität 0-65535> <Mailserver>, z. B. 10 mail.beispiel.de."
        elif t == "SRV":
            p = rd.split(" ")
            if len(p) != 4 or not all(x.isdigit() for x in p[:3]) or not TARGET_RE.match(p[3]):
                return "SRV-Wert muss lauten: <Priorität> <Gewicht> <Port> <Ziel>"
        elif t == "CAA":
            if not re.fullmatch(r'\d+ [a-z0-9]+ ".*"', rd):
                return 'CAA-Wert muss lauten: <Flag> <Tag> "<Wert>", z. B. 0 issue "letsencrypt.org"'
        elif t == "TXT":
            if not re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"\s*)+', rd):
                return "TXT-Wert ist ungültig (Anführungszeichen prüfen)"
    except ValueError:
        return f"Ungültiger Wert für {t}: '{rd}'"
    return ""


TXT_QUOTED = re.compile(r'\s*(?:"(?:[^"\\]|\\.)*"\s*)+')


def norm_txt(rdata):
    """Entfernt die Zonendatei-Quotierung ("..." "..." → zusammengesetzter Rohtext). Nur wenn der GANZE Wert
    aus quotierten Blöcken besteht; ein Rohtext, der selbst " enthält oder damit beginnt, bleibt unverändert."""
    if not TXT_QUOTED.fullmatch(rdata):
        return rdata
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', rdata)
    return "".join(re.sub(r"\\(.)", r"\1", p) for p in parts)


def norm(rtype, rdata):
    """Normalisiert rdata für Vergleiche (Quotes, Trailing-Dot, Groß/Klein)."""
    s = str(rdata).strip()
    if rtype == "TXT":
        return norm_txt(s)
    s = " ".join(s.split())
    return s if rtype == "CAA" else s.lower().rstrip(".")


def rec_key(name, rtype, rdata):
    return (str(name).lower(), rtype, norm(rtype, rdata))


def variants(r):
    """Alternative rdata-Schreibweisen, falls der Anbieter die erste ablehnt."""
    out = [r["rdata"]]
    if r["type"] == "TXT":
        out.append(norm_txt(r["rdata"]))
    elif r["type"] in ("CNAME", "NS", "MX", "SRV") and r["rdata"].endswith("."):
        out.append(r["rdata"].rstrip("."))
    return list(dict.fromkeys(out))


def mk(r, n=0):
    """DnsRecordInput für einen Zonendatei-Record; n wählt die rdata-Schreibweise (Fallback)."""
    v = variants(r)
    return {"name": r["hostname"], "type": r["type"], "rdata": v[min(n, len(v) - 1)], "ttl": r["ttl"]}


# --------------------------------------------------------------------------
# Soll/Ist-Vergleich
# --------------------------------------------------------------------------

SYSTEM_TYPES = ("SOA", "NS")   # vom Anbieter verwaltet: nie bearbeiten, nie übertragen, nie löschen


def is_system(r):
    return bool(r.get("immutable")) or r.get("type") in SYSTEM_TYPES


def key_of(r, ttl_matters=True):
    """Vergleichsschlüssel eines Eintrags (Felder hostname|name, type, rdata, ttl)."""
    k = rec_key(r.get("hostname", r.get("name", "@")), r["type"], r["rdata"])
    return k + (r.get("ttl"),) if ttl_matters else k


def diff_sets(desired, reference, ttl_matters=True):
    """Ordnet jeden Soll-Eintrag einem gleichen Eintrag der Referenz zu (Multimenge).
    Gibt (states, leftover) zurück: states[i] = 'same'|'new', leftover = Indizes nicht zugeordneter Referenz-Einträge."""
    pool = {}
    for j, e in enumerate(reference):
        pool.setdefault(key_of(e, ttl_matters), []).append(j)
    states = []
    for r in desired:
        lst = pool.get(key_of(r, ttl_matters))
        if lst:
            lst.pop(0)
            states.append("same")
        else:
            states.append("new")
    leftover = sorted(j for lst in pool.values() for j in lst)
    return states, leftover


def diff_message(r, leftover_refs):
    """Erklärung für einen neuen Eintrag: was er ersetzt (gleicher Name + Typ in den gelöschten)."""
    same = [e for e in leftover_refs if str(e.get("name", e.get("hostname"))).lower() == r["hostname"].lower()
            and e["type"] == r["type"]]
    if not same:
        return "Neu – wird angelegt"
    e = same[0]
    if norm(r["type"], e["rdata"]) == norm(r["type"], r["rdata"]) and e.get("ttl") != r.get("ttl"):
        return f"TTL {e.get('ttl')} → {r.get('ttl')} (wird ersetzt)"
    return "Ersetzt: " + (e["rdata"] if len(e["rdata"]) < 70 else e["rdata"][:67] + "…")


def plan_changes(desired, base, ttl_matters=True):
    """Anzeige-Vergleich: Soll (desired) gegen den beim Laden gesicherten Stand (base)."""
    states, leftover = diff_sets(desired, base, ttl_matters)
    states = ["same" if is_system(r) else s for r, s in zip(desired, states)]   # Systemeinträge sind nie „neu“
    gone = [base[j] for j in leftover]
    deletes = [e for e in gone if not is_system(e)]
    items = []
    for r, st in zip(desired, states):
        items.append({"state": st, "message": "Unverändert" if st == "same" else diff_message(r, gone)})
    return {"items": items, "deletes": deletes,
            "counts": {"new": states.count("new"), "same": states.count("same"), "delete": len(deletes),
                       "base": len(base)}}


def merge_zone(desired, imported, mode):
    """Zonendatei-Einträge ins Record-Set übernehmen.
    add: nur fehlende ergänzen · replace: Namen+Typ der Zonendatei ersetzen · all: alles außer Systemeinträgen ersetzen."""
    imported = [r for r in imported if not is_system(r)]   # SOA/NS aus Zonendateien nie übernehmen
    if mode == "all":
        out = [r for r in desired if is_system(r)]
        keep = {key_of(r, False) for r in out}
        return out + [r for r in imported if key_of(r, False) not in keep]
    if mode == "replace":
        groups = {(r["hostname"].lower(), r["type"]) for r in imported}
        out = [r for r in desired if is_system(r) or (r["hostname"].lower(), r["type"]) not in groups]
        return out + list(imported)
    have = {key_of(r, False) for r in desired}
    return list(desired) + [r for r in imported if key_of(r, False) not in have]
