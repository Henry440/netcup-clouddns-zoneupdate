"""CAA-Einträge: erkennen, prüfen, Vorlagen (beliebig viele Einträge, auch für Subdomains)."""
import re

from .mailauth import issue
from .records import HOST_RE

CAA_RE = re.compile(r'^(\d+)\s+([A-Za-z0-9]+)\s+"(.*)"$')
CA_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
CAA_TAGS = ("issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone")


def caa_parse(rdata):
    m = CAA_RE.match((rdata or "").strip())
    return (m.group(1), m.group(2).lower(), m.group(3)) if m else None


def caa_issuer(value):
    return value.split(";", 1)[0].strip().lower()


def caa_params(value):
    out = {}
    for part in value.split(";")[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def caa_allows(entries, ca_domain, wildcard=False):
    """Darf ca_domain laut CAA-Satz (Liste (flags, tag, value)) ausstellen? (RFC 8659)"""
    issue_v = [v for _, t, v in entries if t == "issue"]
    wild = [v for _, t, v in entries if t == "issuewild"]
    relevant = wild if (wildcard and wild) else issue_v
    if not relevant:
        return True
    return any(caa_issuer(v) == ca_domain for v in relevant)


def rows_from_records(records):
    """CAA-Einträge der Records als Editor-Zeilen."""
    out = []
    for i, r in enumerate(records):
        if r.get("type") != "CAA":
            continue
        p = caa_parse(r.get("rdata", ""))
        if p:
            out.append({"host": r["hostname"], "flags": int(p[0]), "tag": p[1], "value": p[2], "index": i})
        else:
            out.append({"host": r["hostname"], "flags": 0, "tag": "issue", "value": r.get("rdata", ""), "index": i,
                        "broken": True})
    return out


def check_rows(rows, domain="", ca_domain=""):
    """Zeilen prüfen und rdata erzeugen. Gibt {rows:[{..., rdata, error}], issues:[...], ok} zurück."""
    out, issues = [], []
    seen = set()
    for n, r in enumerate(rows, 1):
        host = str(r.get("host") or "@").strip().lower().rstrip(".") or "@"
        if domain and host == domain:
            host = "@"
        elif domain and host.endswith("." + domain):
            host = host[: -len(domain) - 1]
        tag = str(r.get("tag") or "").strip().lower()
        value = str(r.get("value") or "").strip()
        try:
            flags = int(str(r.get("flags", 0)).strip() or 0)
        except ValueError:
            flags = -1
        err = ""
        if host != "@" and not HOST_RE.match(host):
            err = f"Ungültiger Hostname '{host}'"
        elif flags not in (0, 128):
            err = "Flag muss 0 oder 128 (kritisch) sein"
        elif not re.fullmatch(r"[a-z0-9]+", tag):
            err = "Tag fehlt oder ist ungültig"
        elif '"' in value or "\\" in value:
            err = "Der Wert darf weder Anführungszeichen noch Backslash enthalten"
        elif tag in ("issue", "issuewild"):
            ca = caa_issuer(value)
            if value == "" :
                err = "CA-Domain fehlt (oder ';' zum Verbieten)"
            elif ca and (not CA_HOST_RE.match(ca) or "." not in ca):
                err = f"'{ca}' ist keine gültige CA-Domain (z. B. letsencrypt.org)"
            elif caa_params(value).get("accounturi") and not re.fullmatch(r"https://\S+", caa_params(value)["accounturi"]):
                err = "accounturi muss eine https-URL sein"
        elif tag == "iodef":
            if not re.fullmatch(r"(mailto:[^@\s]+@[^@\s]+\.[^@\s]+|https?://\S+)", value):
                err = "iodef muss mailto:adresse@domain oder eine URL sein"
        elif tag == "contactemail":
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
                err = "contactemail muss eine E-Mail-Adresse sein"
        elif not value:
            err = "Wert fehlt"
        rdata = f'{flags} {tag} "{value}"' if not err else ""
        if rdata:
            k = (host, rdata)
            if k in seen:
                issues.append(issue("warn", f"Zeile {n}: doppelter Eintrag ({rdata})."))
            seen.add(k)
        if tag and tag not in CAA_TAGS and not err:
            issues.append(issue("warn", f"Zeile {n}: Tag '{tag}' ist nicht Teil der gängigen CAA-Tags ({', '.join(CAA_TAGS)})."))
        if flags == 128 and tag not in CAA_TAGS and not err:
            issues.append(issue("warn", f"Zeile {n}: kritisches Flag bei unbekanntem Tag – CAs ohne Unterstützung lehnen dann alles ab."))
        out.append({"host": host, "flags": flags, "tag": tag, "value": value, "rdata": rdata, "error": err})
    # Auswertung je Host
    by_host = {}
    for r in out:
        if not r["error"]:
            by_host.setdefault(r["host"], []).append((str(r["flags"]), r["tag"], r["value"]))
    if not out:
        issues.append(issue("warn", "Kein CAA-Eintrag: Jede Zertifizierungsstelle darf Zertifikate für die Domain ausstellen. "
                                    "Mit CAA lässt sich das auf die gewünschten CAs (und Ihr ACME-Konto) beschränken."))
    elif "@" not in by_host:
        issues.append(issue("info", "Auf dem Apex (@) gibt es keinen CAA-Eintrag – dort darf jede CA ausstellen "
                                    "(CAA von Subdomains gilt nur für die jeweilige Subdomain)."))
    for host, ents in by_host.items():
        label = "@" if host == "@" else host
        issue_v = [v for _, t, v in ents if t == "issue"]
        wild_v = [v for _, t, v in ents if t == "issuewild"]
        if issue_v or wild_v:
            cas = ", ".join(dict.fromkeys(caa_issuer(v) or "(niemand)" for v in issue_v)) or "alle (nur issuewild gesetzt)"
            issues.append(issue("ok", f"{label}: Ausstellung erlaubt für {cas}."
                                      + (" Wildcards: " + ", ".join(dict.fromkeys(caa_issuer(v) or "(niemand)" for v in wild_v)) + "."
                                         if wild_v else " Wildcards: wie issue.")))
        if ca_domain and host == "@" and (issue_v or wild_v):
            if not caa_allows(ents, ca_domain):
                issues.append(issue("error", f"{ca_domain} (die im Tool gewählte CA) darf laut CAA keine Zertifikate ausstellen."))
            elif not caa_allows(ents, ca_domain, wildcard=True):
                issues.append(issue("error", f"{ca_domain} darf laut issuewild keine Wildcard-Zertifikate ausstellen."))
    if out and not any(r["tag"] == "iodef" for r in out if not r["error"]):
        issues.append(issue("info", "Kein iodef: Die CA kann Verstöße nicht an Sie melden (optional)."))
    ok = all(not r["error"] for r in out)
    return {"rows": out, "issues": issues, "ok": ok}


def template(name, ca_domain="letsencrypt.org", account_uri="", email=""):
    """Vorlagen-Zeilen für den Editor."""
    ca = ca_domain or "letsencrypt.org"
    params = ""
    if name == "account":
        params = ("; accounturi=" + account_uri if account_uri else "") + "; validationmethods=dns-01"
    row = lambda tag, value, host="@": {"host": host, "flags": 0, "tag": tag, "value": value}
    if name in ("ca", "account"):
        return [row("issue", ca + params), row("issuewild", ca + params)]
    if name == "no_wildcard":
        return [row("issue", ca), row("issuewild", ";")]
    if name == "deny_all":
        return [row("issue", ";")]
    if name == "iodef":
        return [row("iodef", "mailto:" + email)] if email else []
    return []
