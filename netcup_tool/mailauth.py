"""SPF · DKIM · DMARC · BIMI: erkennen und bauen."""
import ipaddress
import re

from .errors import UserError
from .records import norm_txt

def issue(level, text):
    return {"level": level, "text": text}


def txt_text(r):
    rd = str(r["rdata"]).strip()
    return norm_txt(rd) if rd.startswith('"') else rd


def parse_tags(text):
    """'v=X; p=y; ...' -> (dict mit Kleinbuchstaben-Keys, Reihenfolge-Liste)."""
    tags, order = {}, []
    for part in text.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k.strip():
            k = k.strip().lower()
            if k not in tags:
                order.append(k)
            tags[k] = v.strip()
    return tags, order


SPF_LOOKUP = {"a", "mx", "ptr", "include", "exists", "redirect"}


def spf_mech_error(m):
    mm = re.fullmatch(r"([+\-~?]?)(a|mx|ptr|include|exists|ip4|ip6|redirect|exp)([:=/].*)?", m, re.I)
    if not mm:
        return f"'{m}' ist kein gültiger SPF-Mechanismus"
    name, rest = mm.group(2).lower(), mm.group(3) or ""
    if name in ("ip4", "ip6"):
        net = ipaddress.IPv4Network if name == "ip4" else ipaddress.IPv6Network
        try:
            if not rest.startswith(":"):
                raise ValueError
            net(rest[1:], strict=False)
        except ValueError:
            return f"'{m}': ungültige IP-Adresse/Netz (Beispiel: {name}:192.0.2.0/24)"
    if name in ("include", "exists") and not rest.startswith(":"):
        return f"'{m}': Domain fehlt (Beispiel: include:_spf.beispiel.de)"
    if name in ("redirect", "exp") and not rest.startswith("="):
        return f"'{m}': Domain fehlt (Beispiel: redirect=_spf.beispiel.de)"
    return ""


def spf_parse(text):
    toks = text.split()
    mechs, all_q = [], ""
    for m in toks[1:]:
        if re.fullmatch(r"[+\-~?]?all", m, re.I):
            all_q = (m if m[0] in "+-~?" else "+" + m).lower()
        else:
            mechs.append(m)
    lookups = 0
    for m in mechs:
        mm = re.match(r"[+\-~?]?([a-z0-9]+)", m, re.I)
        if mm and mm.group(1).lower() in SPF_LOOKUP:
            lookups += 1
    return {"mechanisms": mechs, "all": all_q, "lookups": lookups}


def spf_issues(info, count):
    out = []
    if count > 1:
        out.append(issue("error", "Mehr als ein SPF-Record in der Zonendatei – erlaubt ist nur einer (sonst permerror)."))
    a = info["all"]
    has_redirect = any(m.lower().startswith("redirect=") for m in info["mechanisms"])
    if not a and not has_redirect:
        out.append(issue("warn", "Kein „all“-Abschluss: nicht aufgeführte Absender werden neutral bewertet."))
    elif a == "+all":
        out.append(issue("error", "+all erlaubt jedem Absender, in Ihrem Namen zu senden – SPF ist damit wirkungslos."))
    elif a == "?all":
        out.append(issue("warn", "?all (neutral) schützt nicht. Empfohlen: ~all oder -all."))
    elif a == "~all":
        out.append(issue("info", "~all (Softfail). Mit -all (Reject) werden fremde Absender strikt abgelehnt – "
                                 "erst umstellen, wenn alle legitimen Absender erfasst sind."))
    elif a == "-all":
        out.append(issue("ok", "-all (Fail/Reject): strikte Richtlinie."))
    n = info["lookups"]
    if n > 10:
        out.append(issue("error", f"{n} DNS-Lookups (a, mx, include, ptr, exists, redirect) – erlaubt sind maximal 10, sonst permerror."))
    elif n >= 8:
        out.append(issue("warn", f"{n} von 10 erlaubten DNS-Lookups; verschachtelte Includes werden hier nicht aufgelöst."))
    if any(re.match(r"[+\-~?]?ptr", m, re.I) for m in info["mechanisms"]):
        out.append(issue("warn", "ptr ist veraltet und sollte nicht verwendet werden."))
    for m in info["mechanisms"]:
        e = spf_mech_error(m)
        if e:
            out.append(issue("error", e))
    return out


def spf_build(form):
    mechs = str(form.get("mechanisms", "")).split()
    all_q = str(form.get("all", "")).strip().lower()
    issues = []
    if all_q not in ("-all", "~all", "?all", ""):
        raise UserError("Ungültiger all-Wert (erlaubt: -all, ~all, ?all oder leer).")
    mechs = [m for m in mechs if not re.fullmatch(r"[+\-~?]?all", m, re.I)]
    text = " ".join(["v=spf1"] + mechs + ([all_q] if all_q else []))
    info = spf_parse(text)
    issues += spf_issues(info, 1)
    return {"hostname": "@", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


DMARC_POLICIES = ("none", "quarantine", "reject")


DMARC_KNOWN = ["v", "p", "sp", "np", "t", "pct", "rua", "ruf", "adkim", "aspf", "fo"]


DMARC_DROPPED = ("rf", "ri")  # mit RFC 9989 (DMARCbis) entfallen


def dmarc_issues(tags, count):
    out = []
    if count > 1:
        out.append(issue("error", "Mehr als ein DMARC-Record in der Zonendatei – erlaubt ist nur einer."))
    p = tags.get("p", "").lower()
    if p not in DMARC_POLICIES:
        out.append(issue("error", "Pflicht-Tag p= fehlt oder ist ungültig (none, quarantine oder reject)."))
    elif p == "none":
        out.append(issue("info", "p=none: nur Beobachtung, kein Schutz. Erst Berichte (rua) auswerten, dann auf quarantine, später reject stellen."))
    elif p == "quarantine":
        out.append(issue("ok", "p=quarantine: fehlschlagende Mails landen im Spam."))
    else:
        out.append(issue("ok", "p=reject: fehlschlagende Mails werden abgelehnt."))
    for k in ("sp", "np"):
        if tags.get(k) and tags[k].lower() not in DMARC_POLICIES:
            out.append(issue("error", f"{k}= hat einen ungültigen Wert (none, quarantine, reject)."))
    if p in ("quarantine", "reject") and tags.get("sp", "").lower() == "none":
        out.append(issue("warn", "sp=none: Subdomains bleiben trotz Policy ungeschützt."))
    if "pct" in tags:
        out.append(issue("info", "pct wurde mit RFC 9989 (DMARCbis) entfernt, wird von vielen Empfängern aber weiter ausgewertet. "
                                 "Für BIMI muss pct fehlen oder 100 sein."))
        if not re.fullmatch(r"\d{1,3}", tags["pct"]) or int(tags["pct"]) > 100:
            out.append(issue("error", "pct muss eine Zahl von 0 bis 100 sein."))
    if any(k in tags for k in DMARC_DROPPED):
        out.append(issue("info", "rf und ri sind mit RFC 9989 entfallen und werden beim Umbau entfernt."))
    if not tags.get("rua"):
        out.append(issue("warn", "Keine Aggregate-Berichte (rua) – ohne sie sehen Sie nicht, wer in Ihrem Namen sendet."))
    elif p in ("quarantine", "reject") and not tags.get("np"):
        out.append(issue("info", "np=reject (neu in RFC 9989) schützt zusätzlich vor Mails von nicht existierenden Subdomains."))
    for k, vals, hint in (("adkim", "rs", "r oder s"), ("aspf", "rs", "r oder s")):
        if tags.get(k) and tags[k].lower() not in vals:
            out.append(issue("error", f"{k}= muss {hint} sein."))
    if tags.get("t") and tags["t"].lower() not in ("y", "n"):
        out.append(issue("error", "t= muss y oder n sein."))
    return out


def fix_report_uris(value, domain, label):
    """rua/ruf: 'a@b.de, c@d.de' -> 'mailto:a@b.de,mailto:c@d.de' + Hinweise."""
    uris, issues = [], []
    for part in re.split(r"[,\s]+", value.strip()):
        if not part:
            continue
        u = part if part.lower().startswith("mailto:") else "mailto:" + part
        addr = u[7:].split("!")[0]
        if not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+", addr):
            issues.append(issue("error", f"{label}: '{part}' ist keine gültige E-Mail-Adresse."))
            continue
        d = addr.rsplit("@", 1)[1].lower()
        if domain and d != domain and not d.endswith("." + domain):
            issues.append(issue("warn", f"{label}: {d} liegt in einer anderen Domain – dort muss ein Eintrag "
                                        f"{domain}._report._dmarc.{d} (TXT „v=DMARC1“) die Berichte erlauben."))
        uris.append("mailto:" + addr + ("!" + u[7:].split("!", 1)[1] if "!" in u[7:] else ""))
    return ",".join(uris), issues


def dmarc_build(form, domain):
    tags = {k: str(form.get(k, "")).strip() for k in DMARC_KNOWN if k != "v"}
    extra = form.get("extra") or {}
    issues = []
    for k in ("rua", "ruf"):
        if tags[k]:
            tags[k], iss = fix_report_uris(tags[k], domain, k)
            issues += iss
    tags = {k: v for k, v in tags.items() if v}
    if tags.get("p", "").lower() not in DMARC_POLICIES:
        raise UserError("Bitte eine Policy (p) wählen: none, quarantine oder reject.")
    for k in ("p", "sp", "np", "adkim", "aspf", "t"):
        if k in tags:
            tags[k] = tags[k].lower()
    parts = ["v=DMARC1"] + [f"{k}={tags[k]}" for k in DMARC_KNOWN if k in tags and k != "v"]
    for k, v in extra.items():  # unbekannte Tags unverändert behalten
        k = str(k).lower()
        if k not in DMARC_KNOWN and k not in DMARC_DROPPED and re.fullmatch(r"[a-z0-9_]+", k):
            parts.append(f"{k}={v}")
    text = "; ".join(parts)
    issues += dmarc_issues(parse_tags(text)[0], 1)
    return {"hostname": "_dmarc", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


def bimi_build(form):
    sel = str(form.get("selector", "default")).strip().lower() or "default"
    l, a = str(form.get("l", "")).strip(), str(form.get("a", "")).strip()
    issues = []
    if not re.fullmatch(r"[a-z0-9_-]{1,63}", sel):
        raise UserError("Ungültiger BIMI-Selector (erlaubt: a-z 0-9 _ -; Standard: default).")
    if not l:
        issues.append(issue("error", "Die Logo-URL (l=) fehlt."))
    elif not l.lower().startswith("https://"):
        issues.append(issue("error", "Die Logo-URL muss mit https:// beginnen."))
    elif not l.lower().split("?")[0].endswith(".svg"):
        issues.append(issue("warn", "Die Logo-URL sollte auf eine .svg-Datei im Format SVG Tiny PS zeigen."))
    if a:
        if not a.lower().startswith("https://"):
            issues.append(issue("error", "Die Zertifikats-URL (a=) muss mit https:// beginnen."))
        elif not a.lower().split("?")[0].endswith(".pem"):
            issues.append(issue("warn", "Die Zertifikats-URL (a=) sollte auf eine .pem-Datei (VMC/CMC) zeigen."))
    else:
        issues.append(issue("info", "Ohne a= (VMC/CMC) zeigen nur Anbieter ohne Zertifikatspflicht das Logo; Gmail verlangt ein Zertifikat."))
    text = "v=BIMI1; " + "; ".join(x for x in (f"l={l}" if l else "", f"a={a}" if a else "") if x)
    return {"hostname": f"{sel}._bimi", "text": text, "issues": issues,
            "ok": not any(i["level"] == "error" for i in issues)}


def analyze_mail(records, domain):
    """Erkennt SPF/DKIM/DMARC/BIMI in den Einträgen (Liste mit hostname, type, rdata). index = Position in records."""
    act = list(enumerate(records))
    txt = [(i, r["hostname"], txt_text(r)) for i, r in act if r["type"] == "TXT"]

    spf_l = [(i, t) for i, h, t in txt if h == "@" and re.match(r"v=spf1(\s|$)", t, re.I)]
    dm_l = [(i, t) for i, h, t in txt if h == "_dmarc" and re.match(r"v=dmarc1\b", t, re.I)]
    bi_l = [(i, h, t) for i, h, t in txt if h.endswith("._bimi") and re.match(r"v=bimi1\b", t, re.I)]
    dk_l = [(i, r) for i, r in act if r["hostname"].endswith("._domainkey") and (
        r["type"] == "CNAME" or (r["type"] == "TXT" and re.search(r"v=dkim1|p=", txt_text(r), re.I)))]
    out = {}
    if spf_l:
        i, t = spf_l[0]
        info = spf_parse(t)
        out["spf"] = {"found": True, "index": i, "text": t, **info, "issues": spf_issues(info, len(spf_l))}
    else:
        out["spf"] = {"found": False, "index": None, "text": "", "mechanisms": ["mx"], "all": "~all", "lookups": 1,
                      "issues": [issue("warn", "Kein SPF-Record (TXT auf @ mit v=spf1) vorhanden.")]}
    out["dkim"] = dkim_analyze(dk_l)
    if dm_l:
        i, t = dm_l[0]
        tags, order = parse_tags(t)
        extra = {k: tags[k] for k in order if k not in DMARC_KNOWN and k not in DMARC_DROPPED}
        out["dmarc"] = {"found": True, "index": i, "text": t, "tags": tags, "extra": extra,
                        "issues": dmarc_issues(tags, len(dm_l))}
    else:
        out["dmarc"] = {"found": False, "index": None, "text": "", "tags": {"p": "none"}, "extra": {},
                        "issues": [issue("warn", "Kein DMARC-Record (_dmarc) vorhanden.")]}
    dm = out["dmarc"]
    blockers = []
    if not dm["found"]:
        blockers.append("DMARC fehlt")
    else:
        p, t = dm["tags"].get("p", "").lower(), dm["tags"]
        if p not in ("quarantine", "reject"):
            blockers.append("DMARC-Policy muss quarantine oder reject sein (bei p=none wird BIMI übersprungen)")
        if t.get("pct") and t["pct"] != "100":
            blockers.append("pct muss fehlen oder 100 sein")
        if t.get("sp", "").lower() == "none":
            blockers.append("sp darf nicht none sein")
    ready = out["spf"]["found"] and out["dkim"]["found"] and dm["found"]
    missing = [n for n, ok in (("SPF", out["spf"]["found"]), ("DKIM", out["dkim"]["found"]), ("DMARC", dm["found"])) if not ok]
    if bi_l:
        i, h, t = bi_l[0]
        tags, _ = parse_tags(t)
        b = bimi_build({"selector": h[: -len("._bimi")], "l": tags.get("l", ""), "a": tags.get("a", "")})
        out["bimi"] = {"found": True, "index": i, "text": t, "selector": h[: -len("._bimi")],
                       "l": tags.get("l", ""), "a": tags.get("a", ""), "issues": b["issues"],
                       "blockers": blockers, "show": True, "missing": missing}
    else:
        out["bimi"] = {"found": False, "index": None, "text": "", "selector": "default", "l": "", "a": "",
                       "issues": [], "blockers": blockers, "show": ready, "missing": missing}
    return out


# ---- DKIM ----

DKIM_SEL_RE = re.compile(r"^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$")


def dkim_analyze(dk_l):
    sels, issues, items = [], [], []
    for i, r in dk_l:
        sel = r["hostname"][: -len("._domainkey")]
        sels.append(sel)
        if r["type"] == "CNAME":
            items.append({"index": i, "selector": sel, "kind": "CNAME", "text": "→ " + r["rdata"]})
            issues.append(issue("ok", f"{sel}: CNAME auf {r['rdata']} (Schlüssel liegt beim Provider)."))
            continue
        t = txt_text(r)
        tags, _ = parse_tags(t)
        p = tags.get("p", "")
        kind = tags.get("k", "rsa").lower()
        items.append({"index": i, "selector": sel, "kind": "TXT " + kind, "text": t[:120] + ("…" if len(t) > 120 else "")})
        if not p:
            issues.append(issue("warn", f"{sel}: leerer p=-Schlüssel – der DKIM-Schlüssel ist widerrufen."))
            continue
        if "y" in tags.get("t", "").lower().split(":"):
            issues.append(issue("warn", f"{sel}: Testmodus (t=y) aktiv – Empfänger dürfen Fehler ignorieren."))
        try:
            import base64
            raw = base64.b64decode(p + "=" * (-len(p) % 4), validate=False)
        except Exception:
            issues.append(issue("error", f"{sel}: p= ist kein gültiges Base64."))
            continue
        if kind == "rsa":
            bits = max(0, (len(raw) - 38) * 8) if len(raw) > 100 else 0
            if bits and bits < 1024:
                issues.append(issue("error", f"{sel}: RSA-Schlüssel mit ca. {bits} Bit ist unsicher (mind. 2048 Bit empfohlen)."))
            elif bits and bits < 2048:
                issues.append(issue("warn", f"{sel}: RSA-Schlüssel mit ca. {bits} Bit – 2048 Bit werden empfohlen."))
            else:
                issues.append(issue("ok", f"{sel}: RSA-Schlüssel gefunden."))
        else:
            issues.append(issue("ok", f"{sel}: Schlüssel vom Typ {kind} gefunden."))
    if not sels:
        issues.append(issue("info", "Kein DKIM-Eintrag (<selector>._domainkey) vorhanden. Den Schlüssel liefert Ihr Mailserver/"
                                    "Provider – oder erzeugen Sie hier ein Schlüsselpaar."))
    return {"found": bool(sels), "selectors": sorted(set(sels)), "items": items, "issues": issues}


def dkim_build(form):
    """Baut den DKIM-TXT-Eintrag aus einem öffentlichen Schlüssel (Base64 oder PEM)."""
    import base64
    issues = []
    sel = str(form.get("selector") or "").strip().lower()
    if not DKIM_SEL_RE.match(sel):
        issues.append(issue("error", "Selector fehlt oder ist ungültig (a-z, 0-9, - und _)."))
    kind = "ed25519" if str(form.get("key_type") or "rsa").startswith("ed") else "rsa"
    pub = re.sub(r"-----[A-Z ]+-----|\s", "", str(form.get("public_key") or ""))
    if not pub:
        issues.append(issue("error", "Öffentlicher Schlüssel fehlt (einfügen oder unten erzeugen)."))
    else:
        try:
            base64.b64decode(pub, validate=True)
        except Exception:
            issues.append(issue("error", "Der öffentliche Schlüssel ist kein gültiges Base64."))
    text = "v=DKIM1; k=" + kind + (("; t=y" if form.get("testing") in (True, "true", "1", 1) else "")) + "; p=" + pub
    if form.get("testing") in (True, "true", "1", 1):
        issues.append(issue("warn", "Testmodus (t=y): nach erfolgreichem Test wieder entfernen."))
    ok = not any(i["level"] == "error" for i in issues)
    if ok:
        issues.append(issue("ok", f"DKIM-Eintrag für {sel}._domainkey (Länge {len(text)} Zeichen, wird in TXT-Blöcke à 255 aufgeteilt)."))
    return {"hostname": f"{sel}._domainkey", "text": text, "issues": issues, "ok": ok}
