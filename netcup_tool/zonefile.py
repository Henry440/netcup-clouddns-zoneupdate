"""BIND-Zonendatei einlesen (und erzeugen)."""
import ipaddress
import re

from .config import DEFAULT_TTL, SUPPORTED, CLASSES, TTL_RE
from .errors import Locked, UserError

def logical_lines(text):
    """Zerlegt die Zonendatei in logische Zeilen: [(beginnt_mit_leerraum, [(text, quoted)])].
    Berücksichtigt Kommentare (;), Anführungszeichen und mehrzeilige Klammern."""
    out, toks = [], []
    depth, lead, at_start = 0, False, True
    cur, has_cur = "", False
    i, n = 0, len(text)

    def push():
        nonlocal cur, has_cur
        if has_cur:
            toks.append((cur, False))
            cur, has_cur = "", False

    while i < n:
        c = text[i]
        if c == '"':
            push()
            j, s = i + 1, ""
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    s += text[j + 1]
                    j += 2
                else:
                    s += text[j]
                    j += 1
            if j >= n:
                raise UserError("Zonendatei: Ein Anführungszeichen (\") wird nicht geschlossen "
                                f"(Text beginnt bei: \"{s[:40]}...).")
            toks.append((s, True))
            i, at_start = j + 1, False
        elif c == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif c in " \t\r":
            if at_start and depth == 0:
                lead = True
            push()
            i += 1
        elif c == "\n":
            push()
            if depth == 0:
                if toks:
                    out.append((lead, toks))
                toks, lead = [], False
            at_start = True
            i += 1
        elif c in "()":
            push()
            depth = depth + 1 if c == "(" else max(0, depth - 1)
            at_start = False
            i += 1
        else:
            cur += c
            has_cur = True
            at_start = False
            i += 1
    push()
    if toks:
        out.append((lead, toks))
    return out


def ttl_seconds(text):
    units = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * units[u.lower()] for n, u in re.findall(r"(\d+)([smhdwSMHDW]?)", text))


def txt_rdata(text):
    """TXT in Zonendatei-Schreibweise: in "..."-Blöcke à max. 255 Zeichen gesplittet."""
    chunks = [text[i:i + 255] for i in range(0, len(text), 255)] or [""]
    return " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"') + '"' for c in chunks)


def parse_zone(text, domain, default_ttl=DEFAULT_TTL):
    """Gibt (records, warnings) zurück. Jeder Record ist ein dict mit
    hostname, type, rdata, ttl (Sekunden), supported, note."""
    domain = domain.lower().rstrip(".")
    origin = domain
    last_owner = "@"
    records, warnings = [], []

    def absolute(name):
        if name == "@":
            return origin + "."
        if name.endswith("."):
            return name.lower()
        return f"{name.lower()}.{origin}."

    def hostname_of(owner):
        full = absolute(owner).rstrip(".")
        if full == domain:
            return "@"
        if full.endswith("." + domain):
            return full[: -len(domain) - 1]
        return None

    for lead, toks in logical_lines(text):
        first = toks[0][0]
        if not lead and not toks[0][1] and first.startswith("$"):
            d = first.upper()
            if d == "$ORIGIN" and len(toks) > 1:
                o = toks[1][0]
                origin = o.rstrip(".").lower() if o.endswith(".") else f"{o.lower()}.{origin}"
            elif d == "$TTL" and len(toks) > 1 and TTL_RE.fullmatch(toks[1][0]):
                default_ttl = ttl_seconds(toks[1][0])
            else:
                warnings.append(f"Direktive {first} wird nicht unterstützt und wurde ignoriert.")
            continue

        idx = 0
        if lead:
            owner = last_owner
        else:
            owner = first
            last_owner = owner
            idx = 1
        ttl = default_ttl
        while idx < len(toks) - 1 and not toks[idx][1]:
            t = toks[idx][0]
            if t.upper() in CLASSES:
                idx += 1
            elif TTL_RE.fullmatch(t):
                ttl = ttl_seconds(t)
                idx += 1
            else:
                break
        if idx >= len(toks):
            warnings.append(f"Zeile für '{owner}' ohne Record-Typ übersprungen.")
            continue
        rtype = toks[idx][0].upper()
        texts = [t for t, _ in toks[idx + 1:]]

        rec = {"hostname": "", "type": rtype, "rdata": "", "ttl": ttl,
               "supported": True, "note": "", "locked": False}
        host = hostname_of(owner)
        if host is None:
            rec.update(hostname=owner, supported=False, rdata=" ".join(texts), locked=True,
                       note=f"Gehört nicht zur Zone {domain}")
            records.append(rec)
            continue
        rec["hostname"] = host

        try:
            if rtype == "SOA":
                raise Locked("SOA wird von netcup verwaltet")
            if rtype not in SUPPORTED:
                raise Locked(f"Typ {rtype} wird von der netcup-API nicht unterstützt")
            if rtype == "NS" and host == "@":
                raise Locked("NS-Einträge der Hauptdomain verwaltet netcup selbst")
            if ttl < 1:
                raise ValueError("TTL muss mindestens 1 Sekunde betragen")
            if rtype == "A":
                rec["rdata"] = str(ipaddress.IPv4Address(texts[0]))
            elif rtype == "AAAA":
                rec["rdata"] = str(ipaddress.IPv6Address(texts[0]))
            elif rtype in ("CNAME", "NS"):
                rec["rdata"] = absolute(texts[0])
            elif rtype == "MX":
                rec["rdata"] = f"{int(texts[0])} {absolute(texts[1])}"
            elif rtype == "TXT":
                rec["rdata"] = txt_rdata("".join(texts))
            elif rtype == "SRV":
                p, w, port = int(texts[0]), int(texts[1]), int(texts[2])
                rec["rdata"] = f"{p} {w} {port} {absolute(texts[3])}"
            elif rtype == "CAA":
                rec["rdata"] = f'{int(texts[0])} {texts[1].lower()} "{texts[2]}"'
            else:
                rec["rdata"] = " ".join(texts)
                if not rec["rdata"]:
                    raise ValueError("Eintrag hat keine Daten")
        except IndexError:
            rec.update(supported=False, rdata=" ".join(texts),
                       note=f"Unvollständiger {rtype}-Eintrag (Felder fehlen)")
        except ValueError as e:
            msg = str(e)
            known = ("netcup" in msg or "TTL" in msg or "Eintrag" in msg)
            rec.update(supported=False, rdata=rec["rdata"] or " ".join(texts), locked=isinstance(e, Locked),
                       note=msg if known else f"Ungültige Daten für {rtype}: {msg}")
        records.append(rec)

    return records, warnings


# --------------------------------------------------------------------------
# Zonendatei erzeugen
# --------------------------------------------------------------------------

def export_zone(records, domain, soa=True, default_ttl=None):
    """BIND-Zonendatei aus normalisierten Einträgen (hostname, type, ttl, rdata)."""
    import datetime
    from collections import Counter
    ttls = Counter(r["ttl"] for r in records if r.get("ttl"))
    ttl = default_ttl or (ttls.most_common(1)[0][0] if ttls else DEFAULT_TTL)
    order = {"NS": 0, "A": 1, "AAAA": 2, "CNAME": 3, "MX": 4, "TXT": 5, "SRV": 6, "CAA": 7}
    recs = sorted(records, key=lambda r: (r["hostname"] != "@", r["hostname"], order.get(r["type"], 9), r["rdata"]))
    out = [f"; Zonendatei für {domain} – erzeugt am {datetime.date.today().isoformat()} aus den bei netcup gesetzten Einträgen",
           f"$ORIGIN {domain}.", f"$TTL {ttl}"]
    if soa:
        ns = next((r["rdata"] for r in recs if r["type"] == "NS" and r["hostname"] == "@"), f"ns1.{domain}.")
        ns = ns if ns.endswith(".") else ns + "."
        serial = datetime.date.today().strftime("%Y%m%d") + "01"
        out += ["; SOA ist ein Platzhalter – der echte SOA wird von netcup verwaltet",
                f"@ IN SOA {ns} hostmaster.{domain}. ( {serial} 7200 3600 1209600 3600 )"]
    for r in recs:
        t = f"{r['ttl']:<8}" if r.get("ttl") and r["ttl"] != ttl else " " * 8
        out.append(f"{r['hostname']:<24}{t} IN {r['type']:<6} {r['rdata']}")
    return "\n".join(out) + "\n"
