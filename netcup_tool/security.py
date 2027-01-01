"""Security-Best-Practice-Prüfung der Zone. `analyze` ist rein (nur Records rein, Befunde raus);
die optionale Live-Prüfung (DNS-over-HTTPS) ergänzt DNSSEC und hängende CNAME-Ziele."""
import ipaddress
import re

from . import state
from .common import clean_domain
from .errors import UserError

SEV = {"high": "schwerwiegend", "medium": "mittel", "low": "leicht"}
PENALTY = {"high": 20, "medium": 8, "low": 3}
TAKEOVER = ("herokuapp.com", "herokudns.com", "github.io", "githubusercontent.com", "s3.amazonaws.com", "s3-website", "azurewebsites.net",
            "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "surge.sh",
            "bitbucket.io", "ghost.io", "myshopify.com", "readme.io", "zendesk.com", "pantheonsite.io", "netlify.app", "vercel.app",
            "fly.dev", "wordpress.com", "tumblr.com", "unbouncepages.com", "helpjuice.com", "statuspage.io", "elasticbeanstalk.com")
SENSITIVE = ("vpn", "rdp", "admin", "git", "gitlab", "jenkins", "phpmyadmin", "pma", "ftp", "telnet", "db", "mysql", "sql", "ssh",
             "router", "firewall", "nas", "proxmox", "pve", "zabbix", "grafana", "kibana", "intranet", "backup", "dev", "test", "staging")
SECRET_RE = re.compile(r"(password|passwd|pwd|secret|api[_-]?key|token|-----BEGIN)\s*[=:]?", re.I)


def txt_value(rdata):
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', rdata)
    return "".join(parts) if parts else str(rdata).strip().strip('"')


def tags(text):
    out = {}
    for p in text.split(";"):
        k, _, v = p.strip().partition("=")
        if k:
            out[k.strip().lower()] = v.strip()
    return out


def _fq(name, domain):
    return domain if name in ("@", "") else f"{name}.{domain}"


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.is_loopback:
        return "Loopback"
    if a.is_link_local:
        return "Link-Local"
    if a.is_private:
        return "privater Bereich"
    if a.is_unspecified or a.is_reserved or a.is_multicast:
        return "reservierter Bereich"
    return ""


def spf_lookups(spf):
    n = 0
    for tok in spf.lower().split()[1:]:
        t = tok.lstrip("+-~?")
        if t.startswith(("include:", "redirect=", "exists:", "ptr")) or t in ("a", "mx") or t.startswith(("a:", "a/", "mx:", "mx/")):
            n += 1
    return n


def dkim_bits(p_b64):
    """Grobe RSA-Schlüssellänge aus der Länge des Base64-Werts (SubjectPublicKeyInfo)."""
    n = len(re.sub(r"[^A-Za-z0-9+/]", "", p_b64)) * 3 // 4
    return 0 if n < 30 else (n - 38) * 8 if n < 80 else max(512, round((n - 38) * 8 / 256) * 256)


def analyze(domain, records, live=None):
    """records: [{name, type, rdata, ttl}] (name '@' oder relativ). live: optional {'ds': bool|None, 'dangling': {fq: Text}}."""
    F, OK = [], []

    def add(sev, fid, title, detail, fix, affected=None, tab="", wiki=""):
        F.append({"id": fid, "sev": sev, "sev_label": SEV[sev], "title": title, "detail": detail, "fix": fix,
                  "affected": affected or [], "tab": tab, "wiki": wiki})

    recs = [{"name": str(r["name"]).lower() or "@", "type": str(r["type"]).upper(), "rdata": str(r["rdata"]), "ttl": r.get("ttl")} for r in records]
    by = {}
    for r in recs:
        by.setdefault((r["name"], r["type"]), []).append(r)

    def get(name, typ):
        return by.get((name, typ), [])

    def txt(name):
        return [txt_value(r["rdata"]) for r in get(name, "TXT")]

    mx = get("@", "MX")
    null_mx = any(r["rdata"].split()[-1:] == ["."] for r in mx) and len(mx) == 1
    mail = bool(mx) and not null_mx
    web = bool(get("@", "A") or get("@", "AAAA") or get("www", "A") or get("www", "CNAME"))
    if not mx and not null_mx:
        mail_note = "Es ist kein MX-Eintrag gesetzt – die Domain nimmt keine Mails an."
    else:
        mail_note = ""

    # ---------- SPF ----------
    spfs = [t for t in txt("@") if t.lower().startswith("v=spf1")]
    if not spfs:
        if mail:
            add("high", "spf.missing", "SPF fehlt", "Die Domain empfängt Mail, hat aber keinen SPF-Eintrag. Fremde können leichter Absender fälschen.",
                'TXT auf @ anlegen, z. B. "v=spf1 mx -all" (Tab „Mail“).', ["@"], "mail", "spf")
        else:
            add("medium", "spf.missing_nomail", "SPF fehlt (Domain ohne Mailversand)", "Ohne SPF kann jeder im Namen der Domain Mails versenden.",
                'TXT auf @ anlegen: "v=spf1 -all" (Tab „Mail“).', ["@"], "mail", "spf")
    elif len(spfs) > 1:
        add("high", "spf.multiple", "Mehrere SPF-Einträge", "Mehr als ein SPF-Eintrag ist ungültig (PermError) – SPF wird dann von Empfängern ignoriert.",
            "Alle SPF-Einträge zu einem einzigen zusammenführen.", ["@"], "mail", "spf")
    else:
        s = spfs[0].lower()
        toks = s.split()
        allm = next((t for t in toks if t.lstrip("+-~?") == "all"), None)
        has_redirect = any(t.startswith("redirect=") for t in toks)
        if allm is None and not has_redirect:
            add("medium", "spf.noall", "SPF ohne „all“-Abschluss", "Ohne Abschluss (-all/~all) bleibt offen, was für nicht aufgeführte Server gilt.",
                'Am Ende „-all“ (streng) oder „~all“ anfügen.', ["@"], "mail", "spf")
        elif allm in ("+all", "all"):
            add("high", "spf.pass_all", "SPF erlaubt jeden Absender (+all)", "„+all“ hebt den Schutz komplett auf – jeder darf für die Domain senden.",
                'Durch „-all“ ersetzen.', ["@"], "mail", "spf")
        elif allm == "?all":
            add("high", "spf.neutral", "SPF neutral (?all)", "„?all“ trifft keine Aussage und schützt nicht.", 'Durch „-all“ (oder mindestens „~all“) ersetzen.', ["@"], "mail", "spf")
        elif allm == "~all":
            add("low", "spf.softfail", "SPF nur Softfail (~all)", "Mit DMARC (p=quarantine/reject) ist ~all üblich und ausreichend; allein schützt es schwächer.",
                'Wenn alle Versender erfasst sind, auf „-all“ umstellen.', ["@"], "mail", "spf")
        else:
            OK.append("SPF mit „-all“ abgeschlossen")
        if "ptr" in " ".join(toks):
            add("low", "spf.ptr", "SPF nutzt „ptr“", "Der Mechanismus ist veraltet, langsam und von RFC 7208 abgeraten.", "„ptr“ durch ip4:/ip6:/a:/include: ersetzen.", ["@"], "mail", "spf")
        n = spf_lookups(s)
        if n > 10:
            add("medium", "spf.lookups", f"SPF überschreitet 10 DNS-Abfragen ({n})", "Mehr als 10 Lookups (include, a, mx, exists, redirect …) führen zu PermError.",
                "include-Ketten verkleinern oder IPs direkt (ip4:) eintragen.", ["@"], "mail", "spf")
        if len(spfs[0]) > 450:
            add("low", "spf.long", "SPF-Eintrag sehr lang", "Sehr lange TXT-Einträge werden von manchen Resolvern abgeschnitten/UDP-fragmentiert.", "Eintrag verkürzen.", ["@"], "mail", "spf")

    # ---------- DMARC ----------
    dm = [t for t in txt("_dmarc") if t.lower().replace(" ", "").startswith("v=dmarc1")]
    dmarc_p = ""
    if not dm:
        add("high" if mail else "medium", "dmarc.missing", "DMARC fehlt",
            "Ohne DMARC gibt es keine Richtlinie und keine Berichte für gefälschte Absender." if mail else
            "Auch Domains ohne Mailversand sollten Missbrauch per DMARC ablehnen lassen.",
            'TXT „_dmarc“ anlegen, z. B. "v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain + '" (Tab „Mail“).', ["_dmarc"], "mail", "dmarc")
    elif len(dm) > 1:
        add("high", "dmarc.multiple", "Mehrere DMARC-Einträge", "Bei mehreren DMARC-Einträgen wird DMARC ignoriert.", "Nur einen behalten.", ["_dmarc"], "mail", "dmarc")
    else:
        t = tags(dm[0])
        dmarc_p = t.get("p", "").lower()
        if dmarc_p not in ("none", "quarantine", "reject"):
            add("high", "dmarc.invalid", "DMARC ohne gültige Richtlinie (p=)", "Das Pflichtfeld p= fehlt oder ist ungültig.", "p=none, quarantine oder reject setzen.", ["_dmarc"], "mail", "dmarc")
        elif dmarc_p == "none":
            add("medium", "dmarc.none", "DMARC nur im Beobachtungsmodus (p=none)", "Gefälschte Mails werden zwar gemeldet, aber nicht abgewiesen.",
                "Nach der Beobachtungsphase auf p=quarantine, dann p=reject erhöhen.", ["_dmarc"], "mail", "dmarc")
        elif dmarc_p == "quarantine":
            add("low", "dmarc.quarantine", "DMARC mit p=quarantine", "Gut, aber p=reject schützt am stärksten.", "Wenn alle legitimen Versender bestehen, auf p=reject erhöhen.", ["_dmarc"], "mail", "dmarc")
        else:
            OK.append("DMARC mit p=reject")
        if dmarc_p in ("quarantine", "reject"):
            pct = t.get("pct", "100")
            if pct.isdigit() and int(pct) < 100:
                add("medium", "dmarc.pct", f"DMARC wirkt nur auf {pct} % der Mails", "pct< 100 lässt einen Teil gefälschter Mails ungeprüft durch.", "pct=100 setzen (oder entfernen).", ["_dmarc"], "mail", "dmarc")
            if t.get("sp", "").lower() == "none":
                add("medium", "dmarc.sp_none", "DMARC-Subdomain-Richtlinie sp=none", "Subdomains sind vom Schutz ausgenommen.", "sp=quarantine/reject setzen oder sp entfernen.", ["_dmarc"], "mail", "dmarc")
        if "rua" not in t:
            add("low", "dmarc.norua", "DMARC ohne Berichtsadresse (rua)", "Ohne Aggregatberichte sieht man nicht, wer im Namen der Domain sendet.", 'rua=mailto:… ergänzen.', ["_dmarc"], "mail", "dmarc")

    # ---------- DKIM ----------
    sel = [(n, r) for (n, ty), rs in by.items() if ty in ("TXT", "CNAME") and n.endswith("._domainkey") for r in rs]
    if mail and not sel:
        add("low", "dkim.none", "Kein DKIM-Selektor in der Zone", "Es wurde kein *._domainkey-Eintrag gefunden (ggf. wird DKIM beim Mailanbieter anders gelöst).",
            "DKIM-Schlüssel erzeugen und veröffentlichen (Tab „Mail“).", ["*._domainkey"], "mail", "dkim")
    for n, r in sel:
        if r["type"] == "CNAME":
            continue
        t = tags(txt_value(r["rdata"]))
        if "p" in t and not t["p"]:
            add("low", f"dkim.revoked:{n}", f"DKIM-Schlüssel {n} ist widerrufen (p= leer)", "Der Selektor ist deaktiviert.", "Ungenutzte Selektoren entfernen.", [n], "records", "dkim")
        elif t.get("k", "rsa").lower() == "rsa" and t.get("p"):
            b = dkim_bits(t["p"])
            if 0 < b < 1024:
                add("high", f"dkim.weak:{n}", f"DKIM-Schlüssel {n} ist zu kurz (~{b} Bit)", "Schlüssel unter 1024 Bit gelten als knackbar.", "Neuen 2048-Bit-Schlüssel erzeugen und Selektor wechseln.", [n], "mail", "dkim")
            elif b == 1024:
                add("medium", f"dkim.1024:{n}", f"DKIM-Schlüssel {n} hat 1024 Bit", "1024 Bit werden akzeptiert, 2048 Bit sind heute Standard.", "Bei Gelegenheit auf 2048 Bit wechseln.", [n], "mail", "dkim")
        if "y" in t.get("t", "").lower().split(":"):
            add("low", f"dkim.testing:{n}", f"DKIM {n} im Testmodus (t=y)", "Empfänger sollen Fehler nicht strikt behandeln.", "t=y entfernen, sobald DKIM funktioniert.", [n], "records", "dkim")
        if "p" not in t:
            add("medium", f"dkim.nokey:{n}", f"DKIM {n} ohne Schlüssel (p=)", "Der Eintrag enthält keinen öffentlichen Schlüssel.", "Eintrag korrigieren oder löschen.", [n], "records", "dkim")

    # ---------- BIMI / MTA-STS / TLS-RPT ----------
    if get("default._bimi", "TXT") and dmarc_p not in ("quarantine", "reject"):
        add("medium", "bimi.nodmarc", "BIMI ohne durchsetzendes DMARC", "BIMI wird nur bei DMARC p=quarantine/reject ausgewertet.", "DMARC auf quarantine/reject stellen.", ["default._bimi"], "mail", "bimi")
    if mail:
        if not any(t.lower().startswith("v=stsv1") for t in txt("_mta-sts")):
            add("low", "mtasts.missing", "MTA-STS nicht eingerichtet", "Ohne MTA-STS lassen sich eingehende Mails per STARTTLS-Downgrade mitlesen.",
                'TXT „_mta-sts“ (v=STSv1; id=…) und Policy-Datei unter mta-sts.' + domain + ' bereitstellen.', ["_mta-sts"], "records", "mtasts")
        if not any(t.lower().startswith("v=tlsrptv1") for t in txt("_smtp._tls")):
            add("low", "tlsrpt.missing", "TLS-RPT nicht eingerichtet", "Ohne TLS-RPT erfährt man nichts über TLS-Probleme beim Mailempfang.", 'TXT „_smtp._tls“: "v=TLSRPTv1; rua=mailto:…".', ["_smtp._tls"], "records", "mtasts")

    # ---------- MX ----------
    for r in mx:
        parts = r["rdata"].split()
        target = parts[-1].rstrip(".").lower() if parts else ""
        if not target or target == "":
            continue
        try:
            ipaddress.ip_address(target)
            add("high", f"mx.ip:{target}", "MX zeigt auf eine IP-Adresse", "MX-Ziele müssen Hostnamen sein.", "Hostnamen verwenden.", [target], "records", "mx")
            continue
        except ValueError:
            pass
        rel = target[: -len(domain) - 1] if target.endswith("." + domain) else ("@" if target == domain else None)
        if rel is not None:
            if get(rel, "CNAME"):
                add("high", f"mx.cname:{target}", f"MX-Ziel {target} ist ein CNAME", "RFC 2181 verbietet CNAMEs als MX-Ziel; manche Server liefern dann nicht aus.", "MX direkt auf einen A/AAAA-Host zeigen lassen.", [target], "records", "mx")
            elif not (get(rel, "A") or get(rel, "AAAA")):
                add("medium", f"mx.noaddr:{target}", f"MX-Ziel {target} hat keinen A/AAAA-Eintrag", "Der Mailserver ist nicht auflösbar – Mails werden abgewiesen.", "A/AAAA für den Mailserver anlegen.", [target], "records", "mx")
    if mail and len(mx) == 1:
        add("low", "mx.single", "Nur ein MX-Eintrag", "Fällt der Server aus, werden Mails nur zeitweise zurückgestellt (kein Ausfallschutz).", "Bei Bedarf einen zweiten MX ergänzen.", ["@"], "records", "mx")
    if not mx and web and not null_mx:
        add("low", "mx.nomx_nullmx", "Kein MX-Eintrag und keine Null-MX", "Für Domains ohne Mail empfiehlt RFC 7505 einen Null-MX (0 .).", 'MX „0 .“ anlegen.', ["@"], "records", "mx")

    # ---------- CAA ----------
    caa = get("@", "CAA")
    if not caa:
        add("medium", "caa.missing", "Kein CAA-Eintrag", "Jede Zertifizierungsstelle darf Zertifikate für die Domain ausstellen.", 'CAA mit issue für die gewünschte CA anlegen (Tab „CAA“).', ["@"], "caa", "caa")
    else:
        if not any(" issue " in " " + r["rdata"].lower() + " " for r in caa):
            add("low", "caa.noissue", "CAA ohne „issue“-Eintrag", "Ohne issue ist nicht geregelt, welche CA ausstellen darf.", "issue-Eintrag ergänzen.", ["@"], "caa", "caa")
        if not any(" iodef " in " " + r["rdata"].lower() + " " for r in caa):
            add("low", "caa.noiodef", "CAA ohne iodef", "Verstöße gegen die CAA-Richtlinie werden nirgendwohin gemeldet.", 'iodef "mailto:…" ergänzen.', ["@"], "caa", "caa")
        else:
            OK.append("CAA mit iodef")

    # ---------- DNS-Hygiene ----------
    names = {r["name"] for r in recs}
    types_by_name = {}
    for r in recs:
        types_by_name.setdefault(r["name"], set()).add(r["type"])
    for n, ts in types_by_name.items():
        if "CNAME" in ts and len(ts - {"CNAME", "RRSIG", "NSEC"}) > 0:
            add("high", f"dns.cname_conflict:{n}", f"CNAME neben weiteren Einträgen: {_fq(n, domain)}", "Ein CNAME darf nicht mit anderen Typen am selben Namen stehen – Verhalten ist undefiniert.",
                "Entweder den CNAME oder die übrigen Einträge entfernen.", [n], "records", "cname")
    seen = set()
    for r in recs:
        k = (r["name"], r["type"], r["rdata"].lower())
        if k in seen:
            add("low", f"dns.dup:{r['name']}|{r['type']}|{r['rdata'][:40]}", f"Doppelter Eintrag: {r['name']} {r['type']}", "Identische Einträge sind überflüssig.", "Duplikat löschen.", [r["name"]], "records", "")
        seen.add(k)
    for r in recs:
        fq = _fq(r["name"], domain)
        if r["type"] in ("A", "AAAA"):
            why = _private(r["rdata"].strip())
            if why:
                add("medium", f"dns.private:{r['name']}|{r['rdata']}", f"{r['type']} {fq} zeigt auf {r['rdata']} ({why})", "Private/reservierte Adressen in öffentlichem DNS verraten interne Strukturen und sind von außen nicht erreichbar.",
                    "Eintrag entfernen oder auf eine öffentliche Adresse ändern (Split-DNS intern nutzen).", [r["name"]], "records", "")
        if r["name"].startswith("*") and r["type"] in ("A", "AAAA", "CNAME"):
            add("low", f"dns.wildcard:{r['name']}|{r['type']}", f"Wildcard-Eintrag {fq}", "Wildcards lösen jeden Tippfehler auf und erleichtern Phishing/Subdomain-Missbrauch.", "Nur falls nötig behalten; sonst konkrete Namen eintragen.", [r["name"]], "records", "")
        if r["type"] == "TXT" and SECRET_RE.search(txt_value(r["rdata"])) and not txt_value(r["rdata"]).lower().startswith(("v=spf1", "v=dmarc1", "v=dkim1")):
            add("high", f"dns.secret:{r['name']}", f"TXT {fq} enthält womöglich ein Geheimnis", "DNS ist öffentlich lesbar – Passwörter/Tokens dürfen dort nicht stehen.", "Eintrag entfernen und das Geheimnis erneuern.", [r["name"]], "records", "")
        if r["name"].startswith("_acme-challenge") and r["type"] in ("TXT", "CNAME"):
            if r["type"] == "TXT":
                add("low", f"dns.acme_left:{r['name']}|{r['rdata'][:20]}", f"Übrig gebliebener ACME-Challenge: {fq}", "Alte Challenge-Einträge sind überflüssig.", "Löschen (Tab „Zertifikate“ räumt normalerweise auf).", [r["name"]], "records", "")
        ttl = r.get("ttl")
        if isinstance(ttl, int) and r["type"] in ("A", "AAAA", "CNAME", "MX") and ttl < 60:
            add("low", f"dns.ttl_low:{r['name']}|{r['type']}", f"Sehr kurze TTL bei {fq} ({ttl} s)", "Sehr kurze TTLs erhöhen Last und Ausfallrisiko bei DNS-Störungen.", "TTL ≥ 300 s verwenden.", [r["name"]], "records", "")
        if r["type"] == "CNAME":
            tgt = r["rdata"].strip().rstrip(".").lower()
            if any(tgt.endswith(x) or x in tgt for x in TAKEOVER):
                add("low", f"dns.takeover_prone:{r['name']}", f"CNAME {fq} zeigt auf externen Dienst ({tgt})", "Verwaiste Ziele bei Cloud-/SaaS-Diensten ermöglichen Subdomain-Takeover.",
                    "Prüfen, ob das Ziel noch existiert; nicht mehr genutzte CNAMEs löschen.", [r["name"]], "records", "cname")
            rel = tgt[: -len(domain) - 1] if tgt.endswith("." + domain) else ("@" if tgt == domain else None)
            if rel is not None and rel not in names:
                add("medium", f"dns.dangling_internal:{r['name']}", f"CNAME {fq} zeigt auf nicht vorhandenen Namen {tgt}", "Das Ziel existiert in der Zone nicht – der Name löst nicht auf.", "Ziel anlegen oder CNAME löschen.", [r["name"]], "records", "cname")
        if r["type"] in ("A", "AAAA", "CNAME") and r["name"] != "@":
            first = r["name"].split(".")[0].lstrip("*")
            if first in SENSITIVE:
                add("low", f"dns.sensitive:{r['name']}", f"Sensibler Hostname öffentlich: {fq}", "Namen wie vpn/admin/git/db erleichtern gezielte Angriffe, wenn der Dienst aus dem Internet erreichbar ist.",
                    "Sicherstellen, dass der Dienst abgesichert ist (MFA, Firewall), oder Eintrag nur intern führen.", [r["name"]], "records", "")
    ns = get("@", "NS")
    if ns and len(ns) < 2:
        add("medium", "dns.ns_single", "Weniger als 2 Nameserver", "Ein einzelner Nameserver ist ein Single Point of Failure.", "Mindestens 2 Nameserver nutzen.", ["@"], "records", "")

    # ---------- Live ----------
    if live:
        if live.get("ds") is False:
            add("low", "dnssec.missing", "DNSSEC nicht aktiv (kein DS-Eintrag)", "Ohne DNSSEC sind DNS-Antworten nicht kryptografisch abgesichert.", "DNSSEC im netcup-Kundenbereich aktivieren, falls für die Domain angeboten.", ["@"], "settings", "dnssec")
        elif live.get("ds"):
            OK.append("DNSSEC aktiv")
        for fq, why in (live.get("dangling") or {}).items():
            rel = fq[: -len(domain) - 1] if fq.endswith("." + domain) else fq
            F[:] = [f for f in F if f["id"] != f"dns.takeover_prone:{rel}"]
            add("high", f"dns.dangling:{rel}", f"Hängender CNAME: {fq}", f"{why} – wer das Ziel registriert, kann die Subdomain übernehmen.", "CNAME entfernen oder Ziel wiederherstellen.", [rel], "records", "cname")
    order = {"high": 0, "medium": 1, "low": 2}
    F.sort(key=lambda f: (order[f["sev"]], f["id"]))
    counts = {s: sum(1 for f in F if f["sev"] == s) for s in order}
    score = max(0, 100 - sum(PENALTY[f["sev"]] for f in F))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "E"
    return {"findings": F, "ok": OK, "counts": counts, "score": score, "grade": grade, "mail_domain": mail, "mail_note": mail_note}


def live_checks(domain, recs):
    """DNSSEC (DS) und hängende externe CNAME-Ziele über DNS-over-HTTPS."""
    from .acme import doh
    out = {"dangling": {}, "ds": None}
    try:
        out["ds"] = bool(doh(domain, "DS"))
    except Exception:
        out["ds"] = None
    cn = [r for r in recs if str(r["type"]).upper() == "CNAME"][:30]
    for r in cn:
        tgt = str(r["rdata"]).strip().rstrip(".").lower()
        if not tgt or tgt.endswith("." + domain) or tgt == domain:
            continue
        if not (doh(tgt, "A") or doh(tgt, "AAAA") or doh(tgt, "CNAME")):
            out["dangling"][_fq(str(r["name"]).lower(), domain)] = f"Ziel {tgt} löst nicht auf"
    return out


def run(domain, recs, live=False):
    lv = live_checks(domain, recs) if live else None
    res = analyze(domain, recs, lv)
    res["live"] = bool(live)
    return res


def api_security_check(payload):
    from .backends import opened
    from .records import normalize_record
    domain = clean_domain(payload)
    if payload.get("records") is not None:      # aktueller Stand der Tabelle (inkl. ungespeicherter Änderungen)
        recs = []
        for r in payload["records"]:
            n = normalize_record(r, domain)
            recs.append({"name": n["hostname"], "type": n["type"], "rdata": n["rdata"], "ttl": n["ttl"]})
        src = "aktuelle Tabelle"
    else:
        from .providers import normalize_provider, provider_label
        be = opened(payload)
        try:
            existing, _ = be.load()
        finally:
            be.close()
        recs, src = existing, f"von {provider_label(normalize_provider(payload.get('provider'), payload.get('api')))} geladen"
    if not recs:
        raise UserError("Keine Einträge vorhanden, die geprüft werden könnten.")
    res = run(domain, recs, bool(payload.get("live")))
    res.update(source=src, count=len(recs), domain=domain)
    return res


def run_scheduled(task, recs):
    """Für die Aufgabenplanung: meldet neue Befunde als Ereignis. Gibt (status, Text, Details) zurück."""
    import json
    domain = task["domain"]
    res = run(domain, recs, task["params"].get("live", False))
    ids = {f["id"]: f for f in res["findings"]}
    f_state = state.STATE_DIR / f"{domain}.security.json"
    try:
        old = set(json.loads(f_state.read_text(encoding="utf-8")).get("ids", []))
    except (OSError, ValueError):
        old = None
    from .config import ensure_private_dir, write_private
    ensure_private_dir(state.STATE_DIR)
    write_private(f_state, json.dumps({"ids": sorted(ids), "ts": state._now()}))
    minsev = task["params"].get("min_sev", "low")
    rank = {"high": 0, "medium": 1, "low": 2}
    shown = [f for f in res["findings"] if rank[f["sev"]] <= rank[minsev]]
    new = [f for f in shown if old is not None and f["id"] not in old]
    gone = [i for i in (old or set()) if i not in ids]
    c = res["counts"]
    msg = f"Note {res['grade']} ({res['score']}/100): {c['high']} schwerwiegend, {c['medium']} mittel, {c['low']} leicht."
    details = [f"{'✗' if f['sev'] == 'high' else '⚠' if f['sev'] == 'medium' else '·'} [{f['sev_label']}] {f['title']}" for f in shown][:40]
    if new:
        worst = min(new, key=lambda f: rank[f["sev"]])["sev"]
        state.add_event(domain, "bad" if worst == "high" else "warn" if worst == "medium" else "info", "security",
                        f"{len(new)} neue Sicherheitsbefund(e): {msg}", [f"[{f['sev_label']}] {f['title']}" for f in new][:20])
    elif gone:
        state.add_event(domain, "info", "security", f"{len(gone)} Befund(e) behoben. {msg}")
    status = "error" if c["high"] else "warn" if c["medium"] else "ok"
    return status, msg + (f" Neu: {len(new)}." if new else ""), details
