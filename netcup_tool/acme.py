"""ACME-Client (DNS-01) auf Basis der openssl-Kommandozeile, Zertifikatsablage und Export."""
import base64
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from .config import (ACME_CAS, DATA_DIR, DEFAULT_TIMEOUT, DOMAIN_RE, acme_dir, acme_input, acme_settings,
                     ca_info, ensure_private_dir, settings_for_domain, write_private)
from .backends import apply_changes, opened, with_backend
from .caa import caa_allows, caa_parse
from .common import clean_domain
from .crypto import b64u, gen_key, openssl, openssl_with_pass
from .errors import NetcupError, UserError
from .providers import normalize_provider, provider_label
from .records import key_of, normalize_record, rec_key
from .tasks import LOG, TASKS
from .transport import STATE, ssl_context
from .version import user_agent

MAX_HTTP_RESPONSE = 10 * 1024 * 1024


def _read_limited(stream, limit=MAX_HTTP_RESPONSE):
    try:
        data = stream.read(limit + 1)
    except TypeError:
        data = stream.read()
    if len(data) > limit:
        raise NetcupError(f"Antwort des ACME-Servers ist zu groß (maximal {limit // (1024 * 1024)} MB).")
    return data


def der_to_raw(der, size=32):
    """ECDSA-Signatur DER (SEQUENCE{r,s}) -> r||s fester Länge (JWS ES256)."""
    def read_len(o):
        n = der[o]
        if n < 0x80:
            return n, o + 1
        k = n & 0x7F
        return int.from_bytes(der[o + 1:o + 1 + k], "big"), o + 1 + k
    if not der or der[0] != 0x30:
        raise UserError("Ungültige Signatur von OpenSSL.")
    _, o = read_len(1)
    parts = []
    for _ in range(2):
        if der[o] != 0x02:
            raise UserError("Ungültige Signatur von OpenSSL.")
        n, o = read_len(o + 1)
        parts.append(der[o:o + n].lstrip(b"\x00").rjust(size, b"\x00"))
        o += n
    return parts[0] + parts[1]


class AcmeKey:
    """ES256-Kontoschlüssel (P-256), Signatur über openssl."""

    def __init__(self, path):
        self.path = str(path)
        pub = openssl(["pkey", "-in", self.path, "-pubout", "-outform", "DER"])
        pt = pub[-65:]
        if len(pt) != 65 or pt[0] != 4:
            raise UserError("Der ACME-Kontoschlüssel ist kein P-256-Schlüssel.")
        self.jwk = {"crv": "P-256", "kty": "EC", "x": b64u(pt[1:33]), "y": b64u(pt[33:])}
        self.thumb = b64u(hashlib.sha256(json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()).digest())

    def sign(self, data):
        return der_to_raw(openssl(["dgst", "-sha256", "-sign", self.path], data))


class Acme:
    def __init__(self, directory, key):
        self.key, self.kid, self.nonce, self.directory = key, None, None, directory
        st, _, raw = self.http("GET", directory)
        try:
            self.dir = json.loads(raw)
            self.dir["newNonce"], self.dir["newAccount"], self.dir["newOrder"]
        except (ValueError, KeyError, TypeError):
            raise NetcupError(f"Die ACME-Directory-URL {directory} lieferte keine gültige ACME-Antwort (HTTP {st}).")

    def http(self, method, url, data=None, headers=None):
        ctx = ssl_context()
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": user_agent(), **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=getattr(STATE, "timeout", DEFAULT_TIMEOUT), context=ctx) as r:
                return r.status, {k.lower(): v for k, v in r.headers.items()}, _read_limited(r)
        except urllib.error.HTTPError as e:
            try:
                return e.code, {k.lower(): v for k, v in e.headers.items()}, _read_limited(e)
            finally:
                e.close()
        except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
            reason = getattr(e, "reason", e)
            extra = (" Bei TLS-Inspektion hilft die Option „Zertifikatsfehler ignorieren“ oder NETCUP_CA_BUNDLE."
                     if isinstance(reason, ssl.SSLError) else "")
            raise NetcupError(f"ACME-Server nicht erreichbar ({reason}).{extra}")

    def post(self, url, payload, jwk=False):
        for attempt in range(4):
            if not self.nonce:
                _, h, _ = self.http("HEAD", self.dir["newNonce"])
                self.nonce = h.get("replay-nonce")
            prot = {"alg": "ES256", "nonce": self.nonce, "url": url}
            prot.update({"jwk": self.key.jwk} if (jwk or not self.kid) else {"kid": self.kid})
            h64 = b64u(json.dumps(prot).encode())
            p64 = b64u(json.dumps(payload).encode()) if payload is not None else ""
            body = json.dumps({"protected": h64, "payload": p64,
                               "signature": b64u(self.key.sign(f"{h64}.{p64}".encode()))}).encode()
            st, h, raw = self.http("POST", url, body, {"Content-Type": "application/jose+json"})
            self.nonce = h.get("replay-nonce")
            if st >= 400:
                try:
                    err = json.loads(raw)
                except ValueError:
                    err = {}
                if str(err.get("type", "")).endswith("badNonce") and attempt < 3:
                    self.nonce = None
                    continue
                raise NetcupError(f"ACME-Server meldet Fehler (HTTP {st}): {err.get('detail') or raw[:200].decode(errors='replace')}"
                                  + (f" [{err['type'].rsplit(':', 1)[-1]}]" if err.get("type") else ""))
            return st, h, raw
        raise NetcupError("ACME-Server lehnt wiederholt die Nonce ab.")


def _skip_name(d, o):
    while True:
        n = d[o]
        if n == 0:
            return o + 1
        if n & 0xC0 == 0xC0:
            return o + 2
        o += 1 + n


def dns_txt(ip, name, timeout=5):
    """TXT-Werte von name beim Nameserver ip (UDP, bei Abschneiden TCP). [] bei NXDOMAIN/leer."""
    qid = os.urandom(2)
    q = qid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode("idna")
    q += b"\x00\x00\x10\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (ip, 53))
        d, _ = s.recvfrom(4096)
    if d[:2] != qid:
        raise OSError("Antwort passt nicht zur Anfrage")
    if d[2] & 0x02:  # abgeschnitten -> TCP
        with socket.create_connection((ip, 53), timeout=timeout) as s:
            s.sendall(len(q).to_bytes(2, "big") + q)
            ln = int.from_bytes(s.recv(2), "big")
            d = b""
            while len(d) < ln:
                chunk = s.recv(ln - len(d))
                if not chunk:
                    break
                d += chunk
    if d[3] & 0x0F:
        return []
    qd, an, o, out = int.from_bytes(d[4:6], "big"), int.from_bytes(d[6:8], "big"), 12, []
    for _ in range(qd):
        o = _skip_name(d, o) + 4
    for _ in range(an):
        o = _skip_name(d, o)
        t, rdlen = int.from_bytes(d[o:o + 2], "big"), int.from_bytes(d[o + 8:o + 10], "big")
        rd, o = d[o + 10:o + 10 + rdlen], o + 10 + rdlen
        if t == 16:
            i, s = 0, b""
            while i < len(rd):
                s += rd[i + 1:i + 1 + rd[i]]
                i += 1 + rd[i]
            out.append(s.decode(errors="replace"))
    return out


def doh(name, qtype):
    code = {"NS": 2, "A": 1, "MX": 15, "AAAA": 28, "CNAME": 5, "TXT": 16, "DS": 43}[qtype]
    for base in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            req = urllib.request.Request(f"{base}?name={urllib.parse.quote(name)}&type={qtype}",
                                         headers={"Accept": "application/dns-json", "User-Agent": user_agent()})
            ctx = ssl_context()
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                j = json.loads(_read_limited(r, 1_000_000))
            return [a["data"].rstrip(".") for a in j.get("Answer", []) if a.get("type") == code]
        except (OSError, ValueError):
            continue
    return []


def authoritative_ns(zone):
    out = []
    for host in doh(zone, "NS"):
        try:
            ip = socket.getaddrinfo(host, 53, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
            out.append((host, ip))
        except OSError:
            pass
    return out


def wait_for_dns(log, zone, items, mode, maxwait, interval=120):
    """items: [(fqdn, {werte})]. Prüft nur alle `interval` Sekunden (erste Prüfung nach dem ersten Intervall),
    bis alle autoritativen NS die TXT-Werte ausliefern, längstens `maxwait` Sekunden."""
    if mode == "wait" or maxwait == 0:
        log(f"Warte {maxwait} s auf die DNS-Veröffentlichung …")
        time.sleep(maxwait)
        return
    ns = authoritative_ns(zone)
    if not ns:
        w = min(maxwait, 60)
        log(f"Nameserver von {zone} konnten nicht ermittelt werden – warte pauschal {w} s.")
        time.sleep(w)
        return
    interval = max(1, min(int(interval), maxwait))
    log("Prüfe die autoritativen Nameserver: " + ", ".join(h for h, _ in ns)
        + f" (alle {interval // 60 if interval % 60 == 0 else interval} {'Min.' if interval % 60 == 0 else 's'}, höchstens {maxwait} s)")
    start = time.time()
    while True:
        time.sleep(min(interval, max(0, start + maxwait - time.time())) if time.time() < start + maxwait else 0)
        missing, reachable = [], 0
        for fq, vals in items:
            for host, ip in ns:
                try:
                    got = set(dns_txt(ip, fq))
                except (OSError, IndexError):
                    continue
                reachable += 1
                if not vals <= got:
                    missing.append(f"{host}: {fq}")
        if not reachable:
            w = min(maxwait, 60)
            log(f"Direktabfrage der Nameserver nicht möglich (UDP/53 gesperrt?) – warte pauschal {w} s.")
            time.sleep(w)
            return
        if not missing:
            log("✓ Alle Nameserver liefern die Challenge-Einträge aus.")
            return
        if time.time() >= start + maxwait:
            raise NetcupError(f"DNS-Propagation nach {maxwait} s nicht abgeschlossen (fehlt noch bei: "
                              + "; ".join(sorted(set(missing))) + "). Wartezeit in den Einstellungen erhöhen und erneut versuchen.")
        log(f"… noch nicht überall sichtbar ({len(missing)} Abfragen offen), nächste Prüfung in {interval} s")


JOBS, JOBS_LOCK = {}, threading.Lock()
NAME_RE = re.compile(r"^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$")


def cert_params(payload):
    LOG.register_secrets(payload)
    domain = clean_domain(payload)
    names = []
    if payload.get("apex", True):
        names.append(domain)
    if payload.get("wildcard", True):
        names.append("*." + domain)
    for n in re.split(r"[,\s]+", str(payload.get("extra") or "").lower()):
        n = n.strip().rstrip(".")
        if not n:
            continue
        if not NAME_RE.match(n) or not (n == domain or n.endswith("." + domain)):
            raise UserError(f"Weiterer Name '{n}' ungültig – erlaubt sind nur Namen unterhalb von {domain} (z. B. www.{domain} oder *.sub.{domain}).")
        if n not in names:
            names.append(n)
    if not names:
        raise UserError("Bitte mindestens einen Namen auswählen (Domain und/oder Wildcard).")
    eff = settings_for_domain(domain)
    s = acme_settings(acme_input(domain, payload.get("acme") or {}))
    if not shutil.which("openssl"):
        raise UserError("OpenSSL wurde nicht gefunden – bitte installieren (siehe Hinweis im Abschnitt Zertifikate).")
    insecure = payload.get("insecure")
    if insecure is None:
        insecure = eff["insecure"]
    timeout = payload.get("timeout")
    if timeout in (None, ""):
        timeout = eff["timeout"]
    return {"domain": domain, "names": names, "s": s, "payload": dict(payload),
            "insecure": insecure is True or str(insecure).lower() in ("1", "true"), "timeout": timeout}


def challenge_host(name, domain):
    base = name[2:] if name.startswith("*.") else name
    sub = "" if base == domain else base[: -len(domain) - 1]
    return "_acme-challenge" + ("." + sub if sub else "")


def run_issue(job, p):
    log = job["log"].append

    def say(msg):
        msg = LOG.redact(msg)
        log(time.strftime("%H:%M:%S ") + msg)
        LOG.add("error" if msg.startswith("✗") else "warn" if msg.startswith("⚠") else "info", "acme", msg)

    domain, names, s, pl = p["domain"], p["names"], p["s"], p["payload"]
    provider_name = provider_label(normalize_provider(pl.get("provider"), pl.get("api")))
    directory, ca_domain = ca_info(s)
    created = []
    be0 = None
    try:
        say(f"Zertifikat für {', '.join(names)} bei {ACME_CAS[s['acme_ca']][0] if s['acme_ca'] != 'custom' else directory}")
        if not s["acme_email"]:
            say("Hinweis: Keine Konto-E-Mail gesetzt – die CA kann bei Ablauf nicht warnen.")
        # 1. Vorprüfung der Zone
        say(f"Prüfe die Zone bei {provider_name} (Domain, Zugang, CAA, vorhandene Challenge-Einträge) …")
        be0 = opened(pl)  # eine Sitzung für Vorprüfung und Anlegen der Challenges
        existing, _ = be0.load()
        chosts = {challenge_host(n, domain) for n in names}
        for e in existing:
            if e["name"] in chosts and e["type"] == "CNAME":
                raise NetcupError(f"Unter {e['name']}.{domain} existiert ein CNAME-Eintrag – dort kann kein TXT-Challenge-Eintrag "
                                  "angelegt werden. CNAME entfernen oder Delegation (CNAME auf eine freie Zone) manuell lösen.")
        caa = [caa_parse(e["rdata"]) for e in existing if e["type"] == "CAA" and e["name"] == "@"]
        caa = [c for c in caa if c]
        if ca_domain and caa:
            for n in names:
                if not caa_allows(caa, ca_domain, wildcard=n.startswith("*.")):
                    raise NetcupError(f"Der CAA-Eintrag der Domain erlaubt {ca_domain} nicht für {n}. "
                                      "CAA im Smart-Feature „CAA“ anpassen und übertragen, dann erneut versuchen.")
        # 2. Konto
        adir = acme_dir(directory)
        ensure_private_dir(adir)
        keyfile = adir / "account.key"
        if not keyfile.exists():
            say("Erzeuge neuen ACME-Kontoschlüssel (P-256) …")
            gen_key(keyfile, "ec256")
        acme = Acme(directory, AcmeKey(keyfile))
        payload_acc = {"termsOfServiceAgreed": True}
        if s["acme_email"]:
            payload_acc["contact"] = ["mailto:" + s["acme_email"]]
        st, h, _ = acme.post(acme.dir["newAccount"], payload_acc, jwk=True)
        acme.kid = h.get("location")
        if not acme.kid:
            raise NetcupError("Der ACME-Server hat keine Konto-URL geliefert.")
        write_private(adir / "account.json", json.dumps({"kid": acme.kid, "email": s["acme_email"],
                                                         "directory": directory}, indent=2))
        say(("Neues ACME-Konto angelegt: " if st == 201 else "ACME-Konto verwendet: ") + acme.kid)
        # 3. Bestellung
        st, h, raw = acme.post(acme.dir["newOrder"], {"identifiers": [{"type": "dns", "value": n} for n in names]})
        order, order_url = json.loads(raw), h.get("location")
        say(f"Bestellung angelegt ({len(order['authorizations'])} Autorisierung(en)).")
        todo = []  # (authz_url, host, value, challenge_url)
        for au in order["authorizations"]:
            _, _, raw = acme.post(au, None)
            a = json.loads(raw)
            nm = ("*." + a["identifier"]["value"]) if a.get("wildcard") else a["identifier"]["value"]
            if a["status"] == "valid":
                say(f"{nm}: bereits autorisiert – überspringe.")
                continue
            ch = next((c for c in a.get("challenges", []) if c["type"] == "dns-01"), None)
            if not ch:
                raise NetcupError(f"Der ACME-Server bietet für {nm} keine dns-01-Challenge an.")
            keyauth = ch["token"] + "." + acme.key.thumb
            todo.append((au, challenge_host(nm, domain), b64u(hashlib.sha256(keyauth.encode()).digest()), ch["url"], nm))
        # 4. TXT-Einträge anlegen
        if todo:
            recs = [normalize_record({"hostname": h_, "type": "TXT", "ttl": int(s["acme_ttl"]), "rdata": v}, domain)
                    for _, h_, v, _, _ in todo]
            say("Lege Challenge-Einträge an: " + ", ".join(f"{r['hostname']} ({n[4]})" for r, n in zip(recs, todo)))
            have = {key_of(e, False) for e in existing}  # Stand der Vorprüfung, kein erneutes Laden nötig
            created = recs
            try:
                add_res = apply_changes(be0, [r for r in recs if key_of(r, False) not in have], [])[0]
            finally:
                be0.close()
                be0 = None
            for r in add_res:
                if r["status"] == "error":
                    raise NetcupError("Challenge-Eintrag konnte nicht angelegt werden: " + r["message"])
            items = {}
            for _, h_, v, _, _ in todo:
                items.setdefault(f"{h_}.{domain}", set()).add(v)
            wait_for_dns(say, domain, list(items.items()), s["dns_check"], int(s["dns_wait"]), int(s["dns_interval"]) * 60)
            # 5. Validierung anstoßen
            for au, h_, v, curl, nm in todo:
                say(f"Fordere Validierung für {nm} an …")
                acme.post(curl, {})
            for au, h_, v, curl, nm in todo:
                for _ in range(36):
                    _, _, raw = acme.post(au, None)
                    a = json.loads(raw)
                    if a["status"] == "valid":
                        say(f"✓ {nm} validiert.")
                        break
                    if a["status"] in ("invalid", "deactivated", "expired", "revoked"):
                        ch = next((c for c in a.get("challenges", []) if c["type"] == "dns-01"), {})
                        detail = (ch.get("error") or {}).get("detail", "keine Details")
                        raise NetcupError(f"Validierung von {nm} fehlgeschlagen: {detail}")
                    time.sleep(5)
                else:
                    raise NetcupError(f"Validierung von {nm} dauert zu lange (Timeout nach 3 Minuten).")
        # 6. CSR + Abschluss
        tmp = Path(tempfile.mkdtemp(prefix="nct-"))
        try:
            say(f"Erzeuge Zertifikatsschlüssel ({s['key_type']}) und CSR …")
            key = tmp / "key.pem"
            gen_key(key, s["key_type"])
            cn = next((n for n in names if not n.startswith("*.")), names[0])
            cnf = tmp / "req.cnf"
            cnf.write_text("[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=%s\n[ext]\nsubjectAltName=%s\n"
                           % (cn, ",".join("DNS:" + n for n in names)))
            csr = openssl(["req", "-new", "-key", str(key), "-config", str(cnf), "-outform", "DER"])
            say("Schließe die Bestellung ab …")
            acme.post(order["finalize"], {"csr": b64u(csr)})
            for _ in range(60):
                _, _, raw = acme.post(order_url, None)
                o = json.loads(raw)
                if o["status"] == "valid":
                    break
                if o["status"] == "invalid":
                    raise NetcupError("Der ACME-Server hat die Bestellung abgelehnt: " + json.dumps(o.get("error", {}))[:300])
                time.sleep(2)
            else:
                raise NetcupError("Die Ausstellung dauert zu lange (Timeout).")
            _, _, pem = acme.post(o["certificate"], None)
            pem = pem.decode()
            blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
            if not blocks:
                raise NetcupError("Der ACME-Server hat kein Zertifikat geliefert.")
            rid = time.strftime("%Y%m%d-%H%M%S")
            domain_certs = ensure_private_dir(DATA_DIR / "certs" / domain)
            out = ensure_private_dir(domain_certs / rid)
            write_private(out / "privkey.pem", key.read_bytes())
            write_private(out / "cert.pem", blocks[0] + "\n")
            write_private(out / "chain.pem", "\n".join(blocks[1:]) + ("\n" if len(blocks) > 1 else ""))
            write_private(out / "fullchain.pem", "\n".join(blocks) + "\n")
            dates = openssl(["x509", "-in", str(out / "cert.pem"), "-noout", "-startdate", "-enddate", "-serial"]).decode()
            kv = dict(l.split("=", 1) for l in dates.splitlines() if "=" in l)

            def iso(v):
                return datetime.datetime.strptime(v.replace("  ", " ").strip(), "%b %d %H:%M:%S %Y GMT").isoformat() + "Z"
            meta = {"domain": domain, "id": rid, "names": names, "ca": directory, "key_type": s["key_type"],
                    "not_before": iso(kv["notBefore"]), "not_after": iso(kv["notAfter"]), "serial": kv.get("serial", ""),
                    "account": acme.kid}
            write_private(out / "meta.json", json.dumps(meta, indent=2))
            write_private(domain_certs / "latest.txt", rid)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        say(f"✓ Zertifikat ausgestellt, gültig bis {meta['not_after'][:10]}. Gespeichert in {out}")
        # Automatische Bereitstellung an alle der Domain zugeordneten Ziele (Fehler brechen die Ausstellung nicht ab).
        try:
            from . import deploy
            dep = deploy.auto_deploy(domain, cert_id=rid)
        except Exception as e:  # auto_deploy fängt bereits ab; doppelte Absicherung
            LOG.error("deploy", f"Automatische Bereitstellung für {domain}: unerwarteter Fehler ({type(e).__name__})")
            dep = [{"ok": False, "target_name": "Automatische Bereitstellung", "message": "Interner Fehler – bitte Protokoll prüfen."}]
        job["deploy"] = dep
        for r in dep:
            if r.get("ok"):
                say(f"✓ Bereitstellung an {r.get('target_name')}: {r.get('message')}")
            else:
                say(f"⚠ Bereitstellung an {r.get('target_name')} fehlgeschlagen: {r.get('message')}")
        job["result"] = meta
        job["state"] = "ok"
    except (UserError, NetcupError) as e:
        message = LOG.redact(str(e))
        say(f"✗ Fehler: {message}")
        job["error"], job["state"] = message, "error"
    except Exception as e:  # unerwartet
        LOG.error("acme", f"{domain}: unerwarteter Fehler ({type(e).__name__})")
        say("✗ Interner Fehler – bitte Protokoll prüfen.")
        job["error"], job["state"] = "Interner Fehler – bitte Protokoll prüfen.", "error"
    finally:
        if be0 is not None:
            be0.close()
        if created:
            try:
                def rm(be):
                    ex, _ = be.load()
                    keys = {rec_key(r["hostname"], "TXT", r["rdata"]) for r in created}
                    dels = [e for e in ex if e["type"] == "TXT" and rec_key(e["name"], e["type"], e["rdata"]) in keys]
                    if dels:
                        apply_changes(be, [], dels)
                        errs = list(getattr(be, "last_errors", []) or [])
                        if errs:
                            raise NetcupError(errs[0])
                    return len(dels)
                n = with_backend(pl, rm)
                say(f"Challenge-Einträge wieder entfernt ({n}).")
            except Exception as e:
                say(f"⚠ Challenge-Einträge konnten nicht entfernt werden ({type(e).__name__}). "
                    "Bitte _acme-challenge-TXT-Einträge manuell löschen.")
        if job["state"] == "running":
            job["state"] = "error"


def _job_thread(job, p):
    STATE.insecure = p["insecure"]
    try:
        STATE.timeout = min(max(int(p["timeout"] or DEFAULT_TIMEOUT), 5), 600)
    except (TypeError, ValueError):
        STATE.timeout = DEFAULT_TIMEOUT
    try:
        run_issue(job, p)
    finally:
        TASKS.finish(job["task"], "ok" if job["state"] == "ok" else "error", job.get("error") or "")


def api_cert_start(payload):
    p = cert_params(payload)
    with JOBS_LOCK:
        if any(j["state"] == "running" and j["domain"] == p["domain"] for j in JOBS.values()):
            raise UserError(f"Für {p['domain']} läuft bereits eine Zertifikatsanforderung.")
        for k in list(JOBS)[:-15]:
            JOBS.pop(k, None)
        jid = os.urandom(8).hex()
        job = {"state": "running", "log": [], "result": None, "error": None, "domain": p["domain"],
               "task": TASKS.start("Zertifikat anfordern", ", ".join(p["names"]))}
        JOBS[jid] = job
    threading.Thread(target=_job_thread, args=(job, p), daemon=True).start()
    return {"job": jid}


def api_cert_status(payload):
    job = JOBS.get(str(payload.get("job")))
    if not job:
        raise UserError("Unbekannter Auftrag (Tool neu gestartet?).")
    since = max(int(payload.get("since") or 0), 0)
    return {"state": job["state"], "log": job["log"][since:], "next": len(job["log"]),
            "result": job["result"], "error": job["error"]}


_CERT_LOCK = threading.RLock()


def cert_path(domain, rid):
    if not DOMAIN_RE.match(str(domain)) or not re.fullmatch(r"\d{8}-\d{6}", str(rid)):
        raise UserError("Ungültige Zertifikatsangabe.")
    d = DATA_DIR / "certs" / domain / rid
    if not (d / "meta.json").exists():
        raise UserError("Zertifikat nicht gefunden.")
    return d


def latest_cert_id(domain):
    """Zeitstempel des aktuellsten Zertifikats einer Domain (latest.txt, sonst neuester Ordner)."""
    base = DATA_DIR / "certs" / str(domain)
    try:
        rid = (base / "latest.txt").read_text(encoding="utf-8").strip()
    except OSError:
        rid = ""
    if re.fullmatch(r"\d{8}-\d{6}", rid) and (base / rid / "meta.json").exists():
        return rid
    ids = [p.parent.name for p in base.glob("*/meta.json") if re.fullmatch(r"\d{8}-\d{6}", p.parent.name)]
    return max(ids) if ids else ""


def api_cert_list(payload):
    out = []
    base = DATA_DIR / "certs"
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    latest = {}
    for meta in sorted(base.glob("*/*/meta.json")):
        try:
            m = json.loads(meta.read_text(encoding="utf-8"))
            exp = datetime.datetime.strptime(m["not_after"][:19], "%Y-%m-%dT%H:%M:%S")
        except (OSError, ValueError, KeyError):
            continue
        domain = m.get("domain") or meta.parent.parent.name
        if domain not in latest:
            latest[domain] = latest_cert_id(domain)
        out.append({**m, "note": str(m.get("note") or ""), "days_left": (exp - now).days,
                    "is_latest": m["id"] == latest[domain], "path": str(meta.parent)})
    out.sort(key=lambda m: m["id"], reverse=True)
    return {"certs": out}


def api_cert_note(payload):
    d = cert_path(payload.get("domain"), payload.get("id"))
    note = str(payload.get("note") or "").strip()
    if len(note) > 1000:
        raise UserError("Die Notiz darf höchstens 1000 Zeichen lang sein.")
    meta_file = d / "meta.json"
    with _CERT_LOCK:
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise UserError("Zertifikat-Metadaten konnten nicht gelesen werden.")
        if not isinstance(meta, dict):
            raise UserError("Zertifikat-Metadaten sind beschädigt.")
        meta["note"] = note
        write_private(meta_file, json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    return {"note": note}


def delete_cert(domain, rid):
    """Ein einzelnes Zertifikat löschen; das aktuellste der Domain ist immer geschützt."""
    rid = str(rid)
    with _CERT_LOCK:
        d = cert_path(domain, rid)
        if rid == latest_cert_id(domain):
            raise UserError("Das aktuellste Zertifikat der Domain kann nicht gelöscht werden.")
        shutil.rmtree(d)
    return {"domain": domain, "id": rid}


def api_cert_delete(payload):
    return delete_cert(payload.get("domain"), payload.get("id"))


def cleanup_certs(domain, after_expiry_days):
    """Abgelaufene Zertifikate einer Domain löschen, die älter als after_expiry_days nach Ablauf sind.
    Das aktuellste Zertifikat der Domain wird nie gelöscht."""
    domain = str(domain or "")
    if not DOMAIN_RE.match(domain):
        raise UserError("Ungültige Domain.")
    days = max(int(after_expiry_days), 0)
    base = DATA_DIR / "certs" / domain
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    deleted = []
    with _CERT_LOCK:
        latest = latest_cert_id(domain)
        for meta in sorted(base.glob("*/meta.json")):
            rid = meta.parent.name
            if not re.fullmatch(r"\d{8}-\d{6}", rid) or rid == latest:
                continue
            try:
                m = json.loads(meta.read_text(encoding="utf-8"))
                exp = datetime.datetime.strptime(m["not_after"][:19], "%Y-%m-%dT%H:%M:%S")
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if now < exp + datetime.timedelta(days=days):
                continue
            shutil.rmtree(meta.parent)
            deleted.append({"id": rid, "not_after": m.get("not_after", ""), "days_expired": max(0, (now - exp).days)})
    return deleted


def api_cert_export(payload):
    d = cert_path(payload.get("domain"), payload.get("id"))
    name = f"{payload['domain']}_{payload['id']}"
    fmt = payload.get("format")
    if fmt == "zip":
        try:
            LOG.register_secret((d / "privkey.pem").read_text(encoding="utf-8"))
        except OSError:
            pass
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for f in ("privkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "meta.json"):
                if (d / f).exists():
                    z.write(d / f, f"{name}/{f}")
            z.writestr(f"{name}/LIESMICH.txt",
                       "privkey.pem   privater Schlüssel – GEHEIM halten\ncert.pem      Server-Zertifikat\n"
                       "chain.pem     Zwischenzertifikat(e)\nfullchain.pem Server-Zertifikat + Zwischenzertifikat(e) "
                       "(für nginx/Apache/NPM: fullchain + privkey)\n")
        return {"filename": name + ".zip", "mime": "application/zip", "b64": base64.b64encode(buf.getvalue()).decode()}
    if fmt == "file":   # einzelne Datei: cert (Public Key/Zertifikat), chain, fullchain, privkey (Private Key)
        which = str(payload.get("file"))
        if which not in ("cert", "chain", "fullchain", "privkey"):
            raise UserError("Unbekannte Datei.")
        f = d / (which + ".pem")
        if not f.exists():
            raise UserError("Datei nicht vorhanden.")
        if which == "privkey":
            LOG.register_secret(f.read_text(encoding="utf-8"))
        return {"filename": f"{name}_{which}.pem", "mime": "application/x-pem-file",
                "b64": base64.b64encode(f.read_bytes()).decode()}
    if fmt == "pfx":
        pw = str(payload.get("password") or "")
        if not pw:
            raise UserError("Für den PFX-Export bitte ein Passwort angeben.")
        LOG.register_secret(pw)
        tmp = Path(tempfile.mkdtemp(prefix="nct-"))
        try:
            args = ["pkcs12", "-export", "-inkey", str(d / "privkey.pem"), "-in", str(d / "cert.pem"),
                    "-out", str(tmp / "o.pfx")]
            if (d / "chain.pem").read_text().strip():
                args[2:2] = ["-certfile", str(d / "chain.pem")]
            openssl_with_pass(args, pw, pass_flag="-passout")
            return {"filename": name + ".pfx", "mime": "application/x-pkcs12",
                    "b64": base64.b64encode((tmp / "o.pfx").read_bytes()).decode()}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    raise UserError("Unbekanntes Exportformat.")
