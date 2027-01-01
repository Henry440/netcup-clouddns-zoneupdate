"""Geplante Aufgaben: Zone laden, Backup, Zertifikat erneuern, Healthcheck, Record-Lebensdauer.
Läuft als Hintergrund-Thread im Tool (solange das Tool läuft). Zugangsdaten stammen aus domains.json –
dafür muss „Keys speichern“ aktiv sein."""
import datetime
import fnmatch
import json
import os
import re
import threading
import time

from . import acme, apitls, backup, cron, dyndns, mailcheck, security, state
from .backends import apply_changes, opened
from .common import clean_domain
from .config import (DATA_DIR, DOMAIN_RE, KEY_TYPES, acme_settings, ensure_private_dir, read_domains, read_env,
                     write_private)
from .crypto import have_openssl
from .errors import NetcupError, UserError
from .providers import ALL_FIELDS, normalize_provider, provider_label, required_fields
from .records import normalize_record
from .tasks import LOG, TASKS
from .transport import STATE
from .zonefile import export_zone

TASKS_FILE = DATA_DIR / "tasks.json"
RUNS_FILE = DATA_DIR / "state" / "runs.json"
BACKUP_DIR = DATA_DIR / "backups"
LOCK = threading.RLock()
RUNNING = {}          # Aufgaben-ID → Startzeit
DOMAIN_LOCKS = {}
KINDS = {"zone_load": "Zone laden (mit Änderungserkennung)", "zone_backup": "Zone sichern (Backup)",
         "cert_renew": "Zertifikat erneuern", "cert_cleanup": "Alte Zertifikate löschen",
         "instance_backup": "Instanz-Backup erstellen", "instance_backup_cleanup": "Alte Instanz-Backups löschen",
         "healthcheck": "Healthcheck", "record_lifetime": "Record-Lebensdauer",
         "security_check": "Security-Best-Practice-Prüfung", "api_tls": "API-TLS-Zertifikat prüfen", "dyndns": "DynDNS (IP-Update)"}
NO_DOMAIN_KINDS = {"api_tls", "instance_backup", "instance_backup_cleanup"}      # Aufgaben ohne Domain
UNITS = {"minutes": 60, "hours": 3600, "days": 86400}
STATUS_ORDER = {"ok": 0, "info": 0, "warn": 1, "error": 2}


# ---------------- Speicher ----------------

def load_tasks():
    try:
        d = json.loads(TASKS_FILE.read_text(encoding="utf-8"))
        tasks = d.get("tasks", []) if isinstance(d, dict) else []
    except (OSError, ValueError):
        return []
    for t in tasks:
        if isinstance(t, dict):
            LOG.register_secret((t.get("params") or {}).get("password"))
    return tasks


def save_tasks(tasks):
    for t in tasks:
        if isinstance(t, dict):
            LOG.register_secret((t.get("params") or {}).get("password"))
    write_private(TASKS_FILE, json.dumps({"tasks": tasks}, indent=1, ensure_ascii=False))


def add_run(task, status, message, secs, details):
    try:
        runs = json.loads(RUNS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        runs = []
    message = LOG.redact(str(message))
    details = [LOG.redact(str(d)) for d in (details or [])][:40]
    runs.append({"ts": state._now(), "task": task["id"], "name": task["name"], "domain": task["domain"],
                 "kind": task["kind"], "status": status, "message": message, "secs": round(secs, 1), "details": details})
    ensure_private_dir(RUNS_FILE.parent)
    write_private(RUNS_FILE, json.dumps(runs[-200:], ensure_ascii=False))


def read_runs(limit=30):
    try:
        return list(reversed(json.loads(RUNS_FILE.read_text(encoding="utf-8"))))[:limit]
    except (OSError, ValueError):
        return []


# ---------------- Zeitplan ----------------

def next_run(sch, after):
    """Nächster Zeitpunkt (Unix-Zeit) nach `after`."""
    mode = sch["mode"]
    if mode == "cron":
        return cron.next_after(sch["cron"], after)[0]
    if mode == "interval":
        return after + sch["every"] * UNITS[sch["unit"]]
    hh, mm = (int(x) for x in sch["time"].split(":"))
    d = datetime.datetime.fromtimestamp(after).replace(hour=hh, minute=mm, second=0, microsecond=0)
    for _ in range(9):
        if d.timestamp() > after and (mode == "daily" or d.weekday() == sch["weekday"]):
            return d.timestamp()
        d += datetime.timedelta(days=1)
    return after + 86400


def describe_schedule(sch):
    if sch["mode"] == "cron":
        return f"Cron „{sch['cron']}“"
    if sch["mode"] == "interval":
        u = {"minutes": "Minute(n)", "hours": "Stunde(n)", "days": "Tag(e)"}[sch["unit"]]
        return f"alle {sch['every']} {u}"
    if sch["mode"] == "daily":
        return f"täglich um {sch['time']} Uhr"
    return f"wöchentlich {['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'][sch['weekday']]} um {sch['time']} Uhr"


# ---------------- Prüfung der Eingaben ----------------

def _int(v, lo, hi, label, default=None):
    if v in (None, "") and default is not None:
        return default
    try:
        n = int(str(v).strip())
    except ValueError:
        raise UserError(f"{label} muss eine ganze Zahl sein.")
    if not lo <= n <= hi:
        raise UserError(f"{label} muss zwischen {lo} und {hi} liegen.")
    return n


def validate_schedule(s):
    mode = str(s.get("mode") or "interval")
    if mode not in ("interval", "daily", "weekly", "cron"):
        raise UserError("Unbekannter Zeitplan.")
    out = {"mode": mode}
    if mode == "cron":
        expr = " ".join(str(s.get("cron") or "").split())
        cron.parse(expr)                     # wirft UserError bei ungültiger Syntax
        out["cron"] = expr
        if cron.min_gap_minutes(expr) < 5:
            raise UserError("Der Cron-Ausdruck läuft öfter als alle 5 Minuten – das kleinste erlaubte Intervall ist 5 Minuten.")
    elif mode == "interval":
        unit = str(s.get("unit") or "hours")
        if unit not in UNITS:
            raise UserError("Unbekannte Einheit im Zeitplan.")
        out["unit"] = unit
        out["every"] = _int(s.get("every"), 1, 10000, "Das Intervall", 1)
        if unit == "minutes" and out["every"] < 5:
            raise UserError("Das kleinste Intervall ist 5 Minuten (sonst wird die netcup-API unnötig belastet).")
    else:
        t = str(s.get("time") or "03:00")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
            raise UserError("Die Uhrzeit muss im Format HH:MM angegeben werden.")
        out["time"] = t
        if mode == "weekly":
            out["weekday"] = _int(s.get("weekday"), 0, 6, "Der Wochentag", 0)
    return out


def validate_rules(rules):
    out = []
    for i, r in enumerate(rules or [], 1):
        action = str(r.get("action") or "delete")
        if action not in ("delete", "ttl", "rdata"):
            raise UserError(f"Regel {i}: unbekannte Aktion.")
        rule = {"name": str(r.get("name") or "*").strip() or "*", "type": str(r.get("type") or "").strip().upper(),
                "rdata": str(r.get("rdata") or "*").strip() or "*", "after_days": _int(r.get("after_days"), 0, 3650, f"Regel {i}: die Tage"),
                "action": action, "value": str(r.get("value") or "").strip()}
        if action == "ttl":
            rule["value"] = str(_int(rule["value"], 1, 2147483647, f"Regel {i}: die neue TTL"))
        if action == "rdata" and not rule["value"]:
            raise UserError(f"Regel {i}: bitte den neuen Wert angeben.")
        out.append(rule)
    return out


def validate_params(kind, p):
    p = p or {}
    out = {"detect_changes": bool(p.get("detect_changes", True))}
    if kind == "zone_backup":
        out["keep_count"] = _int(p.get("keep_count"), 0, 100000, "Die Anzahl der Backups", 30)
        out["keep_days"] = _int(p.get("keep_days"), 0, 36500, "Das Höchstalter der Backups", 90)
        out["only_on_change"] = bool(p.get("only_on_change", False))
    elif kind == "cert_renew":
        out["renew_days"] = _int(p.get("renew_days"), 1, 60, "Die Resttage für die Erneuerung", 14)
        out["mail_check"] = bool(p.get("mail_check", False))
    elif kind == "cert_cleanup":
        out["after_expiry_days"] = _int(p.get("after_expiry_days"), 0, 3650, "Die Tage nach Ablauf", 10)
    elif kind == "instance_backup":
        pass
    elif kind == "instance_backup_cleanup":
        out["keep_count"] = _int(p.get("keep_count"), 0, 100000, "Die Anzahl der Backups", 14)
        out["keep_days"] = _int(p.get("keep_days"), 0, 36500, "Das Höchstalter der Backups", 30)
    elif kind == "healthcheck":
        out["warn_cert_days"] = _int(p.get("warn_cert_days"), 1, 90, "Die Warnschwelle für das Zertifikat", 14)
        out["max_backup_age_days"] = _int(p.get("max_backup_age_days"), 1, 3650, "Das maximale Backup-Alter", 2)
        out["mail_check"] = bool(p.get("mail_check", False))
    elif kind == "dyndns":
        out.update(dyndns.validate_params(p))
    elif kind == "security_check":
        out["live"] = bool(p.get("live", False))
        out["min_sev"] = str(p.get("min_sev") or "low") if str(p.get("min_sev") or "low") in ("high", "medium", "low") else "low"
    elif kind == "record_lifetime":
        out["rules"] = validate_rules(p.get("rules"))
        if not out["rules"]:
            raise UserError("Bitte mindestens eine Regel für die Record-Lebensdauer anlegen.")
        out["dry_run"] = bool(p.get("dry_run", True))
        out["max_actions"] = _int(p.get("max_actions"), 1, 500, "Die Höchstzahl der Aktionen", 10)
    return out


def validate_task(d, old=None):
    kind = str(d.get("kind") or "")
    if kind not in KINDS:
        raise UserError("Bitte eine Aufgabenart wählen.")
    domain = str(d.get("domain") or "").strip().lower()
    if kind in NO_DOMAIN_KINDS:
        domain = ""
    elif not DOMAIN_RE.match(domain):
        raise UserError("Bitte eine Domain wählen.")
    elif domain not in read_domains():
        raise UserError(f"{domain} ist nicht in der Domainliste (Tab Einstellungen).")
    name = str(d.get("name") or "").strip() or (f"{KINDS[kind]} – {domain}" if domain else KINDS[kind])
    t = dict(old or {})
    params = validate_params(kind, d.get("params"))
    if kind == "instance_backup":
        raw_pw = str((d.get("params") or {}).get("password") or "")
        if not raw_pw and old and (old.get("params") or {}).get("password"):
            raw_pw = str(old["params"]["password"])
        if len(raw_pw) < 12:
            raise UserError("Das Backup-Passwort muss mindestens 12 Zeichen lang sein.")
        if any(ch in raw_pw for ch in ("\r", "\n", "\x00")):
            raise UserError("Das Backup-Passwort darf keine Zeilenumbrüche enthalten.")
        params["password"] = raw_pw
        LOG.register_secret(raw_pw)
    t.update({"id": (old or {}).get("id") or os.urandom(4).hex(), "name": name[:80], "kind": kind, "domain": domain,
              "enabled": bool(d.get("enabled", True)), "schedule": validate_schedule(d.get("schedule") or {}),
              "params": params})
    if not old or old.get("schedule") != t["schedule"] or not old.get("next_run"):
        # Intervall-Aufgaben laufen zuerst gleich, Tages-/Wochenaufgaben zur nächsten Uhrzeit
        t["next_run"] = time.time() + 5 if t["schedule"]["mode"] == "interval" else next_run(t["schedule"], time.time())
    return t


# ---------------- Zugang und Laden ----------------

def conn(domain):
    prof = read_domains().get(domain)
    if not prof:
        raise UserError(f"{domain} ist nicht in der Domainliste.")
    provider = normalize_provider(prof.get("provider"), prof.get("api"))
    missing = [k for k in required_fields(provider) if not prof.get(k)]
    if missing:
        raise UserError(f"Für {domain} sind keine vollständigen Zugangsdaten gespeichert – in den Einstellungen „Keys speichern“ aktivieren "
                        "und die Zugangsdaten eintragen, damit geplante Aufgaben ohne Browser laufen können.")
    env = read_env()
    for k in ALL_FIELDS:
        if k != "url":   # Server-URL ist kein Geheimnis und soll in Meldungen lesbar bleiben
            LOG.register_secret(prof.get(k))
    out = {"provider": provider, "domain": domain,
           "insecure": str(prof.get("insecure", env["insecure"])).lower() in ("1", "true"),
           "timeout": prof.get("timeout", env["timeout"])}
    for k in ALL_FIELDS:
        out[k] = prof.get(k, "")
    for k in ("default_ttl", "acme_email", "acme_ca", "acme_directory", "key_type", "acme_ttl",
              "dns_check", "dns_wait", "dns_interval"):
        out[k] = prof.get(k, env.get(k, ""))
    return out


def set_transport(domain=None):
    insecure, timeout = None, None
    if domain:
        prof = read_domains().get(domain)
        if prof:
            insecure, timeout = prof.get("insecure"), prof.get("timeout")
    if insecure is None:
        env = read_env()
        insecure, timeout = env["insecure"], env["timeout"]
    STATE.insecure = str(insecure).lower() in ("1", "true")
    try:
        STATE.timeout = min(max(int(timeout), 5), 600)
    except (TypeError, ValueError):
        STATE.timeout = 120


def norm_rec(e, domain):
    return normalize_record({"hostname": e["name"], "type": e["type"], "ttl": e["ttl"], "rdata": e["rdata"]}, domain)


def load_and_observe(task, c=None):
    """Zone laden, Änderungen zum letzten Stand ermitteln/melden. Gibt (Einträge, Kurztext) zurück."""
    c = c or conn(task["domain"])
    be = opened(c)
    try:
        recs, _ = be.load()
        tm = be.ttl_matters
    finally:
        be.close()
    report = state.observe(task["domain"], recs, tm)
    text = state.report_changes(task["domain"], report, f"Aufgabe „{task['name']}“") if task["params"].get("detect_changes", True) else ""
    return recs, text, tm


# ---------------- Aufgabenarten ----------------

def run_zone_load(task):
    recs, text, _ = load_and_observe(task)
    return "ok", f"{len(recs)} Einträge geladen – {text or 'Änderungserkennung aus'}", []


def prune_backups(domain, keep_count, keep_days):
    d = BACKUP_DIR / domain
    files = sorted(d.glob("*.zone"), reverse=True)   # neueste zuerst
    drop = set()
    if keep_count:
        drop |= set(files[keep_count:])
    if keep_days:
        limit = time.time() - keep_days * 86400
        drop |= {f for f in files if f.stat().st_mtime < limit}
    drop.discard(files[0]) if files else None        # das neueste Backup bleibt immer
    for f in drop:
        f.unlink(missing_ok=True)
    return len(drop)


def run_zone_backup(task):
    p, domain = task["params"], task["domain"]
    recs, text, tm = load_and_observe(task)
    d = ensure_private_dir(BACKUP_DIR / domain)
    existing = sorted(d.glob("*.zone"), reverse=True)
    body = export_zone([norm_rec(e, domain) for e in recs], domain, True)
    if p.get("only_on_change") and existing:
        old = "\n".join(l for l in existing[0].read_text(encoding="utf-8").splitlines() if not l.startswith(";"))
        if old == "\n".join(l for l in body.splitlines() if not l.startswith(";")):
            n = prune_backups(domain, p["keep_count"], p["keep_days"])
            return "ok", f"Keine Änderung seit dem letzten Backup – kein neues Backup. ({n} alte entfernt)", []
    name = time.strftime("%Y%m%d-%H%M%S") + ".zone"
    write_private(d / name, body)
    n = prune_backups(domain, p["keep_count"], p["keep_days"])
    left = len(list(d.glob("*.zone")))
    return "ok", f"Backup {name} gespeichert ({len(recs)} Einträge). Aufbewahrt: {left}, entfernt: {n}. {text}".strip(), []


def local_cert(domain):
    try:
        base = DATA_DIR / "certs" / domain
        metas = sorted(base.glob("*/meta.json"), reverse=True)
        m = json.loads(metas[0].read_text(encoding="utf-8"))
        exp = datetime.datetime.strptime(m["not_after"][:19], "%Y-%m-%dT%H:%M:%S")
        return m, (exp - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).total_seconds() / 86400
    except (OSError, ValueError, KeyError, IndexError):
        return None, None


def run_cert_renew(task):
    domain, p = task["domain"], task["params"]
    meta, days = local_cert(domain)
    if not meta:
        return "warn", "Für diese Domain wurde hier noch kein Zertifikat erzeugt – bitte zuerst im Tab „Zertifikate“ eines anfordern.", []
    left = int(days)
    if left > p["renew_days"]:
        return "ok", f"Zertifikat gültig, noch {left} Tage (Erneuerung ab {p['renew_days']} Tagen Restlaufzeit).", []
    with acme.JOBS_LOCK:
        if any(j["state"] == "running" and j["domain"] == domain for j in acme.JOBS.values()):
            return "warn", "Es läuft bereits eine Zertifikatsanforderung für diese Domain – übersprungen.", []
    names = meta.get("names") or [domain]
    c = conn(domain)
    payload = dict(c, apex=domain in names, wildcard=("*." + domain) in names,
                   extra=",".join(n for n in names if n != domain and n != "*." + domain), acme=acme_settings(c))
    pr = acme.cert_params(payload)
    if meta.get("key_type") in KEY_TYPES:
        pr["s"]["key_type"] = meta["key_type"]
    job = {"state": "running", "log": [], "result": None, "error": None, "domain": domain}
    jid = os.urandom(8).hex()
    with acme.JOBS_LOCK:
        acme.JOBS[jid] = job
    LOG.info("plan", f"{domain}: Zertifikat hat noch {left} Tage – Erneuerung startet ({', '.join(pr['names'])}).")
    acme.run_issue(job, pr)
    if job["state"] != "ok":
        state.add_event(domain, "bad", "cert_renew", f"Zertifikatserneuerung fehlgeschlagen: {job['error']}")
        return "error", f"Erneuerung fehlgeschlagen: {job['error']}", job["log"][-6:]
    res = job["result"]
    msg = f"Zertifikat erneuert, gültig bis {res['not_after'][:10]} (vorher noch {left} Tage)."
    details = []
    if p.get("mail_check"):
        try:
            r = mailcheck.api_mail_tls({"domain": domain, "ports": ["smtp25", "submission587", "imaps993"]})
            bad = [x for x in r["results"] if x["status"] in ("bad", "warn")]
            details = [f"{x['host']}:{x['port']} – " + (x.get("message") or "; ".join(t for k, t in x["findings"] if k in ("bad", "warn"))) for x in bad]
            msg += f" Mailserver: {len(r['results']) - len(bad)} von {len(r['results'])} Prüfungen in Ordnung."
            if bad:
                msg += " Das neue Zertifikat muss dort noch eingebunden werden."
        except (UserError, NetcupError) as e:
            details = [f"Mailserver-Prüfung nicht möglich: {e}"]
    dep = job.get("deploy") or []
    if dep:
        failed = [r for r in dep if not r.get("ok")]
        if failed:
            msg += f" Bereitstellung: {len(dep) - len(failed)} von {len(dep)} Ziel(en) erfolgreich."
        else:
            msg += f" An {len(dep)} Bereitstellungsziel(e) übertragen."
        details.extend(f"Bereitstellung {r.get('target_name')}: {r.get('message')}" for r in dep)
    state.add_event(domain, "info", "cert_renew", msg, details)
    return "ok", msg, details


def run_cert_cleanup(task):
    domain, p = task["domain"], task["params"]
    days = p.get("after_expiry_days", 10)
    deleted = acme.cleanup_certs(domain, days)
    if not deleted:
        return "ok", f"Keine Zertifikate gefunden, die seit mindestens {days} Tagen abgelaufen sind – nichts gelöscht.", []
    lines = [f"{d['id']} (abgelaufen am {str(d['not_after'])[:10]}, seit {d['days_expired']} Tagen) → gelöscht" for d in deleted]
    msg = (f"1 altes Zertifikat gelöscht" if len(deleted) == 1 else f"{len(deleted)} alte Zertifikate gelöscht") + \
          f" (mindestens {days} Tage nach Ablauf). Das aktuellste Zertifikat der Domain bleibt immer erhalten."
    state.add_event(domain, "info", "cert_cleanup", msg, lines)
    return "ok", msg, lines


def run_instance_backup(task):
    path, size = backup.create_scheduled_backup(task["params"].get("password", ""), include_extra=True)
    return "ok", f"Instanz-Backup {path.name} erstellt ({size / 1024:.1f} KB, verschlüsselt).", [str(path)]


def run_instance_backup_cleanup(task):
    p = task["params"]
    removed, left = backup.prune_scheduled_backups(p.get("keep_count", 14), p.get("keep_days", 30))
    if not removed:
        return "ok", f"Keine alten Instanz-Backups entfernt ({left} aufbewahrt).", []
    msg = (f"1 altes Instanz-Backup entfernt" if len(removed) == 1 else f"{len(removed)} alte Instanz-Backups entfernt") + \
          f", {left} aufbewahrt. Das neueste Instanz-Backup bleibt immer erhalten."
    return "ok", msg, [f"{name} → gelöscht" for name in removed]


def run_healthcheck(task):
    domain, p = task["domain"], task["params"]
    res = []

    def add(status, title, detail=""):
        res.append((status, title, detail))

    add("ok" if have_openssl() else "error", "OpenSSL", "gefunden" if have_openssl() else "fehlt – Zertifikate und Schlüssel nicht möglich")
    recs = None
    try:
        recs, text, _ = load_and_observe(task)
        add("ok", "Zugang und Zone", f"{len(recs)} Einträge geladen ({text or 'Änderungserkennung aus'})")
    except (UserError, NetcupError) as e:
        add("error", "Zugang und Zone", str(e))
    try:
        ns = acme.authoritative_ns(domain)
        if not ns:
            add("warn", "Nameserver", "Nameserver konnten nicht ermittelt werden (kein Internet/DoH gesperrt?)")
        else:
            bad = []
            for host, ip in ns:
                try:
                    acme.dns_txt(ip, domain)
                except (OSError, IndexError):
                    bad.append(host)
            add("warn" if bad else "ok", "Nameserver", ("nicht per UDP/53 erreichbar: " + ", ".join(bad)) if bad else "alle antworten: " + ", ".join(h for h, _ in ns))
    except Exception as e:
        add("warn", "Nameserver", f"Prüfung nicht möglich ({type(e).__name__})")
    meta, days = local_cert(domain)
    if not meta:
        add("info", "Zertifikat", "hier noch keines erzeugt")
    else:
        d = int(days)
        add("error" if d < 0 else "warn" if d <= p["warn_cert_days"] else "ok", "Zertifikat",
            f"abgelaufen seit {-d} Tagen" if d < 0 else f"noch {d} Tage gültig (Warnung ab {p['warn_cert_days']})")
    if recs is not None:
        left = [e for e in recs if e["type"] == "TXT" and str(e["name"]).startswith("_acme-challenge")]
        add("warn" if left else "ok", "Challenge-Reste", f"{len(left)} _acme-challenge-TXT-Einträge in der Zone – bitte aufräumen" if left else "keine")
    tasks = [t for t in load_tasks() if t["domain"] == domain and t["id"] != task["id"] and t["enabled"]]
    if any(t["kind"] == "zone_backup" for t in tasks):
        files = sorted((BACKUP_DIR / domain).glob("*.zone"), reverse=True)
        if not files:
            add("warn", "Backup", "Backup-Aufgabe vorhanden, aber noch kein Backup gespeichert")
        else:
            age = (time.time() - files[0].stat().st_mtime) / 86400
            add("warn" if age > p["max_backup_age_days"] else "ok", "Backup", f"neuestes Backup {age:.1f} Tage alt (Grenze {p['max_backup_age_days']})")
    probs = []
    for t in tasks:
        if t.get("last_status") == "error":
            probs.append(f"„{t['name']}“ letzter Lauf fehlgeschlagen")
        elif t.get("next_run") and t["next_run"] < time.time() - max(600, 0.5 * (next_run(t["schedule"], t["next_run"]) - t["next_run"])):
            probs.append(f"„{t['name']}“ überfällig (lief das Tool durchgehend?)")
    if tasks:
        add("warn" if probs else "ok", "Andere Aufgaben", "; ".join(probs) if probs else f"{len(tasks)} Aufgabe(n) ohne Auffälligkeit")
    if p.get("mail_check"):
        try:
            r = mailcheck.api_mail_tls({"domain": domain, "ports": ["smtp25", "submission587", "imaps993"]})
            ok = [x for x in r["results"] if x["status"] == "ok"]
            add("ok" if len(ok) == len(r["results"]) else "warn", "Mailserver-Zertifikat", f"{len(ok)} von {len(r['results'])} Prüfungen in Ordnung")
        except (UserError, NetcupError) as e:
            add("warn", "Mailserver-Zertifikat", str(e))
    worst = max(res, key=lambda x: STATUS_ORDER[x[0]])[0] if res else "ok"
    worst = "ok" if worst == "info" else worst
    n_ok = sum(1 for r in res if r[0] in ("ok", "info"))
    msg = f"{n_ok} von {len(res)} Prüfungen in Ordnung" + ("" if worst == "ok" else " – siehe Details")
    details = [f"{'✓' if s in ('ok', 'info') else '⚠' if s == 'warn' else '✗'} {t}: {d}" for s, t, d in res]
    if worst != "ok":
        state.add_event(domain, "bad" if worst == "error" else "warn", "health", f"Healthcheck: {msg}", [x for x in details if not x.startswith("✓")])
    return worst, msg, details


def rule_matches(rule, e, domain):
    if rule["type"] and rule["type"] != e["type"]:
        return False
    name = str(e["name"])
    fq = domain if name == "@" else f"{name}.{domain}"
    if not (fnmatch.fnmatchcase(name.lower(), rule["name"].lower()) or fnmatch.fnmatchcase(fq.lower(), rule["name"].lower())):
        return False
    return fnmatch.fnmatchcase(str(e["rdata"]).lower(), rule["rdata"].lower())


def evaluate_lifetime(task, recs, tm):
    """Gibt Aktionen [(Eintrag, Regel, Alter in Tagen)] zurück."""
    domain, rules = task["domain"], task["params"]["rules"]
    seen = state.first_seen(domain)
    now = datetime.datetime.now()
    out = []
    for e in recs:
        if e.get("immutable") or e["type"] in ("NS", "SOA"):
            continue
        fs = seen.get(state.kstr(e))
        age = (now - datetime.datetime.fromisoformat(fs)).total_seconds() / 86400 if fs else 0
        for rule in rules:
            if rule_matches(rule, e, domain):
                if age >= rule["after_days"]:
                    same = (rule["action"] == "ttl" and str(e.get("ttl")) == rule["value"]) or \
                           (rule["action"] == "rdata" and e["rdata"] == rule["value"])
                    if not same:
                        out.append((e, rule, age))
                break   # erste passende Regel gilt
    return out


def run_record_lifetime(task, force_dry=False):
    domain, p = task["domain"], task["params"]
    c = conn(domain)
    be = opened(c)
    final_records = None
    try:
        recs, _ = be.load()
        tm = be.ttl_matters
        report = state.observe(domain, recs, tm)
        if p.get("detect_changes", True):
            state.report_changes(domain, report, f"Aufgabe „{task['name']}“")
        acts = evaluate_lifetime(task, recs, tm)
        if not acts:
            return "ok", f"Keine abgelaufenen Records (geprüft: {len(recs)} Einträge).", []
        lines = []
        for e, rule, age in acts:
            what = {"delete": "entfernen", "ttl": f"TTL → {rule['value']}", "rdata": f"Wert → {rule['value'][:60]}"}[rule["action"]]
            lines.append(f"{state.describe(e)} – {age:.1f} Tage alt (Regel: nach {rule['after_days']} Tagen) → {what}")
        if len(acts) > p["max_actions"]:
            msg = f"{len(acts)} Records betroffen – mehr als die Höchstzahl {p['max_actions']} pro Lauf: abgebrochen, nichts geändert."
            state.add_event(domain, "bad", "lifetime", msg, lines[:40])
            return "error", msg, lines
        if p["dry_run"] or force_dry:
            msg = f"Trockenlauf: {len(acts)} Record(s) würden geändert/entfernt (nichts verändert)."
            state.add_event(domain, "warn", "lifetime_dry", msg, lines[:40])
            return "warn", msg, lines
        if any(r["action"] == "ttl" for _, r, _ in acts) and not tm:
            return "error", f"{provider_label(c.get('provider'))} kennt keine TTL pro Eintrag – Regel „TTL setzen“ ist dort nicht möglich.", lines
        deletes, creates = [], []
        for e, rule, _ in acts:
            deletes.append(e)
            if rule["action"] != "delete":
                n = norm_rec(e, domain)
                n["ttl" if rule["action"] == "ttl" else "rdata"] = int(rule["value"]) if rule["action"] == "ttl" else rule["value"]
                n = normalize_record(n, domain)
                creates.append(n)
        results, info = apply_changes(be, creates, deletes)
        final_records = getattr(be, "last_loaded", None)
        errs = [r["message"] for r in results if r and r["status"] == "error"]
        errs += list(getattr(be, "last_errors", []) or [])
        if errs:
            if final_records is not None:   # finalen Ist-Stand auch bei offenen Differenzen merken
                state.observe(domain, final_records, tm)
            return "error", f"Ändern fehlgeschlagen: {errs[0]}", lines
    finally:
        be.close()
    if final_records is not None:
        now_set = final_records
    else:
        gone = {id(e) for e in deletes}
        now_set = [e for e in recs if id(e) not in gone] + [{"name": n["hostname"], "type": n["type"], "rdata": n["rdata"], "ttl": n["ttl"]} for n in creates]
    state.observe(domain, now_set, tm)
    msg = f"{len(deletes)} Record(s) gemäß Lebensdauer-Regeln bearbeitet ({info})"
    state.add_event(domain, "warn", "lifetime", msg, lines[:40])
    return "ok", msg, lines


def run_security_check(task):
    recs, _, _ = load_and_observe(task)
    return security.run_scheduled(task, recs)


def run_dyndns(task):
    return dyndns.run(task, conn(task["domain"]))


def run_api_tls(task):
    return apitls.run_scheduled()


RUNNERS = {"dyndns": run_dyndns, "security_check": run_security_check, "api_tls": run_api_tls, "zone_load": run_zone_load, "zone_backup": run_zone_backup,
           "cert_renew": run_cert_renew, "cert_cleanup": run_cert_cleanup, "instance_backup": run_instance_backup,
           "instance_backup_cleanup": run_instance_backup_cleanup, "healthcheck": run_healthcheck, "record_lifetime": run_record_lifetime}


# ---------------- Ausführung ----------------

def execute(task_id, manual=False):
    with LOCK:
        task = next((t for t in load_tasks() if t["id"] == task_id), None)
        if not task or task_id in RUNNING:
            return
        RUNNING[task_id] = time.time()
    tid = TASKS.start(("Aufgabe: " if manual else "Geplant: ") + task["name"], task["domain"])
    dl = DOMAIN_LOCKS.setdefault(task["domain"], threading.Lock())
    t0, status, msg, details = time.time(), "error", "", []
    try:
        with dl:
            set_transport(task.get("domain") or None)
            if task.get("kind") == "instance_backup":
                LOG.register_secret((task.get("params") or {}).get("password"))
            LOG.info("plan", f"{'Manueller' if manual else 'Geplanter'} Lauf: {task['name']}" + (f" ({task['domain']})" if task["domain"] else ""))
            status, msg, details = RUNNERS[task["kind"]](task)
    except (UserError, NetcupError) as e:
        status, msg = "error", LOG.redact(str(e))
    except Exception as e:
        LOG.error("plan", f"{task.get('name')}: unerwarteter Fehler ({type(e).__name__})")
        status, msg = "error", "Interner Fehler – bitte Protokoll prüfen."
    secs = time.time() - t0
    LOG.add({"ok": "info", "warn": "warn", "error": "error"}[status], "plan", f"{task['name']}" + (f" ({task['domain']})" if task["domain"] else "") + f": {msg}")
    TASKS.finish(tid, "ok" if status != "error" else "error", msg)
    with LOCK:
        tasks = load_tasks()
        for t in tasks:
            if t["id"] == task_id:
                t.update(last_run=time.time(), last_status=status, last_message=msg, last_detail=details[:40])
                if not manual or t.get("next_run", 0) <= time.time():
                    t["next_run"] = next_run(t["schedule"], time.time())
        save_tasks(tasks)
        RUNNING.pop(task_id, None)
    try:
        add_run(task, status, msg, secs, details)
    except OSError:
        pass


def start_run(task_id, manual=False):
    threading.Thread(target=execute, args=(task_id, manual), daemon=True, name="aufgabe-" + task_id).start()


def tick():
    now = time.time()
    with LOCK:
        due = [t["id"] for t in load_tasks() if t.get("enabled") and t.get("next_run", 0) <= now and t["id"] not in RUNNING]
    for tid in due:
        start_run(tid)


def scheduler_loop():
    time.sleep(3)
    while True:
        try:
            tick()
        except Exception as e:
            LOG.error("plan", f"Scheduler-Fehler ({type(e).__name__})")
        time.sleep(20)


def start_scheduler():
    threading.Thread(target=scheduler_loop, daemon=True, name="scheduler").start()


# ---------------- API ----------------

def view():
    prof = read_domains()
    tasks = []
    for t in load_tasks():
        params = dict(t.get("params") or {})
        if t.get("kind") == "instance_backup":
            params.pop("password", None)
            params["password_saved"] = bool(((t.get("params") or {}).get("password")))
        dp = prof.get(t["domain"], {})
        has_key = bool(dp) and all(bool(dp.get(k)) for k in required_fields(normalize_provider(dp.get("provider"), dp.get("api"))))
        tasks.append({**t, "params": params, "kind_label": KINDS[t["kind"]], "when": describe_schedule(t["schedule"]),
                      "running": t["id"] in RUNNING, "has_key": has_key})
    return {"tasks": tasks, "kinds": KINDS, "events": state.read_events(40), "now": time.time(), "runs": read_runs(15),
            "domains": [{"domain": d, "has_key": all(bool(p.get(k)) for k in required_fields(normalize_provider(p.get("provider"), p.get("api")))),
                         "provider": normalize_provider(p.get("provider"), p.get("api"))} for d, p in sorted(prof.items())],
            "key_saved": read_env()["save_key"] == "1"}


def api_sched_list(payload):
    return view()


def api_sched_save(payload):
    with LOCK:
        tasks = load_tasks()
        old = next((t for t in tasks if t["id"] == payload.get("id")), None) if payload.get("id") else None
        t = validate_task(payload, old)
        if old:
            tasks[tasks.index(old)] = t
        else:
            tasks.append(t)
        save_tasks(tasks)
    return {**view(), "saved": t["id"]}


def api_sched_delete(payload):
    with LOCK:
        save_tasks([t for t in load_tasks() if t["id"] != payload.get("id")])
    return view()


def api_sched_run(payload):
    tid = str(payload.get("id") or "")
    if not any(t["id"] == tid for t in load_tasks()):
        raise UserError("Aufgabe nicht gefunden.")
    if tid in RUNNING:
        raise UserError("Die Aufgabe läuft gerade.")
    start_run(tid, manual=True)
    return {"info": "Aufgabe gestartet."}


def api_cron_preview(payload):
    """Die nächsten Ausführungszeiten eines Cron-Ausdrucks (zur Kontrolle im Formular)."""
    expr = " ".join(str(payload.get("cron") or "").split())
    times = cron.next_after(expr, time.time(), 5)
    warn = "Läuft öfter als alle 5 Minuten – wird beim Speichern abgelehnt." if cron.min_gap_minutes(expr) < 5 else ""
    return {"times": [time.strftime("%a %d.%m.%Y %H:%M", time.localtime(t)) for t in times], "warn": warn}


def api_sched_preview(payload):
    """Record-Lebensdauer-Regeln trocken auswerten (lädt die Zone einmal, ändert nichts)."""
    domain = str(payload.get("domain") or "").strip().lower()
    task = {"id": "preview", "name": "Vorschau", "kind": "record_lifetime", "domain": domain,
            "params": validate_params("record_lifetime", payload.get("params"))}
    if domain not in read_domains():
        raise UserError("Bitte eine Domain aus der Liste wählen.")
    c = conn(domain)
    set_transport(domain)
    be = opened(c)
    try:
        recs, _ = be.load()
        tm = be.ttl_matters
    finally:
        be.close()
    state.observe(domain, recs, tm)
    acts = evaluate_lifetime(task, recs, tm)
    return {"count": len(recs), "lines": [f"{state.describe(e)} – {age:.1f} Tage alt → "
                                          + {"delete": "entfernen", "ttl": f"TTL → {r['value']}", "rdata": f"Wert → {r['value'][:60]}"}[r["action"]]
                                          for e, r, age in acts]}


def api_events_clear(payload):
    state.clear_events()
    return {"events": []}


def api_backup_list(payload):
    domain = clean_domain(payload)
    files = sorted((BACKUP_DIR / domain).glob("*.zone"), reverse=True)
    return {"files": [{"name": f.name, "size": f.stat().st_size, "mtime": f.stat().st_mtime} for f in files]}


def api_backup_get(payload):
    domain = clean_domain(payload)
    name = str(payload.get("file") or "")
    if not re.fullmatch(r"\d{8}-\d{6}\.zone", name):
        raise UserError("Ungültiger Dateiname.")
    try:
        return {"text": (BACKUP_DIR / domain / name).read_text(encoding="utf-8"), "filename": f"{domain}-{name}"}
    except OSError:
        raise UserError("Backup nicht gefunden.")
