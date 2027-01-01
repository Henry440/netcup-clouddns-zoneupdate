"""Gemerkter Zustand je Domain (Schnappschuss, „zuerst gesehen“) und Ereignisprotokoll (.netcuptool/state)."""
import datetime
import json
import os
import threading

from .config import DATA_DIR, ensure_private_dir, write_private
from .records import key_of, rec_key
from .tasks import LOG

STATE_DIR = DATA_DIR / "state"
EVENTS = STATE_DIR / "events.jsonl"
LOCK = threading.Lock()
NOTIFIERS = []   # Später: Funktionen fn(event) für Benachrichtigungen (Mail, Webhook …)


def _now():
    return datetime.datetime.now().replace(microsecond=0).isoformat()


def _read(domain):
    try:
        return json.loads((STATE_DIR / f"{domain}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write(domain, st):
    ensure_private_dir(STATE_DIR)
    write_private(STATE_DIR / f"{domain}.json", json.dumps(st, ensure_ascii=False))


def kstr(e):
    return "|".join(rec_key(e["name"], e["type"], e["rdata"]))


def slim(records):
    return [{"name": e["name"], "type": e["type"], "rdata": e["rdata"], "ttl": e.get("ttl"),
             "immutable": bool(e.get("immutable"))} for e in records]


def describe(e):
    return f"{e['name']} {e['type']} {e['rdata'][:120]}" + (f" (TTL {e['ttl']})" if e.get("ttl") else "")


def _quiet(e):
    return str(e["name"]).startswith("_acme-challenge")   # kurzlebige Challenge-Einträge nicht melden


def observe(domain, records, ttl_matters=True):
    """Neuen Stand speichern, Unterschiede zum letzten Stand ermitteln und „zuerst gesehen“ pflegen."""
    with LOCK:
        st = _read(domain)
        prev = st.get("snapshot")
        now = _now()
        cur = slim(records)
        report = {"first": prev is None, "added": [], "removed": [], "changed": [], "count": len(cur)}
        if prev is not None:
            pool = {}
            for e in prev:
                pool.setdefault(key_of(e, ttl_matters), []).append(e)
            for e in cur:
                lst = pool.get(key_of(e, ttl_matters))
                if lst:
                    lst.pop()
                elif not _quiet(e):
                    report["added"].append(e)
            removed = [e for lst in pool.values() for e in lst if not _quiet(e)]
            by = {}
            for e in removed:
                by.setdefault((e["name"].lower(), e["type"]), []).append(e)
            for e in list(report["added"]):
                lst = by.get((e["name"].lower(), e["type"]))
                if lst:
                    report["changed"].append((lst.pop(0), e))
                    report["added"].remove(e)
            report["removed"] = [e for lst in by.values() for e in lst]
        seen = st.get("first_seen", {})
        st["first_seen"] = {kstr(e): seen.get(kstr(e), now) for e in cur}
        st["snapshot"], st["taken"] = cur, now
        _write(domain, st)
    return report


def first_seen(domain):
    return _read(domain).get("first_seen", {})


def summary(report):
    if report["first"]:
        return f"erste Aufnahme ({report['count']} Einträge), noch kein Vergleich"
    parts = []
    for k, t in (("added", "neu"), ("removed", "entfernt"), ("changed", "geändert")):
        if report[k]:
            parts.append(f"{len(report[k])} {t}")
    return ", ".join(parts) or "keine Änderungen"


def has_changes(report):
    return bool(report["added"] or report["removed"] or report["changed"])


def add_event(domain, level, kind, text, details=None):
    text = LOG.redact(str(text))
    details = [LOG.redact(str(d)) for d in (details or [])]
    ev = {"ts": _now(), "domain": domain, "level": level, "kind": kind, "text": text, "details": details}
    try:
        ensure_private_dir(STATE_DIR)
        with LOCK:
            fd = os.open(str(EVENTS), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    fd = -1
                    f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            lines = EVENTS.read_text(encoding="utf-8").splitlines()
            if len(lines) > 600:
                write_private(EVENTS, "\n".join(lines[-400:]) + "\n")
    except OSError:
        pass
    LOG.add({"bad": "error", "warn": "warn"}.get(level, "info"), "ereignis", f"{domain}: {text}")
    for d in details:
        LOG.add("info", "ereignis", f"   {d}")
    for fn in NOTIFIERS:
        try:
            fn(ev)
        except Exception as e:  # Benachrichtigung darf nie den Ablauf stören
            LOG.warn("ereignis", f"Benachrichtigung fehlgeschlagen ({type(e).__name__})")
    return ev


def read_events(limit=40):
    try:
        lines = EVENTS.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for l in lines[-limit:]:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return list(reversed(out))


def clear_events():
    try:
        EVENTS.unlink()
    except OSError:
        pass


def report_changes(domain, report, source="Zone geladen"):
    """Änderungen protokollieren (Log + Ereignisliste). Gibt den Kurztext zurück."""
    text = summary(report)
    if report["first"]:
        add_event(domain, "info", "snapshot", f"{source}: {text}")
    elif has_changes(report):
        det = [f"+ {describe(e)}" for e in report["added"]] + [f"− {describe(e)}" for e in report["removed"]] \
            + [f"✎ {describe(o)}  →  {describe(n)}" for o, n in report["changed"]]
        add_event(domain, "warn", "zone_changed", f"{source}: Änderung in der Zone erkannt – {text}", det[:60])
    return text
