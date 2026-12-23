"""Minimaler Cron-Parser (5 Felder: Minute Stunde Tag Monat Wochentag) – nur Standardbibliothek."""
import datetime

from .errors import UserError

ALIASES = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0",
           "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
DAYS = {d: i for i, d in enumerate("sun mon tue wed thu fri sat".split())}
FIELDS = [("Minute", 0, 59, None), ("Stunde", 0, 23, None), ("Tag", 1, 31, None), ("Monat", 1, 12, MONTHS), ("Wochentag", 0, 7, DAYS)]


def _num(tok, lo, hi, names, label):
    t = tok.lower()
    if names and t in names:
        return names[t]
    if not t.isdigit():
        raise UserError(f"Cron: „{tok}“ ist im Feld {label} ungültig.")
    n = int(t)
    if not lo <= n <= hi:
        raise UserError(f"Cron: {n} liegt im Feld {label} außerhalb von {lo}–{hi}.")
    return n


def _field(text, lo, hi, names, label):
    values = set()
    for part in text.split(","):
        if not part:
            raise UserError(f"Cron: leerer Eintrag im Feld {label}.")
        rng, _, step = part.partition("/")
        if step:
            if not step.isdigit() or int(step) < 1:
                raise UserError(f"Cron: ungültige Schrittweite „{step}“ im Feld {label}.")
            step = int(step)
        else:
            step = 1
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            x, y = rng.split("-", 1)
            a, b = _num(x, lo, hi, names, label), _num(y, lo, hi, names, label)
            if a > b:
                raise UserError(f"Cron: Bereich {rng} im Feld {label} ist rückwärts.")
        else:
            a = _num(rng, lo, hi, names, label)
            b = hi if step > 1 else a
        values.update(range(a, b + 1, step))
    return values


def parse(expr):
    """→ (Minuten, Stunden, Tage, Monate, Wochentage, dom_eingeschränkt, dow_eingeschränkt)"""
    e = " ".join(str(expr or "").split())
    e = ALIASES.get(e.lower(), e)
    parts = e.split(" ")
    if len(parts) != 5:
        raise UserError("Cron braucht genau 5 Felder: Minute Stunde Tag Monat Wochentag (z. B. „*/15 * * * *“).")
    sets = [_field(p, lo, hi, names, label) for p, (label, lo, hi, names) in zip(parts, FIELDS)]
    sets[4] = {d % 7 for d in sets[4]}       # 7 = Sonntag
    return (*sets, parts[2] != "*", parts[4] != "*")


def matches(c, d):
    mi, h, dom, mon, dow, dom_r, dow_r = c
    if d.minute not in mi or d.hour not in h or d.month not in mon:
        return False
    ok_dom, ok_dow = d.day in dom, ((d.weekday() + 1) % 7) in dow
    if dom_r and dow_r:                      # klassische Cron-Regel: Tag ODER Wochentag
        return ok_dom or ok_dow
    return ok_dom and ok_dow


def next_after(expr, after, count=1):
    """Die nächsten `count` Zeitpunkte (Unix-Zeit, lokale Zeit) nach `after`."""
    c = parse(expr)
    d = datetime.datetime.fromtimestamp(after).replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    out, limit = [], d + datetime.timedelta(days=366 * 5)
    while d < limit and len(out) < count:
        if d.month not in c[3]:               # Monat überspringen
            d = (d.replace(day=1, hour=0, minute=0) + datetime.timedelta(days=32)).replace(day=1)
            continue
        if matches(c, d):
            out.append(d.timestamp())
            d += datetime.timedelta(minutes=1)
        elif d.hour not in c[1] or not _day_ok(c, d):
            d = (d + datetime.timedelta(hours=1)).replace(minute=0) if _day_ok(c, d) else (d + datetime.timedelta(days=1)).replace(hour=0, minute=0)
        else:
            d += datetime.timedelta(minutes=1)
    if not out:
        raise UserError("Cron: dieser Ausdruck trifft in den nächsten 5 Jahren nie zu (z. B. 31. Februar).")
    return out


def _day_ok(c, d):
    ok_dom, ok_dow = d.day in c[2], ((d.weekday() + 1) % 7) in c[4]
    return (ok_dom or ok_dow) if (c[5] and c[6]) else (ok_dom and ok_dow)


def min_gap_minutes(expr):
    t = next_after(expr, datetime.datetime.now().timestamp(), 6)
    return min((b - a) / 60 for a, b in zip(t, t[1:])) if len(t) > 1 else 1e9
