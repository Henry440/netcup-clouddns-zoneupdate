"""Backend-Auswahl (Provider-Registry) und Änderungen anwenden."""
from collections import Counter

from .cloud_api import CloudBackend
from .common import clean_domain
from .errors import ApiError, NetcupError, UserError
from .ipv64_api import Ipv64Backend
from .legacy_api import LegacyBackend
from .config import merge_saved_secrets
from .providers import normalize_provider, provider_meta
from .records import key_of
from .technitium_api import TechnitiumBackend

BACKENDS = {
    "netcup-cloud": CloudBackend,
    "netcup-legacy": LegacyBackend,
    "ipv64": Ipv64Backend,
    "technitium": TechnitiumBackend,
}


def get_backend(payload):
    payload = merge_saved_secrets(payload)
    provider = normalize_provider(payload.get("provider"), payload.get("api"))
    cls = BACKENDS.get(provider)
    if not cls:
        raise UserError(f"Für den DNS-Anbieter '{provider}' ist kein Backend hinterlegt.")
    return cls(payload)


def opened(payload):
    """Backend gemäß Auswahl erzeugen und für die Domain öffnen."""
    domain = clean_domain(payload)
    be = get_backend(payload)
    be.open(domain)
    return be


def with_backend(payload, fn):
    be = opened(payload)
    try:
        return fn(be)
    finally:
        be.close()


def _apply_create(be, r):
    """Einzelnen Eintrag anlegen, ggf. mit alternativer rdata-Schreibweise.
    409 (z. B. Duplikat/CNAME-Konflikt) wird nicht als Variante wiederholt, sonst entstünden Duplikate."""
    last = None
    variants = be.variants(r) or [r["rdata"]]
    for n in range(max(1, len(variants))):
        try:
            be.apply([(r, n)], [])
            return True, ""
        except ApiError as e:
            if e.status == 409:
                return False, str(e)
            if e.status not in (400, 422):
                raise
            last = str(e)
    return False, last or "Anlegen fehlgeschlagen"


def _apply_delete(be, e):
    """Einen Eintrag löschen. 400/404/409/422 werden gemeldet und beim Abgleich bewertet."""
    try:
        be.apply([], [e])
        return True, ""
    except ApiError as e:
        if e.status in (400, 404, 409, 422):
            return False, str(e)
        raise


def _present_delete(d, actual, ttl_matters=False):
    """Ist ein zu löschender Eintrag noch in der frisch geladenen Zone enthalten?
    Bei Providern mit ttl_matters zählt der TTL mit, damit eine TTL-Änderung (löschen + neu anlegen
    mit gleichem Wert) nicht fälschlich als noch offene Löschung gilt."""
    if d.get("id") is not None:
        return any(a.get("id") == d["id"] for a in actual)
    k = key_of(d, ttl_matters)
    return any(key_of(a, ttl_matters) == k for a in actual)


def _apply_non_atomic(be, creates, deletes):
    """Nicht-atomare Änderungen einzeln ausführen, danach Ist/Soll abgleichen und einmal nachziehen."""
    tm = getattr(be, "ttl_matters", True)
    delete_msgs = {}
    create_ok = {}
    create_msgs = {}

    # CNAME-Ersetzungen an gleicher Stelle zuerst löschen, sonst kollidiert das Anlegen.
    create_names = {r["hostname"].lower() for r in creates}
    early = [i for i, d in enumerate(deletes)
             if d["type"] == "CNAME" and str(d["name"]).lower() in create_names]
    late = [i for i in range(len(deletes)) if i not in set(early)]

    for i in early:
        ok, msg = _apply_delete(be, deletes[i])
        if not ok:
            delete_msgs[i] = msg

    for i, r in enumerate(creates):
        ok, msg = _apply_create(be, r)
        create_ok[i] = ok
        if not ok:
            create_msgs[i] = msg

    for i in late:
        ok, msg = _apply_delete(be, deletes[i])
        if not ok:
            delete_msgs[i] = msg

    actual, _ = be.load()

    # Differenz Soll/Ist nach dem ersten Durchlauf
    def _missing_creates(actual_records):
        pool = Counter(key_of(e, tm) for e in actual_records)
        missing = []
        for i, r in enumerate(creates):
            k = key_of(r, tm)
            if pool[k] > 0:
                pool[k] -= 1
            else:
                missing.append(i)
        return missing

    def _pending_deletes(actual_records):
        return [i for i, d in enumerate(deletes) if _present_delete(d, actual_records, tm)]

    retry_creates = [i for i in _missing_creates(actual) if not create_ok.get(i)]
    # Nur fehlgeschlagene Schritte nachziehen; ein bereits erfolgreicher Schritt wird nicht blind wiederholt.
    retry_deletes = [i for i in _pending_deletes(actual) if i in delete_msgs]
    if retry_creates or retry_deletes:
        for i in retry_creates:
            ok, msg = _apply_create(be, creates[i])
            create_ok[i] = ok
            create_msgs[i] = msg
        for i in retry_deletes:
            ok, msg = _apply_delete(be, deletes[i])
            if not ok:
                delete_msgs[i] = msg
        actual, _ = be.load()

    missing = set(_missing_creates(actual))
    results = []
    for i, r in enumerate(creates):
        if i not in missing:
            results.append({"status": "ok", "message": "Angelegt"})
        else:
            msg = create_msgs.get(i) or "Eintrag ist nach dem Abgleich nicht in der Zone sichtbar"
            results.append({"status": "error", "message": msg})

    delete_errors = []
    for i, d in enumerate(deletes):
        if _present_delete(d, actual, tm):
            reason = delete_msgs.get(i) or "Eintrag ist nach dem Abgleich noch vorhanden"
            delete_errors.append(f"Löschen fehlgeschlagen ({d['name']} {d['type']} {d['rdata']}): {reason}")

    be.last_errors = delete_errors
    be.last_loaded = actual

    ok_creates = len(creates) - len(missing)
    deleted_ok = len(deletes) - len([i for i, d in enumerate(deletes) if _present_delete(d, actual, tm)])
    all_ok = not missing and not delete_errors
    if all_ok:
        if creates and deletes:
            info = f"{deleted_ok} Einträge gelöscht/ersetzt, {ok_creates} angelegt."
        elif deletes:
            info = f"{deleted_ok} Einträge gelöscht."
        else:
            info = f"{ok_creates} Einträge angelegt."
    else:
        parts = []
        if creates:
            parts.append(f"{ok_creates} von {len(creates)} Einträgen angelegt")
        if deletes:
            parts.append(f"{deleted_ok} von {len(deletes)} Einträgen gelöscht/ersetzt")
        info = ", ".join(parts) + " (Abgleich mit der Zone durchgeführt)."
    return results, info


def apply_changes(be, creates, deletes):
    """Löscht und legt an. creates: normalisierte Einträge, deletes: vorhandene Einträge (von be.load()).
    Gibt (results, info) zurück; results[i] gehört zu creates[i] ({status, message}).

    Mit Löschungen läuft alles in einem atomaren Schritt (bei Ablehnung bleibt die Zone unverändert),
    nur-Anlegen versucht erst alles zusammen und dann einzeln, um den Übeltäter zu finden.
    Nicht-atomare Provider werden einzeln angewendet und anschließend mit der Zone abgeglichen."""
    be.last_errors = []
    be.last_loaded = None
    # Sicherheitsnetz: SOA/NS werden unter keinen Umständen angelegt, geändert oder gelöscht
    keep = [i for i, r in enumerate(creates) if r["type"] not in ("SOA", "NS")]
    if len(keep) != len(creates) or any(e["type"] in ("SOA", "NS") or e.get("immutable") for e in deletes):
        deletes = [e for e in deletes if e["type"] not in ("SOA", "NS") and not e.get("immutable")]
        sub, res = apply_changes(be, [creates[i] for i in keep], deletes)
        out = [{"status": "same", "message": "Systemeintrag – wird nie übertragen"} for _ in creates]
        for i, r in zip(keep, res):
            out[i] = r
        return out, sub
    results = [None] * len(creates)
    if not creates and not deletes:
        return results, "Nichts zu tun – die Zone entspricht bereits dem gewünschten Stand."
    if not getattr(be, "atomic", True):
        return _apply_non_atomic(be, creates, deletes)
    if deletes:
        err = None
        for n in (0, 1):  # 2. Versuch mit alternativer rdata-Schreibweise (TXT/Hostnamen)
            if n == 1 and not any(len(be.variants(r)) > 1 for r in creates):
                break
            try:
                be.apply([(r, n) for r in creates], deletes)
                err = None
                break
            except ApiError as e:
                if e.status not in (400, 422):
                    raise
                err = err or e
        if err:
            msg = f"{err} Es wurde nichts geändert (atomarer Schritt)."
            if not creates:
                raise NetcupError(msg)
            return [{"status": "error", "message": msg} for _ in creates], "Änderung abgelehnt – Zone unverändert."
        for i in range(len(creates)):
            results[i] = {"status": "ok", "message": "Angelegt"}
        return results, f"{len(deletes)} Einträge gelöscht/ersetzt, {len(creates)} angelegt."
    try:
        be.apply([(r, 0) for r in creates], [])
        results = [{"status": "ok", "message": "Angelegt"} for _ in creates]
    except ApiError as e:
        if e.status not in (400, 422):
            raise
        if len(creates) > 1 and any(len(be.variants(r)) > 1 for r in creates):
            # erst alle zusammen mit alternativer Schreibweise versuchen (1 Request statt einer pro Eintrag)
            try:
                be.apply([(r, 1 if len(be.variants(r)) > 1 else 0) for r in creates], [])
                return [{"status": "ok", "message": "Angelegt"} for _ in creates], f"{len(creates)} Einträge angelegt."
            except ApiError as e3:
                if e3.status not in (400, 422):
                    raise
        for i, r in enumerate(creates):
            first_err = None
            for n in range(len(be.variants(r))):
                try:
                    be.apply([(r, n)], [])
                    results[i] = {"status": "ok", "message": "Angelegt"}
                    break
                except ApiError as e2:
                    if e2.status not in (400, 422):
                        raise
                    first_err = first_err or str(e2)
            else:
                results[i] = {"status": "error", "message": first_err}
    return results, f"{sum(1 for r in results if r['status'] == 'ok')} Einträge angelegt."
