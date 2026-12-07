"""Backend-Auswahl (CloudDNS/Legacy) und Änderungen anwenden."""
from .cloud_api import CloudBackend
from .common import clean_domain
from .errors import ApiError, NetcupError, UserError
from .legacy_api import LegacyBackend


def get_backend(payload):
    api = payload.get("api") or "cloud"
    if api == "cloud":
        return CloudBackend(payload)
    if api == "legacy":
        return LegacyBackend(payload)
    raise UserError(f"Unbekannte API '{api}'.")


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


def apply_changes(be, creates, deletes):
    """Löscht und legt an. creates: normalisierte Einträge, deletes: vorhandene Einträge (von be.load()).
    Gibt (results, info) zurück; results[i] gehört zu creates[i] ({status, message}).

    Mit Löschungen läuft alles in einem atomaren Schritt (bei Ablehnung bleibt die Zone unverändert),
    nur-Anlegen versucht erst alles zusammen und dann einzeln, um den Übeltäter zu finden."""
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
