"""API-Handler (JSON). Jeder Handler bekommt das Anfrage-JSON und gibt ein dict zurück."""
import base64
import time

from . import acme, apitls, backup, deploy, dyndns, caa, mailauth, mailcheck, schedule, security, state
from .backends import apply_changes, opened
from .common import clean_domain, domain_hint
from .config import (APP, ACME_CAS, DATA_DIR, DEFAULT_TTL, DOMAIN_SETTING_KEYS, SUPPORTED, acme_input, acme_settings,
                     all_secret_fields, ca_info, ensure_dirs, ensure_private_dir, migrate_legacy_env, read_account,
                     read_domains, read_env, validate_profile, validate_settings, write_domains, write_env)
from .crypto import gen_key, have_openssl, openssl
from .errors import UserError
from .providers import (normalize_provider, provider_field_keys, provider_label, provider_list, provider_meta,
                        required_fields, secret_fields, supported_types)
from .records import (check_record, diff_sets, is_system, key_of, merge_zone, normalize_record, plan_changes)
from .tasks import LOG, TASKS
from .version import APP_NAME, VERSION
from .zonefile import export_zone, parse_zone, txt_rdata


# ---------------- Einstellungen ----------------

def domain_list(save_key):
    out = []
    for p in read_domains().values():
        provider = normalize_provider(p.get("provider"), p.get("api"))
        secret = set(secret_fields(provider))
        item = {"domain": p["domain"], "provider": provider,
                "has_key": all(bool(p.get(k)) for k in required_fields(provider))}
        for key in provider_field_keys(provider):
            if key in secret:
                item[key] = ""
                item["has_" + key] = bool(p.get(key))
            else:
                item[key] = p.get(key, "")
        for key in DOMAIN_SETTING_KEYS:
            item[key] = p.get(key, "")
        out.append(item)
    return out


def api_settings_get(payload):
    migrate_legacy_env()
    env = read_env()
    return {"settings": env, "domains": domain_list(env["save_key"] == "1"), "first_run": APP["first_run"], "dir": str(DATA_DIR),
            "app": APP_NAME, "version": VERSION,
            "openssl": have_openssl(), "cas": {k: v[0] for k, v in ACME_CAS.items()},
            "supported": sorted(SUPPORTED), "providers": provider_list()}


def api_settings_save(payload):
    env_old = read_env()
    raw_settings = dict(env_old)
    raw_settings.update(payload.get("settings") or {})
    new = validate_settings(raw_settings)
    keep = new["save_key"] == "1"
    prof = payload.get("profile")
    ensure_dirs()
    doms = read_domains()
    if prof and str(prof.get("domain") or "").strip():
        dom = str(prof.get("domain") or "").strip().lower().rstrip(".")
        old = doms.get(dom, {})
        merged = dict(old)
        old_provider = normalize_provider(old.get("provider"), old.get("api"))
        new_provider = normalize_provider(prof.get("provider"), prof.get("api"))
        if old_provider != new_provider:   # gespeicherte Geheimnisse nie auf einen anderen Anbieter übertragen
            for key in all_secret_fields():
                merged.pop(key, None)
        merged.update(prof)
        p = validate_profile(merged, keep, fallback=old or env_old)
        if keep and old.get("provider") == p["provider"]:
            for key in secret_fields(p["provider"]):  # leeres Feld überschreibt keinen gespeicherten Key
                if not p.get(key) and old.get(key):
                    p[key] = old[key]
        doms[p["domain"]] = p
        if not new.get("domain"):
            new["domain"] = p["domain"]
    write_domains(doms, keep)   # ohne „Key speichern“ werden vorhandene Schlüssel entfernt
    write_env(new)
    APP["first_run"] = False
    return {"saved": True, "dir": str(DATA_DIR), "domains": domain_list(keep)}


def api_domain_delete(payload):
    dom = clean_domain(payload)
    doms = read_domains()
    if dom not in doms:
        raise UserError(f"{dom} ist nicht in der Domainliste.")
    del doms[dom]
    write_domains(doms, read_env()["save_key"] == "1")
    return {"domains": domain_list(read_env()["save_key"] == "1")}


def api_acme_info(payload):
    s = acme_settings(acme_input(payload.get("domain"), payload))
    directory, ca_domain = ca_info(s)
    acc = read_account(directory) if directory else {}
    return {"directory": directory, "ca_domain": ca_domain, "account_uri": acc.get("kid", ""),
            "email": acc.get("email", "")}


def api_test_connection(payload):
    be = opened(payload)
    try:
        existing, info = be.load()
    finally:
        be.close()
    return {"info": f"Verbindung ok: Domain {clean_domain(payload)} bei {provider_label(normalize_provider(payload.get('provider'), payload.get('api')))} "
                    f"gefunden, {len(existing)} Einträge ({info})."}


# ---------------- Records (Soll/Ist) ----------------

def _provider(payload):
    return normalize_provider(payload.get("provider"), payload.get("api"))


def ttl_matters(payload):
    return bool(provider_meta(_provider(payload))["ttl_matters"])


def rec_out(e, domain):
    n = normalize_record({"hostname": e["name"], "type": e["type"], "ttl": e["ttl"], "rdata": e["rdata"]}, domain)
    n["immutable"] = is_system(e)
    return n


def get_rows(payload, field="records", strict=True):
    domain = domain_hint(payload)
    out = []
    allowed = supported_types(_provider(payload))
    for r in payload.get(field) or []:
        n = normalize_record(r, domain)
        n["immutable"] = is_system(r)
        err = None if n["immutable"] else check_record(n, allowed)   # Systemeinträge (SOA/NS) werden nie geprüft oder übertragen
        if err and strict:
            raise UserError(f"Eintrag '{n['hostname']}' ({n['type']}): {err}.")
        out.append(n)
    return out


def api_records_load(payload):
    domain = clean_domain(payload)
    be = opened(payload)
    try:
        existing, info = be.load()
    finally:
        be.close()
    recs = [rec_out(e, domain) for e in existing]
    changes = ""
    try:   # Änderungen zum letzten bekannten Stand erkennen und protokollieren
        rep = state.observe(domain, existing, ttl_matters(payload))
        if not rep["first"] and state.has_changes(rep):
            changes = " Seit dem letzten Abruf geändert: " + state.report_changes(domain, rep, "Zone geladen") + "."
        elif rep["first"]:
            state.report_changes(domain, rep, "Zone geladen")
    except OSError:
        pass
    return {"records": recs, "info": f"{len(recs)} Einträge von {provider_label(_provider(payload))} geladen ({info}).{changes}"}


def api_records_check(payload):
    domain = domain_hint(payload)
    allowed = supported_types(_provider(payload))
    out = []
    for r in payload.get("records") or []:
        n = normalize_record(r, domain)
        out.append({**n, "error": "" if is_system(r) else check_record(n, allowed), "immutable": is_system(r)})
    return {"records": out}


def api_records_diff(payload):
    desired = get_rows(payload, strict=False)
    base = get_rows(payload, "base", strict=False)
    allowed = supported_types(_provider(payload))
    valid = [(i, r) for i, r in enumerate(desired) if r["immutable"] or not check_record(r, allowed)]
    plan = plan_changes([r for _, r in valid], base, ttl_matters(payload))
    items = [{"state": "invalid", "message": ""} for _ in desired]
    for (i, _), it in zip(valid, plan["items"]):
        items[i] = it
    plan["items"] = items
    return plan


def api_records_apply(payload):
    domain = clean_domain(payload)
    all_desired = get_rows(payload)
    uidx = [i for i, r in enumerate(all_desired) if not is_system(r)]          # SOA/NS werden nie übertragen
    desired = [all_desired[i] for i in uidx]
    base = [b for b in get_rows(payload, "base", strict=False) if not is_system(b)]
    tm = ttl_matters(payload)
    provider = _provider(payload)
    be = opened(payload)
    try:
        fresh_all, info = be.load()       # immer frisch laden: nur löschen, was der Benutzer entfernt hat
        fresh = [e for e in fresh_all if not is_system(e)]
        _, left = diff_sets(desired, base, tm)
        gone = [base[j] for j in left]
        pool = {}
        for j, e in enumerate(fresh):
            pool.setdefault(key_of(e, tm), []).append(j)
        deletes, used = [], set()
        for g in gone:
            lst = pool.get(key_of(g, tm))
            if lst:
                j = lst.pop(0)
                deletes.append(fresh[j])
                used.add(j)
        states, _ = diff_sets(desired, [e for j, e in enumerate(fresh) if j not in used], tm)
        idx = [i for i, s in enumerate(states) if s == "new"]
        LOG.info(provider, f"{domain}: {len(idx)} anlegen, {len(deletes)} löschen (SOA/NS bleiben unangetastet)")
        results, msg = apply_changes(be, [desired[i] for i in idx], deletes)
        final_records = getattr(be, "last_loaded", None)
        delete_errors = list(getattr(be, "last_errors", []) or [])
    finally:
        be.close()
    out = [{"status": "same", "message": "Unverändert"} for _ in all_desired]
    for i in range(len(all_desired)):
        if i not in uidx:
            out[i] = {"status": "same", "message": "Systemeintrag – wird nie übertragen"}
    for i, r in zip(idx, results):
        out[uidx[i]] = r
    try:   # eigene Änderungen nicht später als „Änderung beim Anbieter“ melden
        if final_records is not None:
            known = final_records   # frisch vom Anbieter nach dem Abgleich geladen
        else:
            gone_ids = {id(e) for e in deletes}
            known = [e for e in fresh_all if id(e) not in gone_ids] + [
                {"name": desired[i]["hostname"], "type": desired[i]["type"], "rdata": desired[i]["rdata"], "ttl": desired[i]["ttl"]}
                for i, r in zip(idx, results) if r and r["status"] == "ok"]
        state.observe(domain, known, tm)
    except OSError:
        pass
    return {"results": out, "info": msg, "created": len(idx), "deleted": len(deletes), "errors": delete_errors}


def api_records_verify(payload):
    desired = get_rows(payload)
    tm = ttl_matters(payload)
    be = opened(payload)
    try:
        fresh, info = be.load()
    finally:
        be.close()
    pool = {}
    for e in fresh:
        pool.setdefault(key_of(e, tm), []).append(e)
    found = []
    for r in desired:
        lst = pool.get(key_of(r, tm))
        found.append(bool(lst))
        if lst:
            lst.pop(0)
    return {"results": [{"found": f} for f in found], "extra": sum(len(v) for v in pool.values()),
            "info": f"Geprüft gegen {len(fresh)} Einträge der Zone ({info})."}


# ---------------- Zonendatei ----------------

def api_zone_parse(payload):
    domain = clean_domain(payload)
    text = str(payload.get("zone", ""))
    if not text.strip():
        raise UserError("Bitte eine Zonendatei einfügen.")
    try:
        default_ttl = int(payload.get("default_ttl") or DEFAULT_TTL)
    except (TypeError, ValueError):
        raise UserError("Die Standard-TTL muss eine ganze Zahl (Sekunden) sein.")
    if default_ttl < 1:
        raise UserError("Die Standard-TTL muss mindestens 1 Sekunde betragen.")
    records, warnings = parse_zone(text, domain, default_ttl)
    if not records:
        raise UserError("In der Zonendatei wurden keine Einträge gefunden. "
                        "Erwartet wird das BIND-Format, z. B.: www IN A 192.0.2.1")
    imp, skipped = [], []
    for r in records:
        if r.get("locked"):
            skipped.append({"hostname": r["hostname"], "type": r["type"], "rdata": r["rdata"], "note": r.get("note", "")})
        else:
            imp.append({"hostname": r["hostname"], "type": r["type"], "ttl": r["ttl"], "rdata": r["rdata"],
                        "note": r.get("note", "")})
    return {"records": imp, "skipped": skipped, "warnings": warnings}


def api_zone_merge(payload):
    mode = payload.get("mode") or "add"
    if mode not in ("add", "replace", "all"):
        raise UserError(f"Unbekannter Modus '{mode}'.")
    domain = domain_hint(payload)
    desired = payload.get("records") or []
    imported = [normalize_record(r, domain) for r in payload.get("imported") or []]
    return {"records": merge_zone(desired, imported, mode)}


def api_zone_export(payload):
    domain = clean_domain(payload)
    recs = get_rows(payload, strict=False)
    if not recs:
        raise UserError("Keine Einträge vorhanden – erst Records laden (Tab „Records“).")
    return {"text": export_zone([r for r in recs if not check_record(r)], domain, bool(payload.get("soa", True))),
            "filename": domain + ".zone"}


# ---------------- E-Mail-Authentifizierung ----------------

def api_mail_analyze(payload):
    domain = domain_hint(payload)
    return mailauth.analyze_mail([normalize_record(r, domain) for r in payload.get("records") or []], domain)


def api_mail_build(payload):
    kind, form, domain = payload.get("kind"), payload.get("form") or {}, domain_hint(payload)
    if kind == "spf":
        b = mailauth.spf_build(form)
    elif kind == "dmarc":
        b = mailauth.dmarc_build(form, domain)
    elif kind == "bimi":
        b = mailauth.bimi_build(form)
    elif kind == "dkim":
        b = mailauth.dkim_build(form)
    else:
        raise UserError(f"Unbekannte Funktion '{kind}'.")
    return {**b, "rdata": txt_rdata(b["text"])}


def api_dkim_generate(payload):
    domain = clean_domain(payload)
    sel = str(payload.get("selector") or "").strip().lower()
    if not mailauth.DKIM_SEL_RE.match(sel):
        raise UserError("Selector fehlt oder ist ungültig (a-z, 0-9, - und _).")
    kt = str(payload.get("key_type") or "rsa2048")
    if kt not in ("rsa2048", "rsa4096", "ed25519"):
        raise UserError("Unbekannte Schlüsselart.")
    d = ensure_private_dir(DATA_DIR / "dkim" / domain)
    path = d / f"{sel}-{time.strftime('%Y%m%d-%H%M%S')}.private.pem"
    gen_key(path, kt)
    der = openssl(["pkey", "-in", str(path), "-pubout", "-outform", "DER"])
    pub = base64.b64encode(der[-32:] if kt == "ed25519" else der).decode()
    private_pem = path.read_text(encoding="utf-8")
    LOG.register_secret(private_pem)
    LOG.info("dkim", f"DKIM-Schlüssel {kt} für {sel}._domainkey.{domain} erzeugt ({path})")
    return {"selector": sel, "key_type": kt, "public_key": pub, "private_pem": private_pem, "path": str(path),
            "filename": path.name}


# ---------------- CAA ----------------

def api_caa_state(payload):
    """CAA-Zeilen aus den Records (für den Editor) + Prüfung."""
    domain = domain_hint(payload)
    recs = [normalize_record(r, domain) for r in payload.get("records") or []]
    rows = caa.rows_from_records(recs)
    ca_domain = ca_info(acme_settings(acme_input(domain, payload.get("acme") or {})))[1]
    return {"rows": rows, **caa.check_rows(rows, domain, ca_domain)}


def api_caa_check(payload):
    domain = domain_hint(payload)
    ca_domain = ca_info(acme_settings(acme_input(domain, payload.get("acme") or {})))[1]
    return caa.check_rows(payload.get("rows") or [], domain, ca_domain)


def api_caa_template(payload):
    s = acme_settings(acme_input(domain_hint(payload), payload.get("acme") or {}))
    ca_domain = ca_info(s)[1] or str(payload.get("ca") or "").strip().lower()
    acc = read_account(ca_info(s)[0]).get("kid", "") if ca_info(s)[0] else ""
    return {"rows": caa.template(str(payload.get("name")), ca_domain, acc, s["acme_email"])}


# ---------------- Logs ----------------

def api_logs(payload):
    entries, last = LOG.since(int(payload.get("since") or 0))
    return {"entries": entries, "last": last, "tasks": TASKS.list()}


def api_log_clear(payload):
    LOG.entries.clear()
    return {}


# Route -> (Handler, Aufgabenname oder None = still)
ROUTES = {
    "/api/settings_get": (api_settings_get, None), "/api/settings_save": (api_settings_save, "Einstellungen speichern"),
    "/api/instance_export": (backup.api_instance_export, "Instanz-Backup exportieren"),
    "/api/instance_inspect": (backup.api_instance_inspect, None),
    "/api/instance_import": (backup.api_instance_import, "Instanz-Backup importieren"),
    "/api/domain_delete": (api_domain_delete, "Domain entfernen"),
    "/api/acme_info": (api_acme_info, None), "/api/test_connection": (api_test_connection, "Verbindung testen"),
    "/api/records_load": (api_records_load, "Records laden"), "/api/records_check": (api_records_check, None),
    "/api/records_diff": (api_records_diff, None), "/api/records_apply": (api_records_apply, "Änderungen übertragen"),
    "/api/records_verify": (api_records_verify, "Records prüfen"),
    "/api/zone_parse": (api_zone_parse, "Zonendatei analysieren"), "/api/zone_merge": (api_zone_merge, None),
    "/api/zone_export": (api_zone_export, "Zonendatei erzeugen"),
    "/api/mail_analyze": (api_mail_analyze, None), "/api/mail_build": (api_mail_build, None),
    "/api/dkim_generate": (api_dkim_generate, "DKIM-Schlüssel erzeugen"),
    "/api/caa_state": (api_caa_state, None), "/api/caa_check": (api_caa_check, None),
    "/api/caa_template": (api_caa_template, None),
    "/api/cert_start": (acme.api_cert_start, None), "/api/cert_status": (acme.api_cert_status, None),
    "/api/cert_list": (acme.api_cert_list, None), "/api/cert_export": (acme.api_cert_export, "Zertifikat exportieren"),
    "/api/cert_note": (acme.api_cert_note, "Zertifikat-Notiz speichern"),
    "/api/cert_delete": (acme.api_cert_delete, "Zertifikat löschen"),
    "/api/deploy_view": (deploy.api_deploy_view, None),
    "/api/deploy_target_save": (deploy.api_deploy_target_save, "Bereitstellungsziel speichern"),
    "/api/deploy_target_delete": (deploy.api_deploy_target_delete, "Bereitstellungsziel löschen"),
    "/api/deploy_run": (deploy.api_deploy_run, "Zertifikat bereitstellen"),
    "/api/mail_tls": (mailcheck.api_mail_tls, "Mailserver prüfen"),
    "/api/api_tls": (apitls.api_api_tls, "API-TLS-Zertifikat prüfen"),
    "/api/security_check": (security.api_security_check, "Sicherheitsprüfung"),
    "/api/dyndns_ip": (dyndns.api_dyndns_ip, "Öffentliche IP ermitteln"),
    "/api/dyndns_now": (dyndns.api_dyndns_now, "DynDNS-Update"),
    "/api/cron_preview": (schedule.api_cron_preview, None),
    "/api/sched_list": (schedule.api_sched_list, None), "/api/sched_save": (schedule.api_sched_save, None),
    "/api/sched_delete": (schedule.api_sched_delete, None), "/api/sched_run": (schedule.api_sched_run, None),
    "/api/sched_preview": (schedule.api_sched_preview, "Lebensdauer-Vorschau"), "/api/events_clear": (schedule.api_events_clear, None),
    "/api/backup_list": (schedule.api_backup_list, None), "/api/backup_get": (schedule.api_backup_get, None),
    "/api/logs": (api_logs, None), "/api/log_clear": (api_log_clear, None),
}
