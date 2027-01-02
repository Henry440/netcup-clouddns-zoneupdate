"""Verschlüsselter Instanz-Export/Import (.nctbackup).

Der Container enthält ein ZIP mit manifest.json, Einstellungen, Domains, ACME-Konten,
Zertifikaten und optional Aufgaben/Zustand/Zonen-Backups/DKIM-Schlüsseln. Verschlüsselt wird
mit AES-256-CBC über OpenSSL; Schlüssel werden per PBKDF2-HMAC-SHA256 abgeleitet, die
Integrität schützt ein HMAC-SHA256 (Encrypt-then-MAC).
"""
import base64
import datetime
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import struct
import tempfile
import time
import zipfile
from pathlib import Path

from .config import DATA_DIR, ensure_dirs, write_private
from .crypto import openssl, openssl_with_pass
from .errors import UserError
from .tasks import LOG
from .version import APP_NAME, VERSION as APP_VERSION

MAGIC = b"NCTBK1\n"
FORMAT = "nctool-instance-backup"
VERSION = 1
ENVELOPE_VERSION = 2
LEGACY_ENVELOPE_VERSION = 1
PBKDF2_ITERATIONS = 600_000
LEGACY_SALT_BYTES = 16
SALT_BYTES = 8
IV_BYTES = 16
MIN_PASSWORD = 12
LEGACY_MIN_PASSWORD = 8
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_FILES = 10_000
INSTANCE_BACKUP_DIR = DATA_DIR / "instance-backups"
IMPORT_SAFETY_DIR = DATA_DIR / "import-backups"
PRESERVE_ON_IMPORT = {"instance-backups", IMPORT_SAFETY_DIR.name}
ALLOWED_EXACT = {"manifest.json", ".env", "domains.json", "tasks.json", "targets.json", "deploy_known_hosts", "users.json"}
ALLOWED_PREFIXES = ("acme/", "certs/", "state/", "backups/", "dkim/")
_HEADER_LEN = struct.Struct(">I")


def _check_password(password, minimum=MIN_PASSWORD):
    password = str(password or "")
    if len(password) < minimum:
        raise UserError(f"Das Backup-Passwort muss mindestens {minimum} Zeichen lang sein.")
    if any(ch in password for ch in ("\r", "\n", "\x00")):
        raise UserError("Das Backup-Passwort darf keine Zeilenumbrüche enthalten.")
    return password


def _derive(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=64)


def _mac_key(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b"nct-mac-" + salt, iterations, dklen=32)


def _encrypt(blob, password):
    password = _check_password(password, MIN_PASSWORD)
    LOG.register_secret(password)
    salt = os.urandom(SALT_BYTES)
    cipher = openssl_with_pass(
        ["enc", "-aes-256-cbc", "-pbkdf2", "-iter", str(PBKDF2_ITERATIONS), "-md", "sha256", "-S", salt.hex()],
        password, data=blob)
    header = json.dumps({"format": FORMAT, "version": ENVELOPE_VERSION, "cipher": "aes-256-cbc", "kdf": "pbkdf2-sha256",
                         "iterations": PBKDF2_ITERATIONS, "salt": base64.b64encode(salt).decode(),
                         "mac": "hmac-sha256"}, separators=(",", ":")).encode("utf-8")
    body = MAGIC + _HEADER_LEN.pack(len(header)) + header + cipher
    mac = hmac.new(_mac_key(password, salt, PBKDF2_ITERATIONS), body, hashlib.sha256).digest()
    return body + mac


def _decrypt(raw, password):
    raw = bytes(raw)
    LOG.register_secret(password)
    if len(raw) < len(MAGIC) + 4 + 2 + 32 or len(raw) > MAX_ARCHIVE_BYTES:
        raise UserError("Ungültige oder übergroße Backup-Datei.")
    if raw[:len(MAGIC)] != MAGIC:
        raise UserError("Das ist keine gültige .nctbackup-Datei.")
    body, mac = raw[:-32], raw[-32:]
    hlen = _HEADER_LEN.unpack(body[len(MAGIC):len(MAGIC) + 4])[0]
    if hlen < 2 or hlen > 65536:
        raise UserError("Die Backup-Datei ist beschädigt.")
    off = len(MAGIC) + 4
    try:
        header = json.loads(body[off:off + hlen].decode("utf-8"))
        if header.get("format") != FORMAT or header.get("version") not in (LEGACY_ENVELOPE_VERSION, ENVELOPE_VERSION):
            raise ValueError
        version = int(header["version"])
        iterations = int(header.get("iterations"))
        if not 10_000 <= iterations <= 5_000_000:
            raise ValueError
        salt = base64.b64decode(header.get("salt") or "", validate=True)
        iv = b""
        if version == LEGACY_ENVELOPE_VERSION:
            if len(salt) != LEGACY_SALT_BYTES:
                raise ValueError
            iv = base64.b64decode(header.get("iv") or "", validate=True)
            if len(iv) != IV_BYTES:
                raise ValueError
        elif len(salt) != SALT_BYTES:
            raise ValueError
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        raise UserError("Die Backup-Datei ist beschädigt oder hat ein unbekanntes Format.")
    minimum = LEGACY_MIN_PASSWORD if version == LEGACY_ENVELOPE_VERSION else MIN_PASSWORD
    try:
        password = _check_password(password, minimum)
    except UserError:
        raise UserError("Falsches Passwort oder Backup-Datei beschädigt.")
    if version == LEGACY_ENVELOPE_VERSION:
        keys = _derive(password, salt, iterations)
        expected = hmac.new(keys[32:], body, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            raise UserError("Falsches Passwort oder Backup-Datei beschädigt.")
        cipher = body[off + hlen:]
        try:
            return openssl(["enc", "-d", "-aes-256-cbc", "-K", keys[:32].hex(), "-iv", iv.hex(), "-nosalt"], data=cipher)
        except UserError:
            raise UserError("Die Backup-Datei konnte nicht entschlüsselt werden (beschädigt).")
    expected = hmac.new(_mac_key(password, salt, iterations), body, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise UserError("Falsches Passwort oder Backup-Datei beschädigt.")
    cipher = body[off + hlen:]
    try:
        return openssl_with_pass(
            ["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", str(iterations), "-md", "sha256", "-S", salt.hex()],
            password, data=cipher)
    except UserError:
        raise UserError("Die Backup-Datei konnte nicht entschlüsselt werden (beschädigt).")


def _allowed_path(name):
    return name in ALLOWED_EXACT or any(name.startswith(p) and len(name) > len(p) for p in ALLOWED_PREFIXES)


def _valid_rel_path(name):
    if not isinstance(name, str) or not name or name.startswith("/") or "\\" in name or name.endswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        return False
    parts = name.split("/")
    # ":" würde unter Windows Laufwerks- oder ADS-Pfade erlauben.
    return all(part not in ("", ".", "..") and ":" not in part for part in parts)


def _open_zip(raw, password):
    try:
        zf = zipfile.ZipFile(io.BytesIO(_decrypt(raw, password)))
    except zipfile.BadZipFile:
        raise UserError("Die Backup-Datei ist beschädigt (ZIP-Inhalt ungültig).")
    try:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise UserError("Das Backup enthält zu viele Dateien.")
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
            raise UserError("Das Backup ist entpackt zu groß.")
        files = {}
        for info in infos:
            name = info.filename
            if info.is_dir():
                raise UserError("Ungültiger Eintrag in der Backup-Datei.")
            if not _valid_rel_path(name) or not _allowed_path(name) or (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise UserError(f"Ungültiger oder nicht erlaubter Pfad im Backup: {name}")
            if name in files:
                raise UserError("Doppelter Eintrag in der Backup-Datei.")
            files[name] = info
        if "manifest.json" not in files:
            raise UserError("Die Backup-Datei enthält kein Manifest.")
        if files["manifest.json"].file_size > MAX_MANIFEST_BYTES:
            raise UserError("Das Manifest der Backup-Datei ist zu groß.")
        try:
            manifest = json.loads(zf.read(files["manifest.json"]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise UserError("Das Manifest der Backup-Datei ist beschädigt.")
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or manifest.get("version") != VERSION:
            raise UserError("Das Backup hat eine unbekannte oder nicht unterstützte Version.")
        items = manifest.get("files")
        if not isinstance(items, list):
            raise UserError("Das Manifest der Backup-Datei ist beschädigt.")
        listed = {}
        for item in items:
            if not isinstance(item, dict):
                raise UserError("Das Manifest der Backup-Datei ist beschädigt.")
            path, size = item.get("path"), item.get("size")
            if not isinstance(path, str) or not isinstance(size, int) or size < 0:
                raise UserError("Das Manifest der Backup-Datei ist beschädigt.")
            listed[path] = size
        actual = {name: info.file_size for name, info in files.items() if name != "manifest.json"}
        if listed != actual:
            raise UserError("Backup-Datei und Manifest passen nicht zusammen.")
        return zf, files, manifest
    except Exception:
        zf.close()
        raise


def _collect_files(include_extra):
    entries = []

    def add_file(path):
        if path.is_file() and not path.is_symlink():
            entries.append((path.relative_to(DATA_DIR).as_posix(), path))

    def add_tree(directory):
        if not directory.is_dir() or directory.is_symlink():
            return
        for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
            for fn in sorted(filenames):
                add_file(Path(dirpath) / fn)

    for name in (".env", "domains.json", "targets.json", "deploy_known_hosts", "users.json"):
        add_file(DATA_DIR / name)
    add_tree(DATA_DIR / "acme")
    add_tree(DATA_DIR / "certs")
    if include_extra:
        add_file(DATA_DIR / "tasks.json")
        add_tree(DATA_DIR / "state")
        add_tree(DATA_DIR / "backups")
        add_tree(DATA_DIR / "dkim")
    return entries


def _build_manifest(entries, include_extra, created_at):
    paths = [rel for rel, _ in entries]
    domains = []
    try:
        raw = (DATA_DIR / "domains.json").read_text(encoding="utf-8")
        data = json.loads(raw)
        domains = sorted(str(p.get("domain")) for p in data.get("domains", []) if isinstance(p, dict) and p.get("domain"))
    except (OSError, ValueError, AttributeError):
        pass
    tasks = 0
    try:
        data = json.loads((DATA_DIR / "tasks.json").read_text(encoding="utf-8"))
        tasks = len(data.get("tasks", [])) if isinstance(data, dict) else 0
    except (OSError, ValueError):
        pass
    return {
        "format": FORMAT, "version": VERSION, "created_at": created_at, "generator": APP_NAME,
        "app_version": APP_VERSION,
        "include_extra": bool(include_extra),
        "domains": domains,
        "counts": {
            "domains": len(domains),
            "certs": sum(1 for p in paths if p.startswith("certs/") and p.endswith("/meta.json") and p.count("/") == 3),
            "acme_accounts": sum(1 for p in paths if p.startswith("acme/") and p.endswith("/account.json") and p.count("/") == 2),
            "tasks": tasks,
        },
        "files": [{"path": rel, "size": path.stat().st_size} for rel, path in entries],
    }


def build_backup(password, include_extra=True):
    password = _check_password(password, MIN_PASSWORD)
    created_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    entries = _collect_files(bool(include_extra))
    manifest = _build_manifest(entries, include_extra, created_at)
    expected = {item["path"]: item["size"] for item in manifest["files"]}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        for rel, path in entries:
            try:
                data = path.read_bytes()
            except OSError as e:
                raise UserError(f"Datei konnte nicht gelesen werden ({rel}): {e}")
            if len(data) != expected.get(rel):
                raise UserError(f"Datei hat sich während des Exports geändert: {rel}")
            zf.writestr(rel, data)
    blob = _encrypt(buf.getvalue(), password)
    if len(blob) > MAX_ARCHIVE_BYTES:
        raise UserError("Das Backup ist zu groß (maximal 50 MB).")
    return blob


def _summary(manifest, size):
    paths = [str(f.get("path") or "") for f in manifest.get("files") or [] if isinstance(f, dict)]
    domains = manifest.get("domains") if isinstance(manifest.get("domains"), list) else []
    domains = [d for d in domains if isinstance(d, str)]
    raw_counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    counts = {str(k): v for k, v in raw_counts.items()
              if isinstance(v, int) and not isinstance(v, bool) and v >= 0}
    return {
        "created_at": manifest.get("created_at") if isinstance(manifest.get("created_at"), str) else "",
        "include_extra": bool(manifest.get("include_extra")),
        "domains": domains,
        "counts": counts,
        "size": size,
        "sections": {
            "settings": ".env" in paths,
            "domains": "domains.json" in paths,
            "acme": any(p.startswith("acme/") for p in paths),
            "certs": any(p.startswith("certs/") for p in paths),
            "tasks": "tasks.json" in paths,
            "state": any(p.startswith("state/") for p in paths),
            "zone_backups": any(p.startswith("backups/") for p in paths),
            "dkim": any(p.startswith("dkim/") for p in paths),
            "deploy": "targets.json" in paths,
            "auth": "users.json" in paths,
        },
    }


def inspect_backup(raw, password):
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise UserError("Die Backup-Datei ist zu groß (maximal 50 MB).")
    zf, files, manifest = _open_zip(raw, password)
    zf.close()
    return _summary(manifest, len(raw))


def _decode_b64(value):
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (ValueError, TypeError):
        raise UserError("Ungültige Dateidaten.")
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise UserError("Die Backup-Datei ist zu groß (maximal 50 MB).")
    return raw


def _safety_copy(work_name):
    """Aktuellen Datenordner vor dem Import in import-backups/ sichern (funktioniert auch in Docker)."""
    from .config import ensure_private_dir
    ensure_private_dir(IMPORT_SAFETY_DIR)
    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = IMPORT_SAFETY_DIR / f"vor-import-{ts}"
    n = 2
    while dest.exists():
        dest = IMPORT_SAFETY_DIR / f"vor-import-{ts}-{n}"
        n += 1
    skip = {IMPORT_SAFETY_DIR.name, work_name, "sessions"}

    def ignore(directory, names):
        return [name for name in names if name in skip] if Path(directory) == DATA_DIR else []

    shutil.copytree(DATA_DIR, dest, symlinks=True, ignore=ignore)
    try:
        os.chmod(dest, 0o700)
    except OSError:
        pass
    return dest


def import_instance(raw, password):
    from . import acme, schedule
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise UserError("Die Backup-Datei ist zu groß (maximal 50 MB).")
    zf, files, manifest = _open_zip(raw, password)
    try:
        from .config import ensure_private_dir
        ensure_private_dir(DATA_DIR)
        work = Path(tempfile.mkdtemp(prefix=".nct-import-", dir=str(DATA_DIR)))
    except OSError as e:
        zf.close()
        raise UserError(f"Der Import konnte nicht vorbereitet werden: {e}")
    newdir = work / "new"
    newdir.mkdir(mode=0o700)
    try:
        for item in manifest.get("files") or []:
            rel = item["path"]
            info = files[rel]
            try:
                data = zf.read(info)
            except (zipfile.BadZipFile, OSError):
                raise UserError(f"Datei im Backup konnte nicht gelesen werden: {rel}")
            if len(data) != item["size"]:
                raise UserError(f"Datei im Backup hat eine unerwartete Größe: {rel}")
            target = newdir / rel
            ensure_private_dir(target.parent)
            write_private(target, data)
        zf.close()
        for cfg_name in ("domains.json", "targets.json", "tasks.json"):
            cfg = newdir / cfg_name
            if cfg.is_file():
                try:
                    LOG.register_secrets(json.loads(cfg.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    pass
        summary = _summary(manifest, len(raw))
        with schedule.LOCK:
            if schedule.RUNNING:
                raise UserError("Es läuft gerade eine geplante Aufgabe – bitte warten und den Import erneut versuchen.")
            with acme.JOBS_LOCK:
                if any(j.get("state") == "running" for j in acme.JOBS.values()):
                    raise UserError("Es läuft gerade eine Zertifikatsanforderung – bitte warten und den Import erneut versuchen.")
                try:
                    safety = _safety_copy(work.name)
                except OSError as e:
                    raise UserError(f"Sicherungskopie der bisherigen Instanz konnte nicht erstellt werden: {e}")
                olddir = work / "old"
                olddir.mkdir(mode=0o700)
                moved_old, moved_new = [], []
                try:
                    for child in list(DATA_DIR.iterdir()):
                        if child.name in PRESERVE_ON_IMPORT or child.name == work.name:
                            continue
                        shutil.move(str(child), str(olddir / child.name))
                        moved_old.append(child.name)
                    for child in list(newdir.iterdir()):
                        shutil.move(str(child), str(DATA_DIR / child.name))
                        moved_new.append(child.name)
                except Exception as e:
                    for name in reversed(moved_new):
                        p = DATA_DIR / name
                        if p.is_dir():
                            shutil.rmtree(p, ignore_errors=True)
                        else:
                            p.unlink(missing_ok=True)
                    for name in reversed(moved_old):
                        src = olddir / name
                        if src.exists():
                            try:
                                shutil.move(str(src), str(DATA_DIR / name))
                            except OSError:
                                pass
                    raise UserError(f"Import fehlgeschlagen, die bisherige Instanz wurde wiederhergestellt: {e}")
        ensure_dirs()
        return {"imported": True, "safety_backup": str(safety), "summary": summary}
    finally:
        try:
            zf.close()
        except Exception:
            pass
        shutil.rmtree(work, ignore_errors=True)


def _scheduled_seq(name):
    m = re.fullmatch(r"instance-\d{8}-\d{6}(?:-(\d+))?\.nctbackup", name)
    if not m:
        return 0
    return int(m.group(1)) if m.group(1) else 1


def prune_scheduled_backups(keep_count, keep_days):
    """Alte automatische Instanz-Backups nach Anzahl und/oder Alter löschen; das neueste bleibt immer."""
    d = INSTANCE_BACKUP_DIR
    if not d.is_dir():
        return [], 0
    candidates = []
    for p in d.glob("*.nctbackup"):
        try:
            if p.is_file() and not p.is_symlink():
                candidates.append((p, p.stat().st_mtime_ns))
        except OSError:
            continue
    if not candidates:
        return [], 0
    # Neueste zuerst; bei gleicher mtime entscheidet der Zähler im Namen (basis, -2, -3 …).
    candidates.sort(key=lambda x: (x[1], _scheduled_seq(x[0].name), x[0].name), reverse=True)
    files = [p for p, _ in candidates]
    drop = set()
    if keep_count:
        drop |= set(files[int(keep_count):])
    if keep_days:
        limit_ns = (time.time() - int(keep_days) * 86400) * 1_000_000_000
        for f, mtime_ns in candidates:
            if mtime_ns < limit_ns:
                drop.add(f)
    drop.discard(files[0])
    removed = []
    for f in sorted(drop):
        try:
            f.unlink()
            removed.append(f.name)
        except OSError:
            continue
    return removed, len(files) - len(removed)


def create_scheduled_backup(password, include_extra=True):
    blob = build_backup(password, include_extra=include_extra)
    from .config import ensure_private_dir
    d = ensure_private_dir(INSTANCE_BACKUP_DIR)
    base = "instance-" + time.strftime("%Y%m%d-%H%M%S")
    name, n = base + ".nctbackup", 2
    while (d / name).exists():
        name = f"{base}-{n}.nctbackup"
        n += 1
    write_private(d / name, blob)
    return d / name, len(blob)


def _filename():
    return "dns-tools-instance-" + time.strftime("%Y%m%d-%H%M%S") + ".nctbackup"


def api_instance_export(payload):
    blob = build_backup(payload.get("password"), include_extra=bool(payload.get("include_extra", True)))
    return {"filename": _filename(), "mime": "application/octet-stream", "size": len(blob),
            "b64": base64.b64encode(blob).decode()}


def api_instance_inspect(payload):
    raw = _decode_b64(payload.get("b64"))
    return {"summary": inspect_backup(raw, payload.get("password"))}


def api_instance_import(payload):
    raw = _decode_b64(payload.get("b64"))
    return import_instance(raw, payload.get("password"))
