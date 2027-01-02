"""Optionales Benutzerlogin: Benutzerkonten, Passwort-Hashes, Sessions, CSRF und Login-Rate-Limit.

Standardmäßig ist das Login deaktiviert (NCTOOL_LOGIN_ENABLED=0 in .env). Es wird nur in
den Einstellungen aktiviert und speichert Benutzer in users.json (0600, Passwort-Hashes mit
scrypt bzw. PBKDF2) sowie aktive Sitzungen als einzelne Dateien unter sessions/ (0700/0600).
"""
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time

from . import config
from .config import DATA_DIR, ensure_private_dir, write_private
from .errors import UserError
from .tasks import LOG

USERS_FILE = DATA_DIR / "users.json"
SESSIONS_DIR = DATA_DIR / "sessions"
COOKIE_NAME = "nct_session"
CSRF_HEADER = "X-CSRF-Token"
PASSWORD_MIN = 12
PASSWORD_MAX = 1024
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SESSION_IDLE = 60 * 60          # Idle-Timeout: 60 Minuten ohne Aktivität
SESSION_MAX = 12 * 60 * 60      # absolute Sitzungsdauer: 12 Stunden
SESSION_TOUCH = 60              # last_seen höchstens einmal pro Minute schreiben
MAX_USER_FAILURES = 5
MAX_IP_FAILURES = 20
FAILURE_WINDOW = 5 * 60         # Zeitfenster und Sperrdauer für Fehlversuche

_LOCK = threading.RLock()
_FAILURES = {}
_DUMMY = None


# ---------------- Passwort-Hashing ----------------

def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(value):
    return base64.b64decode(str(value), validate=True)


def _hash_record(password, salt=None):
    salt = salt or os.urandom(16)
    raw = password.encode("utf-8")
    if hasattr(hashlib, "scrypt"):
        n, r, p = 1 << 14, 8, 1
        try:
            dk = hashlib.scrypt(raw, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 * 1024 * 1024)
            return {"algo": "scrypt", "n": n, "r": r, "p": p, "salt": _b64(salt), "hash": _b64(dk)}
        except (AttributeError, ValueError):
            pass
    iterations = 600_000
    dk = hashlib.pbkdf2_hmac("sha256", raw, salt, iterations, dklen=32)
    return {"algo": "pbkdf2-sha256", "iterations": iterations, "salt": _b64(salt), "hash": _b64(dk)}


def _verify_hash(password, rec):
    try:
        password = str(password or "")
        if len(password) > PASSWORD_MAX:
            return False
        salt = _unb64(rec["salt"])
        expected = _unb64(rec["hash"])
        raw = password.encode("utf-8")
        algo = rec.get("algo")
        if algo == "scrypt":
            n, r, p = int(rec["n"]), int(rec["r"]), int(rec["p"])
            if not (1024 <= n <= (1 << 20)) or not (1 <= r <= 32) or not (1 <= p <= 16):
                return False
            # Speicherbedarf von scrypt (128 * n * r) begrenzen, damit manipulierte Hash-Dateien
            # beim Anmeldeversuch keine übergroßen Speichermengen anfordern können.
            if 128 * n * r > 256 * 1024 * 1024:
                return False
            calc = hashlib.scrypt(raw, salt=salt, n=n, r=r, p=p, dklen=len(expected),
                                  maxmem=max(64 * 1024 * 1024, 256 * r * n))
        elif algo == "pbkdf2-sha256":
            iterations = int(rec["iterations"])
            if not (10_000 <= iterations <= 5_000_000):
                return False
            calc = hashlib.pbkdf2_hmac("sha256", raw, salt, iterations, dklen=len(expected))
        else:
            return False
        return hmac.compare_digest(calc, expected)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _dummy_hash():
    global _DUMMY
    with _LOCK:
        if _DUMMY is None:
            _DUMMY = _hash_record("dummy-password-for-unknown-users")
        return _DUMMY


# ---------------- Benutzerverwaltung ----------------

def _iso_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _check_username(value):
    name = str(value or "").strip().lower()
    if not USERNAME_RE.match(name):
        raise UserError("Benutzername: 1–64 Zeichen, erlaubt sind a–z, 0–9, Punkt, Bindestrich und "
                        "Unterstrich (Beginn mit Buchstabe oder Zahl).")
    return name


def _check_password(value, label="Das Passwort"):
    pw = str(value or "")
    if len(pw) < PASSWORD_MIN:
        raise UserError(f"{label} muss mindestens {PASSWORD_MIN} Zeichen lang sein.")
    if len(pw) > PASSWORD_MAX:
        raise UserError(f"{label} ist zu lang.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in pw):
        raise UserError(f"{label} darf keine Steuerzeichen enthalten.")
    return pw


def _load_users():
    try:
        data = json.loads(USERS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    raw = data.get("users") if isinstance(data, dict) else None
    out = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("username") or "")
            if USERNAME_RE.match(name) and isinstance(item.get("salt"), str) and isinstance(item.get("hash"), str):
                out.append(dict(item))
    return out


def _save_users(users):
    ensure_private_dir(USERS_FILE.parent)
    write_private(USERS_FILE, json.dumps({"version": 1, "users": users}, indent=2, ensure_ascii=False) + "\n")


def _public_user(rec):
    return {"username": rec.get("username", ""), "created_at": rec.get("created_at", ""),
            "updated_at": rec.get("updated_at", ""), "last_login": rec.get("last_login", "")}


def list_users():
    with _LOCK:
        return [_public_user(u) for u in sorted(_load_users(), key=lambda x: x.get("username", ""))]


def has_users():
    with _LOCK:
        return bool(_load_users())


def user_exists(username):
    name = str(username or "").strip().lower()
    with _LOCK:
        return any(u.get("username") == name for u in _load_users())


def add_user(username, password):
    name = _check_username(username)
    pw = _check_password(password)
    with _LOCK:
        users = _load_users()
        if any(u.get("username") == name for u in users):
            raise UserError(f"Der Benutzer '{name}' existiert bereits.")
        rec = {"username": name, "created_at": _iso_now(), "updated_at": _iso_now(), "last_login": ""}
        rec.update(_hash_record(pw))
        users.append(rec)
        _save_users(users)
        LOG.register_secret(pw)
        return _public_user(rec)


def delete_user(username):
    name = _check_username(username)
    with _LOCK:
        users = _load_users()
        if not any(u.get("username") == name for u in users):
            raise UserError("Benutzer nicht gefunden.")
        if login_enabled() and len(users) <= 1:
            raise UserError("Der letzte Benutzer kann nicht gelöscht werden, solange das Benutzerlogin aktiv ist. "
                            "Bitte zuerst das Login deaktivieren.")
        users = [u for u in users if u.get("username") != name]
        _save_users(users)
        _revoke_user_sessions_locked(name)
        return True


def setup_login(username, password):
    """Login erstmals aktivieren (oder bei deaktiviertem Login den Startbenutzer setzen)."""
    if login_active():
        raise UserError("Das Benutzerlogin ist bereits aktiviert.")
    name = _check_username(username)
    pw = _check_password(password)
    with _LOCK:
        users = _load_users()
        now = _iso_now()
        rec = next((u for u in users if u.get("username") == name), None)
        if rec is None:
            rec = {"username": name, "created_at": now, "updated_at": now, "last_login": ""}
            users.append(rec)
        rec.update(_hash_record(pw))
        rec["updated_at"] = now
        _save_users(users)
        LOG.register_secret(pw)
        _set_login_flag(True)
        return _public_user(rec)


def change_password(username, current_password, new_password):
    name = _check_username(username)
    with _LOCK:
        users = _load_users()
        idx = next((i for i, u in enumerate(users) if u.get("username") == name), -1)
        if idx < 0:
            raise UserError("Benutzer nicht gefunden.")
        if not _verify_hash(current_password, users[idx]):
            raise UserError("Das aktuelle Passwort ist falsch.")
        pw = _check_password(new_password, "Das neue Passwort")
        users[idx].update(_hash_record(pw))
        users[idx]["updated_at"] = _iso_now()
        _save_users(users)
        _revoke_user_sessions_locked(name)
        LOG.register_secret(pw)
        return True


def authenticate(username, password):
    """Benutzername/Passwort prüfen; liefert den normalisierten Benutzernamen oder ''."""
    name = str(username or "").strip().lower()
    pw = str(password or "")
    with _LOCK:
        users = _load_users()
        rec = next((u for u in users if u.get("username") == name), None)
        if rec is None:
            _verify_hash(pw, _dummy_hash())
            return ""
        if not _verify_hash(pw, rec):
            return ""
        rec["last_login"] = _iso_now()
        _save_users(users)
        return name


# ---------------- Login-Status ----------------

def login_enabled():
    try:
        return config.read_env().get("login_enabled") == "1"
    except Exception:
        return False


def login_active():
    """Login ist nur wirksam, wenn aktiviert UND mindestens ein Benutzer existiert (kein Aussperren)."""
    if not login_enabled():
        return False
    with _LOCK:
        return bool(_load_users())


def _set_login_flag(enabled):
    env = config.read_env()
    env["login_enabled"] = "1" if enabled else "0"
    ensure_private_dir(config.ENV_FILE.parent)
    config.write_env(env)


def disable_login():
    with _LOCK:
        _set_login_flag(False)
        revoke_all_sessions()
    return True


# ---------------- Sessions ----------------

def _expired(data, now):
    try:
        created = float(data.get("created") or 0)
        last = float(data.get("last_seen") or created)
    except (TypeError, ValueError):
        return True
    if created <= 0 or last <= 0:
        return True
    return (now - created) > SESSION_MAX or (now - last) > SESSION_IDLE


def _token_ok(token):
    return bool(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{20,200}", token))


def _token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _session_path(token):
    return SESSIONS_DIR / (_token_hash(token) + ".json")


def create_session(username, now=None):
    now = time.time() if now is None else float(now)
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    data = {"username": str(username), "csrf": csrf, "created": now, "last_seen": now}
    with _LOCK:
        ensure_private_dir(SESSIONS_DIR)
        write_private(_session_path(token), json.dumps(data))
        _cleanup_sessions_locked(now, keep_token=token)
    return {"token": token, "csrf": csrf, "username": str(username)}


def get_session(token, now=None):
    if not _token_ok(token):
        return None
    now = time.time() if now is None else float(now)
    path = _session_path(token)
    with _LOCK:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not data.get("username") or not data.get("csrf"):
            return None
        if _expired(data, now) or not any(u.get("username") == data["username"] for u in _load_users()):
            try:
                path.unlink()
            except OSError:
                pass
            return None
        try:
            if now - float(data.get("last_seen") or 0) >= SESSION_TOUCH:
                data["last_seen"] = now
                write_private(path, json.dumps(data))
        except (OSError, TypeError, ValueError):
            pass
        return {"token": token, "csrf": data["csrf"], "username": data["username"],
                "created": data.get("created"), "last_seen": data.get("last_seen")}


def revoke_session(token):
    if not _token_ok(token):
        return
    with _LOCK:
        try:
            _session_path(token).unlink()
        except OSError:
            pass


def _cleanup_sessions_locked(now, keep_token=None):
    if not SESSIONS_DIR.is_dir():
        return
    keep = _session_path(keep_token).name if keep_token and _token_ok(keep_token) else ""
    for path in SESSIONS_DIR.glob("*.json"):
        if keep and path.name == keep:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or _expired(data, now):
                path.unlink()
        except (OSError, ValueError):
            try:
                path.unlink()
            except OSError:
                pass


def _revoke_user_sessions_locked(username, keep_token=None):
    if not SESSIONS_DIR.is_dir():
        return
    keep = _session_path(keep_token).name if keep_token and _token_ok(keep_token) else ""
    for path in SESSIONS_DIR.glob("*.json"):
        if keep and path.name == keep:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("username") == username:
                path.unlink()
        except (OSError, ValueError):
            continue


def revoke_user_sessions(username, keep_token=None):
    with _LOCK:
        _revoke_user_sessions_locked(username, keep_token)


def revoke_all_sessions():
    with _LOCK:
        if not SESSIONS_DIR.is_dir():
            return
        for path in SESSIONS_DIR.iterdir():
            if path.is_file():
                try:
                    path.unlink()
                except OSError:
                    pass


# ---------------- Login-Rate-Limit ----------------

def _prune(times, now):
    return [t for t in times if now - t < FAILURE_WINDOW]


def _fail_keys(ip, username):
    ip = str(ip or "")
    return "user:" + ip + ":" + str(username or "").strip().lower(), "ip:" + ip


def check_login_allowed(ip, username, now=None):
    now = time.time() if now is None else float(now)
    ukey, ikey = _fail_keys(ip, username)
    with _LOCK:
        for key, limit in ((ukey, MAX_USER_FAILURES), (ikey, MAX_IP_FAILURES)):
            times = _prune(_FAILURES.get(key, []), now)
            if times:
                _FAILURES[key] = times
            else:
                _FAILURES.pop(key, None)
            if len(times) >= limit:
                retry = FAILURE_WINDOW - (now - min(times))
                if retry > 0:
                    return False, int(math.ceil(retry))
                _FAILURES.pop(key, None)
        return True, 0


def record_login_failure(ip, username, now=None):
    now = time.time() if now is None else float(now)
    ukey, ikey = _fail_keys(ip, username)
    with _LOCK:
        if len(_FAILURES) > 1000:
            _FAILURES.clear()
        for key in (ukey, ikey):
            times = _prune(_FAILURES.get(key, []), now)
            times.append(now)
            _FAILURES[key] = times


def record_login_success(ip, username):
    ukey, ikey = _fail_keys(ip, username)
    with _LOCK:
        _FAILURES.pop(ukey, None)
        _FAILURES.pop(ikey, None)


def reset_rate_limits():
    with _LOCK:
        _FAILURES.clear()
