"""Webserver: statisches Frontend + JSON-API. Standard nur 127.0.0.1; für Docker per NETCUPTOOL_BIND=0.0.0.0."""
import base64
import hmac
import json
import os
import sys
import time
import urllib.parse
import webbrowser
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import auth
from .api import ROUTES
from .config import APP, DATA_DIR, DEFAULT_TIMEOUT, ENV_FILE, SETTINGS_DEFAULTS, ensure_dirs, settings_for_domain, write_env
from .errors import NetcupError, UserError
from .schedule import start_scheduler
from .tasks import LOG, TASKS
from .transport import STATE
from .version import APP_NAME, VERSION

STATIC = Path(__file__).resolve().parent / "static"
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml"}
LOCAL = {"127.0.0.1", "localhost", "::1", "[::1]"}
EXTRA_HOSTS = {h.strip().lower() for h in os.environ.get("NETCUPTOOL_ALLOWED_HOSTS", "").split(",") if h.strip()}
AUTH_USER = os.environ.get("NETCUPTOOL_USER", "")
AUTH_PASS = os.environ.get("NETCUPTOOL_PASSWORD", "")
NO_LOG = {"/api/logs", "/api/cert_status", "/api/settings_get", "/api/acme_info", "/api/instance_inspect",
          "/api/auth_status", "/api/auth_login"}
LARGE_BODY_PATHS = {"/api/instance_inspect", "/api/instance_import"}
PUBLIC_AUTH_PATHS = {"/api/auth_status", "/api/auth_login"}
MANAGEMENT_AUTH_PATHS = {"/api/auth_setup", "/api/auth_disable", "/api/auth_state", "/api/auth_user_add",
                         "/api/auth_user_delete", "/api/auth_password", "/api/auth_logout"}
PUBLIC_STATIC = {"/static/style.css", "/static/login.js"}
MAX_BODY = 5_000_000
MAX_LARGE_BODY = 80_000_000


class Server(ThreadingHTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    server_version = APP_NAME

    def version_string(self):
        # Keine Versions-/Python-Signatur im Server-Header preisgeben.
        return APP_NAME

    def setup(self):
        super().setup()
        try:
            self.connection.settimeout(60)
        except OSError:
            pass

    def log_message(self, *a):  # kein Zugriffslog auf der Konsole
        pass

    def host_ok(self):
        h = (self.headers.get("Host") or "").lower()
        host = h[: h.index("]") + 1] if h.startswith("[") and "]" in h else h.split(":")[0]
        return host in LOCAL or host in EXTRA_HOSTS

    def _cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        if not raw:
            return ""
        try:
            jar = SimpleCookie()
            jar.load(raw)
            morsel = jar.get(auth.COOKIE_NAME)
            return morsel.value if morsel else ""
        except (CookieError, ValueError):
            return ""

    def _basic_ok(self):
        """Optionaler HTTP-Basic-Login (NETCUPTOOL_USER / NETCUPTOOL_PASSWORD), auch parallel zum UI-Login."""
        if not AUTH_PASS:
            return False
        header = self.headers.get("Authorization") or ""
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "basic" or not token:
            return False
        try:
            user, _, pw = base64.b64decode(token.strip(), validate=True).decode("utf-8").partition(":")
        except Exception:
            return False
        return bool(hmac.compare_digest(user, AUTH_USER) & hmac.compare_digest(pw, AUTH_PASS))

    def _auth_context(self):
        login_active = auth.login_active()
        basic_ok = self._basic_ok()
        session = None
        if login_active:
            token = self._cookie_token()
            if token:
                session = auth.get_session(token)
        required = login_active or bool(AUTH_PASS)
        if basic_ok:
            authenticated, user = True, AUTH_USER
        elif session:
            authenticated, user = True, session["username"]
        elif not required:
            authenticated, user = True, ""
        else:
            authenticated, user = False, ""
        return {"login_active": login_active, "basic_ok": basic_ok, "session": session,
                "authenticated": authenticated, "user": user, "required": required}

    def auth_ok(self):
        return self._auth_context()["authenticated"]

    def need_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", f'Basic realm="{APP_NAME}", charset="UTF-8"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _is_https(self):
        if os.environ.get("NETCUPTOOL_SECURE_COOKIES") == "1":
            return True
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        return proto == "https"

    def _session_cookie(self, token, max_age=None):
        if max_age is None:
            max_age = auth.SESSION_MAX
        parts = [f"{auth.COOKIE_NAME}={token}", "Path=/", "HttpOnly", "SameSite=Lax", f"Max-Age={max(0, int(max_age))}"]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_cookie(self):
        return self._session_cookie("", 0)

    def send_redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def send_bytes(self, code, body, ctype, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'; form-action 'self'")
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, extra_headers=None):
        self.send_bytes(code, json.dumps(obj).encode(), "application/json; charset=utf-8", extra_headers)

    def _send_static(self, name):
        f = STATIC / name
        if not name or "/" in name or "\\" in name or f.suffix not in MIME or not f.is_file():
            return self.send_bytes(404, b"Not found", "text/plain")
        self.send_bytes(200, f.read_bytes(), MIME[f.suffix])

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            return self.send_bytes(200, b"ok", "text/plain")
        if not self.host_ok():
            return self.send_bytes(403, b"Forbidden (Host nicht erlaubt - ggf. NETCUPTOOL_ALLOWED_HOSTS setzen)", "text/plain")
        ctx = self._auth_context()
        if ctx["login_active"] and not ctx["authenticated"]:
            if path == "/login":
                return self._send_static("login.html")
            if path in PUBLIC_STATIC:
                return self._send_static(path[len("/static/"):])
            if path in ("/", "/index.html"):
                return self.send_redirect("/login")
            return self.send_bytes(403, b"Forbidden (Anmeldung erforderlich)", "text/plain")
        if not ctx["login_active"] and AUTH_PASS and not ctx["basic_ok"]:
            return self.need_auth()
        if path == "/login":
            return self.send_redirect("/")
        name = "index.html" if path in ("/", "/index.html") else path[len("/static/"):] if path.startswith("/static/") else ""
        self._send_static(name)

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            ou = urllib.parse.urlsplit(origin)
            _ = ou.port
            origin_host = (ou.hostname or "").lower()
        except ValueError:
            return False
        return (ou.scheme in ("http", "https") and bool(origin_host)
                and origin_host in (LOCAL | EXTRA_HOSTS)
                and ou.path in ("", "/") and not ou.query and not ou.fragment)

    def _auth_status(self):
        ctx = self._auth_context()
        return self.send_json(200, {
            "ok": True,
            "enabled": ctx["login_active"],
            "configured": auth.login_enabled(),
            "authenticated": ctx["authenticated"],
            "username": ctx["user"] if ctx["authenticated"] else "",
            "csrf": ctx["session"]["csrf"] if ctx["authenticated"] and ctx["session"] else "",
            "basic_env": bool(AUTH_PASS),
            "password_min": auth.PASSWORD_MIN,
        })

    def _safe_redirect(self, value):
        target = str(value or "")
        if not target.startswith("/") or target.startswith("//") or "\\" in target or len(target) > 500:
            return "/"
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
            return "/"
        return target

    def _auth_login(self, payload):
        if not auth.login_active():
            return self.send_json(403, {"ok": False, "error": "Das Benutzerlogin ist nicht aktiviert."})
        username = str(payload.get("username") or "").strip().lower()
        password = str(payload.get("password") or "")
        ip = self.client_address[0]
        allowed, retry = auth.check_login_allowed(ip, username)
        if not allowed:
            return self.send_json(429, {"ok": False,
                                        "error": f"Zu viele Anmeldeversuche – bitte in {retry} Sekunden erneut versuchen."},
                                  [("Retry-After", str(retry))])
        user = auth.authenticate(username, password)
        if not user:
            auth.record_login_failure(ip, username)
            LOG.warn("auth", f"Fehlgeschlagene Anmeldung von {ip}")
            return self.send_json(401, {"ok": False, "error": "Benutzername oder Passwort ist falsch."})
        auth.record_login_success(ip, username)
        session = auth.create_session(user)
        LOG.info("auth", f"Benutzer '{user}' angemeldet")
        return self.send_json(200, {"ok": True, "username": user, "csrf": session["csrf"],
                                    "redirect": self._safe_redirect(payload.get("next"))},
                              [("Set-Cookie", self._session_cookie(session["token"]))])

    def _auth_management(self, path, payload, ctx):
        user = ctx["user"]
        if path == "/api/auth_state":
            return self.send_json(200, {
                "ok": True,
                "enabled": auth.login_active(),
                "configured": auth.login_enabled(),
                "authenticated": ctx["authenticated"],
                "username": user,
                "csrf": ctx["session"]["csrf"] if ctx["session"] else "",
                "users": auth.list_users(),
                "password_min": auth.PASSWORD_MIN,
                "basic_env": bool(AUTH_PASS),
            })
        if path == "/api/auth_logout":
            if ctx["session"]:
                auth.revoke_session(ctx["session"]["token"])
                LOG.info("auth", f"Benutzer '{ctx['session']['username']}' abgemeldet")
            return self.send_json(200, {"ok": True}, [("Set-Cookie", self._clear_cookie())])
        if path == "/api/auth_disable":
            auth.disable_login()
            LOG.info("auth", "Benutzerlogin deaktiviert")
            return self.send_json(200, {"ok": True, "enabled": False}, [("Set-Cookie", self._clear_cookie())])
        if path == "/api/auth_setup":
            user_rec = auth.setup_login(payload.get("username"), payload.get("password"))
            session = auth.create_session(user_rec["username"])
            LOG.info("auth", f"Benutzerlogin aktiviert für '{user_rec['username']}'")
            return self.send_json(200, {"ok": True, "enabled": True, "username": user_rec["username"],
                                        "csrf": session["csrf"], "users": auth.list_users()},
                                  [("Set-Cookie", self._session_cookie(session["token"]))])
        if path == "/api/auth_user_add":
            rec = auth.add_user(payload.get("username"), payload.get("password"))
            LOG.info("auth", f"Benutzer '{rec['username']}' angelegt")
            return self.send_json(200, {"ok": True, "user": rec, "users": auth.list_users()})
        if path == "/api/auth_user_delete":
            target = str(payload.get("username") or "").strip().lower()
            if target and target == str(user or "").strip().lower():
                raise UserError("Das aktive Benutzerkonto kann nicht gelöscht werden.")
            auth.delete_user(target)
            LOG.info("auth", f"Benutzer '{target}' gelöscht")
            return self.send_json(200, {"ok": True, "users": auth.list_users()})
        if path == "/api/auth_password":
            if not user:
                raise UserError("Nur angemeldete Benutzer können ihr Passwort ändern.")
            auth.change_password(user, payload.get("current_password"), payload.get("new_password"))
            session = auth.create_session(user)
            LOG.info("auth", f"Passwort für Benutzer '{user}' geändert")
            return self.send_json(200, {"ok": True, "csrf": session["csrf"]},
                                  [("Set-Cookie", self._session_cookie(session["token"]))])
        return self.send_json(404, {"ok": False, "error": "Unbekannter Endpunkt."})

    def do_POST(self):
        path = self.path
        if not self.host_ok():
            return self.send_json(403, {"ok": False, "error": "Host nicht erlaubt (nur localhost bzw. NETCUPTOOL_ALLOWED_HOSTS)."})
        ctx = self._auth_context()
        public_auth = path in PUBLIC_AUTH_PATHS
        if not public_auth:
            if ctx["login_active"] and not ctx["authenticated"]:
                return self.send_json(401, {"ok": False, "error": "Anmeldung erforderlich.", "auth_required": True})
            if not ctx["login_active"] and AUTH_PASS and not ctx["basic_ok"]:
                return self.need_auth()
            if ctx["login_active"] and ctx["session"] and not ctx["basic_ok"]:
                token = self.headers.get(auth.CSRF_HEADER) or ""
                if not token or not hmac.compare_digest(token, ctx["session"]["csrf"]):
                    return self.send_json(403, {"ok": False, "error": "Ungültiges CSRF-Token – bitte Seite neu laden."})
        if not self._origin_ok():
            return self.send_json(403, {"ok": False, "error": "Anfragen von fremden Webseiten sind nicht erlaubt."})
        tid = None
        try:
            if self.headers.get("Transfer-Encoding"):
                return self.send_json(400, {"ok": False, "error": "Transfer-Encoding wird nicht unterstützt."})
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else 0
            except (TypeError, ValueError):
                return self.send_json(400, {"ok": False, "error": "Ungültige Content-Length-Angabe."})
            if length < 0:
                return self.send_json(400, {"ok": False, "error": "Ungültige Content-Length-Angabe."})
            limit = MAX_LARGE_BODY if path in LARGE_BODY_PATHS else MAX_BODY
            if length > limit:
                raise UserError(f"Anfrage zu groß (max. {limit // 1_000_000} MB).")
            is_auth = path in MANAGEMENT_AUTH_PATHS or path in PUBLIC_AUTH_PATHS or path.startswith("/api/auth_")
            route = None
            if not is_auth:
                route = ROUTES.get(path)
                if not route:
                    return self.send_json(404, {"ok": False, "error": "Unbekannter Endpunkt."})
            if length > 0:
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    return self.send_json(415, {"ok": False, "error": "Erwartet wird application/json."})
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, UnicodeDecodeError):
                raise UserError("Ungültige Anfrage (kein gültiges JSON).")
            if not isinstance(payload, dict):
                raise UserError("Ungültige Anfrage (JSON-Objekt erwartet).")
            LOG.register_secrets(payload)
            if path == "/api/auth_status":
                return self._auth_status()
            if path == "/api/auth_login":
                return self._auth_login(payload)
            if path in MANAGEMENT_AUTH_PATHS:
                return self._auth_management(path, payload, ctx)
            if path.startswith("/api/auth_"):
                return self.send_json(404, {"ok": False, "error": "Unbekannter Endpunkt."})
            fn, label = route
            insecure, timeout = payload.get("insecure"), payload.get("timeout")
            if insecure is None or timeout in (None, ""):
                eff = settings_for_domain(payload.get("domain"))
                if insecure is None:
                    insecure = eff["insecure"]
                if timeout in (None, ""):
                    timeout = eff["timeout"]
            STATE.insecure = insecure is True or str(insecure).lower() in ("1", "true")
            try:
                STATE.timeout = min(max(int(timeout or DEFAULT_TIMEOUT), 5), 600)
            except (TypeError, ValueError):
                raise UserError("Der Timeout muss eine ganze Zahl in Sekunden sein (5–600).")
            if label:
                tid = TASKS.start(label, str(payload.get("domain") or ""))
            t0 = time.time()
            result = fn(payload)
            if tid:
                TASKS.finish(tid, "ok", result.get("info", "") if isinstance(result, dict) else "")
                LOG.info("api", f"{label} ({payload.get('domain') or '-'}) ok in {int((time.time() - t0) * 1000)} ms"
                         + (f": {result['info']}" if isinstance(result, dict) and result.get("info") else ""))
            self.send_json(200, {"ok": True, **result})
        except (UserError, NetcupError) as e:
            message = LOG.redact(str(e))
            if tid:
                TASKS.finish(tid, "error", message)
            if path not in NO_LOG:
                LOG.error("api", f"{path[5:]}: {message}")
            self.send_json(200, {"ok": False, "error": message})
        except Exception as e:  # unerwartet – keine internen Details preisgeben
            message = "Interner Fehler – bitte Protokoll prüfen."
            if tid:
                TASKS.finish(tid, "error", message)
            LOG.error("api", f"{path[5:]}: unerwarteter Fehler ({type(e).__name__})")
            self.send_json(500, {"ok": False, "error": message})


def main(argv=None):
    argv = sys.argv if argv is None else argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    port = int(args[0]) if args else 8080
    no_browser = "--no-browser" in argv or "--headless" in argv
    first = not ENV_FILE.exists()
    ensure_dirs()
    if first:  # Erststart: Datenordner + .env mit Standardwerten anlegen
        write_env(dict(SETTINGS_DEFAULTS))
        APP["first_run"] = True
        print(f"Erster Start: Einstellungsordner angelegt in {DATA_DIR}")
    bind = os.environ.get("NETCUPTOOL_BIND", "127.0.0.1")
    for a in argv:
        if a.startswith("--bind="):
            bind = a[7:]
    if bind not in ("127.0.0.1", "localhost", "::1") and not AUTH_PASS and not auth.login_active():
        print("WARNUNG: Das Tool lauscht auf %s ohne Anmeldung. Es verwaltet API-Keys – bitte Benutzerlogin "
              "in den Einstellungen aktivieren, NETCUPTOOL_USER/NETCUPTOOL_PASSWORD setzen oder den Port nur "
              "lokal bzw. hinter einem Reverse-Proxy mit Login veröffentlichen." % bind)
    server = Server((bind, port), Handler)
    url = f"http://{'127.0.0.1' if bind in ('0.0.0.0', '::') else bind}:{port}"
    LOG.info("server", f"Gestartet auf {url}, Datenordner {DATA_DIR}")
    print(f"{APP_NAME} {VERSION} läuft auf {url}  (Beenden mit Strg+C)")
    start_scheduler()
    LOG.info("plan", "Aufgabenplaner gestartet (geplante Aufgaben laufen, solange das Tool läuft).")
    if not no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBeendet.")
