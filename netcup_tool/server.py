"""Webserver: statisches Frontend + JSON-API. Standard nur 127.0.0.1; für Docker per NETCUPTOOL_BIND=0.0.0.0."""
import base64
import hmac
import json
import os
import sys
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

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
NO_LOG = {"/api/logs", "/api/cert_status", "/api/settings_get", "/api/acme_info", "/api/instance_inspect"}
LARGE_BODY_PATHS = {"/api/instance_inspect", "/api/instance_import"}
MAX_BODY = 5_000_000
MAX_LARGE_BODY = 80_000_000


class Handler(BaseHTTPRequestHandler):
    server_version = f"{APP_NAME}/{VERSION}"

    def log_message(self, *a):  # kein Zugriffslog auf der Konsole
        pass

    def host_ok(self):
        h = (self.headers.get("Host") or "").lower()
        host = h[: h.index("]") + 1] if h.startswith("[") and "]" in h else h.split(":")[0]
        return host in LOCAL or host in EXTRA_HOSTS

    def auth_ok(self):
        """Optionaler HTTP-Basic-Login (NETCUPTOOL_USER / NETCUPTOOL_PASSWORD); /healthz ist frei."""
        if not AUTH_PASS:
            return True
        try:
            user, _, pw = base64.b64decode((self.headers.get("Authorization") or "")[6:]).decode().partition(":")
        except Exception:
            return False
        return hmac.compare_digest(user, AUTH_USER) & hmac.compare_digest(pw, AUTH_PASS)

    def need_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", f'Basic realm="{APP_NAME}", charset="UTF-8"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def send_bytes(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            return self.send_bytes(200, b"ok", "text/plain")
        if not self.host_ok():
            return self.send_bytes(403, b"Forbidden (Host nicht erlaubt - ggf. NETCUPTOOL_ALLOWED_HOSTS setzen)", "text/plain")
        if not self.auth_ok():
            return self.need_auth()
        name = "index.html" if path in ("/", "/index.html") else path[len("/static/"):] if path.startswith("/static/") else ""
        f = STATIC / name
        if not name or "/" in name or "\\" in name or f.suffix not in MIME or not f.is_file():
            return self.send_bytes(404, b"Not found", "text/plain")
        self.send_bytes(200, f.read_bytes(), MIME[f.suffix])

    def do_POST(self):
        if not self.host_ok():
            return self.send_json(403, {"ok": False, "error": "Host nicht erlaubt (nur localhost bzw. NETCUPTOOL_ALLOWED_HOSTS)."})
        if not self.auth_ok():
            return self.need_auth()
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).hostname not in LOCAL | EXTRA_HOSTS:
            return self.send_json(403, {"ok": False, "error": "Anfragen von fremden Webseiten sind nicht erlaubt."})
        tid = None
        path = self.path
        try:
            length = int(self.headers.get("Content-Length") or 0)
            limit = MAX_LARGE_BODY if path in LARGE_BODY_PATHS else MAX_BODY
            if length > limit:
                raise UserError(f"Anfrage zu groß (max. {limit // 1_000_000} MB).")
            route = ROUTES.get(path)
            if not route:
                return self.send_json(404, {"ok": False, "error": "Unbekannter Endpunkt."})
            fn, label = route
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise UserError("Ungültige Anfrage (kein gültiges JSON).")
            for k in ("apikey", "apipassword", "password", "private_key", "token"):
                LOG.register_secret(payload.get(k))
            if isinstance(payload.get("params"), dict):
                LOG.register_secret(payload["params"].get("password"))
            if isinstance(payload.get("target"), dict):
                for k in ("private_key", "password", "token"):
                    LOG.register_secret(payload["target"].get(k))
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
            if tid:
                TASKS.finish(tid, "error", str(e))
            if path not in NO_LOG:
                LOG.error("api", f"{path[5:]}: {e}")
            self.send_json(200, {"ok": False, "error": str(e)})
        except Exception as e:  # unerwartet
            traceback.print_exc()
            if tid:
                TASKS.finish(tid, "error", str(e))
            LOG.error("api", f"{path[5:]}: Interner Fehler: {e}")
            self.send_json(500, {"ok": False, "error": f"Interner Fehler: {e}"})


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
    if bind not in ("127.0.0.1", "localhost", "::1") and not AUTH_PASS:
        print("WARNUNG: Das Tool lauscht auf %s ohne Anmeldung. Es verwaltet API-Keys – bitte NETCUPTOOL_USER/NETCUPTOOL_PASSWORD "
              "setzen oder den Port nur lokal bzw. hinter einem Reverse-Proxy mit Login veröffentlichen." % bind)
    server = ThreadingHTTPServer((bind, port), Handler)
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
