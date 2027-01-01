"""HTTP-Transport mit Timeout- und TLS-Einstellungen (pro Anfrage über STATE)."""
import socket
import ssl
import threading
import urllib.error
import urllib.request

from .config import CA_BUNDLE, DEFAULT_TIMEOUT
from .errors import NetcupError

STATE = threading.local()  # pro Anfrage/Job: STATE.insecure, STATE.timeout
MAX_RESPONSE_BYTES = 25 * 1024 * 1024


def ssl_context():
    if getattr(STATE, "insecure", False):
        return ssl._create_unverified_context()  # bewusst vom Benutzer aktiviert
    if CA_BUNDLE:
        try:
            return ssl.create_default_context(cafile=CA_BUNDLE)
        except OSError:
            raise NetcupError("Die CA-Datei aus NETCUP_CA_BUNDLE konnte nicht geladen werden (Pfad/Rechte prüfen).")
    return None


def _read_limited(stream, limit=MAX_RESPONSE_BYTES):
    try:
        data = stream.read(limit + 1)
    except TypeError:
        data = stream.read()
    if len(data) > limit:
        raise NetcupError(f"Antwort der DNS-API ist zu groß (maximal {limit // (1024 * 1024)} MB).")
    return data


def transport(req, what):
    """HTTP-Aufruf mit Timeout/TLS-Einstellungen. Gibt (status, raw) zurück."""
    timeout = getattr(STATE, "timeout", DEFAULT_TIMEOUT)
    timeout_msg = (f"{what}: Zeitüberschreitung nach {timeout} s bei der DNS-API. "
                   "Timeout in den Einstellungen erhöhen und erneut versuchen.")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
            return resp.status, _read_limited(resp)
    except urllib.error.HTTPError as e:
        try:
            return e.code, _read_limited(e, 1_000_000)
        finally:
            e.close()
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise NetcupError(timeout_msg)
        if isinstance(e.reason, ssl.SSLError):
            raise NetcupError(
                f"{what}: TLS-Zertifikat der DNS-API konnte nicht geprüft werden ({e.reason}). "
                "Häufige Ursache: TLS-Inspektion durch Firewall/Proxy oder fehlende Stamm-Zertifikate in Python. "
                "Lösungen: Option „Zertifikatsfehler ignorieren“ aktivieren (unsicher) oder das CA-Zertifikat "
                "der Firewall per Umgebungsvariable NETCUP_CA_BUNDLE angeben.")
        raise NetcupError(f"{what}: DNS-API nicht erreichbar ({e.reason}). "
                          "Internetverbindung/Firewall prüfen.")
    except (TimeoutError, socket.timeout):
        raise NetcupError(timeout_msg)
