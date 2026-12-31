"""HTTP-Transport mit Timeout- und TLS-Einstellungen (pro Anfrage über STATE)."""
import socket
import ssl
import threading
import urllib.error
import urllib.request

from .config import CA_BUNDLE, DEFAULT_TIMEOUT
from .errors import NetcupError

STATE = threading.local()  # pro Anfrage/Job: STATE.insecure, STATE.timeout


def ssl_context():
    if getattr(STATE, "insecure", False):
        return ssl._create_unverified_context()  # bewusst vom Benutzer aktiviert
    if CA_BUNDLE:
        return ssl.create_default_context(cafile=CA_BUNDLE)
    return None


def transport(req, what):
    """HTTP-Aufruf mit Timeout/TLS-Einstellungen. Gibt (status, raw) zurück."""
    timeout = getattr(STATE, "timeout", DEFAULT_TIMEOUT)
    timeout_msg = (f"{what}: Zeitüberschreitung nach {timeout} s bei der DNS-API. "
                   "Timeout in den Einstellungen erhöhen und erneut versuchen.")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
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
