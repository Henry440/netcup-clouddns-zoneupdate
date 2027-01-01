"""Kryptografie-Helfer über die openssl-Kommandozeile (keine Python-Abhängigkeiten)."""
import base64
import os
import shutil
import subprocess
import tempfile

from .config import write_private
from .errors import UserError


def have_openssl():
    return bool(shutil.which("openssl"))


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _openssl_exe():
    exe = shutil.which("openssl")
    if not exe:
        raise UserError("OpenSSL wurde nicht gefunden. Für Zertifikate muss die Kommandozeilen-Version von OpenSSL "
                        "installiert und im PATH sein (Linux: Paket „openssl“; Windows z. B. über Git for Windows "
                        "oder winget install ShiningLight.OpenSSL.Light).")
    return exe


def openssl(args, data=None, env=None):
    exe = _openssl_exe()
    try:
        p = subprocess.run([exe] + list(args), input=data, capture_output=True, timeout=120, env=env)
    except subprocess.TimeoutExpired:
        raise UserError("Ein OpenSSL-Aufruf hat zu lange gedauert (Abbruch nach 120 s).")
    if p.returncode:
        raise UserError(f"OpenSSL-Fehler bei '{args[0]}': " + p.stderr.decode(errors="replace").strip()[:400])
    return p.stdout


def openssl_with_pass(args, password, data=None, env=None, pass_flag="-pass"):
    """OpenSSL mit Passphrase aus einer privaten temporären Datei statt aus argv/Umgebung aufrufen."""
    secret = str(password or "").replace("\r", "").replace("\n", "")
    fd, path = tempfile.mkstemp(prefix="nct-openssl-pass-")
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            f.write(secret + "\n")
        return openssl([*args, pass_flag, "file:" + path], data=data, env=env)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(path)
        except OSError:
            pass


def gen_key(path, key_type):
    if key_type == "ed25519":
        args = ["genpkey", "-algorithm", "ED25519"]
    elif key_type.startswith("ec"):
        # named_curve erzwingen: sonst erzeugen manche OpenSSL-Versionen explizite Kurvenparameter,
        # die Let's Encrypt ablehnt ("invalid ECDSA parameters")
        args = ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + {"ec256": "P-256", "ec384": "P-384"}[key_type],
                "-pkeyopt", "ec_param_enc:named_curve"]
    else:
        args = ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:" + key_type[3:]]
    try:
        data = openssl(args)
    except UserError:
        if "ec_param_enc:named_curve" not in args:
            raise
        # manche OpenSSL-/LibreSSL-Versionen kennen die Option nicht (dort ist named_curve ohnehin Standard)
        data = openssl([a for i, a in enumerate(args) if a != "ec_param_enc:named_curve" and not (a == "-pkeyopt" and args[i + 1] == "ec_param_enc:named_curve")])
    write_private(path, data)
