"""Zentrales Protokoll und Liste der laufenden/abgeschlossenen Aufgaben."""
import collections
import threading
import time

SECRET_KEYS = {"apikey", "apipassword", "password", "private_key", "token", "secret", "passphrase"}
MAX_SECRETS = 2000


class Log:
    def __init__(self):
        self.lock = threading.RLock()
        self.entries = collections.deque(maxlen=3000)
        self.n = 0
        self.secrets = {}
        self._ordered = []

    def register_secret(self, value):
        if isinstance(value, (bytes, bytearray)):
            try:
                value = value.decode("utf-8")
            except UnicodeDecodeError:
                return
        value = str(value or "").strip()
        if len(value) < 4:
            return
        with self.lock:
            if value in self.secrets:
                return
            self.secrets[value] = None
            while len(self.secrets) > MAX_SECRETS:
                old = next(iter(self.secrets))
                self.secrets.pop(old, None)
            self._ordered = sorted(self.secrets, key=len, reverse=True)

    def register_secrets(self, obj, _seen=None):
        """Alle Werte unter typischen Geheimnis-Schlüsseln rekursiv registrieren."""
        if _seen is None:
            _seen = set()
        oid = id(obj)
        if isinstance(obj, (dict, list, tuple)):
            if oid in _seen:
                return
            _seen.add(oid)
        if isinstance(obj, dict):
            for key, value in obj.items():
                k = str(key or "").strip().lower().replace("-", "_")
                if k in SECRET_KEYS or k.endswith("_secret") or k.endswith("_token") or k.endswith("_password"):
                    if isinstance(value, (list, tuple, set)):
                        for item in value:
                            self.register_secret(item)
                    else:
                        self.register_secret(value)
                self.register_secrets(value, _seen)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                self.register_secrets(item, _seen)

    def redact(self, text):
        text = str(text)
        with self.lock:
            ordered = self._ordered
        for secret in ordered:
            if secret in text:
                text = text.replace(secret, "***")
        return text

    def add(self, level, src, msg):
        msg = self.redact(msg)
        with self.lock:
            self.n += 1
            self.entries.append({"id": self.n, "ts": time.time(), "level": level, "src": src, "msg": msg})

    def info(self, src, msg):
        self.add("info", src, msg)

    def warn(self, src, msg):
        self.add("warn", src, msg)

    def error(self, src, msg):
        self.add("error", src, msg)

    def since(self, last, limit=600):
        with self.lock:
            return [e for e in self.entries if e["id"] > last][-limit:], self.n


class Tasks:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = collections.OrderedDict()
        self.n = 0

    def start(self, name, detail=""):
        with self.lock:
            self.n += 1
            tid = self.n
            self.items[tid] = {"id": tid, "name": name, "detail": LOG.redact(detail), "state": "running",
                               "started": time.time(), "ended": None, "message": ""}
            for k in [k for k, v in self.items.items() if v["state"] != "running"][:-40]:
                self.items.pop(k, None)
            return tid

    def finish(self, tid, state, message=""):
        with self.lock:
            t = self.items.get(tid)
            if t:
                t.update(state=state, ended=time.time(), message=LOG.redact(message))

    def list(self):
        with self.lock:
            return [dict(v) for v in reversed(self.items.values())]


LOG = Log()
TASKS = Tasks()
