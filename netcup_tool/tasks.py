"""Zentrales Protokoll und Liste der laufenden/abgeschlossenen Aufgaben."""
import collections
import threading
import time


class Log:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = collections.deque(maxlen=3000)
        self.n = 0
        self.secrets = set()

    def register_secret(self, value):
        value = str(value or "").strip()
        if len(value) >= 4:
            self.secrets.add(value)

    def add(self, level, src, msg):
        msg = str(msg)
        for s in self.secrets:
            msg = msg.replace(s, "***")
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
            self.items[tid] = {"id": tid, "name": name, "detail": detail, "state": "running",
                               "started": time.time(), "ended": None, "message": ""}
            for k in [k for k, v in self.items.items() if v["state"] != "running"][:-40]:
                self.items.pop(k, None)
            return tid

    def finish(self, tid, state, message=""):
        with self.lock:
            t = self.items.get(tid)
            if t:
                t.update(state=state, ended=time.time(), message=str(message))

    def list(self):
        with self.lock:
            return [dict(v) for v in reversed(self.items.values())]


LOG = Log()
TASKS = Tasks()
