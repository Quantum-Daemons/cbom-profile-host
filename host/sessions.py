"""Server-side sessions kept in memory, and a limit on failed logins."""

import hashlib
import secrets
import threading
import time


def _key(token):
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


class Sessions:
    """A random token per login. The store keys on the token's SHA-256, so the
    token itself is held only by the browser."""

    def __init__(self, idle_seconds, max_seconds, clock=time.monotonic):
        self.idle = idle_seconds
        self.max = max_seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.items = {}

    def create(self, name):
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self.lock:
            self._expire(now)
            self.items[_key(token)] = {"name": name, "created": now, "seen": now}
        return token

    def get(self, token):
        if not token:
            return None
        now = self.clock()
        with self.lock:
            self._expire(now)
            item = self.items.get(_key(token))
            if item is None:
                return None
            item["seen"] = now
            return item["name"]

    def drop(self, token):
        if token:
            with self.lock:
                self.items.pop(_key(token), None)

    def drop_account(self, name):
        with self.lock:
            for k in [k for k, v in self.items.items() if v.get("name") == name]:
                del self.items[k]

    def _expire(self, now):
        for k in [k for k, v in self.items.items()
                  if now - v["seen"] > self.idle or now - v["created"] > self.max]:
            del self.items[k]


class Throttle:
    """At most `limit` failed logins per name in `window` seconds."""

    def __init__(self, limit=5, window=15 * 60, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        self.lock = threading.Lock()
        self.failures = {}

    def allowed(self, name):
        now = self.clock()
        with self.lock:
            recent = [t for t in self.failures.get(name, []) if now - t < self.window]
            if recent:
                self.failures[name] = recent
            else:
                self.failures.pop(name, None)
            return len(recent) < self.limit

    def failed(self, name):
        with self.lock:
            self.failures.setdefault(name, []).append(self.clock())

    def succeeded(self, name):
        with self.lock:
            self.failures.pop(name, None)
