"""Server-side sessions, and a limit on failed logins.

A session is kept in <data dir>/sessions.json (mode 600) until it ends, so
that an update of the service logs nobody out: the SHA-256 of its token, the
account, users.mark() at the login, when it began and when it was last used
(to the minute). The token itself is held only by the browser. The file is not
part of the daily copy; the operator's page reads from it who is logged in.
When it cannot be written it is removed, so that a session that has ended does
not come back with the next process.
"""

import hashlib
import glob
import json
import logging
import os
import secrets
import sys
import tempfile
import threading
import time

from . import config

log = logging.getLogger("cbom-profile-host")

FORMAT = "cbom-profile-host.sessions"
QUIET_SECONDS = 300     # the file is up to two minutes behind
SAVE_SECONDS = 60       # a later "last used" alone is written at most this often


def _key(token):
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


def load(path):
    """The sessions in the file; none when it cannot be read, which only means that everyone logs in again."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {k: v for k, v in data["sessions"].items() if isinstance(v["name"], str) and isinstance(v["mark"], str)
                and isinstance(v["created"], (int, float)) and isinstance(v["seen"], (int, float))}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        log.warning("the sessions file cannot be read (%s)", type(exc).__name__)
        return {}


class Sessions:
    def __init__(self, path, idle_seconds, max_seconds, clock=time.time):
        self.path = path
        self.idle = idle_seconds
        self.max = max_seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.items = load(path)
        self.saved = 0
        for left in glob.glob(os.path.join(glob.escape(os.path.dirname(path)), ".sessions-*")):
            os.unlink(left)     # a process that was killed while it wrote

    def create(self, name, mark):
        """A new session's token. mark: users.mark() now; the session ends when it changes."""
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self.lock:
            self._expire(now)
            self.items[_key(token)] = {"name": name, "mark": mark, "created": now, "seen": now}
            self._save(now)
        return token

    def find(self, token):
        """(name, mark) of a session that has not ended, or None."""
        if not token:
            return None
        now = self.clock()
        with self.lock:
            self._expire(now)
            item = self.items.get(_key(token))
            if item is None:
                return None
            item["seen"] = now
            if now - self.saved > SAVE_SECONDS:
                self._save(now)
            return item["name"], item["mark"]

    def drop(self, token):
        if token:
            with self.lock:
                if self.items.pop(_key(token), None):
                    self._save(self.clock())

    def drop_account(self, name):
        with self.lock:
            self._remove([k for k, v in self.items.items() if v["name"] == name])

    def expire(self, mark):
        """Drop the sessions that have ended, and those of an account whose mark(name) is another now."""
        with self.lock:
            self._expire(self.clock())
            marks = {name: mark(name) for name in {v["name"] for v in self.items.values()}}
            self._remove([k for k, v in self.items.items() if v["mark"] != marks[v["name"]]])

    def _expire(self, now):
        self._remove(ended(self.items, self.idle, self.max, now))

    def _remove(self, keys):
        for k in keys:
            del self.items[k]
        if keys:
            self._save(self.clock())

    def _save(self, now):
        """Called with the lock held. A disk that is full does not stop a login: that session ends with the process."""
        self.saved = now
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.path), prefix=".sessions-")     # mode 600
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"format": FORMAT, "sessions": {
                    k: {**v, "created": v["created"] // 60 * 60, "seen": v["seen"] // 60 * 60}
                    for k, v in self.items.items()}}, fh)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("the sessions file cannot be written (%s)", type(exc).__name__)
            for path in filter(None, (tmp, self.path)):
                try:
                    os.unlink(path)
                except OSError:
                    pass    # not there, or a file system that takes no change at all


def ended(items, idle_seconds, max_seconds, now):
    """Also those with a time that lies ahead, or is no number: the file or the clock was wrong."""
    return [k for k, v in items.items() if not (now - idle_seconds <= v["seen"] <= now + 60
                                                and now - max_seconds <= v["created"] <= now + 60)]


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


def main():
    """Who is logged in, to look at before an update. Exit 1 while someone used the service in the last QUIET_SECONDS."""
    cfg, now = config.from_env(), time.time()
    live = load(cfg.sessions_file)
    for key in ended(live, cfg.session_idle_seconds, cfg.session_max_seconds, now):
        del live[key]
    used = {}
    for v in live.values():
        used[v["name"]] = max(v["seen"], used.get(v["name"], 0))
    for name, seen in sorted(used.items()):
        print("logged in: %s, last used %d min ago" % (name, (now - seen) // 60))
    if not used:
        print("logged in: nobody")
    # A check sent with an API token has no session, but it leaves an entry in the history.
    checks = [os.path.getmtime(p) for p in glob.glob(os.path.join(glob.escape(cfg.data_dir), "history", "*"))]
    print("last change of a history: %s" % ("%d min ago" % ((now - max(checks)) // 60) if checks else "none"))
    quiet = now - max([*used.values(), *checks, 0]) > QUIET_SECONDS
    print("quiet: %s" % ("yes" if quiet else "no; wait, or the check that runs now may be lost"))
    return 0 if quiet else 1


if __name__ == "__main__":
    sys.exit(main())
