"""Idempotency-Key: a retry of the same request is answered from the first.

A client may send `Idempotency-Key: <key>` with POST /api/evaluate (1 to 128
printable ASCII characters without spaces, quotes or backslashes; a quoted
string is taken without its quotes). Within CBOM_HOST_IDEMPOTENCY_HOURS of
the first request with that key from the same account:

- while the first is still running, a second gets 409 and Retry-After;
- once it has finished with a final result (evaluated, input_rejected,
  tool_error or limit), a second with the same upload gets the first one's
  summary and status, and runs nothing: it is counted once;
- a second with a different upload gets 422.

An infra_failure result is not final: the same key may be sent again and
then runs. Keys are per account: two accounts may use the same key.

One file per account, <data dir>/idempotency/<name>.json, holds the keys of
that account's runs of the last CBOM_HOST_IDEMPOTENCY_HOURS hours: the key,
the request id, the time, the status, the result type and, until the user
deletes their history, the SHA-256 of the CBOM and of the answers file and
the history entry. Deleting the history removes those three; the rest stays
until the window ends, so that a retry is still not counted twice.
"""

import datetime
import json
import os
import re
import tempfile
import threading

from .ledger import iso, parse_iso, utc_now
from .users import NAME_RE

KEY_RE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]{1,128}$")
FINAL = ("evaluated", "input_rejected", "tool_error", "limit")
KEPT = {"key", "request", "at", "status", "result", "sha256", "answersSha256", "policySha256", "history"}
FINDINGS = ("sha256", "answersSha256", "policySha256", "history")


class InProgress(Exception):
    pass


def parse_key(header):
    """The key in an Idempotency-Key header, None when there is none. Raises
    ValueError for a header that is not a key."""
    if header is None:
        return None
    value = header.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if not KEY_RE.match(value):
        raise ValueError("an Idempotency-Key is 1 to 128 printable ASCII characters without "
                         "spaces, quotes or backslashes")
    return value


class Idempotency:
    def __init__(self, data_dir, hours, clock=utc_now):
        self.dir = os.path.join(data_dir, "idempotency")
        self.window = datetime.timedelta(hours=hours)
        self.clock = clock
        self.lock = threading.Lock()
        self.inflight = set()

    def _path(self, name):
        if not NAME_RE.match(name):
            raise ValueError("not a user name")
        return os.path.join(self.dir, name + ".json")

    def _read(self, name):
        try:
            with open(self._path(name), encoding="utf-8") as fh:
                entries = json.load(fh).get("entries", [])
        except FileNotFoundError:
            return []
        cutoff = self.clock() - self.window
        return [e for e in entries if parse_iso(e["at"]) > cutoff]

    def _write(self, name, entries):
        path = self._path(name)
        if not entries:
            if os.path.exists(path):
                os.unlink(path)
            return
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".idempotency-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"entries": entries}, fh, indent=1)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def begin(self, name, key):
        """The first request's entry when the key was used in the window, or
        None, and then the key is held as running until finish(). Raises
        InProgress while a request with the key runs."""
        with self.lock:
            if (name, key) in self.inflight:
                raise InProgress()
            for e in self._read(name):
                if e["key"] == key:
                    return e
            self.inflight.add((name, key))
            return None

    def finish(self, name, key, entry=None):
        """Keep entry for the key (when its result is final) and let the key
        go. Raises OSError when it cannot be written; the key is let go."""
        with self.lock:
            try:
                if entry is not None and entry.get("result") in FINAL:
                    entry = {k: v for k, v in entry.items() if k in KEPT and v is not None}
                    entry["key"] = key
                    entry.setdefault("at", iso(self.clock()))
                    entries = [e for e in self._read(name) if e["key"] != key]
                    entries.append(entry)
                    self._write(name, entries)
            finally:
                self.inflight.discard((name, key))

    def forget_findings(self, name):
        """What deleting the history removes here: the SHA-256 of the files
        and the history entry of each key."""
        with self.lock:
            entries = self._read(name)
            if any(f in e for e in entries for f in FINDINGS):
                self._write(name, [{k: v for k, v in e.items() if k not in FINDINGS}
                                   for e in entries])

    def delete(self, name):
        """Forget every key of an account that is closed."""
        with self.lock:
            self._write(name, [])

    def purge(self):
        """Drop the keys past the window, in every account's file."""
        if not os.path.isdir(self.dir):
            return
        with self.lock:
            for fname in os.listdir(self.dir):
                if fname.endswith(".json") and not fname.startswith("."):
                    name = fname[:-5]
                    if NAME_RE.match(name):
                        self._write(name, self._read(name))


class RecentEvaluations:
    """The same CBOM, answers and tool commit within the window is charged
    once (memory only)."""

    def __init__(self, clock=utc_now):
        self.clock = clock
        self.lock = threading.Lock()
        self.window = datetime.timedelta(hours=24)
        self.seen = {}

    def duplicate(self, account, fingerprint):
        now = self.clock()
        with self.lock:
            key = (account, fingerprint)
            when = self.seen.get(key)
            if when is not None and now - when < self.window:
                return True
            return False

    def remember(self, account, fingerprint):
        with self.lock:
            self.seen[(account, fingerprint)] = self.clock()
