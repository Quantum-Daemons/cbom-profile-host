"""Per-user history: one JSON file per user in the data directory.

An entry holds the SHA-256 of the uploaded CBOM (and of the answers file, when
one was sent), the UTC date, the tool commit, the run's result type and
request id, and for each tool its exit status (and whether the step timeout
stopped it) and the counts read from its own output. Nothing of the CBOM or
the answers file itself is written here.
"""

import datetime
import json
import os
import re
import tempfile
import threading

from .users import NAME_RE

HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^([0-9a-f]{40}|unknown)$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TOOL = re.compile(r"^[a-z0-9_]+\.py$")
COUNT_KEY = re.compile(r"^[A-Za-z0-9-]{1,64}$")
REQUEST_ID = re.compile(r"^r[0-9a-f]{24}$")
RESULTS = ("evaluated", "input_refused", "tool_error", "limit", "infrastructure")


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date()


def _counts(value):
    if not isinstance(value, dict):
        return None
    return {k: v for k, v in value.items()
            if isinstance(k, str) and COUNT_KEY.match(k) and isinstance(v, int)
            and not isinstance(v, bool)}


def clean_entry(entry):
    """Keep only the fields an entry may hold, and refuse anything else."""
    if not (HEX64.match(entry.get("sha256", "")) and DATE.match(entry.get("date", ""))
            and COMMIT.match(entry.get("toolCommit", ""))):
        raise ValueError("not a history entry")
    steps = []
    for step in entry.get("steps", []):
        if not TOOL.match(step.get("tool", "")):
            raise ValueError("not a tool name")
        out = {"tool": step["tool"]}
        if isinstance(step.get("exit"), int) and not isinstance(step.get("exit"), bool):
            out["exit"] = step["exit"]
        if step.get("timedOut") is True:
            out["timedOut"] = True
        for key in ("failedRows", "summary"):
            counts = _counts(step.get(key))
            if counts is not None:
                out[key] = counts
        steps.append(out)
    kept = {"sha256": entry["sha256"], "date": entry["date"], "toolCommit": entry["toolCommit"]}
    if "answersSha256" in entry:
        value = entry["answersSha256"]
        if not (isinstance(value, str) and HEX64.match(value)):
            raise ValueError("not a history entry")
        kept["answersSha256"] = value
    if entry.get("result") in RESULTS:
        kept["result"] = entry["result"]
    if isinstance(entry.get("requestId"), str) and REQUEST_ID.match(entry["requestId"]):
        kept["requestId"] = entry["requestId"]
    kept["steps"] = steps
    return kept


class History:
    def __init__(self, data_dir, retention_days):
        self.dir = os.path.join(data_dir, "history")
        self.retention_days = retention_days
        self.lock = threading.Lock()

    def _path(self, name):
        if not NAME_RE.match(name):
            raise ValueError("not a user name")
        return os.path.join(self.dir, name + ".json")

    def _read(self, path):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh).get("entries", [])
        except FileNotFoundError:
            return []

    def _write(self, path, entries):
        if not entries:
            if os.path.exists(path):
                os.unlink(path)
            return
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".history-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"entries": entries}, fh, indent=1)
                fh.write("\n")
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def add(self, name, entry):
        entry = clean_entry(entry)
        path = self._path(name)
        with self.lock:
            entries = self._read(path)
            entries.append(entry)
            self._write(path, entries)
        return entry

    def list(self, name):
        with self.lock:
            return self._read(self._path(name))

    def delete(self, name):
        path = self._path(name)
        with self.lock:
            count = len(self._read(path))
            if os.path.exists(path):
                os.unlink(path)
        return count

    def purge(self, today=None):
        """Remove entries older than the retention period. Returns how many."""
        today = today or today_utc()
        cutoff = (today - datetime.timedelta(days=self.retention_days)).isoformat()
        removed = 0
        if not os.path.isdir(self.dir):
            return 0
        with self.lock:
            for fname in os.listdir(self.dir):
                if not fname.endswith(".json") or fname.startswith("."):
                    continue
                path = os.path.join(self.dir, fname)
                entries = self._read(path)
                kept = [e for e in entries if e.get("date", "") >= cutoff]
                if len(kept) != len(entries):
                    removed += len(entries) - len(kept)
                    self._write(path, kept)
        return removed
