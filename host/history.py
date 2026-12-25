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
RULE_KEY = re.compile(r"^[a-z0-9-]{1,64}#[A-Z]{1,2}[0-9]{1,3}$")     # a rule's id in the profile, never text of a CBOM
REQUEST_ID = re.compile(r"^r[0-9a-f]{24}$")
PRODUCT_ID = re.compile(r"^[0-9a-f]{16}$")
RESULTS = ("evaluated", "input_rejected", "tool_error", "limit", "infra_failure")


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date()


def _counts(value, key=COUNT_KEY):
    if not isinstance(value, dict):
        return None
    return {k: v for k, v in value.items()
            if isinstance(k, str) and key.match(k) and isinstance(v, int)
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
        for key in ("failedRows", "failedRules", "summary"):
            counts = _counts(step.get(key), RULE_KEY if key == "failedRules" else COUNT_KEY)
            if counts is not None:
                out[key] = counts
        steps.append(out)
    kept = {"sha256": entry["sha256"], "date": entry["date"], "toolCommit": entry["toolCommit"]}
    for key in ("answersSha256", "policySha256"):
        if key in entry:
            value = entry[key]
            if not (isinstance(value, str) and HEX64.match(value)):
                raise ValueError("not a history entry")
            kept[key] = value
    if entry.get("result") in RESULTS:
        kept["result"] = entry["result"]
    if isinstance(entry.get("requestId"), str) and REQUEST_ID.match(entry["requestId"]):
        kept["requestId"] = entry["requestId"]
    if isinstance(entry.get("productId"), str) and PRODUCT_ID.match(entry["productId"]):
        kept["productId"] = entry["productId"]
    kept["steps"] = steps
    return kept


class History:
    def __init__(self, data_dir, retention_days, retention_getter=None):
        self.dir = os.path.join(data_dir, "history")
        self.retention_days = retention_days
        self.retention_getter = retention_getter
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

    def delete_one(self, name, index):
        """Delete the entry with this position or, given a string, this request id."""
        path = self._path(name)
        if not isinstance(index, (int, str)) or isinstance(index, bool) or isinstance(index, int) and index < 0:
            raise ValueError("index must be a non-negative integer or a request id")
        with self.lock:
            entries = self._read(path)
            if isinstance(index, str):
                index = next((i for i, e in enumerate(entries) if e.get("requestId") == index), len(entries))
            if index >= len(entries):
                return False
            del entries[index]
            self._write(path, entries)
            return True

    def page(self, name, page=0, per_page=100, date=None):
        entries = self.list(name)
        if date is not None:
            entries = [e for e in entries if e.get("date") == date]
        total = len(entries)
        start = page * per_page
        return {"entries": entries[start:start + per_page], "total": total,
                "page": page, "perPage": per_page,
                "pages": (total + per_page - 1) // per_page}

    def daily(self, name):
        counts = {}
        for entry in self.list(name):
            day = entry.get("date")
            if isinstance(day, str):
                counts[day] = counts.get(day, 0) + 1
        return [{"date": day, "entries": counts[day]} for day in sorted(counts)]

    def purge(self, today=None, retention_map=None):
        """Remove entries older than the retention period. Returns how many."""
        today = today or today_utc()
        if retention_map is None and self.retention_getter is not None:
            retention_map = self.retention_getter()
        retention_map = retention_map or {}
        removed = 0
        if not os.path.isdir(self.dir):
            return 0
        with self.lock:
            for fname in os.listdir(self.dir):
                if not fname.endswith(".json") or fname.startswith("."):
                    continue
                name = fname[:-5]
                days = retention_map.get(name, self.retention_days)
                if not isinstance(days, int) or isinstance(days, bool) or days < 1:
                    days = self.retention_days
                if days > self.retention_days:
                    days = self.retention_days
                cutoff = (today - datetime.timedelta(days=days)).isoformat()
                path = os.path.join(self.dir, fname)
                entries = self._read(path)
                kept = [e for e in entries if e.get("date", "") >= cutoff]
                if len(kept) != len(entries):
                    removed += len(entries) - len(kept)
                    self._write(path, kept)
        return removed
