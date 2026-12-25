"""The billing ledger: an append-only record kept apart from users' histories.

One JSON object per line, in one file per UTC month:
<data dir>/ledger/YYYY-MM.jsonl (mode 600). Lines are only ever appended,
under a lock shared by every process that writes them, and each append is
flushed to disk before it returns. DELETE /api/history does not touch the
ledger. A month's file is removed once the whole month is older than
CBOM_HOST_LEDGER_RETENTION_DAYS; nothing else removes or rewrites a line.

A line for a run (kind "evaluation", written when billing is on) holds
exactly: the account, the result type, the time (UTC, to the microsecond),
the request id, the Idempotency-Key (or null), how the request was
authenticated ("session", or "token" and the token's id) and what the run was
charged to (or null). Never the CBOM, the answers file, their SHA-256, the
tools' output or any finding.

The other kinds record a change to an account, by the owner's command line or
by a payment notification: "plan", "grant", "revoke", "subscription",
"token" and "link". LINE_FIELDS lists what each may hold; anything else is
refused before it is written.
"""

import datetime
import fcntl
import json
import os
import re

MONTH_FILE = re.compile(r"^(\d{4})-(\d{2})\.jsonl\Z")
LINE_FIELDS = {
    "evaluation": {"kind", "at", "account", "request", "key", "result", "charge", "via"},
    "plan": {"kind", "at", "account", "plan", "monthlyAllowance", "source"},
    "grant": {"kind", "at", "account", "grant", "credits", "expires", "source", "note",
              "order", "event"},
    "revoke": {"kind", "at", "account", "grant", "credits", "source", "order", "event"},
    "subscription": {"kind", "at", "account", "subscription", "product", "plan",
                     "monthlyAllowance", "state", "source", "event"},
    "token": {"kind", "at", "account", "token", "action", "label"},
    "link": {"kind", "at", "account", "fastspringAccount", "action", "source", "event"},
}
REQUIRED = {"kind", "at", "account"}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(moment):
    """A UTC time as 2026-12-20T01:02:03.456789Z."""
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
        tzinfo=datetime.timezone.utc)


class Ledger:
    def __init__(self, data_dir, retention_days, clock=utc_now):
        self.dir = os.path.join(data_dir, "ledger")
        self.retention_days = retention_days
        self.clock = clock

    def _check(self, line):
        kind = line.get("kind")
        allowed = LINE_FIELDS.get(kind)
        if allowed is None:
            raise ValueError("not a ledger line kind: %r" % (kind,))
        extra = set(line) - allowed
        missing = REQUIRED - set(line)
        if extra or missing:
            raise ValueError("a %s line cannot hold %s" % (kind, sorted(extra) or sorted(missing)))

    def append(self, line):
        """Append one line, with "at" set to now unless given. Returns it."""
        line = dict(line)
        line.setdefault("at", iso(self.clock()))
        self._check(line)
        data = (json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                + "\n").encode("ascii")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.dir, line["at"][:7] + ".jsonl")
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        return line

    def months(self):
        if not os.path.isdir(self.dir):
            return []
        return sorted(f[:7] for f in os.listdir(self.dir) if MONTH_FILE.match(f))

    def lines(self, month):
        """The lines of one month (YYYY-MM), in order."""
        path = os.path.join(self.dir, month + ".jsonl")
        try:
            with open(path, encoding="ascii") as fh:
                return [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            return []

    def list(self, account):
        """This account's evaluation rows, oldest first, across months."""
        out = []
        for month in self.months():
            out += [dict(line) for line in self.lines(month)
                    if line.get("kind") == "evaluation" and line.get("account") == account]
        return out

    def daily(self, account):
        days = {}
        for line in self.list(account):
            day = line.get("at", "")[:10]
            if day:
                days[day] = days.get(day, 0) + 1
        return [{"date": d, "rows": days[d]} for d in sorted(days)]

    def charged_total(self, account):
        return sum(1 for line in self.list(account) if line.get("charge"))

    def purge(self, now=None):
        """Remove the files of months that ended more than retention_days ago.
        Returns the months removed."""
        now = now or self.clock()
        cutoff = (now - datetime.timedelta(days=self.retention_days)).date()
        removed = []
        for month in self.months():
            year, mon = int(month[:4]), int(month[5:7])
            first_of_next = datetime.date(year + mon // 12, mon % 12 + 1, 1)
            if first_of_next <= cutoff:
                os.unlink(os.path.join(self.dir, month + ".jsonl"))
                removed.append(month)
        return removed
