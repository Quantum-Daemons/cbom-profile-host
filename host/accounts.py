"""Accounts for billing: a plan with a monthly allowance, prepaid credits,
and API tokens for CI uploads. Its command line, for the owner:

    python -m host.accounts show [<name>]
    python -m host.accounts details <name> <organization> <place> <country> <purpose>
    python -m host.accounts screen <name> <date> <listVersion> <clear|listed> <checker> <allow|deny>
    python -m host.accounts plan <name> <plan> <monthly-allowance>
    python -m host.accounts plan <name> --none
    python -m host.accounts grant <name> <credits> [--months 1-6] [--note TEXT]
    python -m host.accounts revoke <name> <grant-id>
    python -m host.accounts link <name> <fastspring-account-id>
    python -m host.accounts unlink <name> <fastspring-account-id>
    python -m host.accounts token add <name> <label>
    python -m host.accounts token list <name>
    python -m host.accounts token revoke <name> <token-id>
    python -m host.accounts usage <YYYY-MM>

An account has the name of an invited user (host.users); a token works only
while that user exists. With billing on (CBOM_HOST_BILLING=1), a run starts
only when the account has an evaluation left: what is left of this month's
allowance (the plan's, plus each active subscription's), then unexpired
credits, soonest to expire first. Only an evaluated run uses one; a run that
is refused, fails or is stopped does not.

Credits expire at most 6 months after they are granted. The month of the
allowance is the calendar month at CBOM_HOST_BILLING_UTC_OFFSET.

The state is <data dir>/accounts.json (mode 600). Every change is made under
a lock shared with the payment-notification receiver (host.webhook), is
written whole and atomically, and is recorded in the ledger (host.ledger).
An API token is shown once, when it is made; the file keeps its SHA-256.
"""

import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import unicodedata

from . import users as users_mod
from .legal import TERMS_VERSION
from .ledger import Ledger, iso, parse_iso, utc_now

FORMAT = "cbom-profile-host.accounts"
MAX_CREDIT_MONTHS = 6
TOKEN_PREFIX = "cph_"
MAX_TOKENS = 20
COUNTRY_RE = __import__("re").compile(r"^[A-Z]{2}$")
WMD_WORDS = ("weapon of mass destruction", "weapons of mass destruction", "wmd",
             "chemical weapon", "biological weapon", "nuclear weapon", "mass destruction")


# Characters that show nothing although their Unicode category is not C: joiners, fillers, blanks and variation selectors.
INVISIBLE = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0"
                      + "".join(map(chr, [*range(0xfe00, 0xfe10), *range(0xe0100, 0xe01f0)])))


def _text(value, limit):
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError("not text within %d characters" % limit)
    # An invisible character would also hide a name from a search of the Foreign User List.
    if any(c in INVISIBLE or unicodedata.category(c).startswith("C") for c in value if c not in "\r\n\t"):
        raise ValueError("the text has an invisible character; type it again without copying")
    return value.strip()


def _profile(fields):
    """The details of an account, checked: some or all of company, location, country and purpose."""
    limits = {"company": 200, "location": 300, "country": 2, "purpose": 500}
    if not isinstance(fields, dict) or not fields or set(fields) - set(limits):
        raise ValueError("send company, location, country or purpose")
    clean = {k: _text(v, limits[k]) for k, v in fields.items()}
    if "country" in clean:
        clean["country"] = clean["country"].upper()
        if not COUNTRY_RE.match(clean["country"]):
            raise ValueError("country must be two uppercase letters")
    return clean


def _screening(date, list_version, result, checker, decision):
    values = {"date": _text(str(date), 40), "listVersion": _text(list_version, 120),
              "result": _text(result, 40).lower(), "checker": _text(checker, 120),
              "decision": _text(decision, 40).lower()}
    if not all(values.values()):
        raise ValueError("date, listVersion, result, checker and decision are required")
    return values


def _screened(acct, values):
    acct["screening"] = values
    # Kept when the details change or the account closes: the evidence that this check was made, and of whom.
    acct.setdefault("screenings", []).append(dict(values, company=acct["company"], country=acct["country"]))


def needs_check(acct):
    """Outside Japan, and after a move to Japan: the holder states the country, and must not end a refusal by it."""
    return acct.get("country") not in ("", None, "JP") or bool(acct.get("outside"))


def _now_iso():
    return iso(utc_now())


def _has_wmd(purpose):
    low = (purpose or "").lower()
    return any(word in low for word in WMD_WORDS)


class NoEvaluationsLeft(Exception):
    def __init__(self, balance):
        super().__init__("no evaluations left")
        self.balance = balance


def add_months(moment, months):
    """The same day and time months later, or the month's last day."""
    month = moment.month - 1 + months
    year, month = moment.year + month // 12, month % 12 + 1
    for day in range(moment.day, 27, -1):
        try:
            return moment.replace(year=year, month=month, day=day)
        except ValueError:
            continue
    return moment.replace(year=year, month=month, day=min(moment.day, 28))


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def _empty():
    return {"format": FORMAT, "accounts": {}, "fastspringEvents": {}}


def new_account(beta_credits=0, retention_days=365):
    rec = {"plan": None, "monthlyAllowance": 0, "usage": {}, "credits": [], "tokens": [],
           "fastspring": {"accounts": [], "subscriptions": {}},
           "company": "", "location": "", "country": "", "purpose": "",
           "retentionDays": retention_days, "termsVersion": None,
           "consentedAt": None, "active": True, "screening": None,
           "created": _now_iso(), "deleted": False}
    if beta_credits > 0:
        rec["plan"] = "beta"
        rec["credits"].append({"id": "beta", "credits": beta_credits, "remaining": beta_credits,
                               "granted": rec["created"],
                               "expires": iso(add_months(utc_now(), MAX_CREDIT_MONTHS)),
                               "source": "beta"})
    return rec


class Accounts:
    def __init__(self, data_dir, ledger, users_file, utc_offset=datetime.timedelta(0),
                 clock=utc_now, beta_credits=0, retention_days=365, billing=False):
        self.path = os.path.join(data_dir, "accounts.json")
        self.beta_credits = beta_credits if not billing else 0
        self.default_retention = retention_days
        self.lock_path = os.path.join(data_dir, ".accounts.lock")
        self.data_dir = data_dir
        self.ledger = ledger
        self.users_file = users_file
        self.offset = utc_offset
        self.clock = clock
        self.mem = threading.RLock()
        self.reserved = {}
        self._cache = (None, None)

    # ----------------------------------------------------------------- files
    @contextlib.contextmanager
    def locked(self):
        """Hold the lock shared by every process that changes the file."""
        with self.mem:
            os.makedirs(self.data_dir, mode=0o700, exist_ok=True)
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    def read(self):
        """The state, read again when the file has changed."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return _empty()
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
        with self.mem:
            if self._cache[0] == key:
                return json.loads(self._cache[1])
            with open(self.path, encoding="utf-8") as fh:
                text = fh.read()
            data = json.loads(text)
            if data.get("format") != FORMAT:
                raise ValueError("%s is not an accounts file" % self.path)
            data.setdefault("accounts", {})
            data.setdefault("fastspringEvents", {})
            self._cache = (key, text)
            return json.loads(text)

    def write(self, data):
        """Write the whole state atomically. Call with the lock held."""
        now = self.clock()
        for acct in data["accounts"].values():
            # Credits long expired and months long past are of no use.
            acct["credits"] = [c for c in acct.get("credits", [])
                               if parse_iso(c["expires"]) > now - datetime.timedelta(days=366)]
            months = sorted(acct.get("usage", {}))
            acct["usage"] = {m: acct["usage"][m] for m in months[-13:]}
        text = json.dumps(data, indent=1, sort_keys=True) + "\n"
        fd, tmp = tempfile.mkstemp(dir=self.data_dir, prefix=".accounts-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def check_readable(self):
        """None when the file can be read (or does not exist yet), or why not."""
        try:
            self.read()
        except (OSError, ValueError) as exc:
            return "the accounts file cannot be read (%s)" % type(exc).__name__
        return None

    def ensure(self, name):
        """The account record, creating a free beta account on first use."""
        if not (isinstance(name, str) and users_mod.NAME_RE.match(name)):
            raise ValueError("not a user name: %r" % name)
        with self.locked():
            data = self.read()
            if name not in data["accounts"]:
                data["accounts"][name] = new_account(self.beta_credits, self.default_retention)
                self.write(data)
            return dict(data["accounts"][name])

    # ---------------------------------------------------- profile and consent
    def update_profile(self, name, fields):
        clean = _profile(fields)

        def fn(acct, data, now):
            if any(acct.get(k) != v for k, v in clean.items()):
                acct["outside"] = needs_check(acct)
                acct["screening"] = None  # it was about the details as they were
            acct.update(clean)
            return []
        return self._change(name, fn)

    def consent(self, name, version):
        if version != TERMS_VERSION:
            raise ValueError("unknown terms version")

        def fn(acct, data, now):
            acct["termsVersion"] = version
            acct["consentedAt"] = iso(now)
            return []
        return self._change(name, fn)

    def set_retention(self, name, days):
        if (not isinstance(days, int) or isinstance(days, bool) or days < 1
                or days > self.default_retention):
            raise ValueError("retentionDays must be between 1 and %d" % self.default_retention)

        def fn(acct, data, now):
            acct["retentionDays"] = min(acct.get("retentionDays", self.default_retention), days) \
                if acct.get("retentionDays") else days
            return []
        return self._change(name, fn)

    def retention_for(self, name):
        return self.ensure(name).get("retentionDays", self.default_retention)

    def retention_map(self):
        data = self.read()
        return {n: rec.get("retentionDays", self.default_retention)
                for n, rec in data["accounts"].items() if isinstance(rec, dict)}

    def record_screening(self, name, date, list_version, result, checker, decision, about=None):
        """about: the details that were checked; refused when the holder has changed them since."""
        values = _screening(date, list_version, result, checker, decision)

        def fn(acct, data, now):
            if about is not None and any(acct.get(k) != v for k, v in about.items()):
                raise ValueError("the details have changed since you opened the account; check them again")
            _screened(acct, values)
            return []
        return self._change(name, fn)

    def prepare(self, name, fields, screening=None):
        """A new account with its details and, outside Japan, its check: written at once, or not at all."""
        clean, values = _profile(fields), screening and _screening(*screening)

        def fn(acct, data, now):
            acct.update(clean)
            if values:
                _screened(acct, values)
            return []
        return self._change(name, fn)

    def forget(self, name):
        """Undo prepare(), when the rest of a new account could not be made."""
        with self.locked():
            data = self.read()
            data["accounts"].pop(name, None)
            self.write(data)

    def closed(self, name):
        return bool(self.read()["accounts"].get(name, {}).get("deleted"))

    def usable(self, name):
        """(ok, reason) for starting an evaluation."""
        rec = self.ensure(name)
        if rec.get("deleted"):
            return False, "account is closed"
        if not rec.get("active", False):
            return False, "account is not active"
        if not all(rec.get(k) for k in ("company", "location", "country", "purpose")):
            return False, "the account's details are not complete; give them in the Account tab"
        if rec.get("termsVersion") != TERMS_VERSION or not rec.get("consentedAt"):
            return False, "the terms of service are not accepted yet; read them in the Account tab"
        if _has_wmd(rec["purpose"]):
            return False, "purpose is not allowed for this service"
        if needs_check(rec):
            check = rec.get("screening")
            if not isinstance(check, dict) or not all(
                    check.get(k) for k in ("date", "listVersion", "result", "checker", "decision")):
                return False, ("no screening record yet: the operator first checks an organization outside "
                               "Japan, or one that has moved to Japan, against Japan's Foreign User List")
            if check.get("result") not in ("clear", "not listed", "not_listed", "no match"):
                return False, "account matches the foreign user list"
            if check.get("decision") not in ("allow", "allowed"):
                return False, "the screening decision does not allow the account"
        return True, None

    def close(self, name):
        """Close the account and forget its details. The checks of the Foreign User List stay (screenings), each with
        the name and the country of the organization it was about."""
        with self.locked():
            data = self.read()
            now = self.clock()
            acct = data["accounts"].setdefault(name, new_account(0, self.default_retention))
            acct["active"], acct["deleted"], acct["deletedAt"] = False, True, iso(now)
            acct["tokens"] = []
            acct["company"] = acct["location"] = acct["country"] = acct["purpose"] = ""
            acct["screening"] = None
            self.write(data)
            return dict(acct)

    def tokens_list(self, name):
        acct = self.read()["accounts"].get(name) or {}
        return [{"id": t["id"], "created": t["created"], "label": t["label"]}
                for t in acct.get("tokens", [])]

    def delete_token(self, name, token_id):
        def fn(acct, data, now):
            tokens = acct.get("tokens", [])
            kept = [t for t in tokens if t["id"] != token_id]
            if len(kept) == len(tokens):
                raise KeyError("no token %s for %s" % (token_id, name))
            acct["tokens"] = kept
            return [{"kind": "token", "token": token_id, "action": "delete", "label": ""}]
        return self._change(name, fn)

    def delete_account_data(self, name):
        with self.locked():
            data = self.read()
            acct = data["accounts"].get(name)
            if acct is not None:
                acct["tokens"] = []
                self.write(data)

    # --------------------------------------------------------------- balance
    def month(self, now=None):
        return ((now or self.clock()) + self.offset).strftime("%Y-%m")

    @staticmethod
    def allowance(acct):
        """The monthly allowance: the plan's and each active subscription's."""
        total = acct.get("monthlyAllowance", 0)
        for sub in acct.get("fastspring", {}).get("subscriptions", {}).values():
            if sub.get("state") in ("active", "canceled"):
                total += sub.get("monthlyAllowance", 0)
        return total

    def balance(self, name, data=None, now=None):
        now = now or self.clock()
        data = data or self.read()
        acct = data["accounts"].get(name)
        if acct is None:
            return {"account": False, "plan": None, "monthlyAllowance": 0, "month": self.month(now),
                    "allowanceUsed": 0, "allowanceLeft": 0, "credits": [], "creditsLeft": 0,
                    "available": 0}
        month = self.month(now)
        allowance = self.allowance(acct)
        used = acct.get("usage", {}).get(month, 0)
        credits = sorted(({"grant": c["id"], "remaining": c["remaining"], "expires": c["expires"]}
                          for c in acct.get("credits", [])
                          if c["remaining"] > 0 and parse_iso(c["expires"]) > now),
                         key=lambda c: c["expires"])
        plans = [acct["plan"]] if acct.get("plan") else []
        plans += sorted({s["plan"] for s in acct.get("fastspring", {}).get("subscriptions", {})
                         .values() if s.get("state") in ("active", "canceled") and s.get("plan")})
        left = max(0, allowance - used)
        credit_left = sum(c["remaining"] for c in credits)
        return {"account": True, "plan": ", ".join(plans) or None, "monthlyAllowance": allowance,
                "month": month, "allowanceUsed": used, "allowanceLeft": left,
                "credits": credits, "creditsLeft": credit_left, "available": left + credit_left}

    def reserve(self, name):
        """Hold one evaluation for a run about to start. Raises
        NoEvaluationsLeft when none is left beyond those already held."""
        self.ensure(name)
        with self.mem:
            balance = self.balance(name)
            held = self.reserved.get(name, 0)
            if balance["available"] - held <= 0:
                balance["available"] = max(0, balance["available"] - held)
                raise NoEvaluationsLeft(balance)
            self.reserved[name] = held + 1

    def release(self, name):
        with self.mem:
            n = self.reserved.get(name, 0) - 1
            if n > 0:
                self.reserved[name] = n
            else:
                self.reserved.pop(name, None)

    def settle(self, name, line, bill=True):
        """Record a run in the ledger, and, when its result is "evaluated",
        use one evaluation of the account: the allowance first, then the
        credit that expires soonest. Returns (charge, balance); charge is
        None when nothing was used. Raises OSError when the state or the
        ledger cannot be written, and then nothing is used."""
        with self.locked():
            data = self.read()
            now = self.clock()
            charge = None
            acct = data["accounts"].get(name)
            if bill and line["result"] == "evaluated" and acct is not None:
                month = self.month(now)
                if acct.get("usage", {}).get(month, 0) < self.allowance(acct):
                    acct.setdefault("usage", {})[month] = acct["usage"].get(month, 0) + 1
                    charge = {"from": "allowance", "month": month}
                else:
                    live = sorted((c for c in acct.get("credits", [])
                                   if c["remaining"] > 0 and parse_iso(c["expires"]) > now),
                                  key=lambda c: c["expires"])
                    if live:
                        live[0]["remaining"] -= 1
                        charge = {"from": "credits", "grant": live[0]["id"]}
            before = self.path_bytes()
            if charge is not None:
                self.write(data)
            try:
                self.ledger.append(dict(line, kind="evaluation", account=name, charge=charge))
            except OSError:
                if charge is not None:
                    self._restore(before)
                raise
            return charge, self.balance(name, data, now)

    def path_bytes(self):
        try:
            with open(self.path, "rb") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def _restore(self, raw):
        if raw is None:
            if os.path.exists(self.path):
                os.unlink(self.path)
            return
        fd, tmp = tempfile.mkstemp(dir=self.data_dir, prefix=".accounts-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    # ---------------------------------------------------------------- tokens
    def token_account(self, token):
        """(account, token id) for a valid API token, or None. The account's
        user must still exist."""
        if not (isinstance(token, str) and token.startswith(TOKEN_PREFIX) and len(token) < 200):
            return None
        digest = token_hash(token)
        try:
            data = self.read()
        except (OSError, ValueError):
            return None
        for name, acct in data["accounts"].items():
            for t in acct.get("tokens", []):
                if secrets.compare_digest(t["sha256"], digest):
                    if name in users_mod.load(self.users_file):
                        return name, t["id"]
                    return None
        return None

    # ---------------------------------------------------- the owner's changes
    def _change(self, name, fn):
        """Apply fn(account, data, now) -> ledger lines, under the lock."""
        if not users_mod.NAME_RE.match(name):
            raise ValueError("not a user name: %r" % name)
        with self.locked():
            data = self.read()
            now = self.clock()
            acct = data["accounts"].setdefault(name, new_account(self.beta_credits, self.default_retention))
            lines = fn(acct, data, now)
            self.write(data)
            for line in lines:
                self.ledger.append(dict(line, account=name))
            return lines

    def set_plan(self, name, plan, monthly_allowance, source="admin"):
        if plan is not None and not (isinstance(plan, str) and 0 < len(plan) <= 64):
            raise ValueError("a plan is a name of 1 to 64 characters")
        if not (isinstance(monthly_allowance, int) and 0 <= monthly_allowance <= 10 ** 6):
            raise ValueError("a monthly allowance is a whole number from 0")

        def fn(acct, data, now):
            acct["plan"], acct["monthlyAllowance"] = plan, monthly_allowance if plan else 0
            return [{"kind": "plan", "plan": plan, "monthlyAllowance": acct["monthlyAllowance"],
                     "source": source}]
        return self._change(name, fn)

    def grant(self, name, credits, months=MAX_CREDIT_MONTHS, note=None, source="admin",
              order=None, event=None, grant_id=None, start=None):
        """Grant credits that expire `months` (1 to 6) after start (now)."""
        if not (isinstance(credits, int) and 0 < credits <= 10 ** 6):
            raise ValueError("credits are a whole number from 1")
        if not (isinstance(months, int) and 1 <= months <= MAX_CREDIT_MONTHS):
            raise ValueError("credits expire 1 to %d months after they are granted"
                             % MAX_CREDIT_MONTHS)

        def fn(acct, data, now):
            begin = min(start or now, now)
            entry = {"id": grant_id or "g" + secrets.token_hex(6), "credits": credits,
                     "remaining": credits, "granted": iso(now),
                     "expires": iso(add_months(begin, months)), "source": source}
            for k, v in (("note", note), ("order", order)):
                if v:
                    entry[k] = v
            acct.setdefault("credits", []).append(entry)
            line = {"kind": "grant", "grant": entry["id"], "credits": credits,
                    "expires": entry["expires"], "source": source}
            for k, v in (("note", note), ("order", order), ("event", event)):
                if v:
                    line[k] = v
            return [line]
        return self._change(name, fn)

    def revoke(self, name, grant_id, source="admin"):
        def fn(acct, data, now):
            for c in acct.get("credits", []):
                if c["id"] == grant_id:
                    left, c["remaining"] = c["remaining"], 0
                    return [{"kind": "revoke", "grant": grant_id, "credits": left,
                             "source": source}]
            raise KeyError("no grant %s for %s" % (grant_id, name))
        return self._change(name, fn)

    def link(self, name, fs_account, remove=False, source="admin"):
        if not (isinstance(fs_account, str) and 0 < len(fs_account) <= 64):
            raise ValueError("not a FastSpring account id")

        def fn(acct, data, now):
            linked = acct.setdefault("fastspring", {}).setdefault("accounts", [])
            if remove:
                if fs_account in linked:
                    linked.remove(fs_account)
            else:
                for other, a in data["accounts"].items():
                    if other != name and fs_account in a.get("fastspring", {}).get("accounts", []):
                        raise ValueError("%s is linked to another account" % fs_account)
                if fs_account not in linked:
                    linked.append(fs_account)
            return [{"kind": "link", "fastspringAccount": fs_account,
                     "action": "unlink" if remove else "link", "source": source}]
        return self._change(name, fn)

    def add_token(self, name, label):
        """Make an API token; returns (token, id). The token is not kept."""
        if not (isinstance(label, str) and 0 < len(label) <= 64 and label.isprintable()):
            raise ValueError("a label is 1 to 64 printable characters")
        if name not in users_mod.load(self.users_file):
            raise ValueError("no such user: %s" % name)
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        token_id = "t" + secrets.token_hex(4)

        def fn(acct, data, now):
            tokens = acct.setdefault("tokens", [])
            if len(tokens) >= MAX_TOKENS:
                raise ValueError("an account has at most %d tokens" % MAX_TOKENS)
            tokens.append({"id": token_id, "sha256": token_hash(token), "label": label,
                           "created": iso(now)})
            return [{"kind": "token", "token": token_id, "action": "add", "label": label}]
        self._change(name, fn)
        return token, token_id

    def revoke_token(self, name, token_id):
        def fn(acct, data, now):
            tokens = acct.get("tokens", [])
            kept = [t for t in tokens if t["id"] != token_id]
            if len(kept) == len(tokens):
                raise KeyError("no token %s for %s" % (token_id, name))
            acct["tokens"] = kept
            return [{"kind": "token", "token": token_id, "action": "revoke", "label": ""}]
        return self._change(name, fn)


def usage(ledger, month):
    """The runs of one month in the ledger, by account: each result type's
    count and how many were charged to the allowance and to credits."""
    out = {}
    for line in ledger.lines(month):
        if line.get("kind") != "evaluation":
            continue
        acct = out.setdefault(line["account"], {"runs": 0, "results": {}, "allowance": 0,
                                                "credits": 0})
        acct["runs"] += 1
        acct["results"][line["result"]] = acct["results"].get(line["result"], 0) + 1
        charge = line.get("charge") or {}
        if charge.get("from") in ("allowance", "credits"):
            acct[charge["from"]] += 1
    return out


def from_config(cfg):
    ledger = Ledger(cfg.data_dir, cfg.ledger_retention_days)
    return Accounts(cfg.data_dir, ledger, cfg.users_file, cfg.billing_utc_offset,
                    beta_credits=cfg.beta_credits, retention_days=cfg.retention_days,
                    billing=cfg.billing)


def _show(accounts, name):
    data = accounts.read()
    names = [name] if name else sorted(data["accounts"])
    for n in names:
        acct = data["accounts"].get(n)
        if acct is None:
            print("%s: no account" % n)
            continue
        b = accounts.balance(n, data)
        print("%s: plan %s, %d of %d in %s used, %d credits left, %d evaluations available"
              % (n, b["plan"] or "none", b["allowanceUsed"], b["monthlyAllowance"], b["month"],
                 b["creditsLeft"], b["available"]))
        for c in acct.get("credits", []):
            print("  grant %s: %d of %d left, expires %s (%s)"
                  % (c["id"], c["remaining"], c["credits"], c["expires"], c["source"]))
        for t in acct.get("tokens", []):
            print("  token %s: %s, made %s" % (t["id"], t["label"], t["created"]))
        for fs in acct.get("fastspring", {}).get("accounts", []):
            print("  FastSpring account %s" % fs)
        for sub, s in sorted(acct.get("fastspring", {}).get("subscriptions", {}).items()):
            print("  subscription %s: %s, %s, %d a month"
                  % (sub, s.get("product"), s.get("state"), s.get("monthlyAllowance", 0)))
        print("  company %r, location %r, country %s, purpose %r, retention %s days, screening %s"
              % (acct.get("company", ""), acct.get("location", ""), acct.get("country") or "not given",
                 acct.get("purpose", ""), acct.get("retentionDays"), acct.get("screening")))
        print("  can run: %s" % (accounts.usable(n)[1] or "yes"))


def main(argv=None):
    from . import config

    argv = sys.argv[1:] if argv is None else argv
    cfg = config.from_env()
    accounts = from_config(cfg)
    usage_text = __doc__.split("\n\n")[1]
    try:
        if argv[:1] == ["show"] and len(argv) <= 2:
            _show(accounts, argv[1] if len(argv) == 2 else None)
        elif argv[:1] == ["plan"] and len(argv) == 3 and argv[2] == "--none":
            accounts.set_plan(argv[1], None, 0)
        elif argv[:1] == ["plan"] and len(argv) == 4:
            accounts.set_plan(argv[1], argv[2], int(argv[3]))
        elif argv[:1] == ["grant"] and len(argv) >= 3:
            months, note, rest = MAX_CREDIT_MONTHS, None, argv[3:]
            while rest:
                if rest[0] == "--months" and len(rest) > 1:
                    months, rest = int(rest[1]), rest[2:]
                elif rest[0] == "--note" and len(rest) > 1:
                    note, rest = rest[1], rest[2:]
                else:
                    raise ValueError("unknown option %s" % rest[0])
            [line] = accounts.grant(argv[1], int(argv[2]), months, note)
            print("granted %d credits to %s (grant %s), expiring %s"
                  % (line["credits"], argv[1], line["grant"], line["expires"]))
        elif argv[:1] == ["revoke"] and len(argv) == 3:
            [line] = accounts.revoke(argv[1], argv[2])
            print("revoked %d credits of grant %s" % (line["credits"], argv[2]))
        elif argv[:1] in (["link"], ["unlink"]) and len(argv) == 3:
            accounts.link(argv[1], argv[2], remove=argv[0] == "unlink")
        elif argv[:2] == ["token", "add"] and len(argv) == 4:
            token, token_id = accounts.add_token(argv[2], argv[3])
            print("token %s for %s (shown once, not kept):\n%s" % (token_id, argv[2], token))
        elif argv[:2] == ["token", "list"] and len(argv) == 3:
            acct = accounts.read()["accounts"].get(argv[2]) or {}
            for t in acct.get("tokens", []):
                print("%s  %s  %s" % (t["id"], t["created"], t["label"]))
        elif argv[:2] == ["token", "revoke"] and len(argv) == 4:
            accounts.revoke_token(argv[2], argv[3])
        elif argv[:1] == ["details"] and len(argv) == 6:
            # For an invited user, to check and correct on the page; the consent is theirs alone.
            accounts.update_profile(argv[1], dict(zip(("company", "location", "country", "purpose"), argv[2:])))
        elif argv[:1] == ["screen"] and len(argv) == 7:
            accounts.record_screening(argv[1], argv[2], argv[3], argv[4], argv[5], argv[6])
            print("screening recorded for %s: %s" % (argv[1], accounts.read()["accounts"][argv[1]]["screening"]))
        elif argv[:1] == ["usage"] and len(argv) == 2:
            print(json.dumps(usage(accounts.ledger, argv[1]), indent=1, sort_keys=True))
        else:
            print(usage_text, file=sys.stderr)
            return 2
    except (ValueError, KeyError) as exc:
        print(exc.args[0] if exc.args else exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
