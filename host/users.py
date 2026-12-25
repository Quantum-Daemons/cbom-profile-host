"""Invited users: a JSON file of scrypt password hashes, and its command line.

    python -m host.users invite <name> [days]
                                         print a one-time link to set a password with,
                                         good for 3 days, or for 1 to 14
    python -m host.users add <name>      prompt for a password and add or replace
    python -m host.users remove <name>
    python -m host.users list

The file is read at each login, so a user added here can log in without a
restart. The hash is for logging in only; nothing a user uploads is hashed
here. An invite is kept as the SHA-256 of its token and the time it ends; the
token itself is only in the link.
"""

import base64
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
SCRYPT_DEFAULT = {"n": 2 ** 15, "r": 8, "p": 1}
DKLEN = 32
MAXMEM = 128 * 1024 * 1024
# NIST SP 800-63B-4 section 3.1.1.2: at least 15 characters for a password used alone, no rule on which characters,
# and the whole password compared with a list of common and expected ones.
MIN_PASSWORD = 15
MAX_PASSWORD = 1024
# shortcut: a short list of common passwords this long, and this service's own names; load a published list of leaked
# ones when accounts hold more than hashes, dates and counts.
COMMON = frozenset((
    "123456789012345", "1234567890123456", "12345678901234567890", "111111111111111", "1111111111111111",
    "aaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "abcdefghijklmno", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm", "1q2w3e4r5t6y7u8i", "1q2w3e4r5t6y7u8i9o0p",
    "passwordpassword", "password12345678", "correct horse battery staple", "correcthorsebatterystaple",
    "cbom-profile-host", "cbom-profile.daemons.jp", "https://cbom-profile.daemons.jp"))
INVITE_DAYS, INVITE_DAYS_MAX = 3, 14
_LOCK = threading.Lock()
FORMAT = "cbom-profile-host.users"


@contextlib.contextmanager
def locked(path):
    """Hold the lock shared by every process that changes the file. It also makes an invite work once: one request at
    a time turns it into a password."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with _LOCK:
        fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def hash_password(password, n=None, r=None, p=None, salt=None):
    n = n or SCRYPT_DEFAULT["n"]
    r = r or SCRYPT_DEFAULT["r"]
    p = p or SCRYPT_DEFAULT["p"]
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                            maxmem=MAXMEM, dklen=DKLEN)
    return {"scrypt": {"n": n, "r": r, "p": p, "salt": _b64(salt), "hash": _b64(digest)}}


def verify(record, password):
    s = record["scrypt"]
    salt = base64.b64decode(s["salt"])
    want = base64.b64decode(s["hash"])
    got = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=s["n"], r=s["r"], p=s["p"],
                         maxmem=MAXMEM, dklen=len(want))
    return hmac.compare_digest(got, want)


# Checked when the name is unknown, so that an unknown name and a wrong
# password take about the same time.
_DUMMY = hash_password(secrets.token_urlsafe(16))


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    if data.get("format") != FORMAT:
        raise ValueError("%s is not a users file" % path)
    return {name: rec for name, rec in data.get("users", {}).items() if NAME_RE.match(name)}


def save(path, users):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".users-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"format": FORMAT, "users": users}, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def problem(name, password):
    """Why password cannot be name's, or None."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        return "a password has at least %d characters" % MIN_PASSWORD
    if len(password) > MAX_PASSWORD:
        return "a password has at most %d characters" % MAX_PASSWORD
    if password.lower() in COMMON or password.lower() == name:
        return "this password is too easy to guess; several unrelated words make a good one"
    return None


def set_password(path, name, password):
    with locked(path):
        users = load(path)
        users[name] = hash_password(password)
        save(path, users)


def mark(path, name):
    """What changes whenever the password does; None without a password."""
    return load(path).get(name, {}).get("scrypt", {}).get("salt")


def remove(path, name):
    """False when there was no such user."""
    with locked(path):
        users = load(path)
        if users.pop(name, None) is None:
            return False
        save(path, users)
        return True


def check(path, name, password):
    """True when the name is invited and the password matches."""
    users = load(path)
    record = users.get(name) if isinstance(name, str) else None
    if record is None or "scrypt" not in record:
        verify(_DUMMY, password)
        return False
    return verify(record, password)


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def invite(path, name, now=None, days=INVITE_DAYS):
    """A new token for name, replacing any earlier one. A password the name already has works until the token is used."""
    now = time.time() if now is None else now
    token = secrets.token_urlsafe(32)
    with locked(path):
        users = load(path)
        users[name] = {**users.get(name, {}),
                       "invite": {"sha256": _token_hash(token), "expires": int(now) + days * 86400}}
        save(path, users)
    return token


def accept(path, name, token, password, now=None):
    """Set name's password if token is its invite and has not ended; the invite is gone after that."""
    now = time.time() if now is None else now
    with locked(path):
        users = load(path)
        found = users.get(name, {}).get("invite")
        if (found is None or not hmac.compare_digest(found["sha256"], _token_hash(token))
                or now >= found["expires"]):
            return False
        users[name] = hash_password(password)
        save(path, users)
        return True


def main(argv=None):
    from . import config

    argv = sys.argv[1:] if argv is None else argv
    path = config.from_env().users_file
    if argv[:1] == ["list"] and len(argv) == 1:
        for name in sorted(load(path)):
            print(name)
        return 0
    days = INVITE_DAYS
    if len(argv) == 3 and argv[0] == "invite" and argv[2].isdecimal() and 1 <= int(argv[2]) <= INVITE_DAYS_MAX:
        days = int(argv.pop())
    if len(argv) != 2 or argv[0] not in ("invite", "add", "remove"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    command, name = argv
    if not NAME_RE.match(name):
        print("a name is 1 to 32 characters of a-z, 0-9, '.', '_' or '-'", file=sys.stderr)
        return 2
    if command == "remove":
        if not remove(path, name):
            print("no such user: %s" % name, file=sys.stderr)
            return 1
        return 0
    if command == "invite":
        print("Append this to the service's address, and send it to %s only. It works once, for %d days:"
              % (name, days))
        print("/#invite=%s.%s" % (name, invite(path, name, days=days)))
        return 0
    first = getpass.getpass("Password for %s: " % name)
    if problem(name, first):
        print(problem(name, first), file=sys.stderr)
        return 1
    if getpass.getpass("Again: ") != first:
        print("the two passwords differ", file=sys.stderr)
        return 1
    set_password(path, name, first)
    print("saved %s in %s" % (name, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
