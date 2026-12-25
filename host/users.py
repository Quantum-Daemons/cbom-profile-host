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
token itself is only in the link. A user who turns two-step login on also has
the key of their authenticator app here (RFC 6238), which the server needs to
compute the same codes; using a new invite turns it off again.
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
import struct
import sys
import tempfile
import threading
import time
import unicodedata
import zlib

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z")
SCRYPT_DEFAULT = {"n": 2 ** 15, "r": 8, "p": 1}
DKLEN = 32
MAXMEM = 128 * 1024 * 1024
# NIST SP 800-63B-4 section 3.1.1.2: at least 15 characters for a password used alone, no rule on which characters,
# and the whole password compared with a list of common and expected ones.
MIN_LENGTH = 15
MAX_LENGTH = 1024
# The 3,000 most common ones of at least MIN_LENGTH characters in a published list of leaked passwords (NOTICE), as the
# CRC-32 of each in lower case, so that nobody has to read them here. One in 1.4 million others is refused by chance.
with open(os.path.join(os.path.dirname(__file__), "common_passwords.txt"), encoding="ascii") as _fh:
    COMMON = frozenset(_fh.read().split())
# Not leaked, but expected: keyboard runs, well-known examples and this service's own names.
EXPECTED = frozenset((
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


def file_of(directory, name):
    """The path of name's file in directory; ValueError unless name is one a user can have."""
    base = os.path.abspath(directory)
    path = os.path.normpath(os.path.join(base, "%s.json" % name))
    if not (isinstance(name, str) and NAME_RE.match(name) and path.startswith(base + os.sep)):
        raise ValueError("not a user name")
    return path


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
    if not isinstance(password, str) or len(password) < MIN_LENGTH:
        return "a password has at least %d characters" % MIN_LENGTH
    if len(password) > MAX_LENGTH:
        return "a password has at most %d characters" % MAX_LENGTH
    low = password.lower()
    if low in EXPECTED or low == name or "%08x" % zlib.crc32(low.encode("utf-8", "replace")) in COMMON:
        return "this password is too easy to guess; several unrelated words make a good one"
    return None


def set_password(path, name, password, since=None):
    """The new mark(). With since, the mark that the caller's checks were made under: None, and no change, when it is
    another by now."""
    with locked(path):
        users = load(path)
        if since is not None and _mark(users.get(name, {})) != since:
            return None
        two_step = {k: v for k, v in users.get(name, {}).items() if k == "totp"}
        users[name] = {**hash_password(password), **two_step}
        save(path, users)
        return _mark(users[name])


def totp(secret, counter):
    """The six digits of RFC 6238 (HMAC-SHA-1, 30 s) that authenticator apps show for a base32 secret."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    start = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[start:start + 4])[0] & 0x7fffffff) % 10 ** 6)


def _counter(secret, code, after, now):
    """The time step whose code this is: now, or one step off for a slow clock; None for a wrong or an old code."""
    step = int(now) // 30
    # A Japanese keyboard can type the digits at full width.
    given = unicodedata.normalize("NFKC", code).encode("utf-8", "replace") if isinstance(code, str) else b""
    for counter in (step - 1, step, step + 1):
        if counter > after and hmac.compare_digest(totp(secret, counter).encode(), given):
            return counter
    return None


def two_step(path, name):
    return "totp" in load(path).get(name, {})


def turn_on(path, name, secret, code, now=None):
    """Keep secret for name once a code shows that the app has it."""
    counter = _counter(secret, code, 0, time.time() if now is None else now)
    if counter is None:
        return False
    with locked(path):
        users = load(path)
        if name not in users or "totp" in users[name]:      # removed, or turned on by another session, since the start
            return False
        users[name]["totp"] = {"secret": secret, "used": counter}
        save(path, users)
        return True


def use_code(path, name, code, now=None):
    """True for name's current code; each works once."""
    with locked(path):
        users = load(path)
        kept = users.get(name, {}).get("totp")
        counter = kept and _counter(kept["secret"], code, kept["used"], time.time() if now is None else now)
        if not counter:
            return False
        kept["used"] = counter
        save(path, users)
        return True


def turn_off(path, name):
    with locked(path):
        users = load(path)
        users.get(name, {}).pop("totp", None)
        save(path, users)


def mark(path, name):
    """What changes with the password and with two-step login; None without a password. A session keeps the mark from
    before its login was checked, so it ends when either changed since."""
    return _mark(load(path).get(name, {}))


def _mark(record):
    if "scrypt" not in record:
        return None
    return hashlib.sha256((record["scrypt"]["salt"] + record.get("totp", {}).get("secret", "")).encode()).hexdigest()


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
    from . import accounts, config

    argv = sys.argv[1:] if argv is None else argv
    cfg = config.from_env()
    path = cfg.users_file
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
    if command != "remove" and accounts.from_config(cfg).closed(name):
        print("%s was closed, and a closed account cannot be used again; choose another name" % name, file=sys.stderr)
        return 1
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
