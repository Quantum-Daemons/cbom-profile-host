"""The operator's page: accounts, invite links, export-control checks and API
tokens, without the command lines of host.users and host.accounts, and the
messages of the contact form.

    python -I -B -m host.admin

It is a process of its own and no part of the public service, which serves
none of it. deploy/admin.sh starts it over SSH, published on the server's
loopback address only, and it runs for as long as that command does: it stops
when its standard input closes, after 15 minutes without a request, after two
hours, or with the page's own button. Who can open it is who can log in to
the server over SSH, and so could run the command lines anyway; there is no
password to guess and nothing to reach from outside while it does not run.

At the start it prints a link with a key. The page exchanges the key, once,
for a session token that it sends as a Bearer token with each request, so a
page of another site cannot use the session, as it could a cookie.

It changes the same files as the service; accounts, users and the ledger have
a lock that both take. A link or an API token it makes is shown once; the
files keep its SHA-256.
"""

import datetime
import hmac
import logging
import os
import secrets
import sys
import threading
import time

from . import accounts as accounts_mod
from . import config, contact, history, httpd, idempotency, legal, products, sessions, users
from .ledger import Ledger, utc_now
from .server import COMMON_HEADERS, STATIC, STATUS_TEXT, HTTPError, _json, close_account, read_json

log = logging.getLogger("cbom-profile-host")

IDLE_SECONDS, MAX_SECONDS = 15 * 60, 2 * 3600
PAGES = {"/": ("admin.html", "text/html; charset=utf-8"),
         "/static/admin.js": ("admin.js", "text/javascript; charset=utf-8"),
         "/static/app.css": ("app.css", "text/css; charset=utf-8"),
         "/static/icon.svg": ("icon.svg", "image/svg+xml; charset=utf-8"),
         "/static/theme.js": ("theme.js", "text/javascript; charset=utf-8")}
# Whom the beta takes: Japan, and the countries of Appended Table 3 of Japan's Export Trade Control Order (Cabinet
# Order No. 378 of 1949; e-Gov law search, read on 2026-12-25).
COUNTRIES = frozenset("JP AR AU AT BE BG CA CZ DK FI FR DE GR HU IE IT KR LU NL NZ NO PL PT ES SE CH GB US".split())
DETAILS = ("company", "location", "country", "purpose")
SCREENING = ("date", "listVersion", "result", "checker", "decision")


class Admin:
    def __init__(self, cfg, clock=time.monotonic, wall=utc_now):
        self.cfg, self.clock, self.wall = cfg, clock, wall
        self.accounts = accounts_mod.Accounts(cfg.data_dir, Ledger(cfg.data_dir, cfg.ledger_retention_days, wall),
                                              cfg.users_file, cfg.billing_utc_offset, wall,
                                              beta_credits=cfg.beta_credits, retention_days=cfg.retention_days,
                                              billing=cfg.billing)
        self.history = history.History(cfg.data_dir, cfg.retention_days, self.accounts.retention_map)
        self.products = products.Products(cfg.data_dir)
        self.idempotency = idempotency.Idempotency(cfg.data_dir, cfg.idempotency_hours, wall)
        self.messages = contact.Messages(cfg.data_dir, wall)
        self.key = secrets.token_urlsafe(32)
        self.session = None
        self.lock = threading.Lock()
        self.started = self.seen = clock()
        self.stop_event = threading.Event()
        self.static = {}
        for path, (fname, ctype) in PAGES.items():
            with open(os.path.join(STATIC, fname), "rb") as fh:
                self.static[path] = (fh.read(), ctype)

    def expired(self):
        now = self.clock()
        return now - self.seen > IDLE_SECONDS or now - self.started > MAX_SECONDS

    def drain(self, server):
        """The answer to the button is sent before the process ends."""
        server.shutdown()
        server.wait_answered(2)

    def __call__(self, environ, start_response):
        try:
            status, headers, body = self.route(environ)
        except HTTPError as err:
            status, headers, body = _json(err.status, {"error": err.message})
        except (ValueError, KeyError) as exc:   # what the files refuse: a name, a country, a label
            status, headers, body = _json(422, {"error": str(exc.args[0] if exc.args else exc)})
        except Exception as exc:
            log.error("unhandled %s", type(exc).__name__)
            status, headers, body = _json(500, {"error": "internal error"})
        start_response("%d %s" % (status, STATUS_TEXT.get(status, "")),
                       headers + COMMON_HEADERS + [("Content-Length", str(len(body)))])
        return [body]

    def route(self, environ):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "/")
        if self.expired():
            self.stop_event.set()
            raise HTTPError(401, "this page has ended; start it again")
        if path in self.static and method == "GET":
            body, ctype = self.static[path]
            return 200, [("Content-Type", ctype)], body
        if (method, path) == ("POST", "/login"):
            return self.login(read_json(environ, 4096))
        scheme, _, value = environ.get("HTTP_AUTHORIZATION", "").partition(" ")
        if not (self.session and scheme == "Bearer" and _same(value, self.session)):
            raise HTTPError(401, "open the page with the link that the command printed")
        self.seen = self.clock()
        if (method, path) == ("GET", "/api/accounts"):
            return _json(200, self.overview())
        if (method, path) == ("POST", "/api/accounts"):
            body = read_json(environ, 16384)
            with self.lock:
                return _json(200, self.create(body))
        if (method, path) == ("POST", "/api/end"):
            self.stop_event.set()
            return _json(200, {"ended": True})
        if (method, path) == ("GET", "/api/messages"):
            return _json(200, {"messages": [shown({k: m[k] for k in ("receipt", "received", "topic", "state")})
                                            for m in self.messages.list()]})
        parts = path.split("/")[2:]     # /api/messages/<receipt>[/read] or /api/accounts/<name>[/<action>[/<id>]]
        if path.startswith("/api/messages/") and contact.RECEIPT.fullmatch(parts[1]):
            action, found = (method, *parts[2:]), None
            if action == ("GET",):
                found = self.messages.get(parts[1])
                found = found and shown(found)
            elif action == ("POST", "read"):
                found = self.messages.mark_read(parts[1])
            elif action == ("DELETE",):
                found = self.messages.delete(parts[1])
            if not found:
                raise HTTPError(404, "there is no such message any more")
            return _json(200, {"message": found})
        if path.startswith("/api/accounts/") and len(parts) in (2, 3, 4) and users.NAME_RE.match(parts[1]):
            name, action = parts[1], (method, *parts[2:3])
            if name not in users.load(self.cfg.users_file):
                raise HTTPError(404, "no such account")
            if action == ("DELETE",):
                close_account(name, self.cfg, self.accounts, self.history, self.products, self.idempotency)
                return _json(200, {"closed": True})
            if action == ("POST", "invite") and len(parts) == 3:
                return _json(200, self.invite(name, read_json(environ, 4096).get("days")))
            if action == ("POST", "screening") and len(parts) == 3:
                self.screen(name, read_json(environ, 4096))
                return _json(200, {"recorded": True})
            if action == ("POST", "tokens") and len(parts) == 3:
                token, token_id = self.accounts.add_token(name, read_json(environ, 4096).get("label"))
                return _json(200, {"token": token, "id": token_id})
            if action == ("DELETE", "tokens") and len(parts) == 4:
                self.accounts.revoke_token(name, parts[3])
                return _json(200, {"revoked": True})
        raise HTTPError(404, "not found")

    def login(self, body):
        with self.lock:
            if not (self.key and _same(body.get("key"), self.key)):
                raise HTTPError(401, "this link has been used; start the page again for a new one")
            self.key, self.session = None, secrets.token_urlsafe(32)
            self.seen = self.clock()
            return _json(200, {"session": self.session})

    def overview(self):
        records, state = users.load(self.cfg.users_file), self.accounts.read()["accounts"]
        now, rows, versions = time.time(), [], []
        live = sessions.load(self.cfg.sessions_file)
        for key in sessions.ended(live, self.cfg.session_idle_seconds, self.cfg.session_max_seconds, now):
            del live[key]
        for acct in state.values():
            versions += [(s["date"], s["listVersion"], s["checker"]) for s in acct.get("screenings", [])]
        for name in sorted(records):
            acct, invited = state.get(name) or {}, records[name].get("invite")
            ok, why = self.accounts.usable(name) if name in state else (False, "nothing is entered yet")
            entries = self.history.list(name)
            rows.append({
                "name": name, **{k: acct.get(k, "") for k in DETAILS},
                "password": "scrypt" in records[name], "twoStep": "totp" in records[name],
                "inviteEnds": invited["expires"] if invited and invited["expires"] > now else None,
                "termsAccepted": acct.get("consentedAt") if acct.get("termsVersion") == legal.TERMS_VERSION else None,
                "needsCheck": accounts_mod.needs_check(acct), "screening": acct.get("screening"), "usable": ok, "reason": why,
                "sessions": sorted(({"since": int(s["created"]), "lastUsed": int(s["seen"])} for s in live.values()
                                    if s["name"] == name), key=lambda s: -s["lastUsed"]),
                "checks": len(entries), "lastCheck": max((e.get("date") or "" for e in entries), default=""),
                "tokens": self.accounts.tokens_list(name)})
        return {"accounts": rows, "countries": sorted(COUNTRIES), "termsVersion": legal.TERMS_VERSION,
                "listVersion": max(versions)[1] if versions else "", "checker": max(versions)[2] if versions else "",
                "endsInMinutes": int((MAX_SECONDS - (self.clock() - self.started)) // 60)}

    def create(self, body):
        """An account with its details, its check (outside Japan) and an invite link, or nothing of them."""
        name, details = body.get("name"), {k: body.get(k) for k in DETAILS}
        if not (isinstance(name, str) and users.NAME_RE.match(name)):
            raise ValueError("a name is 1 to 32 characters of a-z, 0-9, '.', '_' or '-'")
        if name in users.load(self.cfg.users_file) or name in self.accounts.read()["accounts"]:
            raise ValueError("this name is taken, or was before; choose another")
        if not all(isinstance(v, str) and v.strip() for v in details.values()):
            raise ValueError("give the organization, the place, the country and the purpose")
        if details["country"] not in COUNTRIES:
            raise ValueError("the beta takes organizations in Japan and in the countries of Appended Table 3 of the "
                             "Export Trade Control Order; %s is neither" % details["country"])
        days = _days(body.get("days"))
        self.accounts.prepare(name, details, self.check(body.get("screening")) if details["country"] != "JP" else None)
        try:
            return self.invite(name, days)
        except BaseException:
            self.accounts.forget(name)
            raise

    def invite(self, name, days):
        days = _days(days)
        token = users.invite(self.cfg.users_file, name, days=days)
        ends = self.wall() + datetime.timedelta(days=days)
        return {"name": name, "link": "%s/#invite=%s.%s" % (legal.SITE, name, token), "ends": ends.date().isoformat()}

    def screen(self, name, body):
        """A check of the details that the operator saw, which the page sends along."""
        check, about = self.check(body), body.get("about")
        if not (isinstance(about, dict) and set(about) == set(DETAILS)):
            raise ValueError("send the details that were checked")
        if about["country"] not in COUNTRIES and check[4] == "allow":
            raise ValueError("the beta does not take this country")
        self.accounts.record_screening(name, *check, about=about)

    def check(self, body):
        """The five fields of a check of the Foreign User List, in record_screening's order."""
        values = [body.get(k) for k in SCREENING] if isinstance(body, dict) else []
        if not (len(values) == 5 and all(isinstance(v, str) and v.strip() for v in values)
                and values[2] in ("clear", "listed") and values[4] in ("allow", "deny")):
            raise ValueError("an organization outside Japan needs a check of the Foreign User List: its date, the "
                             "list's version, the result, who checked, and the decision")
        if values[2] == "listed" and values[4] == "allow":
            raise ValueError("an organization on the list is not allowed")
        today = self.wall().date()
        if values[0] not in [(today + datetime.timedelta(days=n)).isoformat() for n in (-1, 0, 1)]:
            raise ValueError("a check is recorded on the day it is made")
        return values


def shown(message):
    """A message for the page: the topic in words, and characters that hide or reorder text as their numbers."""
    return {k: contact.TOPICS.get(v, v) if k == "topic" else contact.visible(v) for k, v in message.items()}


def _same(given, kept):
    return isinstance(given, str) and hmac.compare_digest(given.encode("utf-8", "replace"), kept.encode())


def _days(value):
    if not (type(value) is int and 1 <= value <= users.INVITE_DAYS_MAX):
        raise ValueError("a link lasts 1 to %d days" % users.INVITE_DAYS_MAX)
    return value


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", stream=sys.stderr)
    cfg = config.from_env()
    app = Admin(cfg)

    def until_closed():
        while os.read(0, 4096):     # not sys.stdin: its lock, held here, aborts Python when the page's button ends it
            pass
        app.stop_event.set()

    def until_expired():
        while not app.expired():
            time.sleep(5)
        log.info("ended: not used for %d minutes, or open for two hours", IDLE_SECONDS // 60)
        app.stop_event.set()

    for watch in (until_closed, until_expired):
        threading.Thread(target=watch, daemon=True).start()
    server = httpd.http_server(app, cfg.admin_bind, cfg.admin_port, max_connections=8)
    print("http://127.0.0.1:%d/#key=%s" % (cfg.admin_port, app.key), flush=True)
    httpd.serve(app, server)
    return 0


if __name__ == "__main__":
    sys.exit(main())
