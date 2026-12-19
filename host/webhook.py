"""The payment-notification receiver: FastSpring's webhooks, as a process of
its own, apart from the evaluation service.

    python -I -B -m host.webhook

    POST /fastspring   a FastSpring webhook (JSON {"events": [...]})
    GET  /healthz      "ok" while the process answers
    GET  /readyz       200 when the secret, the product map and the data
                       volume are usable

It never runs a tool, never reads an upload, and opens no outbound
connection: it does not fetch events from FastSpring, it only takes what
FastSpring posts. It shares the data volume with the evaluation service and
changes accounts (host.accounts) under the same lock.

For each POST, in this order:

1. The body is read raw, at most 1 MiB, and its X-FS-Signature header
   (any case) must be the base64 of HMAC-SHA256 over exactly those bytes
   with the webhook's secret (FastSpring's "Message Security"). Otherwise:
   401, and nothing is read further or changed.
2. Each event is looked up by its id: one already recorded is not applied
   again (FastSpring retries with the same id).
3. Each new event is applied (EVENT_TYPES), and recorded with its id, in one
   atomic write of the accounts file; its changes are then appended to the
   ledger.
4. Only then the answer: 200 when every event was recorded, 202 with the ids
   recorded (one per line) when some were not, and 503 when nothing could be
   written, so that FastSpring sends them again.

An event for another mode than CBOM_HOST_FASTSPRING_MODE (live or test), of
a type not handled, for a product not in the product map, or whose buyer
cannot be matched to an account is recorded as such and changes nothing;
the log says so (without the payload) for the owner to look at.

The buyer is matched to an account by the FastSpring account id the owner
linked (python -m host.accounts link), or else by the order's tag
CBOM_HOST_FASTSPRING_ACCOUNT_TAG naming an invited user, which then links
that FastSpring account.

The product map (CBOM_HOST_FASTSPRING_PRODUCTS_FILE) says what each product
path gives:

    {"format": "cbom-profile-host.fastspring-products",
     "products": {"cbom-credits-100": {"credits": 100, "months": 6},
                  "cbom-monthly-50": {"plan": "monthly-50", "monthlyAllowance": 50}}}

credits (times the quantity) expire `months` (1 to 6) after the order; a
plan's allowance (times the quantity) counts while its subscription is
active or canceled but not yet deactivated.
"""

import base64
import copy
import datetime
import hashlib
import hmac
import json
import logging
import os
import sys
import threading

from . import accounts as accounts_mod
from . import config as config_mod
from . import httpd, users
from .ledger import Ledger, iso, parse_iso, utc_now
from .readiness import free_bytes

log = logging.getLogger("cbom-profile-host")

MAX_BODY = 1024 * 1024
PRODUCTS_FORMAT = "cbom-profile-host.fastspring-products"
# Recorded event ids are kept this long: FastSpring retries for 7 days.
EVENT_DAYS = 30
SUB_STATES = {"subscription.activated": "active", "subscription.uncanceled": "active",
              "subscription.resumed": "active", "subscription.canceled": "canceled",
              "subscription.paused": "paused", "subscription.deactivated": "deactivated"}
EVENT_TYPES = ("order.completed", "return.created", "chargeback.created",
               "subscription.charge.completed") + tuple(SUB_STATES)


def signature(secret, raw):
    """The X-FS-Signature FastSpring sends for this body."""
    return base64.b64encode(hmac.new(secret, raw, hashlib.sha256).digest()).decode("ascii")


def verify(secret, raw, header):
    if not header:
        return False
    return hmac.compare_digest(signature(secret, raw).encode("ascii"),
                               header.strip().encode("ascii", "replace"))


def read_secret(path):
    """The webhook's HMAC secret, from a file of its own (mode 600 or
    stricter), as the bytes of its first line."""
    if not path:
        raise ValueError("set CBOM_HOST_FASTSPRING_SECRET_FILE")
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise ValueError("%s must not be readable by others (chmod 600)" % path)
    with open(path, "rb") as fh:
        secret = fh.read().splitlines()[0].strip() if st.st_size else b""
    if len(secret) < 16:
        raise ValueError("%s holds no secret of at least 16 bytes" % path)
    return secret


def load_products(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("format") != PRODUCTS_FORMAT:
        raise ValueError("%s is not a product map" % path)
    products = {}
    for product, what in data.get("products", {}).items():
        if not isinstance(what, dict):
            raise ValueError("product %r: not an object" % product)
        if "credits" in what:
            credits, months = what["credits"], what.get("months", accounts_mod.MAX_CREDIT_MONTHS)
            if not (isinstance(credits, int) and credits > 0 and isinstance(months, int)
                    and 1 <= months <= accounts_mod.MAX_CREDIT_MONTHS):
                raise ValueError("product %r: credits from 1, months 1 to %d"
                                 % (product, accounts_mod.MAX_CREDIT_MONTHS))
            products[product] = {"credits": credits, "months": months}
        elif "plan" in what:
            plan, allowance = what["plan"], what.get("monthlyAllowance")
            if not (isinstance(plan, str) and plan and isinstance(allowance, int)
                    and allowance >= 0):
                raise ValueError("product %r: a plan name and a monthlyAllowance from 0" % product)
            products[product] = {"plan": plan, "monthlyAllowance": allowance}
        else:
            raise ValueError("product %r: give credits or a plan" % product)
    return products


def _id(value, *keys):
    """An id that FastSpring sends either as a string or, with webhook
    expansion, as an object holding it under one of keys."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for k in keys:
            if isinstance(value.get(k), str):
                return value[k]
    return None


def _when(ms, fallback):
    if isinstance(ms, (int, float)) and not isinstance(ms, bool) and ms > 0:
        return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc)
    return fallback


class Receiver:
    def __init__(self, cfg, secret, products, clock=utc_now):
        self.cfg = cfg
        self.secret = secret
        self.products = products
        self.clock = clock
        self.ledger = Ledger(cfg.data_dir, cfg.ledger_retention_days, clock)
        self.accounts = accounts_mod.Accounts(cfg.data_dir, self.ledger, cfg.users_file,
                                              cfg.billing_utc_offset, clock)
        self.stop_event = threading.Event()

    # ------------------------------------------------------------------ WSGI
    def __call__(self, environ, start_response):
        try:
            status, ctype, body = self.route(environ)
        except Exception as exc:  # noqa: BLE001 - the type only: a message could quote the body
            log.error("webhook: unhandled %s", type(exc).__name__)
            status, ctype, body = _err(500, "internal error")
        start_response("%d %s" % (status, httpd_status(status)),
                       [("Content-Type", ctype), ("Content-Length", str(len(body))),
                        ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")])
        return [body]

    def route(self, environ):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "/")
        if path == "/healthz" and method == "GET":
            return 200, "text/plain; charset=utf-8", b"ok\n"
        if path == "/readyz" and method == "GET":
            problem = self.problem()
            if problem:
                log.warning("not ready: %s", problem)
                return 503, "application/json", json.dumps({"ready": False}).encode()
            return 200, "application/json", json.dumps({"ready": True}).encode()
        if path != "/fastspring":
            return _err(404, "not found")
        if method != "POST":
            return _err(405, "method not allowed")
        length = environ.get("CONTENT_LENGTH", "")
        if not length.isdigit():
            return _err(411, "a Content-Length is required")
        if int(length) > MAX_BODY:
            return _err(413, "the body is larger than %d bytes" % MAX_BODY)
        raw = environ["wsgi.input"].read(int(length))
        if not verify(self.secret, raw, environ.get("HTTP_X_FS_SIGNATURE")):
            log.warning("webhook: a POST whose signature does not match; nothing changed")
            return _err(401, "the signature does not match")
        try:
            events = json.loads(raw)["events"]
            if not isinstance(events, list):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return _err(400, "not a FastSpring webhook body")
        try:
            self.products = load_products(self.cfg.fastspring_products_file)
            done, failed = self.receive(events)
        except (OSError, ValueError) as exc:
            log.error("webhook: nothing recorded (%s); FastSpring will send it again",
                      type(exc).__name__)
            return _err(503, "the events could not be recorded")
        if failed:
            return 202, "text/plain; charset=utf-8", "".join(i + "\n" for i in done).encode()
        return 200, "text/plain; charset=utf-8", b"ok\n"

    def problem(self):
        try:
            self.products = load_products(self.cfg.fastspring_products_file)
            users.load(self.cfg.users_file)
            self.accounts.read()
            if free_bytes(self.cfg.data_dir) < self.cfg.min_free_data_bytes:
                return "free space on the data volume is below the threshold"
        except (OSError, ValueError) as exc:
            return "%s: %s" % (type(exc).__name__, exc)
        return None

    # --------------------------------------------------------------- events
    def receive(self, events):
        """Apply and record the events. Returns (ids recorded, ids not).
        Raises OSError when nothing could be written."""
        done, failed, lines = [], [], []
        with self.accounts.locked():
            data = self.accounts.read()
            now = self.clock()
            seen = data.setdefault("fastspringEvents", {})
            cutoff = now - datetime.timedelta(days=EVENT_DAYS)
            for eid in [e for e, v in seen.items() if parse_iso(v["at"]) < cutoff]:
                del seen[eid]
            known = set(users.load(self.cfg.users_file))
            for event in events:
                eid = event.get("id") if isinstance(event, dict) else None
                if not isinstance(eid, str) or not 0 < len(eid) <= 128:
                    log.warning("webhook: an event without an id; not recorded")
                    continue
                if eid in seen:
                    done.append(eid)
                    continue
                trial = copy.deepcopy(data)
                try:
                    outcome, changes = self.apply(event, trial, known, now)
                except Exception as exc:  # noqa: BLE001 - one event must not stop the others
                    log.error("webhook: event %s could not be applied (%s)", eid,
                              type(exc).__name__)
                    failed.append(eid)
                    continue
                data = trial
                seen = data["fastspringEvents"]
                seen[eid] = {"at": iso(now), "type": str(event.get("type"))[:64],
                             "outcome": outcome}
                lines += [dict(line, event=eid) for line in changes]
                log.info("webhook: event %s (%s): %s", eid, seen[eid]["type"], outcome)
                done.append(eid)
            self.accounts.write(data)
            for line in lines:
                self.ledger.append(line)
        return done, failed

    def apply(self, event, data, known, now):
        """Apply one event to the state. Returns (what it did, ledger lines)."""
        kind, payload = event.get("type"), event.get("data")
        if kind not in EVENT_TYPES:
            return "not handled (%s)" % str(kind)[:64], []
        if not isinstance(payload, dict):
            raise ValueError("no data")
        live = event.get("live", payload.get("live"))
        if (live is True) != (self.cfg.fastspring_mode == "live"):
            return "ignored: a %s event, and this receiver takes %s ones" % (
                "live" if live else "test", self.cfg.fastspring_mode), []
        created = event.get("created") if isinstance(event.get("created"), (int, float)) else 0
        if kind == "order.completed":
            return self._order(payload, data, known, now, created)
        if kind in ("return.created", "chargeback.created"):
            return self._refund(kind, payload, data)
        return self._subscription(kind, payload, data, known, created)

    def _account(self, payload, data, known, tags=None):
        """(our account, FastSpring account id, ledger lines) for the buyer."""
        fs = _id(payload.get("account"), "id", "account")
        if fs:
            for name, acct in data["accounts"].items():
                if fs in acct.get("fastspring", {}).get("accounts", []):
                    return name, fs, []
        tag = (tags or {}).get(self.cfg.fastspring_account_tag) if isinstance(tags, dict) else None
        if isinstance(tag, str) and tag in known:
            acct = data["accounts"].setdefault(tag, accounts_mod.new_account())
            lines = []
            if fs and fs not in acct["fastspring"]["accounts"]:
                acct["fastspring"]["accounts"].append(fs)
                lines.append({"kind": "link", "account": tag, "fastspringAccount": fs,
                              "action": "link", "source": "fastspring tag"})
            return tag, fs, lines
        return None, fs, []

    def _order(self, payload, data, known, now, created):
        order = _id(payload.get("order") or payload.get("id"), "order", "id")
        name, _fs, lines = self._account(payload, data, known, payload.get("tags"))
        if name is None:
            return "unmatched buyer for order %s" % order, []
        acct = data["accounts"][name]
        granted = []
        for i, item in enumerate(payload.get("items") or []):
            if not isinstance(item, dict):
                continue
            product = _id(item.get("product"), "product", "path")
            what = self.products.get(product)
            qty = item.get("quantity", 1)
            qty = qty if isinstance(qty, int) and qty > 0 else 1
            if what is None:
                granted.append("no mapping for %s" % product)
                continue
            if "credits" in what:
                grant_id = "fs-%s-%d" % (order, i)
                if any(c["id"] == grant_id for c in acct.get("credits", [])):
                    granted.append("already granted %s" % grant_id)
                    continue
                start = min(_when(payload.get("changed"), now), now)
                expires = accounts_mod.add_months(start, what["months"])
                credits = what["credits"] * qty
                acct.setdefault("credits", []).append(
                    {"id": grant_id, "credits": credits, "remaining": credits,
                     "granted": iso(now), "expires": iso(expires), "source": "fastspring",
                     "order": order})
                lines.append({"kind": "grant", "account": name, "grant": grant_id,
                              "credits": credits, "expires": iso(expires), "source": "fastspring",
                              "order": order})
                granted.append("granted %d credits" % credits)
            else:
                sub = _id(item.get("subscription"), "id", "subscription")
                if sub:
                    lines += self._set_sub(acct, name, sub, product, what, qty, "active",
                                           created)
                    granted.append("subscription %s active" % sub)
        return "; ".join(granted) or "no items", lines

    def _set_sub(self, acct, name, sub, product, what, qty, state, created):
        subs = acct.setdefault("fastspring", {}).setdefault("subscriptions", {})
        old = subs.get(sub, {})
        if created and old.get("eventCreated", 0) > created:
            return []
        subs[sub] = {"product": product, "plan": what["plan"],
                     "monthlyAllowance": what["monthlyAllowance"] * qty, "state": state,
                     "eventCreated": max(created, old.get("eventCreated", 0))}
        if old.get("state") == state and old.get("monthlyAllowance") == subs[sub]["monthlyAllowance"]:
            return []
        return [{"kind": "subscription", "account": name, "subscription": sub, "product": product,
                 "plan": what["plan"], "monthlyAllowance": subs[sub]["monthlyAllowance"],
                 "state": state, "source": "fastspring"}]

    def _subscription(self, kind, payload, data, known, created):
        sub_field = payload.get("subscription") if kind == "subscription.charge.completed" else None
        sub = _id(sub_field, "id", "subscription") or _id(payload.get("id") or payload.get(
            "subscription"), "id", "subscription")
        if not sub:
            raise ValueError("no subscription id")
        for name, acct in data["accounts"].items():
            current = acct.get("fastspring", {}).get("subscriptions", {}).get(sub)
            if current is not None:
                break
        else:
            name, current = None, None
        if kind == "subscription.charge.completed":
            return ("renewal charged for %s" % sub if current else "a charge for an unknown "
                    "subscription %s" % sub), []
        source = sub_field if isinstance(sub_field, dict) else payload
        product = _id(source.get("product"), "product", "path") or (current or {}).get("product")
        what = self.products.get(product)
        if what is None or "plan" not in what:
            return "no plan mapping for %s" % product, []
        if name is None:
            name, _fs, link_lines = self._account(payload, data, known, payload.get("tags"))
            if name is None:
                return "unmatched buyer for subscription %s" % sub, []
        else:
            link_lines = []
        qty = source.get("quantity", 1)
        qty = qty if isinstance(qty, int) and qty > 0 else 1
        if created and current and current.get("eventCreated", 0) > created:
            return "stale: a later event for %s was applied" % sub, []
        lines = self._set_sub(data["accounts"][name], name, sub, product, what, qty,
                              SUB_STATES[kind], created)
        return "subscription %s %s" % (sub, SUB_STATES[kind]), link_lines + lines

    def _refund(self, kind, payload, data):
        if kind == "chargeback.created":
            order = _id(payload.get("order") or payload.get("id"), "order", "id")
            full = True
        else:
            order = _id(payload.get("original"), "id", "order") or _id(payload.get("order"),
                                                                       "order", "id")
            items = [i for i in payload.get("items") or [] if isinstance(i, dict)]
            full = bool(items) and all(i.get("refundType") == "Full Refund" for i in items)
        if not order:
            raise ValueError("no order id")
        lines = []
        for name, acct in data["accounts"].items():
            for c in acct.get("credits", []):
                if c.get("order") == order and c["remaining"] > 0 and full:
                    lines.append({"kind": "revoke", "account": name, "grant": c["id"],
                                  "credits": c["remaining"], "source": "fastspring",
                                  "order": order})
                    c["remaining"] = 0
        if not full:
            return "a partial refund of order %s: not applied, for the owner to decide" % order, []
        return ("revoked %d grant(s) of order %s" % (len(lines), order) if lines
                else "no credits left to revoke for order %s" % order), lines


def _err(status, message):
    return status, "application/json", json.dumps({"error": message}).encode()


def httpd_status(status):
    return {200: "OK", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized",
            404: "Not Found", 405: "Method Not Allowed", 411: "Length Required",
            413: "Content Too Large", 503: "Service Unavailable"}.get(status, "")


def build(cfg=None):
    cfg = cfg or config_mod.from_env()
    return Receiver(cfg, read_secret(cfg.fastspring_secret_file),
                    load_products(cfg.fastspring_products_file))


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        receiver = build()
    except (OSError, ValueError) as exc:
        print("host.webhook: %s" % exc, file=sys.stderr)
        return 1
    cfg = receiver.cfg
    log.info("FastSpring webhook receiver (%s events) listening on %s:%d",
             cfg.fastspring_mode, cfg.webhook_bind, cfg.webhook_port)
    server = httpd.http_server(receiver, cfg.webhook_bind, cfg.webhook_port, 16,
                               cfg.retry_after_seconds)
    httpd.serve(receiver, server)
    return 0


if __name__ == "__main__":
    sys.exit(main())
