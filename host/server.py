"""The HTTP server: one page, a login, and a small JSON API.

    GET    /                 the page (static HTML, JavaScript and CSS)
    GET    /healthz          "ok" while the process answers (liveness)
    GET    /readyz           200 when a run would run as promised, else 503
                             (host/readiness.py)
    GET    /contact          the contact form (host/contact.py); POST sends it,
                             urlencoded, and leads to /contact/sent
    POST   /auth/login       {"name", "password"} -> session cookie
    POST   /auth/invite      {"name", "token", "password"}: set the password
                             with a one-time invite -> session cookie
    POST   /auth/logout
    GET    /api/status       tool commit, tool files, sandbox, limits, billing
    POST   /api/evaluate     {"cbom": <base64>, "answers": <base64> | null,
                             "policy": <base64> | null};
                             optional header Idempotency-Key
    GET    /api/history      this user's history
    DELETE /api/history      delete this user's history (a session only)
    POST   /api/account/password  {"current", "new"} (a session only); every
                             other session of the account ends
    POST   /api/tokens       {"label"}: make an API token, shown once (a
                             session only)

Every /api/ route needs a session, or an API token (Authorization: Bearer)
for GET /api/status, POST /api/evaluate and GET /api/history.

A run's answer carries its result type (host.tools.RESULTS) and a request id:

    200  evaluated        the tools' steps, as they printed them
    422  input_rejected   the scanner refused the input: its message as printed
    200  input_rejected   a converter refused the input, or no interfaces listed
    200  tool_error       a tool ended with an uncaught exception, an
                          undocumented exit status or a signal
    200  limit            the step timeout or a resource limit stopped a tool
    200  infra_failure    the sandbox could not start a tool or space ran out
    503  infra_failure    the service was stopping/storage full/record not kept

and a request refused before any tool runs gets 400, 402 (no evaluations
left), 409 (the same Idempotency-Key is running), 411, 413, 415, 422 (result
"input_rejected"), or 429 and 503 with Retry-After (result "limit", or
"infra_failure" when the service is not ready).

The server makes no outbound connection: nothing here opens a socket other
than the listening one.
"""

import base64
import binascii
import hashlib
import http.cookies
import json
import logging
import os
import re
import select
import secrets
import shutil
import socket
import tempfile
import sys
import threading
import time
import traceback
import urllib.parse

from . import accounts as accounts_mod
from . import config as config_mod
from . import contact as contact_mod
from . import history as history_mod
from . import httpd, idempotency, policies, products as products_mod, tools, users
from . import legal as legal_mod
from .ledger import Ledger, iso, utc_now
from .readiness import Readiness
from .runs import RateLimiter, Refused, RunQueue
from .sessions import Sessions, Throttle

log = logging.getLogger("cbom-profile-host")

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PAGES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/static/app.css": ("app.css", "text/css; charset=utf-8"),
         "/static/icon.svg": ("icon.svg", "image/svg+xml; charset=utf-8"),
         "/static/theme.js": ("theme.js", "text/javascript; charset=utf-8")}
SPEC_VERSIONS = ("1.6", "1.7", "2.0")
UPLOAD = {"cbom", "answers", "policy", "product", "productId"}
UPLOAD_SHAPE = "send {\"cbom\": ..., \"answers\": ... or null, \"policy\": ... or null}"
CSP = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
COMMON_HEADERS = [
    ("Content-Security-Policy", CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cache-Control", "no-store"),
]
STATUS_TEXT = {200: "OK", 303: "See Other", 400: "Bad Request", 401: "Unauthorized", 402: "Payment Required",
               403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
               408: "Request Timeout", 409: "Conflict", 411: "Length Required", 413: "Content Too Large",
               415: "Unsupported Media Type", 422: "Unprocessable Content",
               429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
               503: "Service Unavailable"}
# The status of a run's answer, by its result type.
RESULT_STATUS = {tools.EVALUATED: 200, tools.INPUT_REJECTED: 422, tools.TOOL_ERROR: 200,
                 tools.LIMIT: 200, tools.INFRA_FAILURE: 200}
TOKEN_ROUTES = {("GET", "/api/status"), ("POST", "/api/evaluate"), ("GET", "/api/history"),
                ("GET", "/api/history/daily"), ("GET", "/api/history/export"),
                ("GET", "/api/account"), ("GET", "/api/ledger"), ("GET", "/api/products")}


class HTTPError(Exception):
    def __init__(self, status, message, result=None, retry_after=None, extra=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.result = result
        self.retry_after = retry_after
        self.extra = extra or {}


def _json(status, obj, extra=None):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    headers = [("Content-Type", "application/json; charset=utf-8")] + (extra or [])
    return status, headers, body


def _length(environ, limit, result=None, want="application/json"):
    """The declared length of a body, refused before reading it when it is
    over limit, missing or not of the type wanted."""
    ctype = environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    if ctype != want:
        raise HTTPError(415, "send " + want, "input_rejected")
    length = environ.get("CONTENT_LENGTH", "")
    if not length.isdigit():
        raise HTTPError(411, "a Content-Length is required", "limit")
    if int(length) > limit:
        raise HTTPError(413, "the request is larger than %d bytes" % limit, result or "limit")
    return int(length)


def _body(environ, length):
    """The body, within a time for the whole of it. The connection's own limit
    counts from the last byte received, so a body sent a byte at a time would
    hold a run slot for as long as its sender likes."""
    stream, conn = environ["wsgi.input"], environ.get("cph.client")
    end = time.monotonic() + environ.get("cph.body_seconds", 30)
    parts = []
    try:
        while length > 0:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if conn is not None:
                conn.settimeout(left)
            part = stream.read1(length)
            if not part:
                break
            parts.append(part)
            length -= len(part)
    except TimeoutError:
        raise HTTPError(408, "the request took too long to arrive", "limit") from None
    finally:
        if conn is not None:
            conn.settimeout(httpd.Handler.timeout)
    return b"".join(parts)


def _read(environ, length, result=None):
    raw = _body(environ, length)
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise HTTPError(400, "the request is not JSON", result) from None
    if not isinstance(body, dict):
        raise HTTPError(400, "the request is not a JSON object", result)
    return body


def read_json(environ, limit, result=None):
    return _read(environ, _length(environ, limit, result), result)


def close_account(name, cfg, accounts, history, products, idempotency_):
    """Delete all of an account but its billing record and the evidence of its
    export-control checks. Returns how many history rows went."""
    accounts.close(name)
    users.remove(cfg.users_file, name)
    return forget_account(name, history, products, idempotency_)


def forget_account(name, history, products, idempotency_):
    """Also run at the end of an evaluation that was going on when its account
    was closed, here or on the operator's page: it wrote after the deletion."""
    deleted = history.delete(name)
    products.delete_account(name)
    idempotency_.delete(name)
    return deleted


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _max_depth(doc, limit):
    """True when nesting of lists/objects exceeds limit (iterative)."""
    stack = [(doc, 1)]
    while stack:
        obj, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(obj, dict):
            stack.extend((v, depth + 1) for v in obj.values())
        elif isinstance(obj, list):
            stack.extend((v, depth + 1) for v in obj)
    return False


def _newer_draft(doc):
    """Whether a 2.0 document is of a later draft than the tools read: refId replaced bom-ref on 30 October 2026, and a
    protocol's composition its cipherSuites on 23 December. The tools would fail it on rules it meets."""
    stack = [doc]
    while stack:
        obj = stack.pop()
        if isinstance(obj, dict):
            protocol = obj.get("protocolProperties")
            if "refId" in obj or isinstance(protocol, dict) and "composition" in protocol:
                return True
            stack.extend(obj.values())
        elif isinstance(obj, list):
            stack.extend(obj)
    return False


def _validate_cbom_shape(doc):
    def fail(what, want):
        raise HTTPError(422, "the CBOM's %s must be %s" % (what, want), "input_rejected")
    if "metadata" in doc and not isinstance(doc["metadata"], dict):
        fail("metadata", "a JSON object")
    if isinstance(doc.get("metadata"), dict) and "component" in doc["metadata"] \
            and not isinstance(doc["metadata"]["component"], dict):
        fail("metadata.component", "a JSON object")
    for key in ("components", "services", "dependencies", "compositions",
                "externalReferences", "properties", "annotations"):
        if key in doc:
            value = doc[key]
            if not isinstance(value, list):
                fail(key, "a JSON array")
            for item in value:
                if not isinstance(item, dict):
                    fail(key, "a JSON array of objects")
    for key in ("declarations", "definitions"):
        if key in doc and not isinstance(doc[key], dict):
            fail(key, "a JSON object")
    if doc.get("specVersion") == "2.0" and _newer_draft(doc):
        raise HTTPError(422, "this CycloneDX 2.0 file follows a later draft than the one of 23 October 2026, which the PKI "
                        "Consortium group's tools read: it has refId, or a protocol's composition. Send the CBOM as "
                        "CycloneDX 1.6 or 1.7", "input_rejected")
    if "inventories" in doc:
        inv = doc["inventories"]
        if not isinstance(inv, list):
            fail("inventories", "a JSON array")
        for item in inv:
            if not isinstance(item, dict):
                fail("inventories", "a JSON array of objects")
            for key in ("components", "services"):
                if key in item and not isinstance(item[key], list):
                    fail("inventories[].%s" % key, "a JSON array")


def _no_interfaces(steps):
    for step in steps:
        if step.get("tool") == tools.VALIDATE and "--json" in step.get("args", []):
            try:
                report = json.loads(step.get("stdout", "")).get("report")
            except (ValueError, TypeError, AttributeError):
                continue
            if isinstance(report, dict) and isinstance(report.get("interfaces"), list) \
                    and len(report["interfaces"]) == 0:
                return True
    return False


def _comparable(result, steps):
    """True when the validator read the CBOM, whether it declares an interface or not: a check to compare the next with."""
    return result == tools.EVALUATED or (
        result == tools.INPUT_REJECTED and any(s.get("tool") == tools.VALIDATE for s in steps))


def _check_tmpfs_startup(cfg):
    root = cfg.tmp_dir or tempfile.gettempdir()
    try:
        st = os.statvfs(root)
    except OSError as exc:
        raise SystemExit("the temporary area cannot be read (%s)" % exc.strerror)
    total = st.f_blocks * st.f_frsize
    need = cfg.tmp_bytes_per_run * cfg.max_parallel_runs + cfg.tmpfs_margin_bytes
    if total < need:
        raise SystemExit("the temporary area holds %d bytes; %d parallel runs need %d bytes "
                         "(tmpfs: at least about 12 MiB per run plus the margin)"
                         % (total, cfg.max_parallel_runs, need))
    for name in os.listdir(root):
        if name.startswith(("run-", "probe-")):
            path = os.path.join(root, name)
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)


def _client_gone(environ):
    conn = environ.get("cph.client")
    if conn is None:
        return environ.get("cph.gone", False)
    try:
        readable = select.select([conn], [], [], 0)[0]
        if not readable:
            return False
        peek = conn.recv(1, socket.MSG_PEEK)
        return peek == b""
    except (OSError, ValueError):
        return True


class Auth:
    def __init__(self, name, via, token_id=None):
        self.name = name
        self.via = via            # "session" or "token"
        self.token_id = token_id

    @property
    def ledger_via(self):
        return "session" if self.via == "session" else "token " + self.token_id


class App:
    def __init__(self, cfg, toolset, sandbox, clock=time.monotonic, wall=utc_now):
        self.cfg = cfg
        _check_tmpfs_startup(cfg)
        self.toolset = toolset
        self.sandbox = sandbox
        os.makedirs(cfg.data_dir, mode=0o700, exist_ok=True)
        # Sessions outlive the process, so their times are the wall clock's; a test's clock is used as it is.
        self.sessions = Sessions(cfg.sessions_file, cfg.session_idle_seconds, cfg.session_max_seconds,
                                 time.time if clock is time.monotonic else clock)
        self.enrolling = {}     # name -> the key shown on the page until its first code
        self.throttle = Throttle(clock=clock)
        self.history = history_mod.History(cfg.data_dir, cfg.retention_days)
        self.queue = RunQueue(cfg.max_parallel_runs, cfg.max_runs_per_account,
                              cfg.max_queued_runs, cfg.queue_wait_seconds,
                              cfg.retry_after_seconds, clock)
        self.logins = threading.BoundedSemaphore(cfg.max_parallel_logins)
        self.idempotency = idempotency.Idempotency(cfg.data_dir, cfg.idempotency_hours, wall)
        self.ledger = Ledger(cfg.data_dir, cfg.ledger_retention_days, wall)
        self.accounts = accounts_mod.Accounts(cfg.data_dir, self.ledger, cfg.users_file,
                                              cfg.billing_utc_offset, wall,
                                              beta_credits=cfg.beta_credits,
                                              retention_days=cfg.retention_days,
                                              billing=cfg.billing)
        self.history.retention_getter = self.accounts.retention_map
        self.products = products_mod.Products(cfg.data_dir)
        self.contact = contact_mod.Form(contact_mod.Messages(cfg.data_dir, wall), cfg.contact_per_hour, cfg.contact_per_day)
        self.rate = RateLimiter(cfg.account_rate_per_minute, clock)
        self.recent = idempotency.RecentEvaluations(wall)
        self.readiness = Readiness(self, clock)
        self.wall = wall
        self.stop_event = threading.Event()   # set to shut down (SIGTERM)
        self.stopping = threading.Event()     # set while shutting down
        self.active = 0
        self.active_lock = threading.Lock()
        self.cookie = "__Host-session" if cfg.cookie_secure else "session"
        self.static = {}
        for path, (fname, ctype) in PAGES.items():
            with open(os.path.join(STATIC, fname), "rb") as fh:
                self.static[path] = (fh.read(), ctype)
        self.static["/legal"] = (legal_mod.legal_html().encode("utf-8"),
                                 "text/html; charset=utf-8")
        self.static["/order"] = (legal_mod.order_html().encode("utf-8"),
                                 "text/html; charset=utf-8")

    # ------------------------------------------------------------------ WSGI
    def __call__(self, environ, start_response):
        with self.active_lock:
            self.active += 1
        try:
            try:
                environ["cph.body_seconds"] = self.cfg.body_seconds
                status, headers, body = self.route(environ)
            except HTTPError as err:
                obj = {"error": err.message}
                if err.result:
                    obj["result"] = err.result
                obj.update(err.extra)
                extra = []
                if err.retry_after:
                    obj["retryAfter"] = err.retry_after
                    extra.append(("Retry-After", str(err.retry_after)))
                status, headers, body = _json(err.status, obj, extra)
            except OSError as exc:
                if getattr(exc, "errno", None) in (28, 122):
                    log.warning("storage full: %s", type(exc).__name__)
                    status, headers, body = _json(
                        503, {"error": "the service's storage is full: no space left on device",
                              "result": "infra_failure"},
                        [("Retry-After", str(self.cfg.retry_after_seconds))])
                else:
                    log.error("unhandled %s\n%s", type(exc).__name__,
                              "".join(traceback.format_tb(exc.__traceback__)).rstrip())
                    status, headers, body = _json(500, {"error": "internal error",
                                                        "result": "infra_failure"})
            except Exception as exc:
                # The type and the stack only: an exception's message could quote
                # what was uploaded.
                log.error("unhandled %s\n%s", type(exc).__name__,
                          "".join(traceback.format_tb(exc.__traceback__)).rstrip())
                status, headers, body = _json(500, {"error": "internal error",
                                                    "result": "infra_failure"})
            headers = headers + COMMON_HEADERS + [("Content-Length", str(len(body)))]
            start_response("%d %s" % (status, STATUS_TEXT.get(status, "")), headers)
            return [body]
        finally:
            with self.active_lock:
                self.active -= 1

    def route(self, environ):
        method = environ["REQUEST_METHOD"]
        path = environ.get("PATH_INFO", "/")
        if path in self.static:
            if method != "GET":
                raise HTTPError(405, "method not allowed")
            body, ctype = self.static[path]
            return 200, [("Content-Type", ctype)], body
        if path == "/healthz":
            return 200, [("Content-Type", "text/plain; charset=utf-8")], b"ok\n"
        if path == "/readyz":
            return self._ready()
        if path == "/contact":
            if method == "GET":
                return self.contact.page()
            self._require(method, "POST", environ)
            return self.contact_form(environ)
        if path == "/contact/sent":
            self._require(method, "GET", environ)
            page = contact_mod.sent_page(environ.get("QUERY_STRING", ""))
            if page is None:
                raise HTTPError(404, "not found")
            return page
        if path == "/auth/login":
            self._require(method, "POST", environ)
            return self.login(environ)
        if path == "/auth/invite":
            self._require(method, "POST", environ)
            return self.accept_invite(environ)
        if path == "/auth/logout":
            self._require(method, "POST", environ)
            token = self._token(environ)
            self.sessions.drop(token)
            return _json(200, {"ok": True}, [("Set-Cookie", self._cookie("", 0))])
        if path.startswith("/api/shared/"):
            self._require(method, "GET", environ)
            return self.shared(path[len("/api/shared/"):])
        if path.startswith("/api/"):
            auth = self._auth(environ)
            if auth is None:
                raise HTTPError(401, "log in first")
            if auth.via == "token" and (method, path) not in TOKEN_ROUTES:
                raise HTTPError(403, "an API token can run evaluations and read the status "
                                     "and the history; log in for this")
            return self.api_route(auth, method, path, environ)
        raise HTTPError(404, "not found")

    def contact_form(self, environ):
        """What the form sent. A refusal is a page as well: a person reads it."""
        try:
            raw = _body(environ, _length(environ, contact_mod.MAX_BODY, want="application/x-www-form-urlencoded"))
        except HTTPError as err:
            return self.contact.refused(err.status, err.message)
        return self.contact.post(raw)

    def _ready(self):
        ready, checks, reasons = self.readiness.report()
        body = {"status": "ready" if ready else "not ready", "ready": ready, "checks": checks}
        if reasons:
            body["reasons"] = reasons
            return _json(503, body, [("Retry-After", str(self.cfg.retry_after_seconds))])
        return _json(200, body)

    def shared(self, page_id):
        """What a check's public page shows, to anyone with its link: nothing that names the account, a file or an algorithm."""
        entry = self.history.shared(page_id) or {}
        check = next((s for s in entry.get("steps", []) if s["tool"] == tools.VALIDATE and "failedRows" in s), None)
        if check is None:
            raise HTTPError(404, "There is no such page. The check may have been deleted, or is no longer shared.")
        return _json(200, {**{k: entry[k] for k in ("date", "sha256", "answersSha256", "toolCommit") if k in entry},
                           "conforms": check.get("exit") == 0, "notMet": check["failedRows"]})

    def synthetic_check(self):
        """A built-in synthetic evaluation for monitoring; no history or ledger row."""
        if not self.sandbox.usable:
            return {"result": tools.INFRA_FAILURE, "error": "the sandbox is not available"}
        cbom = (b'{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":'
                b'{"component":{"type":"application","name":"synthetic"}}}')
        try:
            steps = tools.run_pipeline(self.toolset, self.sandbox, cbom, None,
                                       history_mod.today_utc().isoformat(),
                                       self.cfg.step_timeout_seconds, self.cfg.tmp_dir or None)
        except tools.NoSpace:
            return {"result": tools.INFRA_FAILURE, "error": "storage full"}
        outcome = tools.classify(steps)
        return {"result": outcome.result, "steps": [s.get("tool") for s in steps]}

    def api_route(self, auth, method, path, environ):
        name = auth.name
        if path == "/api/ready":
            return self._ready()
        if path == "/api/status":
            self._require(method, "GET", environ)
            return _json(200, self.status(auth))
        if path == "/api/evaluate":
            self._require(method, "POST", environ)
            return self.evaluate(auth, environ)
        if path == "/api/history":
            if method == "GET":
                q = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""))
                page = self._query_int(q, "page", 0, 0, 100000)
                per_page = self._query_int(q, "per_page", 100, 1, 1000)
                if "date" in q:
                    date = q["date"][-1]
                    if not history_mod.DATE.match(date):
                        raise HTTPError(422, "date must be YYYY-MM-DD", "input_rejected")
                    data = self.history.page(name, page, per_page, date)
                    return _json(200, {"entries": data["entries"]} if data["total"] == 0 else data)
                if self.history.list(name) == []:
                    return _json(200, {"entries": []})
                return _json(200, self.history.page(name, page, per_page))
            self._require(method, "DELETE", environ)
            deleted = self.history.delete(name)
            self.idempotency.forget_findings(name)
            return _json(200, {"deleted": deleted})
        if path == "/api/history/daily":
            self._require(method, "GET", environ)
            return _json(200, {"days": self.history.daily(name)})
        if path == "/api/history/export":
            self._require(method, "GET", environ)
            return _json(200, {"entries": self.history.list(name)},
                         [("Content-Disposition", 'attachment; filename="history.json"')])
        if path.startswith("/api/history/"):
            raw = path[len("/api/history/"):]
            if raw.endswith("/share"):
                self._require(method, "DELETE" if method == "DELETE" else "POST", environ)
                page = self.history.share(name, raw[:-len("/share")], method == "POST")
                if page is None:
                    raise HTTPError(404, "no such evaluated check", "input_rejected")
                return _json(200, {"share": page or None})
            self._require(method, "DELETE", environ)
            if not re.fullmatch(r"[0-9]{1,9}|r[0-9a-f]{24}", raw):
                raise HTTPError(400, "a history row is named by its number or its request id", "input_rejected")
            if not self.history.delete_one(name, int(raw) if raw.isdigit() else raw):
                raise HTTPError(404, "no such history row", "input_rejected")
            return _json(200, {"deleted": 1})
        if path == "/api/account/password":
            self._require(method, "POST", environ)
            return self.change_password(auth, environ)
        if path.startswith("/api/account/two-step/") and path.rsplit("/", 1)[1] in ("start", "confirm", "stop"):
            self._require(method, "POST", environ)
            return self.two_step(auth, path.rsplit("/", 1)[1], environ)
        if path in ("/api/account", "/api/account/consent"):
            if path == "/api/account/consent":
                self._require(method, "POST", environ)
                body = read_json(environ, 4096)
                if set(body) != {"version"}:
                    raise HTTPError(400, "send {\"version\": ...}", "input_rejected")
                try:
                    self.accounts.consent(name, body["version"])
                except ValueError as exc:
                    raise HTTPError(422, str(exc), "input_rejected") from None
                return _json(200, {"account": self._account_view(name)})
            if method == "GET":
                return _json(200, {"account": self._account_view(name),
                                   "twoStep": users.two_step(self.cfg.users_file, name),
                                   "termsVersion": legal_mod.TERMS_VERSION,
                                   "billingEnabled": self.cfg.billing})
            if method in ("PATCH", "POST"):
                self._require(method, method, environ)
                body = read_json(environ, 4096)
                allowed = {"company", "location", "country", "purpose", "retentionDays"}
                if not body or set(body) - allowed:
                    raise HTTPError(400, "send only company, location, country, purpose or retentionDays",
                                    "input_rejected")
                try:
                    if "retentionDays" in body:
                        self.accounts.set_retention(name, body["retentionDays"])
                        self.history.purge(retention_map=self.accounts.retention_map())
                    profile = {k: v for k, v in body.items() if k != "retentionDays"}
                    if profile:
                        self.accounts.update_profile(name, profile)
                except (ValueError, TypeError) as exc:
                    raise HTTPError(422, str(exc), "input_rejected") from None
                return _json(200, {"account": self._account_view(name)})
            if method == "DELETE":
                self._require(method, "DELETE", environ)
                return self._close_account(auth)
            raise HTTPError(405, "method not allowed", "input_rejected")
        if path == "/api/ledger":
            self._require(method, "GET", environ)
            self._account_view(name)
            return _json(200, {
                "rows": self.ledger.list(name),
                "daily": self.ledger.daily(name),
                "chargedTotal": self.ledger.charged_total(name),
                "billingEnabled": self.cfg.billing,
            })
        if path == "/api/products":
            if method == "GET":
                return _json(200, {"products": self.products.list(name)})
            self._require(method, "POST", environ)
            body = read_json(environ, 4096)
            if set(body) != {"name"}:
                raise HTTPError(400, "send {\"name\": ...}", "input_rejected")
            try:
                rec = self.products.create(name, body["name"])
            except ValueError as exc:
                raise HTTPError(422, str(exc), "input_rejected") from None
            return _json(200, {"product": rec})
        if path.startswith("/api/products/"):
            rest = path[len("/api/products/"):]
            if rest.endswith("/history") and method == "GET":
                pid = rest[:-len("/history")]
                if self.products.get(name, pid) is None:
                    raise HTTPError(404, "no such product for this account", "input_rejected")
                return _json(200, {"entries": [e for e in self.history.list(name)
                                               if e.get("productId") == pid]})
            if "/" in rest:
                raise HTTPError(404, "not found")
            self._require(method, "DELETE", environ)
            if not self.products.delete(name, rest):
                raise HTTPError(404, "no such product for this account", "input_rejected")
            return _json(200, {"deleted": True})
        if path == "/api/tokens":
            if method == "POST":  # a session only: TOKEN_ROUTES has no such route
                self._require(method, "POST", environ)
                try:
                    token, token_id = self.accounts.add_token(name, read_json(environ, 1024).get("label"))
                except ValueError as exc:
                    raise HTTPError(422, str(exc), "input_rejected") from None
                return _json(200, {"token": token, "id": token_id})
            self._require(method, "GET", environ)
            return _json(200, {"tokens": self.accounts.tokens_list(name)})
        if path.startswith("/api/tokens/"):
            if method not in ("DELETE", "POST"):
                raise HTTPError(405, "method not allowed", "input_rejected")
            self._require(method, method, environ)
            rest = path[len("/api/tokens/"):]
            if rest.endswith("/revoke"):
                rest = rest[:-len("/revoke")]
                try:
                    self.accounts.revoke_token(name, rest)
                except KeyError:
                    raise HTTPError(404, "no such token for this account", "input_rejected") from None
                return _json(200, {"revoked": True})
            if rest.endswith("/delete"):
                rest = rest[:-len("/delete")]
                try:
                    self.accounts.delete_token(name, rest)
                except KeyError:
                    raise HTTPError(404, "no such token for this account", "input_rejected") from None
                return _json(200, {"deleted": True})
            self._require(method, "DELETE", environ)
            try:
                self.accounts.delete_token(name, rest)
            except KeyError:
                raise HTTPError(404, "no such token for this account", "input_rejected") from None
            return _json(200, {"deleted": True})
        raise HTTPError(404, "not found")

    def _query_int(self, query, key, default, low=0, high=1000):
        if key not in query:
            return default
        value = query[key][-1]
        if not value.isdigit() or not (low <= int(value) <= high):
            raise HTTPError(400, "%s must be an integer from %d to %d" % (key, low, high),
                            "input_rejected")
        return int(value)

    def _account_view(self, name):
        rec = self.accounts.ensure(name)
        view = {k: v for k, v in rec.items()
                if k in ("company", "location", "country", "purpose", "plan", "plan", "retentionDays",
                         "termsVersion", "consentedAt", "active", "screening", "created", "deleted")}
        balance = self.accounts.balance(name)
        view["plan"] = rec.get("plan") or "beta"
        view["creditsRemaining"] = balance["creditsLeft"]
        view["allowanceLeft"] = balance["allowanceLeft"]
        view["monthlyAllowance"] = balance["monthlyAllowance"]
        view["month"] = balance["month"]
        view["available"] = balance["available"]
        view["billingEnabled"] = self.cfg.billing
        return view

    def _close_account(self, auth):
        name = auth.name
        deleted = close_account(name, self.cfg, self.accounts, self.history, self.products, self.idempotency)
        self.sessions.drop_account(name)
        return _json(200, {"closed": True, "historyDeleted": deleted})

    # --------------------------------------------------------------- helpers
    def _require(self, method, want, environ):
        if method != want:
            raise HTTPError(405, "method not allowed")
        if want != "GET":
            # A browser names the origin of a request in Sec-Fetch-Site; only a
            # request from this page (or typed by the user) is taken.
            site = environ.get("HTTP_SEC_FETCH_SITE")
            if site not in (None, "same-origin", "none"):
                raise HTTPError(403, "cross-site request")

    def _token(self, environ):
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(environ.get("HTTP_COOKIE", ""))
        except http.cookies.CookieError:
            return None
        morsel = jar.get(self.cookie)
        return morsel.value if morsel else None

    def _auth(self, environ):
        """The session's user, or an API token's account. A request that
        sends Authorization is judged by it alone."""
        header = environ.get("HTTP_AUTHORIZATION")
        if header is not None:
            scheme, _, value = header.partition(" ")
            if scheme.lower() != "bearer":
                return None
            found = self.accounts.token_account(value.strip())
            return Auth(found[0], "token", found[1]) if found else None
        name, mark = self.sessions.find(self._token(environ)) or (None, None)
        if name and mark != self.mark(name):
            self.sessions.drop_account(name)    # the operator removed the account, or its password changed
            return None
        return Auth(name, "session") if name else None

    def mark(self, name):
        return users.mark(self.cfg.users_file, name)

    def _cookie(self, value, max_age):
        parts = ["%s=%s" % (self.cookie, value), "Path=/", "HttpOnly", "SameSite=Strict",
                 "Max-Age=%d" % max_age]
        if self.cfg.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def files_problem(self):
        """None when the files every request reads can be read, or why not."""
        try:
            users.load(self.cfg.users_file)
        except (OSError, ValueError) as exc:
            return "the users file cannot be read (%s)" % type(exc).__name__
        return self.accounts.check_readable()

    # ---------------------------------------------------------------- routes
    def login(self, environ):
        body = read_json(environ, 4096)
        name, password = body.get("name"), body.get("password")
        if not (isinstance(name, str) and isinstance(password, str)
                and users.NAME_RE.match(name)):
            raise HTTPError(401, "wrong name or password")
        mark = self.mark(name)
        self._check_password(name, password)
        self._second_step(name, body)
        self.sessions.drop(self._token(environ))    # this browser's earlier session, if it had one
        return self._logged_in(name, mark)

    def _second_step(self, name, body):
        """Nothing without two-step login; with it, body's code. For each request that ends in a new session."""
        if users.two_step(self.cfg.users_file, name):
            if body.get("code") is None:
                raise HTTPError(401, "enter the code from your authenticator app", extra={"needsCode": True})
            self._check_code(name, body["code"])

    def _check_code(self, name, code):
        """After the password. A wrong code counts as a failed login, so six digits cannot be tried at will."""
        # shortcut: the count is in memory, so a restart of the service gives five more tries; keep it in a file when
        # restarts can be caused from outside.
        if not self.throttle.allowed(name):
            raise HTTPError(429, "too many failed logins; try again later")
        if not users.use_code(self.cfg.users_file, name, code):
            self.throttle.failed(name)
            raise HTTPError(401, "wrong code; wait for the next one", extra={"needsCode": True})

    def two_step(self, auth, action, environ):
        """Two-step login: start (the current password -> a new key), confirm (a code of that key), stop (both)."""
        name, body = auth.name, read_json(environ, 4096)
        if action == "confirm":
            secret = self.enrolling.pop(name, None)
            if secret is None or not users.turn_on(self.cfg.users_file, name, secret, body.get("code")):
                raise HTTPError(422, "the code does not match; start again and enter the code shown then", "input_rejected")
            self.sessions.drop_account(name)
            return self._logged_in(name)
        self._check_password(name, body.get("current"))
        if action == "start":
            if users.two_step(self.cfg.users_file, name):
                raise HTTPError(422, "two-step login is on already", "input_rejected")
            secret = self.enrolling[name] = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
            return _json(200, {"secret": secret, "uri": "otpauth://totp/CBOM%%20Profile%%20Check:%s?secret=%s&issuer="
                                                        "CBOM%%20Profile%%20Check" % (name, secret)})
        self._check_code(name, body.get("code"))
        users.turn_off(self.cfg.users_file, name)
        self.sessions.drop_account(name)
        return self._logged_in(name)

    def _check_password(self, name, password):
        if not (isinstance(password, str) and 0 < len(password) <= users.MAX_LENGTH):
            raise HTTPError(401, "wrong name or password")
        if not self.throttle.allowed(name):
            raise HTTPError(429, "too many failed logins; try again later")
        # Each check of a password takes about 32 MiB (scrypt), so only a
        # few run at once, whoever sends them.
        if not self.logins.acquire(timeout=self.cfg.login_wait_seconds):
            raise HTTPError(503, "too many logins at once; try again shortly", "limit",
                            self.cfg.retry_after_seconds)
        try:
            ok = users.check(self.cfg.users_file, name, password)
        finally:
            self.logins.release()
        if not ok:
            self.throttle.failed(name)
            raise HTTPError(401, "wrong name or password")

    def change_password(self, auth, environ):
        body = read_json(environ, 4096)
        mark = self.mark(auth.name)
        self._check_password(auth.name, body.get("current"))
        why = users.problem(auth.name, body.get("new"))
        if why:
            raise HTTPError(422, why, "input_rejected")
        self._second_step(auth.name, body)
        mark = users.set_password(self.cfg.users_file, auth.name, body["new"], since=mark)
        if mark is None:
            raise HTTPError(409, "the account was changed at the same time; log in and try again")
        self.sessions.drop_account(auth.name)
        return self._logged_in(auth.name, mark)

    def accept_invite(self, environ):
        body = read_json(environ, 4096)
        name, token, password = body.get("name"), body.get("token"), body.get("password")
        why = users.problem(name, password)
        if why:
            raise HTTPError(422, why, "input_rejected")
        if not (isinstance(name, str) and isinstance(token, str) and users.NAME_RE.match(name)
                and users.accept(self.cfg.users_file, name, token, password)):
            raise HTTPError(401, "this link has been used or has ended; ask for a new one")
        self.sessions.drop_account(name)
        return self._logged_in(name)

    def _logged_in(self, name, mark=None):
        self.throttle.succeeded(name)
        self.accounts.ensure(name)
        token = self.sessions.create(name, mark or self.mark(name))
        return _json(200, {"name": name},
                     [("Set-Cookie", self._cookie(token, self.cfg.session_max_seconds))])

    def status(self, auth):
        view = self._account_view(auth.name)
        balance = self.accounts.balance(auth.name)
        usable, why = self.accounts.usable(auth.name)
        out = {
            "name": auth.name,
            "auth": auth.via,
            "toolCommit": self.toolset.commit,
            "toolFiles": self.toolset.files,
            "toolFilesSha256": self.toolset.files_sha256,
            "sandbox": {"mode": self.sandbox.mode, "detail": self.sandbox.detail,
                        "network": self.sandbox.info.get("network"),
                        "landlock": self._landlock_status()},
            "limits": {"cbomBytes": self.cfg.max_cbom_bytes,
                       "answersBytes": self.cfg.max_answers_bytes,
                       "stepTimeoutSeconds": self.cfg.step_timeout_seconds,
                       "parallelRuns": self.cfg.max_parallel_runs,
                       "runsPerAccount": self.cfg.max_runs_per_account,
                       "queuedRuns": self.cfg.max_queued_runs},
            "retentionDays": view.get("retentionDays", self.cfg.retention_days),
            "idempotencyHours": self.cfg.idempotency_hours,
            "account": {"plan": view.get("plan"), "creditsRemaining": view.get("creditsRemaining"),
                        "available": view.get("available"), "termsVersion": view.get("termsVersion"),
                        "billingEnabled": self.cfg.billing, "usable": usable, "reason": why},
            "billing": {"enabled": self.cfg.billing},
        }
        if self.cfg.billing:
            out["billing"].update(balance)
            out["billing"]["ledgerRetentionDays"] = self.cfg.ledger_retention_days
        return out

    def _landlock_status(self):
        found = self.sandbox.info.get("landlock")
        if not found:
            return None
        out = dict(found)
        if "readOnly" in out:
            # The tools directory and the schema are named as such, not by
            # where they are here.
            names = {os.path.realpath(self.toolset.dir): "the pinned pkic/cbom tools",
                     self.toolset.schema_dir: "the CycloneDX 2.0 schema pinned by pkic/cbom"}
            out["readOnly"] = [names.get(p, p) for p in out["readOnly"]]
        return out

    def _decode(self, value, limit, what, strict=False):
        """The bytes of a base64 JSON file, and the object they parse to.
        strict also refuses an object that repeats a key and the non-standard
        constants NaN, Infinity and -Infinity."""
        raw = self._raw(value, limit, what)
        hooks = ({"object_pairs_hook": _unique_keys, "parse_constant": _no_constant}
                 if strict else {})
        try:
            doc = json.loads(raw.decode("utf-8"), **hooks)
        except _Strict as exc:
            raise HTTPError(422, "%s: %s" % (what, exc), "input_rejected") from None
        except RecursionError:
            raise HTTPError(422, "%s is nested too deeply (the nesting is too deep)"
                            % what, "input_rejected") from None
        except (UnicodeDecodeError, ValueError):
            raise HTTPError(422, "%s is not a JSON file in UTF-8" % what, "input_rejected") from None
        if self.cfg.max_json_depth and _max_depth(doc, self.cfg.max_json_depth):
            raise HTTPError(422, "%s is nested too deeply (the nesting is too deep)" % what,
                            "input_rejected")
        if not isinstance(doc, dict):
            raise HTTPError(422, "%s is not a JSON object" % what, "input_rejected")
        return raw, doc

    def _raw(self, value, limit, what):
        if not isinstance(value, str):
            raise HTTPError(400, "%s: expected a base64 string" % what, "input_rejected")
        if len(value) > (limit + 2) * 4 // 3 + 4:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit), "limit")
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPError(400, "%s: not base64" % what, "input_rejected") from None
        if len(raw) > limit:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit), "limit")
        return raw

    def _upload(self, body):
        """The CBOM's bytes and specVersion and the bytes of the answers file
        and the policy (or None), each checked before any tool runs."""
        if set(body) - UPLOAD or "cbom" not in body:
            raise HTTPError(400, UPLOAD_SHAPE, "input_rejected")
        product_id = None
        pfield = None
        for field in ("product", "productId"):
            if field in body:
                if pfield is None:
                    pfield = (field, body[field])
                elif body[field] != pfield[1]:
                    raise HTTPError(400, "product and productId disagree", "input_rejected")
        if pfield is not None:
            pid = pfield[1]
            if not isinstance(pid, str):
                raise HTTPError(404, "no such product for this account", "input_rejected")
            product_id = pid
        cbom_raw, cbom = self._decode(body["cbom"], self.cfg.max_cbom_bytes, "the CBOM")
        if "CycloneDX" not in (cbom.get("bomFormat"), cbom.get("specFormat")):
            raise HTTPError(422, "the CBOM is not a CycloneDX document", "input_rejected")
        spec = cbom.get("specVersion")
        if spec not in SPEC_VERSIONS:
            raise HTTPError(422, "specVersion must be one of %s" % ", ".join(SPEC_VERSIONS),
                            "input_rejected")
        _validate_cbom_shape(cbom)
        answers_raw = None
        if body.get("answers") is not None:
            answers_raw, _ = self._decode(body["answers"], self.cfg.max_answers_bytes,
                                          "the answers file", strict=True)
        policy_raw = None
        if body.get("policy") is not None:
            policy_raw, policy = self._decode(body["policy"], self.cfg.max_answers_bytes, "the policy", strict=True)
            try:
                policies.check(policy, self.toolset.path(tools.POLICY))
            except ValueError as exc:
                raise HTTPError(422, "the policy: %s" % exc, "input_rejected") from None
        return cbom_raw, answers_raw, policy_raw, product_id

    def _busy(self, refused):
        return HTTPError(refused.status, refused.message, refused.result, refused.retry_after)

    # ------------------------------------------------------------- a run
    def evaluate(self, auth, environ):
        retry = self.cfg.retry_after_seconds
        blocked = self.readiness.before_run()
        if blocked is not None:
            name, problem = blocked
            message = {"stopping": "the service is restarting; send the request again shortly",
                       "data": "the service's data volume is nearly full, so nothing is run; "
                               "try again later",
                       "tmp": "the service's temporary area is full, so nothing is run; "
                              "try again shortly"}.get(name, problem)
            raise HTTPError(503, message, "infra_failure", retry)
        ok, why = self.accounts.usable(auth.name)
        if not ok:
            raise HTTPError(403, why, "input_rejected")
        if not self.rate.allowed(auth.name):
            raise HTTPError(429, "this account is sending evaluations too quickly; try again later",
                            "limit", retry)
        try:
            key = idempotency.parse_key(environ.get("HTTP_IDEMPOTENCY_KEY"))
        except ValueError as exc:
            raise HTTPError(400, str(exc), "input_rejected") from None
        length = _length(environ, self.cfg.max_body_bytes, "limit")
        if key is not None:
            try:
                first = self.idempotency.begin(auth.name, key)
            except idempotency.InProgress:
                raise HTTPError(409, "a request with this Idempotency-Key is still running",
                                "limit", retry) from None
            if first is not None:
                return self._replay(first, _read(environ, length, "input_rejected"))
        try:
            return self._run(auth, key, environ, length)
        finally:
            if key is not None:
                self.idempotency.finish(auth.name, key)  # lets the key go, if still held
            if self.accounts.closed(auth.name):
                forget_account(auth.name, self.history, self.products, self.idempotency)

    def wait_runs(self, timeout=None):
        return self.queue.wait_idle(timeout if timeout is not None else 0)

    def _replay(self, first, body):
        """The answer to a retry: the first request's summary, nothing run."""
        if set(body) - UPLOAD or "cbom" not in body:
            raise HTTPError(400, UPLOAD_SHAPE, "input_rejected")
        sent = [_sha256(self._raw(body[f], limit, what)) if f == "cbom" or body.get(f) is not None else None
                for f, limit, what in (("cbom", self.cfg.max_cbom_bytes, "the CBOM"),
                                       ("answers", self.cfg.max_answers_bytes, "the answers file"),
                                       ("policy", self.cfg.max_answers_bytes, "the policy"))]
        if "sha256" in first and [first.get(k) for k in ("sha256", "answersSha256", "policySha256")] != sent:
            raise HTTPError(422, "this Idempotency-Key was used for a different upload in the "
                                 "last %d hours" % self.cfg.idempotency_hours, "input_rejected")
        out = {"result": first["result"], "replayed": True, "requestId": first["request"],
               "at": first["at"]}
        for k in ("sha256", "answersSha256", "policySha256", "history"):
            if k in first:
                out[k] = first[k]
        if first["result"] != tools.EVALUATED:
            out["error"] = ("this repeats request %s, whose result was %s; its output is not "
                            "kept" % (first["request"], first["result"]))
        return _json(first["status"], out, [("X-Request-Id", first["request"])])

    def _run(self, auth, key, environ, length):
        name, retry = auth.name, self.cfg.retry_after_seconds
        request_id = "r" + secrets.token_hex(12)
        reserved = ticket = None
        try:
            try:
                self.accounts.reserve(name)
                reserved = name
            except accounts_mod.NoEvaluationsLeft as exc:
                raise HTTPError(402, "no evaluations left for this account: this month's "
                                     "allowance is used and no unexpired credits are left",
                                "input_rejected", extra={"balance": exc.balance}) from None
            try:
                ticket = self.queue.admit(name)
                self.queue.wait(ticket)
            except Refused as refused:
                raise self._busy(refused) from None
            # Only now, holding a run slot, is the upload read.
            cbom_raw, answers_raw, policy_raw, product_id = self._upload(
                _read(environ, length, "input_rejected"))
            if product_id is not None:
                known = [p["id"] for p in self.products.list(name) if product_id in (p["id"], p["name"])]
                if not known:
                    raise HTTPError(404, "no such product for this account; make it on the page first", "input_rejected")
                product_id = known[-1]
            sha = {"sha256": _sha256(cbom_raw)}
            if answers_raw is not None:
                sha["answersSha256"] = _sha256(answers_raw)
            if policy_raw is not None:
                sha["policySha256"] = _sha256(policy_raw)
            if product_id is not None:
                sha["productId"] = product_id
            if key is not None and any(v in key.lower() for v in sha.values()):
                raise HTTPError(400, "the Idempotency-Key must not hold the SHA-256 of an "
                                     "upload: the key is kept in the billing ledger", "input_rejected")
            fingerprint = _sha256(cbom_raw + b"\0" + (answers_raw or b"")
                                  + b"\0" + (policy_raw or b"") + b"\0" + self.toolset.commit.encode("utf-8"))
            duplicate = self.recent.duplicate(name, fingerprint)
            if duplicate:
                self.accounts.release(name)
                reserved = None
            date = history_mod.today_utc().isoformat()
            steps, abandoned = self._pipeline(environ, cbom_raw, answers_raw, policy_raw, date)
            del cbom_raw, answers_raw, policy_raw
            if abandoned:
                log.info("evaluation %s: client disconnected, run abandoned", request_id)
                return _json(503, {"error": "client disconnected; the run was not counted",
                                   "abandoned": True, "result": "limit"})
            result = self._finish(auth, key, request_id, date, sha, steps, bill=not duplicate)
            try:
                tag = json.loads(result[2]).get("result")
            except (ValueError, TypeError, IndexError):
                tag = None
            if tag == tools.EVALUATED and not duplicate:
                self.recent.remember(name, fingerprint)
            return result
        finally:
            if ticket is not None:
                self.queue.release(ticket)
            if reserved is not None:
                self.accounts.release(reserved)

    def _pipeline(self, environ, cbom_raw, answers_raw, policy_raw, date):
        """Run the tools in a worker so a client disconnect can stop them."""
        done = threading.Event()
        state = {}
        group = tools.CancelGroup()

        def work():
            tools.set_cancel_group(group)
            try:
                state["steps"] = tools.run_pipeline(
                    self.toolset, self.sandbox, cbom_raw, answers_raw, date,
                    self.cfg.step_timeout_seconds, self.cfg.tmp_dir or None, policy_raw)
            except BaseException as exc:
                state["exc"] = exc
            finally:
                tools.set_cancel_group(None)
                done.set()

        threading.Thread(target=work, name="evaluation", daemon=True).start()
        abandoned = False
        while not done.is_set():
            if _client_gone(environ):
                abandoned = True
                group.cancel()
                done.wait(2.0)
                break
            done.wait(0.05)
        exc = state.get("exc")
        if exc is not None and not abandoned:
            if isinstance(exc, tools.NoSpace):
                log.warning("evaluation: no space for the run's directory")
                raise HTTPError(503, "the service's temporary area is full, so nothing was run; "
                                     "try again shortly", "infra_failure", self.cfg.retry_after_seconds)
            if isinstance(exc, OSError) and getattr(exc, "errno", None) in (28, 122):
                raise HTTPError(503, "the service's storage is full: no space left on device",
                                "infra_failure", self.cfg.retry_after_seconds)
            raise exc
        return state.get("steps", []), abandoned

    def _finish(self, auth, key, request_id, date, sha, steps, bill=True,
                forced_result=None, abandon=False, remember_key=True):
        """Keep the run's record, charge it, and answer."""
        name, retry = auth.name, self.cfg.retry_after_seconds
        if forced_result is not None:
            result = forced_result
            outcome = tools.Outcome(result, None, "the client disconnected", limit=None)
            unassessable = False
        else:
            outcome = tools.classify(steps)
            result = outcome.result
            unassessable = False
            if result == tools.EVALUATED and _no_interfaces(steps):
                result = tools.INPUT_REJECTED
                unassessable = True
        head = dict(sha, date=date, toolCommit=self.toolset.commit)
        line = {"result": result, "request": request_id, "key": key, "via": auth.ledger_via}
        log.info("evaluation %s: %s", request_id, result)
        previous = None
        if sha.get("productId") and _comparable(result, steps):
            previous = next((e for e in reversed(self.history.list(name)) if e.get("productId") == sha["productId"]
                             and _comparable(e.get("result"), e.get("steps") or [])), None)
        try:
            entry = self.history.add(name, dict(head, result=result, requestId=request_id,
                                                 steps=tools.history_steps(steps)))
            if key is not None and remember_key and not abandon:
                self.idempotency.finish(name, key, dict(
                    sha, request=request_id, status=RESULT_STATUS[result], result=result,
                    at=iso(self.idempotency.clock()), history=entry))
            charge, balance = self.accounts.settle(name, line, bill=bill)
        except OSError as exc:
            log.error("evaluation %s: its record could not be written (%s)", request_id,
                      type(exc).__name__)
            try:
                self.accounts.settle(name, dict(line, result=tools.INFRA_FAILURE), bill=False)
            except OSError:
                pass
            raise HTTPError(503, "the run finished, but the service could not keep its record "
                                 "(its data volume is full or cannot be written); it is not "
                                 "counted; try again later",
                            "infra_failure", retry,
                            extra={"requestId": request_id, **head}) from None
        body = dict(head, result=result, requestId=request_id, history=entry)
        if previous is not None:
            body["previous"] = previous     # the history entry of the product's last check the validator read
        if self.cfg.billing:
            body["charge"], body["balance"] = charge, balance
        headers = [("X-Request-Id", request_id)]
        if abandon:
            body.update(error="client disconnected; the run was not counted", abandoned=True)
            return _json(503, body, headers)
        refused = tools.refused_input(steps)
        if refused is not None and not unassessable and forced_result is None:
            body.update(error=refused, tool=tools.SCANNER, exit=steps[-1]["exit"])
            return _json(422, body, headers)
        if unassessable:
            body["unassessable"] = True
            body["assessment"] = ("the CBOM declares no interface, which the profile requires; "
                                  "nothing about an interface was assessed, and the run is not counted")
        if result == tools.EVALUATED:
            body["steps"] = self._shown(steps)
            return _json(200, body, headers)
        step = outcome.step
        if step is not None:
            body.update(error=outcome.message(self.cfg.step_timeout_seconds), tool=step["tool"],
                        exit=step.get("exit"))
        if result == tools.LIMIT:
            body["limit"] = outcome.limit
        if result == tools.INFRA_FAILURE:
            body["retryAfter"] = retry
            headers.append(("Retry-After", str(retry)))
        body["steps"] = self._shown(steps, step if bill else None)
        if result == tools.INFRA_FAILURE and step is not None and step.get("_noSpace"):
            body["error"] = "the service's storage is full: no space left on device"
            return _json(503, body, headers)
        if result == tools.INFRA_FAILURE and step is not None and step.get("_stopped"):
            return _json(503, body, headers)
        return _json(200, body, headers)

    def _shown(self, steps, only=None):
        """The steps as returned: as the tools printed them. With only (a run
        that is not counted, with billing on), the other steps' output is not
        returned, just their exit status."""
        out = []
        for s, public in zip(steps, tools.public_steps(steps)):
            if "args" in public:
                public["args"] = tools.display_args(self.toolset, public["args"])
            if only is not None and s is not only:
                public = {k: public[k] for k in ("tool", "args", "exit", "timedOut", "truncated")
                          if k in public}
                public["outputWithheld"] = True
            out.append(public)
        return out

    # ------------------------------------------------------------- shutdown
    def drain(self, server):
        """Stop: refuse new runs and those waiting, let the running ones end
        within CBOM_HOST_SHUTDOWN_GRACE_SECONDS, then stop their tools (those
        runs answer 503 "infra_failure", not counted) and let their answers
        be sent."""
        self.stopping.set()
        self.queue.stop()
        if server is not None:
            server.shutdown()
        if not self.queue.wait_idle(self.cfg.shutdown_grace_seconds):
            stopped = tools.CHILDREN.stop_all()
            log.info("shutdown: stopped %d running tool%s", stopped, "" if stopped == 1 else "s")
            self.queue.wait_idle(5)
        # The answers already made are sent before the process ends.
        if server is not None and hasattr(server, "wait_answered"):
            server.wait_answered(2)
        else:
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                with self.active_lock:
                    if self.active == 0:
                        break
                time.sleep(0.02)
        log.info("shutdown: done")


class _Strict(ValueError):
    pass


def _unique_keys(pairs):
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise _Strict("the key %s appears twice in one object" % json.dumps(key)[:80])
        seen.add(key)
    return dict(pairs)


def _no_constant(name):
    raise _Strict("%s is not JSON" % name)


# Kept here for the code that imports them from this module.
Handler = httpd.Handler
ThreadingServer = httpd.ThreadingServer
make_server = httpd.make_server


def build(cfg=None):
    cfg = cfg or config_mod.from_env()
    toolset = tools.Toolset(cfg.tools_dir, cfg.tool_commit)
    sandbox = tools.Sandbox.detect(cfg.allow_no_sandbox, read_only=toolset.read_only,
                                   protect=[cfg.data_dir, cfg.users_file],
                                   tmp_root=cfg.tmp_dir or None)
    return App(cfg, toolset, sandbox)


def purge(app):
    removed = app.history.purge()
    if removed:
        log.info("history: %d entries past %d days removed", removed, app.cfg.retention_days)
    removed = app.contact.messages.purge()
    if removed:
        log.info("contact: %d messages past %d months removed", removed, contact_mod.KEEP_MONTHS)
    app.idempotency.purge()
    for month in app.ledger.purge():
        log.info("ledger: %s removed (past %d days)", month, app.cfg.ledger_retention_days)


def _every(seconds, step):
    """A loop for the background; an error is logged, and the next round runs."""
    def run(stop):
        while not stop.wait(seconds):
            try:
                step()
            except Exception as exc:
                log.warning("a background step failed (%s)", type(exc).__name__)
    return run


def http_server(app):
    return httpd.http_server(app, app.cfg.bind, app.cfg.port, app.cfg.max_connections,
                             app.cfg.retry_after_seconds)


def serve(app, ready=None):
    httpd.serve(app, http_server(app), ready=ready, background=[
        _every(24 * 3600, lambda: purge(app)),
        # An ended session leaves the file within a minute, also when nobody uses the service.
        _every(60, lambda: app.sessions.expire(app.mark))])


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(message)s")
    app = build()
    purge(app)
    log.info("pkic/cbom tools at commit %s (files sha256 %s)", app.toolset.commit,
             app.toolset.files_sha256)
    log.info("sandbox: %s: %s", app.sandbox.mode, app.sandbox.detail)
    log.info("billing: %s", "on" if app.cfg.billing else "off")
    if not users.load(app.cfg.users_file):
        log.info("no users yet; add one with: python -m host.users add <name>")
    log.info("listening on %s:%d", app.cfg.bind, app.cfg.port)
    serve(app)
