"""The HTTP server: one page, a login, and a small JSON API.

    GET    /                 the page (static HTML, JavaScript and CSS)
    GET    /healthz          "ok" while the process answers (liveness)
    GET    /readyz           200 when a run would run as promised, else 503
                             (host/readiness.py)
    POST   /auth/login       {"name", "password"} -> session cookie
    POST   /auth/logout
    GET    /api/status       tool commit, tool files, sandbox, limits, billing
    POST   /api/evaluate     {"cbom": <base64>, "answers": <base64> | null};
                             optional header Idempotency-Key
    GET    /api/history      this user's history
    DELETE /api/history      delete this user's history (a session only)

Every /api/ route needs a session, or an API token (Authorization: Bearer)
for GET /api/status, POST /api/evaluate and GET /api/history.

A run's answer carries its result type (host.tools.RESULTS) and a request id:

    200  evaluated        the tools' steps, as they printed them
    422  input_refused    a converter refused the input: its message as printed
    502  tool_error       a tool ended with an uncaught exception, an
                          undocumented exit status or a signal
    413  limit            the step timeout or a resource limit stopped a tool
    503  infrastructure   the service could not run or record it (Retry-After)

and a request refused before any tool runs gets 400, 402 (no evaluations
left, with billing on), 409 (the same Idempotency-Key is running), 411, 413,
415, 422 (result "rejected"), or 429 and 503 with Retry-After (result
"busy", or "infrastructure" when the service is not ready).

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
import secrets
import sys
import threading
import time
import traceback

from . import accounts as accounts_mod
from . import config as config_mod
from . import history as history_mod
from . import httpd, idempotency, tools, users
from .ledger import Ledger, iso, utc_now
from .readiness import Readiness
from .runs import Refused, RunQueue
from .sessions import Sessions, Throttle

log = logging.getLogger("cbom-profile-host")

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PAGES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/static/app.css": ("app.css", "text/css; charset=utf-8"),
         "/static/flow.svg": ("flow.svg", "image/svg+xml; charset=utf-8")}
SPEC_VERSIONS = ("1.6", "1.7", "2.0")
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
STATUS_TEXT = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 402: "Payment Required",
               403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
               409: "Conflict", 411: "Length Required", 413: "Content Too Large",
               415: "Unsupported Media Type", 422: "Unprocessable Content",
               429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
               503: "Service Unavailable"}
# The status of a run's answer, by its result type.
RESULT_STATUS = {tools.EVALUATED: 200, tools.INPUT_REFUSED: 422, tools.TOOL_ERROR: 502,
                 tools.LIMIT: 413, tools.INFRASTRUCTURE: 503}
TOKEN_ROUTES = {("GET", "/api/status"), ("POST", "/api/evaluate"), ("GET", "/api/history")}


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


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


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
        self.toolset = toolset
        self.sandbox = sandbox
        self.sessions = Sessions(cfg.session_idle_seconds, cfg.session_max_seconds, clock)
        self.throttle = Throttle(clock=clock)
        self.history = history_mod.History(cfg.data_dir, cfg.retention_days)
        self.queue = RunQueue(cfg.max_parallel_runs, cfg.max_runs_per_account,
                              cfg.max_queued_runs, cfg.queue_wait_seconds,
                              cfg.retry_after_seconds, clock)
        self.logins = threading.BoundedSemaphore(cfg.max_parallel_logins)
        self.idempotency = idempotency.Idempotency(cfg.data_dir, cfg.idempotency_hours, wall)
        self.ledger = Ledger(cfg.data_dir, cfg.ledger_retention_days, wall)
        self.accounts = accounts_mod.Accounts(cfg.data_dir, self.ledger, cfg.users_file,
                                              cfg.billing_utc_offset, wall)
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

    # ------------------------------------------------------------------ WSGI
    def __call__(self, environ, start_response):
        with self.active_lock:
            self.active += 1
        try:
            try:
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
            except Exception as exc:
                # The type and the stack only: an exception's message could quote
                # what was uploaded.
                log.error("unhandled %s\n%s", type(exc).__name__,
                          "".join(traceback.format_tb(exc.__traceback__)).rstrip())
                status, headers, body = _json(500, {"error": "internal error"})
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
            ready, checks, reasons = self.readiness.report()
            body = {"ready": ready, "checks": checks}
            if reasons:
                body["reasons"] = reasons
                return _json(503, body, [("Retry-After", str(self.cfg.retry_after_seconds))])
            return _json(200, body)
        if path == "/auth/login":
            self._require(method, "POST", environ)
            return self.login(environ)
        if path == "/auth/logout":
            self._require(method, "POST", environ)
            token = self._token(environ)
            self.sessions.drop(token)
            return _json(200, {"ok": True}, [("Set-Cookie", self._cookie("", 0))])
        if path.startswith("/api/"):
            auth = self._auth(environ)
            if auth is None:
                raise HTTPError(401, "log in first")
            if auth.via == "token" and (method, path) not in TOKEN_ROUTES:
                raise HTTPError(403, "an API token can run evaluations and read the status "
                                     "and the history; log in for this")
            if path == "/api/status":
                self._require(method, "GET", environ)
                return _json(200, self.status(auth))
            if path == "/api/evaluate":
                self._require(method, "POST", environ)
                return self.evaluate(auth, environ)
            if path == "/api/history":
                if method == "GET":
                    return _json(200, {"entries": self.history.list(auth.name)})
                self._require(method, "DELETE", environ)
                deleted = self.history.delete(auth.name)
                self.idempotency.forget_findings(auth.name)
                return _json(200, {"deleted": deleted})
        raise HTTPError(404, "not found")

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
        name = self.sessions.get(self._token(environ))
        return Auth(name, "session") if name else None

    def _cookie(self, value, max_age):
        parts = ["%s=%s" % (self.cookie, value), "Path=/", "HttpOnly", "SameSite=Strict",
                 "Max-Age=%d" % max_age]
        if self.cfg.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def _length(self, environ, limit, result=None):
        """The declared length of a JSON body, refused before reading it when
        it is over limit, missing or not JSON."""
        ctype = environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise HTTPError(415, "send application/json", result)
        length = environ.get("CONTENT_LENGTH", "")
        if not length.isdigit():
            raise HTTPError(411, "a Content-Length is required", result)
        if int(length) > limit:
            raise HTTPError(413, "the request is larger than %d bytes" % limit, result)
        return int(length)

    def _read(self, environ, length, result=None):
        raw = environ["wsgi.input"].read(length)
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            raise HTTPError(400, "the request is not JSON", result) from None
        if not isinstance(body, dict):
            raise HTTPError(400, "the request is not a JSON object", result)
        return body

    def _body(self, environ, limit, result=None):
        return self._read(environ, self._length(environ, limit, result), result)

    def files_problem(self):
        """None when the files every request reads can be read, or why not."""
        try:
            users.load(self.cfg.users_file)
        except (OSError, ValueError) as exc:
            return "the users file cannot be read (%s)" % type(exc).__name__
        if self.cfg.billing:
            return self.accounts.check_readable()
        return None

    # ---------------------------------------------------------------- routes
    def login(self, environ):
        body = self._body(environ, 4096)
        name, password = body.get("name"), body.get("password")
        if not (isinstance(name, str) and isinstance(password, str)
                and users.NAME_RE.match(name) and 0 < len(password) <= 1024):
            raise HTTPError(401, "wrong name or password")
        if not self.throttle.allowed(name):
            raise HTTPError(429, "too many failed logins; try again later")
        # Each check of a password takes about 32 MiB (scrypt), so only a
        # few run at once, whoever sends them.
        if not self.logins.acquire(timeout=self.cfg.login_wait_seconds):
            raise HTTPError(503, "too many logins at once; try again shortly", "busy",
                            self.cfg.retry_after_seconds)
        try:
            ok = users.check(self.cfg.users_file, name, password)
        finally:
            self.logins.release()
        if not ok:
            self.throttle.failed(name)
            raise HTTPError(401, "wrong name or password")
        self.throttle.succeeded(name)
        token = self.sessions.create(name)
        return _json(200, {"name": name},
                     [("Set-Cookie", self._cookie(token, self.cfg.session_max_seconds))])

    def status(self, auth):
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
            "retentionDays": self.cfg.retention_days,
            "idempotencyHours": self.cfg.idempotency_hours,
            "billing": {"enabled": self.cfg.billing},
        }
        if self.cfg.billing:
            out["billing"].update(self.accounts.balance(auth.name))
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
            raise HTTPError(422, "%s: %s" % (what, exc), "rejected") from None
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise HTTPError(422, "%s is not a JSON file in UTF-8" % what, "rejected") from None
        if not isinstance(doc, dict):
            raise HTTPError(422, "%s is not a JSON object" % what, "rejected")
        return raw, doc

    def _raw(self, value, limit, what):
        if not isinstance(value, str):
            raise HTTPError(400, "%s: expected a base64 string" % what, "rejected")
        if len(value) > (limit + 2) * 4 // 3 + 4:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit), "rejected")
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPError(400, "%s: not base64" % what, "rejected") from None
        if len(raw) > limit:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit), "rejected")
        return raw

    def _upload(self, body):
        """The CBOM's bytes and specVersion and the answers file's bytes (or
        None), each checked as before any tool runs."""
        if set(body) - {"cbom", "answers"} or "cbom" not in body:
            raise HTTPError(400, "send {\"cbom\": ..., \"answers\": ... or null}", "rejected")
        cbom_raw, cbom = self._decode(body["cbom"], self.cfg.max_cbom_bytes, "the CBOM")
        if "CycloneDX" not in (cbom.get("bomFormat"), cbom.get("specFormat")):
            raise HTTPError(422, "the CBOM is not a CycloneDX document", "rejected")
        spec = cbom.get("specVersion")
        if spec not in SPEC_VERSIONS:
            raise HTTPError(422, "specVersion must be one of %s" % ", ".join(SPEC_VERSIONS),
                            "rejected")
        answers_raw = None
        if body.get("answers") is not None:
            answers_raw, _ = self._decode(body["answers"], self.cfg.max_answers_bytes,
                                          "the answers file", strict=True)
        return cbom_raw, spec, answers_raw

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
            raise HTTPError(503, message, "infrastructure", retry)
        try:
            key = idempotency.parse_key(environ.get("HTTP_IDEMPOTENCY_KEY"))
        except ValueError as exc:
            raise HTTPError(400, str(exc), "rejected") from None
        length = self._length(environ, self.cfg.max_body_bytes, "rejected")
        if key is not None:
            try:
                first = self.idempotency.begin(auth.name, key)
            except idempotency.InProgress:
                raise HTTPError(409, "a request with this Idempotency-Key is still running",
                                "busy", retry) from None
            if first is not None:
                return self._replay(first, self._read(environ, length, "rejected"))
        try:
            return self._run(auth, key, environ, length)
        finally:
            if key is not None:
                self.idempotency.finish(auth.name, key)  # lets the key go, if still held

    def _replay(self, first, body):
        """The answer to a retry: the first request's summary, nothing run."""
        if set(body) - {"cbom", "answers"} or "cbom" not in body:
            raise HTTPError(400, "send {\"cbom\": ..., \"answers\": ... or null}", "rejected")
        cbom = _sha256(self._raw(body["cbom"], self.cfg.max_cbom_bytes, "the CBOM"))
        answers = (_sha256(self._raw(body["answers"], self.cfg.max_answers_bytes,
                                     "the answers file"))
                   if body.get("answers") is not None else None)
        if "sha256" in first and (first["sha256"], first.get("answersSha256")) != (cbom, answers):
            raise HTTPError(422, "this Idempotency-Key was used for a different upload in the "
                                 "last %d hours" % self.cfg.idempotency_hours, "rejected")
        out = {"result": first["result"], "replayed": True, "requestId": first["request"],
               "at": first["at"]}
        for k in ("sha256", "answersSha256", "history"):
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
            if self.cfg.billing:
                try:
                    self.accounts.reserve(name)
                    reserved = name
                except accounts_mod.NoEvaluationsLeft as exc:
                    raise HTTPError(402, "no evaluations left for this account: this month's "
                                         "allowance is used and no unexpired credits are left",
                                    "rejected", extra={"balance": exc.balance}) from None
            try:
                ticket = self.queue.admit(name)
                self.queue.wait(ticket)
            except Refused as refused:
                raise self._busy(refused) from None
            # Only now, holding a run slot, is the upload read.
            cbom_raw, spec, answers_raw = self._upload(self._read(environ, length, "rejected"))
            sha = {"sha256": _sha256(cbom_raw)}
            if answers_raw is not None:
                sha["answersSha256"] = _sha256(answers_raw)
            if key is not None and any(v in key.lower() for v in sha.values()):
                raise HTTPError(400, "the Idempotency-Key must not hold the SHA-256 of an "
                                     "upload: the key is kept in the billing ledger", "rejected")
            date = history_mod.today_utc().isoformat()
            try:
                steps = tools.run_pipeline(self.toolset, self.sandbox, cbom_raw, spec,
                                           answers_raw, date, self.cfg.step_timeout_seconds,
                                           self.cfg.tmp_dir or None)
            except tools.NoSpace:
                log.warning("evaluation %s: no space for the run's directory", request_id)
                raise HTTPError(503, "the service's temporary area is full, so nothing was run; "
                                     "try again shortly", "infrastructure", retry) from None
            del cbom_raw, answers_raw
            return self._finish(auth, key, request_id, date, sha, steps)
        finally:
            if ticket is not None:
                self.queue.release(ticket)
            if reserved is not None:
                self.accounts.release(reserved)

    def _finish(self, auth, key, request_id, date, sha, steps):
        """Keep the run's record, charge it, and answer."""
        name, retry = auth.name, self.cfg.retry_after_seconds
        outcome = tools.classify(steps)
        result = outcome.result
        head = dict(sha, date=date, toolCommit=self.toolset.commit)
        line = {"result": result, "request": request_id, "key": key, "via": auth.ledger_via}
        log.info("evaluation %s: %s", request_id, result)
        try:
            entry = self.history.add(name, dict(head, result=result, requestId=request_id,
                                                 steps=tools.history_steps(steps)))
            if key is not None:
                self.idempotency.finish(name, key, dict(
                    sha, request=request_id, status=RESULT_STATUS[result], result=result,
                    at=iso(self.wall()), history=entry))
            charge = balance = None
            if self.cfg.billing:
                charge, balance = self.accounts.settle(name, line)
        except OSError as exc:
            log.error("evaluation %s: its record could not be written (%s)", request_id,
                      type(exc).__name__)
            if self.cfg.billing:
                try:
                    self.accounts.settle(name, dict(line, result=tools.INFRASTRUCTURE))
                except OSError:
                    pass
            raise HTTPError(503, "the run finished, but the service could not keep its record "
                                 "(its data volume is full or cannot be written); it is not "
                                 "counted; try again later",
                            "infrastructure", retry,
                            extra={"requestId": request_id, **head}) from None
        body = dict(head, result=result, requestId=request_id, history=entry)
        if self.cfg.billing:
            body["charge"], body["balance"] = charge, balance
        headers = [("X-Request-Id", request_id)]
        if result == tools.EVALUATED:
            body["steps"] = self._shown(steps)
            return _json(200, body, headers)
        step = outcome.step
        body.update(error=outcome.message(self.cfg.step_timeout_seconds), tool=step["tool"],
                    exit=step.get("exit"))
        if result == tools.INPUT_REFUSED:
            # The converter's own message, unchanged; nothing else of the run
            # is returned or kept.
            return _json(422, body, headers)
        if result == tools.LIMIT:
            body["limit"] = outcome.limit
        if result == tools.INFRASTRUCTURE:
            body["retryAfter"] = retry
            headers.append(("Retry-After", str(retry)))
        body["steps"] = self._shown(steps, outcome.step if self.cfg.billing else None)
        return _json(RESULT_STATUS[result], body, headers)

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
        runs answer 503 "infrastructure", not counted) and let their answers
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
    app.idempotency.purge()
    for month in app.ledger.purge():
        log.info("ledger: %s removed (past %d days)", month, app.cfg.ledger_retention_days)


def _purge_daily(app):
    def run(stop):
        while not stop.wait(24 * 3600):
            purge(app)
    return run


def http_server(app):
    return httpd.http_server(app, app.cfg.bind, app.cfg.port, app.cfg.max_connections,
                             app.cfg.retry_after_seconds)


def serve(app, ready=None):
    httpd.serve(app, http_server(app), ready=ready, background=[_purge_daily(app)])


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
