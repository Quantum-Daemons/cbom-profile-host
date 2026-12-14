"""The HTTP server: one page, a login, and a small JSON API.

    GET    /                 the page (static HTML, JavaScript and CSS)
    GET    /healthz          "ok", for the container's health check
    POST   /auth/login       {"name", "password"} -> session cookie
    POST   /auth/logout
    GET    /api/status       tool commit, tool files, sandbox, limits
    POST   /api/evaluate     {"cbom": <base64>, "answers": <base64> | null}
                             200: the tools' steps, as they printed them;
                             422: scanner_to_profile.py refused the input,
                             with its message as it printed it
    GET    /api/history      this user's history
    DELETE /api/history      delete this user's history

Every /api/ route needs a session. The server makes no outbound connection:
nothing here opens a socket other than the listening one.
"""

import base64
import binascii
import hashlib
import http.cookies
import json
import logging
import os
import socketserver
import sys
import threading
import time
import traceback
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from . import config as config_mod
from . import history as history_mod
from . import tools, users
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
STATUS_TEXT = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
               404: "Not Found", 405: "Method Not Allowed", 411: "Length Required",
               413: "Content Too Large", 415: "Unsupported Media Type",
               422: "Unprocessable Content", 429: "Too Many Requests",
               500: "Internal Server Error", 503: "Service Unavailable"}


class HTTPError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _json(status, obj, extra=None):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    headers = [("Content-Type", "application/json; charset=utf-8")] + (extra or [])
    return status, headers, body


class App:
    def __init__(self, cfg, toolset, sandbox, clock=time.monotonic):
        self.cfg = cfg
        self.toolset = toolset
        self.sandbox = sandbox
        self.sessions = Sessions(cfg.session_idle_seconds, cfg.session_max_seconds, clock)
        self.throttle = Throttle(clock=clock)
        self.history = history_mod.History(cfg.data_dir, cfg.retention_days)
        self.runs = threading.BoundedSemaphore(cfg.max_parallel_runs)
        self.cookie = "__Host-session" if cfg.cookie_secure else "session"
        self.static = {}
        for path, (fname, ctype) in PAGES.items():
            with open(os.path.join(STATIC, fname), "rb") as fh:
                self.static[path] = (fh.read(), ctype)

    # ------------------------------------------------------------------ WSGI
    def __call__(self, environ, start_response):
        try:
            status, headers, body = self.route(environ)
        except HTTPError as err:
            status, headers, body = _json(err.status, {"error": err.message})
        except Exception as exc:
            # The type and the stack only: an exception's message could quote
            # what was uploaded.
            log.error("unhandled %s\n%s", type(exc).__name__,
                      "".join(traceback.format_tb(exc.__traceback__)).rstrip())
            status, headers, body = _json(500, {"error": "internal error"})
        headers = headers + COMMON_HEADERS + [("Content-Length", str(len(body)))]
        start_response("%d %s" % (status, STATUS_TEXT.get(status, "")), headers)
        return [body]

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
        if path == "/auth/login":
            self._require(method, "POST", environ)
            return self.login(environ)
        if path == "/auth/logout":
            self._require(method, "POST", environ)
            token = self._token(environ)
            self.sessions.drop(token)
            return _json(200, {"ok": True}, [("Set-Cookie", self._cookie("", 0))])
        if path.startswith("/api/"):
            name = self.sessions.get(self._token(environ))
            if name is None:
                raise HTTPError(401, "log in first")
            if path == "/api/status":
                self._require(method, "GET", environ)
                return _json(200, self.status(name))
            if path == "/api/evaluate":
                self._require(method, "POST", environ)
                return self.evaluate(name, environ)
            if path == "/api/history":
                if method == "GET":
                    return _json(200, {"entries": self.history.list(name)})
                self._require(method, "DELETE", environ)
                return _json(200, {"deleted": self.history.delete(name)})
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

    def _cookie(self, value, max_age):
        parts = ["%s=%s" % (self.cookie, value), "Path=/", "HttpOnly", "SameSite=Strict",
                 "Max-Age=%d" % max_age]
        if self.cfg.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def _body(self, environ, limit):
        ctype = environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise HTTPError(415, "send application/json")
        length = environ.get("CONTENT_LENGTH", "")
        if not length.isdigit():
            raise HTTPError(411, "a Content-Length is required")
        if int(length) > limit:
            raise HTTPError(413, "the request is larger than %d bytes" % limit)
        raw = environ["wsgi.input"].read(int(length))
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            raise HTTPError(400, "the request is not JSON") from None
        if not isinstance(body, dict):
            raise HTTPError(400, "the request is not a JSON object")
        return body

    # ---------------------------------------------------------------- routes
    def login(self, environ):
        body = self._body(environ, 4096)
        name, password = body.get("name"), body.get("password")
        if not (isinstance(name, str) and isinstance(password, str)
                and users.NAME_RE.match(name) and 0 < len(password) <= 1024):
            raise HTTPError(401, "wrong name or password")
        if not self.throttle.allowed(name):
            raise HTTPError(429, "too many failed logins; try again later")
        if not users.check(self.cfg.users_file, name, password):
            self.throttle.failed(name)
            raise HTTPError(401, "wrong name or password")
        self.throttle.succeeded(name)
        token = self.sessions.create(name)
        return _json(200, {"name": name},
                     [("Set-Cookie", self._cookie(token, self.cfg.session_max_seconds))])

    def status(self, name):
        return {
            "name": name,
            "toolCommit": self.toolset.commit,
            "toolFiles": self.toolset.files,
            "toolFilesSha256": self.toolset.files_sha256,
            "sandbox": {"mode": self.sandbox.mode, "detail": self.sandbox.detail,
                        "network": self.sandbox.info.get("network"),
                        "landlock": self._landlock_status()},
            "limits": {"cbomBytes": self.cfg.max_cbom_bytes,
                       "answersBytes": self.cfg.max_answers_bytes,
                       "stepTimeoutSeconds": self.cfg.step_timeout_seconds},
            "retentionDays": self.cfg.retention_days,
        }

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
        if not isinstance(value, str):
            raise HTTPError(400, "%s: expected a base64 string" % what)
        if len(value) > (limit + 2) * 4 // 3 + 4:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit))
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPError(400, "%s: not base64" % what) from None
        if len(raw) > limit:
            raise HTTPError(413, "%s is larger than %d bytes" % (what, limit))
        hooks = ({"object_pairs_hook": _unique_keys, "parse_constant": _no_constant}
                 if strict else {})
        try:
            doc = json.loads(raw.decode("utf-8"), **hooks)
        except _Strict as exc:
            raise HTTPError(422, "%s: %s" % (what, exc)) from None
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise HTTPError(422, "%s is not a JSON file in UTF-8" % what) from None
        if not isinstance(doc, dict):
            raise HTTPError(422, "%s is not a JSON object" % what)
        return raw, doc

    def evaluate(self, name, environ):
        if not self.sandbox.usable:
            raise HTTPError(503, "the sandbox is not available, so nothing is run")
        body = self._body(environ, self.cfg.max_body_bytes)
        if set(body) - {"cbom", "answers"} or "cbom" not in body:
            raise HTTPError(400, "send {\"cbom\": ..., \"answers\": ... or null}")
        cbom_raw, cbom = self._decode(body["cbom"], self.cfg.max_cbom_bytes, "the CBOM")
        if "CycloneDX" not in (cbom.get("bomFormat"), cbom.get("specFormat")):
            raise HTTPError(422, "the CBOM is not a CycloneDX document")
        spec = cbom.get("specVersion")
        if spec not in SPEC_VERSIONS:
            raise HTTPError(422, "specVersion must be one of %s" % ", ".join(SPEC_VERSIONS))
        answers_raw = None
        if body.get("answers") is not None:
            answers_raw, _ = self._decode(body["answers"], self.cfg.max_answers_bytes,
                                          "the answers file", strict=True)
        del body, cbom
        if not self.runs.acquire(timeout=30):
            raise HTTPError(503, "busy; try again shortly")
        try:
            date = history_mod.today_utc().isoformat()
            steps = tools.run_pipeline(self.toolset, self.sandbox, cbom_raw, spec, answers_raw,
                                       date, self.cfg.step_timeout_seconds,
                                       self.cfg.tmp_dir or None)
        finally:
            self.runs.release()
        head = {"sha256": hashlib.sha256(cbom_raw).hexdigest(), "date": date,
                "toolCommit": self.toolset.commit}
        if answers_raw is not None:
            head["answersSha256"] = hashlib.sha256(answers_raw).hexdigest()
        entry = self.history.add(name, dict(head, steps=tools.history_steps(steps)))
        for s in steps:
            if "args" in s:
                s["args"] = tools.display_args(self.toolset, s["args"])
        refused = tools.refused_input(steps)
        if refused is not None:
            # The converter's own message, unchanged; nothing else of the run
            # is returned or kept.
            return _json(422, dict(head, error=refused, tool=tools.SCANNER,
                                   exit=steps[-1]["exit"], history=entry))
        return _json(200, dict(head, steps=steps, history=entry))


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


class Handler(WSGIRequestHandler):
    """Logs the method, the path without its query, and the status; nothing of
    a request's body or headers."""

    timeout = 60
    server_version = "cbom-profile-host"
    sys_version = ""

    def log_request(self, code="-", size="-"):
        path = self.path.split("?", 1)[0]
        log.info("%s %s %s", self.command, path[:200], code)

    def log_error(self, *args):
        log.info("request error")

    def log_message(self, *args):
        pass


class ThreadingServer(socketserver.ThreadingMixIn, WSGIServer):
    daemon_threads = True

    def server_bind(self):
        # http.server's own server_bind looks up the host's name with
        # socket.getfqdn, which can send a DNS query. This server makes no
        # outbound call, so it binds without the lookup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
        self.setup_environ()


def build(cfg=None):
    cfg = cfg or config_mod.from_env()
    toolset = tools.Toolset(cfg.tools_dir, cfg.tool_commit)
    sandbox = tools.Sandbox.detect(cfg.allow_no_sandbox, read_only=toolset.read_only,
                                   protect=[cfg.data_dir, cfg.users_file],
                                   tmp_root=cfg.tmp_dir or None)
    return App(cfg, toolset, sandbox)


def _purge_daily(app, stop):
    while not stop.wait(24 * 3600):
        removed = app.history.purge()
        if removed:
            log.info("history: %d entries past %d days removed", removed, app.cfg.retention_days)


def serve(app, ready=None):
    server = make_server(app.cfg.bind, app.cfg.port, app, server_class=ThreadingServer,
                         handler_class=Handler)
    stop = threading.Event()
    threading.Thread(target=_purge_daily, args=(app, stop), daemon=True).start()
    if ready:
        ready(server)
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(message)s")
    app = build()
    removed = app.history.purge()
    log.info("pkic/cbom tools at commit %s (files sha256 %s)", app.toolset.commit,
             app.toolset.files_sha256)
    log.info("sandbox: %s: %s", app.sandbox.mode, app.sandbox.detail)
    if removed:
        log.info("history: %d entries past %d days removed", removed, app.cfg.retention_days)
    if not users.load(app.cfg.users_file):
        log.info("no users yet; add one with: python -m host.users add <name>")
    log.info("listening on %s:%d", app.cfg.bind, app.cfg.port)
    serve(app)
