"""Shared test helpers: a server on 127.0.0.1 in a thread, and a client."""

import base64
import dataclasses
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from host import accounts as accounts_mod, config, server, tools, users  # noqa: E402

FIXTURES = os.path.join(REPO, "tests", "fixtures")
CBOM_17 = os.path.join(FIXTURES, "tls-lab-x25519.cdx-1.7.json")
CBOM_20 = os.path.join(FIXTURES, "pki-lab-mldsa44.cdx-2.0.json")
# scanner_to_profile.py's own fixtures, in the pinned pkic/cbom commit.
UPSTREAM_FIXTURES = os.path.join(REPO, "submodules", "pkic-cbom", "tests", "fixtures")
SCANNER_FIXTURES = os.path.join(UPSTREAM_FIXTURES, "scanner")
NAME = "tester"
PASSWORD = "a long test password"

_sandbox = None


def toolset():
    """The pinned pkic/cbom tools in the submodule."""
    return tools.Toolset(config.DEFAULT_TOOLS_DIR, "")


def sandbox():
    """The real sandbox of this machine, detected once."""
    global _sandbox
    if _sandbox is None:
        _sandbox = tools.Sandbox.detect(allow_none=False, read_only=toolset().read_only)
    return _sandbox


def landlock_abi():
    """This kernel's Landlock ABI version, 0 if it has none."""
    try:
        return tools.confine.abi()
    except tools.confine.Error:
        return 0


def require_sandbox(test):
    if sandbox().usable:
        return
    if os.environ.get("CBOM_HOST_TEST_REQUIRE_SANDBOX") == "1":
        test.fail("the network sandbox is required here: " + sandbox().detail)
    test.skipTest("no network sandbox on this machine: " + sandbox().detail)


def layers(network, landlock):
    """The real sandbox with only some of its layers: the network namespace
    (unshare), Landlock (confine.py), both or neither."""
    full = sandbox()
    return tools.Sandbox("confined", full.prefix if network else [], "test",
                         full.confine if landlock else None)


class FakeSandbox(tools.Sandbox):
    def __init__(self, mode="none"):
        super().__init__(mode, [] if mode == "none" else None, "test")


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def b64(path_or_bytes):
    raw = path_or_bytes if isinstance(path_or_bytes, bytes) else read_bytes(path_or_bytes)
    return base64.b64encode(raw).decode("ascii")


DETAILS = {"company": "Example", "location": "Tokyo", "country": "JP", "purpose": "testing"}


def sign_up(accounts, name):
    """What a person does in the Account tab before the first check."""
    accounts.ensure(name)
    accounts.update_profile(name, DETAILS)
    accounts.consent(name, accounts_mod.TERMS_VERSION)


def sign_up_over_http(call, cookie):
    """The same, as the page does it; call is (method, path, body, cookie) -> (status, ...)."""
    assert call("PATCH", "/api/account", DETAILS, cookie)[0] == 200
    assert call("POST", "/api/account/consent", {"version": accounts_mod.TERMS_VERSION}, cookie)[0] == 200


class ServerCase(unittest.TestCase):
    """Starts an App on 127.0.0.1 with its own data and temp directories."""

    sandbox_factory = staticmethod(sandbox)
    config_overrides = {}

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cph-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.tmp_dir = os.path.join(self.root, "tmp")
        os.mkdir(self.tmp_dir)
        cfg = config.from_env({
            "CBOM_HOST_DATA_DIR": os.path.join(self.root, "data"),
            "CBOM_HOST_TMP_DIR": self.tmp_dir,
            "CBOM_HOST_COOKIE_SECURE": "0",
            "CBOM_HOST_PORT": "0",
        })
        cfg = dataclasses.replace(cfg, **self.config_overrides)
        users.save(cfg.users_file, {NAME: users.hash_password(PASSWORD, n=2 ** 12)})
        self.cfg = cfg
        self.app = self.make_app(cfg)
        sign_up(self.app.accounts, NAME)
        self.httpd = server.http_server(self.app)
        self.port = self.httpd.server_address[1]
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def make_app(self, cfg, clock=None):
        toolset = tools.Toolset(cfg.tools_dir, cfg.tool_commit)
        kwargs = {"clock": clock} if clock else {}
        return server.App(cfg, toolset, self.sandbox_factory(), **kwargs)

    def request(self, method, path, body=None, cookie=None, headers=None, raw=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        h = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        if cookie:
            h["Cookie"] = cookie
        if token:
            h["Authorization"] = "Bearer " + token
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = payload
        return resp.status, resp.headers, parsed

    def login(self, name=NAME, password=PASSWORD):
        status, headers, _ = self.request("POST", "/auth/login",
                                          {"name": name, "password": password})
        self.assertEqual(status, 200)
        return headers["Set-Cookie"].split(";", 1)[0]


def verdict_steps(*tools_and_exits):
    """Steps as run_pipeline returns them, for a fake pipeline: each tool
    started and ended with the given exit status."""
    out = []
    for tool, code in tools_and_exits or (("validate_cbom.py", 0), ("evaluate_policy.py", 0)):
        out.append({"tool": tool, "args": ["cbom.json"], "exit": code, "stdout": "", "stderr": "",
                    "timedOut": False, "truncated": False, "_started": True,
                    "_exception": None, "_noSpace": False})
    return out
