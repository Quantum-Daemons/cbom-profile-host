import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

import helpers
from helpers import ServerCase, b64

from host import tools

CONNECT = r"""
import errno, json, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    print(json.dumps({"connected": True}))
except OSError as e:
    print(json.dumps({"connected": False, "errno": errno.errorcode.get(e.errno)}))
try:
    socket.getaddrinfo("example.org", 443)
    print(json.dumps({"resolved": True}))
except OSError:
    print(json.dumps({"resolved": False}))
"""


class ChildNetworkTests(unittest.TestCase):
    def setUp(self):
        helpers.require_sandbox(self)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.5)
        self.addCleanup(self.listener.close)
        self.port = self.listener.getsockname()[1]
        self.work = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, self.work)

    def run_connect(self, sandbox):
        r = tools.run_child(sandbox, [sys.executable, "-I", "-c", CONNECT, str(self.port)],
                            self.work, 20)
        self.assertEqual(r["exit"], 0, r["stderr"])
        return [json.loads(line) for line in r["stdout"].splitlines()]

    def accepted(self):
        try:
            conn, _ = self.listener.accept()
            conn.close()
            return True
        except socket.timeout:
            return False

    def test_the_child_cannot_connect_even_to_this_host(self):
        result = self.run_connect(helpers.sandbox())
        self.assertEqual(result[0], {"connected": False, "errno": "ENETUNREACH"})
        self.assertEqual(result[1], {"resolved": False})
        self.assertFalse(self.accepted())

    def test_the_same_child_without_the_sandbox_does_connect(self):
        # The control: the test above means something only if this connects.
        result = self.run_connect(helpers.FakeSandbox("none"))
        self.assertEqual(result[0], {"connected": True})
        self.assertTrue(self.accepted())

    def test_the_child_is_limited(self):
        r = tools.run_child(helpers.sandbox(), [sys.executable, "-I", "-c",
                                                "import resource;print(resource.getrlimit(resource.RLIMIT_AS)[0])"],
                            self.work, 20)
        if tools.shutil.which("prlimit"):
            self.assertEqual(r["stdout"].strip(), "2147483648")

    def test_a_child_past_its_timeout_is_stopped(self):
        r = tools.run_child(helpers.sandbox(), [sys.executable, "-I", "-c",
                                                "import time; time.sleep(30)"], self.work, 1)
        self.assertTrue(r["timedOut"])
        self.assertIsNone(r["exit"])


class DetectTests(unittest.TestCase):
    def test_without_unshare_runs_are_refused_unless_allowed(self):
        real = tools.shutil.which
        with mock.patch.object(tools.shutil, "which",
                               side_effect=lambda n: None if n == "unshare" else real(n)):
            refused = tools.Sandbox.detect(allow_none=False)
            allowed = tools.Sandbox.detect(allow_none=True)
        self.assertEqual(refused.mode, "unavailable")
        self.assertFalse(refused.usable)
        self.assertIn("refused", refused.detail)
        self.assertEqual(allowed.mode, "none")
        self.assertIn("CBOM_HOST_ALLOW_NO_SANDBOX=1", allowed.detail)
        with self.assertRaises(RuntimeError):
            tools.run_child(refused, [sys.executable, "-c", "pass"], tempfile.gettempdir(), 5)

    def test_a_namespace_with_a_network_is_not_taken_for_a_sandbox(self):
        # An "unshare" that changes nothing: the probe sees this host's network.
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "unshare")
            with open(fake, "w") as fh:
                fh.write('#!/bin/sh\nwhile [ "${1#-}" != "$1" ]; do shift; done\nexec "$@"\n')
            os.chmod(fake, 0o755)
            real = tools.shutil.which
            with mock.patch.object(tools.shutil, "which",
                                   side_effect=lambda n: fake if n == "unshare" else real(n)):
                self.assertEqual(tools.Sandbox.detect(allow_none=False).mode, "unavailable")


class NoSandboxServerTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("unavailable"))

    def test_the_server_refuses_to_run_and_says_why(self):
        cookie = self.login()
        status, _, data = self.request("POST", "/api/evaluate",
                                       {"cbom": b64(helpers.CBOM_20), "answers": None}, cookie=cookie)
        self.assertEqual(status, 503)
        self.assertIn("sandbox", data["error"])
        status, _, data = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(data["sandbox"]["mode"], "unavailable")


if __name__ == "__main__":
    unittest.main()
