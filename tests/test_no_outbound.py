"""The server process makes no outbound connection, at start-up or during a run."""

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import helpers
from helpers import CBOM_17, NAME, PASSWORD, SCANNER_FIXTURES, b64

from host import users


class NoOutboundTests(unittest.TestCase):
    def setUp(self):
        helpers.require_sandbox(self)
        self.root = tempfile.mkdtemp(prefix="cph-audit-")
        self.addCleanup(shutil.rmtree, self.root, True)
        data = os.path.join(self.root, "data")
        users.save(os.path.join(data, "users.json"), {NAME: users.hash_password(PASSWORD, n=2 ** 12)})
        self.events = os.path.join(self.root, "events.txt")
        port_file = os.path.join(self.root, "port")
        open(self.events, "w").close()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CBOM_HOST_DATA_DIR": data,
               "CBOM_HOST_PORT": "0", "CBOM_HOST_COOKIE_SECURE": "0",
               "CBOM_HOST_TMP_DIR": self.root}
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", os.path.join(helpers.REPO, "tests", "audit_server.py"),
             self.events, port_file], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(self._stop)
        for _ in range(200):
            if os.path.exists(port_file):
                break
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read().decode())
            time.sleep(0.05)
        self.port = int(helpers.read_text(port_file))

    def _stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stderr.close()

    def call(self, method, path, body=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        return resp.status, resp.headers, data

    def test_no_network_call_from_the_server(self):
        status, headers, _ = self.call("POST", "/auth/login", {"name": NAME, "password": PASSWORD})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        helpers.sign_up_over_http(self.call, cookie)
        status, _, data = self.call("POST", "/api/evaluate", {"cbom": b64(CBOM_17), "answers": None},
                                    cookie)
        self.assertEqual(status, 200, data)
        self.assertEqual(len(data["steps"]), 4)
        # With an answers file, scanner_to_profile.py runs as well.
        status, _, data = self.call("POST", "/api/evaluate", {
            "cbom": b64(os.path.join(SCANNER_FIXTURES, "source-scan-1.6.cdx.json")),
            "answers": b64(os.path.join(SCANNER_FIXTURES, "answers-complete.json"))}, cookie)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["steps"][0]["tool"], "scanner_to_profile.py")
        self.call("GET", "/api/history", cookie=cookie)
        self.assertEqual(helpers.read_text(self.events), "")


class HookSeesConnectionsTests(unittest.TestCase):
    """The control: the same hook records a connection when one is made."""

    def test_the_hook_records_a_connect(self):
        with tempfile.TemporaryDirectory() as d:
            events = os.path.join(d, "e.txt")
            code = ("import sys, socket; sys.path.insert(0, %r); import audit_server; "
                    "audit_server.install(%r); s = socket.socket(); s.settimeout(1)\n"
                    "try: s.connect(('127.0.0.1', 9))\nexcept OSError: pass"
                    % (os.path.join(helpers.REPO, "tests"), events))
            subprocess.run([sys.executable, "-I", "-B", "-c", code], check=True)
            self.assertIn("socket.connect", helpers.read_text(events))


if __name__ == "__main__":
    unittest.main()
