import json
import os
import socket
import subprocess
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
if sys.argv[2:] == ["resolve"]:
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

    def run_connect(self, sandbox, *extra):
        r = tools.run_child(sandbox, [sys.executable, "-I", "-c", CONNECT, str(self.port)]
                            + list(extra), self.work, 20)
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
        result = self.run_connect(helpers.sandbox(), "resolve")
        # Landlock (ABI 4) refuses the connect before the namespace's route does.
        want = "EACCES" if helpers.landlock_abi() >= 4 else "ENETUNREACH"
        self.assertEqual(result[0], {"connected": False, "errno": want})
        self.assertEqual(result[1], {"resolved": False})
        self.assertFalse(self.accepted())

    def test_the_network_namespace_alone_stops_it(self):
        result = self.run_connect(helpers.layers(network=True, landlock=False))
        self.assertEqual(result[0], {"connected": False, "errno": "ENETUNREACH"})
        self.assertFalse(self.accepted())

    def test_landlock_alone_stops_it(self):
        if helpers.landlock_abi() < 4:
            self.skipTest("Landlock ABI %d has no TCP rights" % helpers.landlock_abi())
        result = self.run_connect(helpers.layers(network=False, landlock=True))
        self.assertEqual(result[0], {"connected": False, "errno": "EACCES"})
        self.assertFalse(self.accepted())

    def test_the_same_child_without_the_sandbox_does_connect(self):
        # The control: the tests above mean something only if this connects.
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


    def test_without_landlock_runs_are_refused_unless_allowed(self):
        helpers.require_sandbox(self)
        off = tools.confine.Error("Landlock is disabled in this kernel (EOPNOTSUPP)")
        with mock.patch.object(tools.confine, "abi", side_effect=off):
            refused = tools.Sandbox.detect(allow_none=False)
            allowed = tools.Sandbox.detect(allow_none=True)
        self.assertEqual(refused.mode, "unavailable")
        self.assertFalse(refused.usable)
        self.assertIn("Landlock is disabled", refused.detail)
        self.assertIn("refused", refused.detail)
        self.assertFalse(refused.info["landlock"]["ok"])
        self.assertTrue(refused.info["network"]["ok"])  # the other layer alone is not enough
        self.assertEqual(allowed.mode, "none")
        self.assertIsNone(allowed.confine)
        self.assertIn("CBOM_HOST_ALLOW_NO_SANDBOX=1", allowed.detail)
        self.assertIn("no Landlock", allowed.detail)

    def test_a_landlock_abi_below_3_is_refused(self):
        with mock.patch.object(tools.confine, "abi", return_value=2):
            refused = tools.Sandbox.detect(allow_none=False)
        self.assertEqual(refused.mode, "unavailable")
        self.assertIn("truncate", refused.detail)

    def test_a_launcher_that_does_not_confine_is_not_taken_for_a_sandbox(self):
        # A confine.py that runs the command and restricts nothing: the
        # start-up probe reaches what it must not.
        helpers.require_sandbox(self)
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "confine.py")
            with open(fake, "w") as fh:
                fh.write("import os, sys\na = sys.argv[1:]\ni = a.index('--')\n"
                         "os.execv(a[i + 1], a[i + 1:])\n")
            users_file = os.path.join(d, "users.json")
            with open(users_file, "w") as fh:
                fh.write("{}")
            with mock.patch.object(tools, "CONFINE", fake):
                sandbox = tools.Sandbox.detect(allow_none=False, protect=[users_file])
        self.assertEqual(sandbox.mode, "unavailable")
        self.assertIn("not enforced as expected", sandbox.detail)
        self.assertIn(users_file + ": reached", sandbox.detail)

    def test_a_protected_path_inside_a_readable_tree_is_refused(self):
        helpers.require_sandbox(self)
        with tempfile.TemporaryDirectory() as d:
            sandbox = tools.Sandbox.detect(allow_none=False, read_only=[d],
                                           protect=[os.path.join(d, "data")])
        self.assertEqual(sandbox.mode, "unavailable")
        self.assertIn("which the tools may read", sandbox.detail)

    def test_a_temporary_root_that_cannot_be_used_is_refused(self):
        sandbox = tools.Sandbox.detect(allow_none=False, tmp_root="/nonexistent/cph-test")
        self.assertEqual(sandbox.mode, "unavailable")
        self.assertIn("did not run", sandbox.detail)

    def test_the_rights_handled_at_each_abi(self):
        c = tools.confine
        self.assertEqual(c.handled(1), ((1 << 13) - 1, 0, 0))
        self.assertEqual(c.handled(2)[0], (1 << 14) - 1)  # + REFER
        self.assertEqual(c.handled(3)[0], (1 << 15) - 1)  # + TRUNCATE
        self.assertEqual(c.handled(4), ((1 << 15) - 1, 0b11, 0))  # + TCP
        self.assertEqual(c.handled(5)[0], (1 << 16) - 1)  # + IOCTL_DEV
        self.assertEqual(c.handled(6), ((1 << 16) - 1, 0b11, 0b11))  # + scopes
        self.assertEqual(c.handled(9)[0], (1 << 17) - 1)  # + RESOLVE_UNIX
        self.assertEqual(c.handled(10)[1], 0b1111)  # + UDP
        for abi in range(1, 13):
            fs = c.handled(abi)[0]
            # REFER, the symbolic links, sockets, devices and fifos are never allowed.
            for allowed in (c.READ_EXECUTE & fs, c.READ_WRITE & fs):
                self.assertEqual(allowed & ~fs, 0)
                self.assertEqual(allowed & (c.FS_REFER | c.FS_MAKE_SYM | c.FS_MAKE_SOCK
                                            | c.FS_MAKE_FIFO | c.FS_MAKE_CHAR | c.FS_MAKE_BLOCK
                                            | c.FS_IOCTL_DEV | c.FS_RESOLVE_UNIX), 0)
            self.assertEqual(c.READ_WRITE & c.FS_EXECUTE, 0)
        self.assertEqual([c._attr_size(a) for a in (1, 3, 4, 5, 6, 12)], [8, 8, 16, 16, 24, 24])

    def test_the_launcher_fails_closed(self):
        # confine.py never runs the command unconfined: a rule it cannot add
        # stops it before the command.
        helpers.require_sandbox(self)
        with tempfile.TemporaryDirectory() as d:
            for args in (["--ro", os.path.join(d, "missing")], ["--rw"], ["--what", d]):
                with self.subTest(args=args):
                    proc = subprocess.run(
                        [sys.executable, "-I", "-B", tools.CONFINE] + args
                        + ["--", sys.executable, "-I", "-c", "open('ran', 'w').close()"],
                        cwd=d, capture_output=True)
                    self.assertEqual(proc.returncode, 125, proc.stderr)
                    self.assertIn(b"the command was not run", proc.stderr)
                    self.assertFalse(os.path.exists(os.path.join(d, "ran")))


class NoSandboxServerTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("unavailable"))

    def test_the_server_refuses_to_run_and_says_why(self):
        cookie = self.login()
        with self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(helpers.CBOM_20), "answers": None},
                                           cookie=cookie)
        self.assertEqual(status, 503)
        self.assertIn("sandbox", data["error"])
        status, _, data = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(data["sandbox"]["mode"], "unavailable")


class LandlockOffServerTests(ServerCase):
    """The real detection with Landlock reported off: runs are refused, and
    the status says why."""

    @staticmethod
    def sandbox_factory():
        off = tools.confine.Error("this kernel has no Landlock (ENOSYS)")
        with mock.patch.object(tools.confine, "abi", side_effect=off):
            return tools.Sandbox.detect(allow_none=False)

    def test_runs_are_refused_and_the_status_says_why(self):
        cookie = self.login()
        with mock.patch.object(tools, "run_pipeline", side_effect=AssertionError("ran")), \
                self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(helpers.CBOM_20), "answers": None},
                                           cookie=cookie)
        self.assertEqual(status, 503)
        status, _, data = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(data["sandbox"]["mode"], "unavailable")
        self.assertEqual(data["sandbox"]["landlock"],
                         {"ok": False, "detail": "Landlock: this kernel has no Landlock (ENOSYS)"})


if __name__ == "__main__":
    unittest.main()
