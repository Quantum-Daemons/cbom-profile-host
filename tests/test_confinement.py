"""What a tool's child process can and cannot reach in the file system, and
the processes and sockets outside it, under the real sandbox."""

import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest

import helpers
from helpers import NAME, PASSWORD, ServerCase

from host import history, tools, users

# Tries each path given as an argument (a directory is listed, a file read)
# and prints what happened, by path.
REACH = r"""
import errno, json, os, sys
out = {}
for path in sys.argv[1:]:
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            with open(path, "rb") as fh:
                fh.read(1)
        out[path] = "ok"
    except OSError as e:
        out[path] = errno.errorcode.get(e.errno, str(e.errno))
print(json.dumps(out))
"""

# Tries each operation named in argv[1] (a JSON list of [name, op, args]) and
# prints what happened, by name.
DO = r"""
import errno, json, os, sys
out = {}
for name, op, args in json.loads(sys.argv[1]):
    try:
        if op == "write":
            with open(args[0], "a") as fh:
                fh.write(args[1])
        elif op == "exec":
            os.execv(args[0], args)
        else:
            getattr(os, op)(*args)
        out[name] = "ok"
    except OSError as e:
        out[name] = errno.errorcode.get(e.errno, str(e.errno))
print(json.dumps(out))
"""


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class ChildFilesTests(unittest.TestCase):
    """A data directory with a users file and a history, a temporary root with
    the child's run directory and another run's directory beside it."""

    def setUp(self):
        helpers.require_sandbox(self)
        self.root = tempfile.mkdtemp(prefix="cph-confine-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.data = os.path.join(self.root, "data")
        self.users_file = os.path.join(self.data, "users.json")
        users.save(self.users_file, {NAME: users.hash_password(PASSWORD, n=2 ** 12)})
        history.History(self.data, 365).add(NAME, {"sha256": "0" * 64, "date": "2026-12-13",
                                                   "toolCommit": "unknown", "steps": []})
        self.history_file = os.path.join(self.data, "history", NAME + ".json")
        self.tmp_root = os.path.join(self.root, "tmp")
        os.mkdir(self.tmp_root)
        self.work = tempfile.mkdtemp(prefix="run-", dir=self.tmp_root)
        self.other = tempfile.mkdtemp(prefix="run-", dir=self.tmp_root)
        self.other_cbom = os.path.join(self.other, "cbom.json")
        with open(self.other_cbom, "w") as fh:
            fh.write('{"another": "run"}')

    def child(self, code, *args, sandbox=None):
        r = tools.run_child(sandbox or helpers.sandbox(),
                            [sys.executable, "-I", "-B", "-c", code] + list(args), self.work, 20)
        self.assertEqual(r["exit"], 0, r["stderr"])
        return json.loads(r["stdout"])

    def reach(self, *paths, sandbox=None):
        return self.child(REACH, *paths, sandbox=sandbox)

    def do(self, ops):
        return self.child(DO, json.dumps(ops))

    def test_the_child_cannot_open_the_users_file_or_a_history(self):
        paths = [self.users_file, self.history_file, self.data,
                 os.path.join(self.data, "history")]
        self.assertEqual(self.reach(*paths), {p: "EACCES" for p in paths})
        # The control: the same files are there, and readable by this user.
        self.assertEqual(self.reach(*paths, sandbox=helpers.FakeSandbox("none")),
                         {p: "ok" for p in paths})

    def test_the_child_cannot_read_another_run_or_anything_else(self):
        pid = os.getpid()
        paths = [self.other_cbom, self.other, self.tmp_root, self.root,
                 os.path.join(helpers.REPO, "README.md"),
                 # Of pkic/cbom, only the tools and the schema can be read.
                 os.path.join(helpers.UPSTREAM_FIXTURES, "scanner", "answers-complete.json"),
                 os.path.dirname(helpers.toolset().schema_dir),
                 os.path.join(helpers.REPO, "host", "server.py"), tools.CONFINE,
                 "/etc/passwd", "/proc/%d/cmdline" % pid, "/proc/%d/environ" % pid,
                 "/proc/%d/fd" % pid, "/proc/self/status", "/"]
        self.assertEqual(self.reach(*paths), {p: "EACCES" for p in paths})

    def test_the_child_can_read_the_tools_and_its_python(self):
        m = helpers.config.DEFAULT_TOOLS_DIR
        schema = helpers.toolset().schema_dir
        paths = [m, os.path.join(m, tools.VALIDATE), os.path.join(m, tools.SCANNER),
                 os.path.join(m, tools.POLICY), schema,
                 os.path.join(schema, tools.SCHEMA_FILES[0]), os.path.realpath(os.__file__),
                 self.work]
        self.assertEqual(self.reach(*paths), {p: "ok" for p in paths})

    def test_the_child_reads_writes_and_removes_in_its_run_dir(self):
        w = lambda *p: os.path.join(self.work, *p)  # noqa: E731
        result = self.do([
            ["write", "write", [w("a.json"), "{}"]],
            ["rename", "rename", [w("a.json"), w("b.json")]],
            ["truncate", "truncate", [w("b.json"), 0]],
            ["mkdir", "mkdir", [w("sub")]],
            ["write in a subdirectory", "write", [w("sub", "c.json"), "x"]],
            ["unlink", "unlink", [w("sub", "c.json")]],
            ["rmdir", "rmdir", [w("sub")]],
            ["kept", "write", [w("kept.txt"), "kept"]],
        ])
        self.assertEqual(result, {k: "ok" for k in result})
        self.assertEqual(sorted(os.listdir(self.work)), ["b.json", "kept.txt"])

    def test_the_child_cannot_write_create_link_or_rename_outside(self):
        before = (sha256(self.users_file), sha256(self.history_file))
        w = os.path.join(self.work, "x")
        result = self.do([
            ["append to the users file", "write", [self.users_file, "x"]],
            ["truncate the users file", "truncate", [self.users_file, 0]],
            ["remove the history", "unlink", [self.history_file]],
            ["create in the temporary root", "write", [os.path.join(self.tmp_root, "x"), "x"]],
            ["create in another run", "write", [os.path.join(self.other, "x"), "x"]],
            ["hard-link the users file in", "link", [self.users_file, w]],
            ["symlink to the users file", "symlink", [self.users_file, w]],
            ["rename another run's file in", "rename", [self.other_cbom, w]],
            ["make a directory outside", "mkdir", [os.path.join(self.tmp_root, "d")]],
        ])
        for name, outcome in result.items():
            with self.subTest(name):
                # A link or rename across directories is refused with EXDEV.
                self.assertIn(outcome, ("EACCES", "EXDEV"))
        if helpers.landlock_abi() >= 3:
            self.assertEqual(result["truncate the users file"], "EACCES")
        self.assertEqual((sha256(self.users_file), sha256(self.history_file)), before)
        self.assertEqual(sorted(os.listdir(self.tmp_root)),
                         sorted(os.path.basename(p) for p in (self.work, self.other)))
        self.assertEqual(os.listdir(self.work), [])
        self.assertEqual(os.listdir(self.other), ["cbom.json"])

    def test_the_child_cannot_run_a_file_it_wrote(self):
        script = os.path.join(self.work, "run.sh")
        with open(script, "w") as fh:
            fh.write("#!/bin/sh\necho ran\n")
        os.chmod(script, 0o755)
        result = self.do([["exec", "exec", [script]]])
        self.assertEqual(result, {"exec": "EACCES"})


# ptrace(PTRACE_ATTACH) the process given; if that works, wait for it to stop
# and detach. Prints what the attach gave.
TRACE = r"""
import ctypes, errno, json, os, sys
pid = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
if libc.ptrace(16, pid, None, None) == 0:
    os.waitpid(pid, 0x40000000)  # __WALL
    libc.ptrace(17, pid, None, None)
    print(json.dumps({"ptrace": "attached"}))
else:
    print(json.dumps({"ptrace": errno.errorcode.get(ctypes.get_errno(), "")}))
"""

SIGNAL = r"""
import errno, json, os, signal, sys
try:
    os.kill(int(sys.argv[1]), signal.SIGTERM)
    print(json.dumps({"signal": "sent"}))
except OSError as e:
    print(json.dumps({"signal": errno.errorcode.get(e.errno, "")}))
"""


def yama_ptrace_scope():
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope") as fh:
            return int(fh.read())
    except OSError:
        return None


ABSTRACT_CONNECT = r"""
import errno, json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("\0" + sys.argv[1])
    print(json.dumps({"connect": "connected"}))
except OSError as e:
    print(json.dumps({"connect": errno.errorcode.get(e.errno, "")}))
"""


class ChildProcessesTests(unittest.TestCase):
    def setUp(self):
        helpers.require_sandbox(self)
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work, True)

    def child(self, sandbox, code, *args):
        r = tools.run_child(sandbox, [sys.executable, "-I", "-B", "-c", code] + list(args),
                            self.work, 20)
        self.assertEqual(r["exit"], 0, r["stderr"])
        return json.loads(r["stdout"])

    def victim(self):
        """A process of the same user, standing in for the server."""
        proc = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc

    def test_the_child_cannot_trace_or_signal_a_process_outside(self):
        victim = self.victim()
        self.assertEqual(self.child(helpers.sandbox(), TRACE, str(victim.pid)),
                         {"ptrace": "EPERM"})
        if helpers.landlock_abi() >= 6:
            self.assertEqual(self.child(helpers.sandbox(), SIGNAL, str(victim.pid)),
                             {"signal": "EPERM"})
        self.assertIsNone(victim.poll())

    def test_without_landlock_the_same_signal_is_sent(self):
        # The control, and the gap the scopes close: unconfined, and also in
        # the user and network namespaces alone, a signal to a process of the
        # same user goes through.
        for sandbox in (helpers.FakeSandbox("none"), helpers.layers(network=True, landlock=False)):
            with self.subTest(sandbox=sandbox.prefix):
                victim = self.victim()
                self.assertEqual(self.child(sandbox, SIGNAL, str(victim.pid)), {"signal": "sent"})
                self.assertEqual(victim.wait(10), -signal.SIGTERM)

    def test_landlock_alone_refuses_ptrace(self):
        # The user namespace refuses it too (the tracer is not in the tracee's
        # user namespace); Landlock refuses it on its own.
        victim = self.victim()
        self.assertEqual(self.child(helpers.layers(network=False, landlock=True), TRACE,
                                    str(victim.pid)), {"ptrace": "EPERM"})
        self.assertIsNone(victim.poll())

    def test_unconfined_the_same_trace_attaches(self):
        # The control for ptrace, where Yama lets a process of the same user
        # trace one that is not its descendant.
        if yama_ptrace_scope() not in (None, 0):
            self.skipTest("Yama ptrace_scope %s refuses it anyway" % yama_ptrace_scope())
        victim = self.victim()
        self.assertEqual(self.child(helpers.FakeSandbox("none"), TRACE, str(victim.pid)),
                         {"ptrace": "attached"})
        self.assertIsNone(victim.poll())

    def test_landlock_alone_refuses_an_abstract_unix_socket_outside(self):
        if helpers.landlock_abi() < 6:
            self.skipTest("Landlock ABI %d has no scopes" % helpers.landlock_abi())
        name = "cph-test-%s" % os.urandom(8).hex()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind("\0" + name)
        server.listen(1)
        self.addCleanup(server.close)
        full = helpers.sandbox()
        landlock_only = tools.Sandbox("confined", [], "test", full.confine)
        self.assertEqual(self.child(landlock_only, ABSTRACT_CONNECT, name), {"connect": "EPERM"})
        # The control: the same child, unconfined, connects.
        self.assertEqual(self.child(helpers.FakeSandbox("none"), ABSTRACT_CONNECT, name),
                         {"connect": "connected"})


class StatusShowsTheConfinementTests(ServerCase):
    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()

    def test_the_status_says_what_the_child_can_reach(self):
        cookie = self.login()
        status, _, data = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status, 200)
        sandbox = data["sandbox"]
        self.assertEqual(sandbox["mode"], "confined")
        self.assertTrue(sandbox["network"]["ok"])
        landlock = sandbox["landlock"]
        self.assertTrue(landlock["ok"])
        self.assertEqual(landlock["abi"], helpers.landlock_abi())
        self.assertIn("the pinned pkic/cbom tools", landlock["readOnly"])
        self.assertIn("the CycloneDX 2.0 schema pinned by pkic/cbom", landlock["readOnly"])
        self.assertIn(os.path.realpath(sys.executable), landlock["readOnly"])
        for path in landlock["readOnly"]:
            for secret in (self.cfg.data_dir, self.cfg.users_file, self.tmp_dir):
                self.assertFalse(os.path.realpath(secret).startswith(path.rstrip("/") + "/"),
                                 (secret, path))
        self.assertIn("Landlock ABI %d" % landlock["abi"], sandbox["detail"])
        if landlock["abi"] >= 4:
            self.assertIn("TCP bind and connect (ABI 4)", landlock["denies"])
        if landlock["abi"] >= 6:
            self.assertTrue(any("signal" in d for d in landlock["denies"]))


if __name__ == "__main__":
    unittest.main()
