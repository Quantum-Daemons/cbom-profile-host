"""SIGTERM: stop taking requests, let running runs end within the grace
period, stop the rest (answered 503, not counted), and exit."""

import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase, b64

from host import tools, users

import test_results


def sleeper(seconds):
    """A run_pipeline whose one step is a real child that sleeps."""
    def run(toolset, sandbox, cbom, spec, answers, date, timeout, tmp_root=None, policy_bytes=None):
        work = tempfile.mkdtemp(dir=tmp_root)
        try:
            script = os.path.join(work, "tool.py")
            with open(script, "w") as fh:
                fh.write("import time\ntime.sleep(%d)\n" % seconds)
            r = tools.run_child(sandbox, [sys.executable, "-I", "-B", "-c", tools.RUN_TOOL,
                                          tools.STATUS_FD, script], work, timeout)
            return [dict(r, tool=tools.VALIDATE, args=["cbom.json"])]
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return run


class DrainTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"shutdown_grace_seconds": 1, "max_parallel_runs": 1,
                        "max_queued_runs": 1}

    def setUp(self):
        super().setUp()
        users.save(self.cfg.users_file, {n: users.hash_password(PASSWORD, n=2 ** 12)
                                         for n in (NAME, "other")})
        helpers.sign_up(self.app.accounts, "other")
        self.addCleanup(tools.CHILDREN.reset)

    def test_a_run_past_the_grace_period_is_stopped_and_answered_503(self):
        cookies = {n: self.login(n) for n in (NAME, "other")}
        out = {}

        def post(name):
            out[name] = self.request("POST", "/api/evaluate",
                                     {"cbom": b64(helpers.CBOM_20), "answers": None},
                                     cookie=cookies[name])

        with mock.patch.object(tools, "run_pipeline", side_effect=sleeper(30)):
            running = threading.Thread(target=post, args=(NAME,))
            running.start()
            for _ in range(200):
                if tools.CHILDREN.count():
                    break
                time.sleep(0.02)
            waiting = threading.Thread(target=post, args=("other",))
            waiting.start()
            for _ in range(200):
                if self.app.queue.counts()["waiting"]:
                    break
                time.sleep(0.02)
            t0 = time.monotonic()
            with self.assertLogs("cbom-profile-host", "INFO") as logs:
                self.app.drain(None)
            took = time.monotonic() - t0
            running.join(10)
            waiting.join(10)
        self.assertLess(took, 4)
        self.assertIn("stopped 1 running tool", "\n".join(logs.output))
        status, headers, data = out[NAME]
        self.assertEqual((status, data["result"]), (503, "infra_failure"), data)
        self.assertIn("service was stopping", data["error"])
        self.assertEqual(headers["Retry-After"], "10")
        self.assertEqual(data["history"]["result"], "infra_failure")
        # The one that waited for a slot is told to come back; nothing ran.
        status, _, data = out["other"]
        self.assertEqual((status, data["result"]), (503, "infra_failure"))
        self.assertIn("restarting", data["error"])
        # And a new one is refused at once.
        status, _, data = self.request("POST", "/api/evaluate",
                                       {"cbom": b64(helpers.CBOM_20), "answers": None},
                                       cookie=cookies[NAME])
        self.assertEqual((status, data["result"]), (503, "infra_failure"))
        self.assertEqual(os.listdir(self.tmp_dir), [])


class SigtermTests(unittest.TestCase):
    """The real server process, with the real sandbox and tools."""

    def start(self, grace):
        helpers.require_sandbox(self)
        self.root = tempfile.mkdtemp(prefix="cph-stop-")
        self.addCleanup(shutil.rmtree, self.root, True)
        data = os.path.join(self.root, "data")
        self.tmp = os.path.join(self.root, "tmp")
        os.mkdir(self.tmp)
        users.save(os.path.join(data, "users.json"), {NAME: users.hash_password(PASSWORD, n=2 ** 12)})
        port_file = os.path.join(self.root, "port")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CBOM_HOST_DATA_DIR": data,
               "CBOM_HOST_PORT": "0", "CBOM_HOST_COOKIE_SECURE": "0",
               "CBOM_HOST_TMP_DIR": self.tmp, "CBOM_HOST_SHUTDOWN_GRACE_SECONDS": str(grace)}
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", os.path.join(helpers.REPO, "tests", "audit_server.py"),
             os.path.join(self.root, "events"), port_file], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(self._kill)
        for _ in range(400):
            if os.path.exists(port_file):
                break
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read().decode())
            time.sleep(0.05)
        self.port = int(helpers.read_text(port_file))

    def _kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.proc.stderr.close()

    def call(self, method, path, body=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        try:
            data = json.loads(raw)
        except ValueError:
            data = {"raw": raw[:300].decode("latin-1"), "error": "not JSON"}
        return resp.status, resp.headers, data

    def slow_run(self):
        status, headers, _ = self.call("POST", "/auth/login", {"name": NAME, "password": PASSWORD})
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        helpers.sign_up_over_http(self.call, cookie)
        scan, answers = test_results.slow_scan()
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.call(
            "POST", "/api/evaluate", {"cbom": b64(scan), "answers": b64(answers)}, cookie)))
        t.start()
        for _ in range(400):
            if os.listdir(self.tmp):
                break
            time.sleep(0.02)
        time.sleep(0.3)
        return t, out

    def test_idle_it_exits_at_once(self):
        self.start(grace=8)
        t0 = time.monotonic()
        self.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.proc.wait(5), 0)
        self.assertLess(time.monotonic() - t0, 3)

    def test_a_run_that_ends_within_the_grace_period_is_answered(self):
        self.start(grace=20)
        t, out = self.slow_run()
        self.proc.send_signal(signal.SIGTERM)
        t.join(60)
        status, _, data = out["r"]
        self.assertEqual((status, data.get("result")), (200, "evaluated"), data)
        self.assertEqual(self.proc.wait(10), 0)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_a_run_past_the_grace_period_is_stopped(self):
        self.start(grace=0)
        t, out = self.slow_run()
        t0 = time.monotonic()
        self.proc.send_signal(signal.SIGTERM)
        t.join(30)
        status, headers, data = out["r"]
        self.assertEqual((status, data["result"]), (503, "infra_failure"), data.get("error"))
        self.assertIn("Retry-After", headers)
        self.assertEqual(self.proc.wait(10), 0)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(os.listdir(self.tmp), [])


if __name__ == "__main__":
    unittest.main()
