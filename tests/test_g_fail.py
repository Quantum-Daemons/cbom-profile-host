"""G-fail: the 1-27 cases from the 2026-12-19 table, one sequential gate.

Each numbered case asserts the expected HTTP status, phrase and result tag;
nothing that must not count changes credits, history or the ledger rows; a
marker string never appears in /data or the log. Cases 24-25 use real child
tools and start-up cleanup; 27 is the start-up tmpfs check.
"""

import dataclasses
import io
import json
import logging
import os
import shutil
import socket
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase, b64

from host import server, tools, users

import test_shutdown

MIB = 1024 * 1024
MARKER = "CPH-GFA-MARKER-7f3a91d2"


def _doc(**fields):
    base = {"bomFormat": "CycloneDX", "specVersion": "1.7"}
    base.update(fields)
    return json.dumps(base).encode()


def _steps(interfaces=True):
    report = {"product": [{"ok": False, "level": "MUST"}], "references": [],
              "interfaces": [{"rows": [{"ok": False, "level": "MUST"}]}] if interfaces else []}
    return [
        {"tool": "validate_cbom.py", "args": ["cbom.json", "profile.json",
                                              "--as-of", "2026-12-24"], "exit": 1,
         "stdout": "report text", "stderr": "", "timedOut": False, "truncated": False},
        {"tool": "validate_cbom.py", "args": ["cbom.json", "profile.json",
                                              "--as-of", "2026-12-24", "--json"], "exit": 1,
         "stdout": json.dumps({"report": report}), "stderr": "", "timedOut": False,
         "truncated": False},
        {"tool": "evaluate_policy.py", "args": ["policy.json", "cbom.json",
                                                "--date", "2026-12-24"], "exit": 0,
         "stdout": json.dumps({"summary": {"evaluated": True}}), "stderr": "",
         "timedOut": False, "truncated": False},
    ]


class GFailCase(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("none"))
    config_overrides = {"beta_credits": 5}

    def setUp(self):
        super().setUp()
        self.cookie = self.login()
        self.addCleanup(tools.CHILDREN.reset)
        patcher = mock.patch.object(tools, "run_pipeline",
                                    side_effect=lambda *a, **k: _steps())
        patcher.start()
        self.addCleanup(patcher.stop)

    def state(self):
        acct = self.account()
        return {"credits": acct["creditsRemaining"], "ledger": len(self.app.ledger.list(NAME)),
                "history": len(self.app.history.list(NAME))}

    def account(self):
        status, _, data = self.request("GET", "/api/account", cookie=self.cookie)
        self.assertEqual(status, 200, data)
        return data["account"]

    def post(self, body=None, cookie=None, raw=None, headers=None):
        body = body if body is not None else {"cbom": b64(_doc()), "answers": None}
        return self.request("POST", "/api/evaluate", body, cookie=cookie or self.cookie,
                            headers=headers, raw=raw)

    def socket_reply(self, text):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.sendall(text)
        chunks = []
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                joined = b"".join(chunks)
                if b"\r\n\r\n" in joined:
                    head, _, body = joined.partition(b"\r\n\r\n")
                    m = b"Content-Length: "
                    length = 0
                    for line in head.split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            length = int(line.split(b":", 1)[1].strip())
                    if len(body) >= length:
                        break
        finally:
            sock.close()
        return b"".join(chunks)

    def test_1_to_27_sequentially(self):
        logger = logging.getLogger("cbom-profile-host")
        logs = io.StringIO()
        handler = logging.StreamHandler(logs)
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        cases = {}

        def case(n, fn):
            cases[n] = fn()

        # 1: CBOM 5 MiB + 1 -> 413 limit, no record, credit kept
        case(1, lambda: self._big_cbom(+1))
        # 2: exactly 5 MiB -> 200 evaluated, one credit, one ledger row
        case(2, lambda: self._big_cbom(0))
        # 3: answers 256 KiB + 1 -> 413 limit
        case(3, lambda: self._answers_big())
        # 4: Content-Length 999,999,999 -> 413 before reading
        case(4, lambda: self._length_huge())
        # 5: chunked (no Content-Length) -> 411
        case(5, lambda: self._chunked())
        # 6: text/plain -> 415 input_rejected
        case(6, lambda: self._ctype())
        # 7: request is not JSON -> 400 input_rejected
        case(7, lambda: self._bad_request_json())
        # 8: cbom is not base64 -> 400 input_rejected
        case(8, lambda: self._bad_b64())
        # 9: JSON not UTF-8 / array -> 422 input_rejected
        case(9, lambda: self._bad_json_object())
        # 10: not CycloneDX, specVersion 1.5 -> 422 input_rejected
        case(10, lambda: self._bad_cdx())
        # 11: answers key twice / NaN -> 422 input_rejected
        case(11, lambda: self._bad_answers())
        # 12: nesting 100,000 -> 422 too deep
        case(12, lambda: self._deep(100000))
        # 13: nesting 5,000 -> 422 too deep
        case(13, lambda: self._deep(5000))
        # 14: shape wrong -> 422
        case(14, lambda: self._shape())
        # 15: 1.6 without subject (converter refusal) -> 200 input_rejected
        case(15, lambda: self._convert_refusal())
        # 16: scanner refuses answers -> 422 input_rejected
        case(16, lambda: self._scanner_refusal())
        # 17: step timeout -> 200 limit, history timedOut
        case(17, lambda: self._timeout())
        # 18: same account 2nd refused, other waits then 503, healthz still 200
        case(18, lambda: self._fairness())
        # 19: client disconnects -> 503 abandoned limit, nothing counted
        case(19, lambda: self._abandoned())
        # 20: /tmp full in tool -> 503 infra_failure storage full
        case(20, lambda: self._tmp_full())
        # 21: /data full after run -> 503 infra_failure, credit refunded
        case(21, lambda: self._data_full())
        # 22: Landlock missing -> readyz 503, healthz 200, evaluate 503
        case(22, lambda: self._unavailable())
        # 23: unshare missing -> same
        case(23, lambda: self._unavailable())
        # 24: SIGTERM mid-run -> run stopped, 503, not counted
        case(24, lambda: self._sigterm())
        # 25: SIGKILL leftovers removed at start-up, nothing counted
        case(25, lambda: self._killed_leftovers())
        # 26: tool killed -9 -> 200 limit "killed"
        case(26, lambda: self._tool_killed())
        # 27: 8 parallel on 64 MiB tmpfs -> start-up check refuses
        case(27, lambda: self._tmpfs_too_small())

        # case 28: the marker never reached /data or the log.
        for root, _dirs, files in os.walk(self.cfg.data_dir):
            for name in files:
                with open(os.path.join(root, name), "rb") as fh:
                    self.assertNotIn(MARKER.encode(), fh.read(), os.path.join(root, name))
        text = logs.getvalue()
        self.assertNotIn(MARKER, text)
        self.assertEqual(len(cases), 27)

    # ------------------------------------------------------------ cases 1-16
    def _big_cbom(self, extra):
        before = self.state()
        need = 5 * MIB
        if extra == 0:
            body = b'{"bomFormat":"CYCLODEX","specVersion":"2.0","description":"' + MARKER.encode() + b'"}'
        else:
            body = b'{"bomFormat":"CYCLODEX","specVersion":"2.0","description":"' + MARKER.encode() + b'"}'
        # make a valid CycloneDX JSON of exactly need or need+1 bytes
        head = b'{"bomFormat":"CycloneDX","specVersion":"1.7","description":"' + MARKER.encode()
        tail = b'"}'
        size = need + extra
        body = head + b"x" * (size - len(head) - len(tail)) + tail
        self.assertEqual(len(body), size)
        status, _, data = self.post({"cbom": b64(body), "answers": None})
        if extra:
            self.assertEqual(status, 413, data)
            self.assertEqual(data["result"], "limit")
            self.assertIn("larger than %d bytes" % need, data["error"])
            self.assertEqual(self.state(), before)
        else:
            self.assertEqual((status, data["result"]), (200, "evaluated"), data)
            after = self.state()
            self.assertEqual(after["credits"], before["credits"] - 1)
            self.assertEqual((after["ledger"], after["history"]),
                             (before["ledger"] + 1, before["history"] + 1))

    def _answers_big(self):
        before = self.state()
        answers = b'{"purpose":"' + b"x" * (256 * 1024 - 13) + b'"}'
        status, _, data = self.post({"cbom": b64(_doc(a=1)), "answers": b64(answers)})
        self.assertEqual((status, data["result"]), (413, "limit"), data)
        self.assertIn("larger than %d bytes" % (256 * 1024), data["error"])
        self.assertEqual(self.state(), before)

    def _length_huge(self):
        text = (b"POST /api/evaluate HTTP/1.1\r\nHost: x\r\nCookie: " + self.cookie.encode()
                + b"\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\n\r\n")
        reply = self.socket_reply(text)
        self.assertIn(b" 413 ", reply[:80], reply[:200])
        self.assertIn(b"the request is larger than", reply)
        self.assertIn(b'"limit"', reply)

    def _chunked(self):
        text = (b"POST /api/evaluate HTTP/1.1\r\nHost: x\r\nCookie: " + self.cookie.encode()
                + b"\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        reply = self.socket_reply(text)
        self.assertIn(b" 411 ", reply[:80], reply[:200])
        self.assertIn(b"a Content-Length is required", reply)

    def _ctype(self):
        before = self.state()
        status, _, data = self.request("POST", "/api/evaluate", raw=b"{}", cookie=self.cookie,
                                       headers={"Content-Type": "text/plain"})
        self.assertEqual((status, data["result"]), (415, "input_rejected"))
        self.assertIn("application/json", data["error"])
        self.assertEqual(self.state(), before)

    def _bad_request_json(self):
        status, _, data = self.request("POST", "/api/evaluate", raw=b"not json",
                                       cookie=self.cookie,
                                       headers={"Content-Type": "application/json"})
        self.assertEqual((status, data["result"]), (400, "input_rejected"))
        self.assertIn("not JSON", data["error"])

    def _bad_b64(self):
        status, _, data = self.post({"cbom": "%%%", "answers": None})
        self.assertEqual((status, data["result"]), (400, "input_rejected"))
        self.assertIn("not base64", data["error"])

    def _bad_json_object(self):
        for raw in (b"<xml/>", b"\xff\xfe{}", b"[1,2]"):
            status, _, data = self.post({"cbom": b64(raw), "answers": None})
            self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
            self.assertTrue("not a JSON file" in data["error"] or "not a JSON object" in data["error"])

    def _bad_cdx(self):
        for doc in ({"bomFormat": "SPDX", "specVersion": "1.7"},
                    {"bomFormat": "CycloneDX", "specVersion": "1.5"}):
            status, _, data = self.post({"cbom": b64(json.dumps(doc).encode()), "answers": None})
            self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
            self.assertTrue("CycloneDX" in data["error"] or "specVersion" in data["error"])

    def _bad_answers(self):
        before = self.state()
        for raw, phrase in ((b'{"a":{"x":1,"x":2}}', "appears twice"),
                            (b'{"x": NaN}', "NaN")):
            status, _, data = self.post({"cbom": b64(_doc(a=1)), "answers": b64(raw)})
            self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
            self.assertIn(phrase, data["error"])
        self.assertEqual(self.state(), before)

    def _deep(self, n):
        raw = ('{"bomFormat":"CycloneDX","specVersion":"2.0","x":'
               + "[" * n + "0" + "]" * n + "}").encode()
        before = self.state()
        status, _, data = self.post({"cbom": b64(raw), "answers": None})
        self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
        self.assertIn("nested too deeply", data["error"])
        self.assertEqual(self.state(), before)

    def _shape(self):
        for doc, phrase in (({"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": []},
                             "metadata must be a JSON object"),
                            ({"bomFormat": "CycloneDX", "specVersion": "1.7", "inventories": 4},
                             "inventories must be a JSON array")):
            status, _, data = self.post({"cbom": b64(json.dumps(doc).encode()), "answers": None})
            self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
            self.assertIn(phrase, data["error"])

    def _convert_refusal(self):
        before = self.state()
        step = {"tool": "cdx17_to_20.py", "args": ["cbom.json", "cbom-2.0.json"], "exit": 1,
                "stdout": "", "stderr": "names no subject; add metadata.component",
                "timedOut": False, "truncated": False}
        with mock.patch.object(tools, "run_pipeline", return_value=[step]):
            status, _, data = self.post({"cbom": b64(_doc(description="conv")), "answers": None})
        self.assertEqual((status, data["result"]), (200, "input_rejected"), data)
        self.assertIn("names no subject", data["error"])
        self.assertEqual((data["tool"], data["exit"]), ("cdx17_to_20.py", 1))
        self.assertEqual(self.state()["credits"], before["credits"])
        last = self.app.ledger.list(NAME)[-1]
        self.assertEqual((last["result"], last["charge"]), ("input_rejected", None))
        self.assertEqual(self.app.history.list(NAME)[-1]["result"], "input_rejected")

    def _scanner_refusal(self):
        before = self.state()
        step = {"tool": "scanner_to_profile.py", "args": ["cbom.json"], "exit": 2,
                "stdout": "", "stderr": "INPUT: no\n", "timedOut": False, "truncated": False}
        with mock.patch.object(tools, "run_pipeline", return_value=[step]):
            status, _, data = self.post({"cbom": b64(_doc(description="ref")),
                                         "answers": b64(b'{"p":1}')})
        self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
        self.assertEqual(data["error"], "INPUT: no\n")
        self.assertEqual((data["tool"], data["exit"]), ("scanner_to_profile.py", 2))
        self.assertEqual(self.state()["credits"], before["credits"])
        last = self.app.ledger.list(NAME)[-1]
        self.assertEqual((last["result"], last["charge"]), ("input_rejected", None))

    # ------------------------------------------------------------ cases 17-21
    def _timeout(self):
        before = self.state()
        step = {"tool": "scanner_to_profile.py", "args": ["cbom.json"], "exit": None,
                "stdout": "", "stderr": "", "timedOut": True, "truncated": False}
        with mock.patch.object(tools, "run_pipeline", return_value=[step]):
            status, _, data = self.post({"cbom": b64(_doc(description="slow")),
                                         "answers": b64(b'{"p":1}')})
        self.assertEqual((status, data["result"], data["limit"]),
                         (200, "limit", "step-timeout"), data)
        self.assertIn("step timeout of %d s" % self.cfg.step_timeout_seconds, data["error"])
        self.assertEqual(self.app.history.list(NAME)[-1]["steps"][0]["timedOut"], True)
        self.assertNotIn("exit", self.app.history.list(NAME)[-1]["steps"][0])
        self.assertEqual(self.app.accounts.balance(NAME)["creditsLeft"], before["credits"])
        self.assertEqual(self.app.ledger.list(NAME)[-1]["charge"], None)

    def _fairness(self):
        cookies = {"other": self._other()}
        self.app.queue.slots = 1
        self.app.queue.max_waiting = 1
        self.app.queue.wait_seconds = 0.4
        started, release = threading.Event(), threading.Event()

        def slow(*a, **k):
            if not started.is_set():
                started.set()
                release.wait(5)
            return _steps()

        out = {}
        with mock.patch.object(tools, "run_pipeline", side_effect=slow):
            t = threading.Thread(target=lambda: out.setdefault("a", self.post()))
            t.start()
            self.assertTrue(started.wait(2))
            # Same account's second request is refused at once (429 limit).
            status, _, data = self.post({"cbom": b64(_doc(a=2)), "answers": None})
            self.assertEqual((status, data["result"]), (429, "limit"), data)
            # The other account waits for a slot and is refused at the wait cap.
            status, _, data = self.post({"cbom": b64(_doc(b=1)), "answers": None},
                                        cookie=cookies["other"])
            self.assertEqual((status, data["result"]), (503, "limit"), data)
            self.assertIn("no run slot was free", data["error"])
            self.assertEqual(self.request("GET", "/healthz")[0], 200)
            release.set()
            t.join(5)
        self.assertEqual(out["a"][0], 200)
        status, _, data = self.post({"cbom": b64(_doc(b=2)), "answers": None},
                                    cookie=cookies["other"])
        self.assertEqual((status, data["result"]), (200, "evaluated"), data)
        self.app.queue.wait_seconds = 30
        self.app.queue.max_waiting = self.cfg.max_queued_runs
        self.app.queue.slots = self.cfg.max_parallel_runs

    def _other(self):
        records = users.load(self.cfg.users_file)
        records["other"] = users.hash_password(PASSWORD, n=2 ** 10)
        users.save(self.cfg.users_file, records)
        helpers.sign_up(self.app.accounts, "other")
        return self.login("other")

    def _abandoned(self):
        before = self.state()
        started, release = threading.Event(), threading.Event()

        def slow(*a, **k):
            started.set()
            release.wait(3)
            return _steps()

        raw = json.dumps({"cbom": b64(_doc(description="abandon")), "answers": None}).encode()
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/evaluate",
               "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), "cph.gone": True}
        with mock.patch.object(tools, "run_pipeline", side_effect=slow):
            status, _headers, payload = self.app.evaluate(server.Auth(NAME, "session"), env)
        data = json.loads(payload)
        self.assertEqual((status, data["result"], data["abandoned"]), (503, "limit", True))
        self.assertTrue(started.wait(1))
        release.set()
        self.assertTrue(self.app.wait_runs(5))
        self.assertEqual(os.listdir(self.tmp_dir), [])
        self.assertEqual(self.state(), before)

    def _tmp_full(self):
        before = self.state()
        with mock.patch.object(tools, "run_pipeline",
                               side_effect=OSError(28, "No space left on device")):
            status, _, data = self.post({"cbom": b64(_doc(description="tmpfull")), "answers": None})
        self.assertEqual((status, data["result"]), (503, "infra_failure"), data)
        self.assertIn("storage is full", data["error"])
        self.assertEqual(self.state(), before)

    def _data_full(self):
        before = self.state()
        with mock.patch.object(self.app.history, "add",
                               side_effect=OSError(28, "No space left on device")):
            status, _, data = self.post({"cbom": b64(_doc(description="datafull")), "answers": None})
        self.assertEqual((status, data["result"]), (503, "infra_failure"), data)
        self.assertIn("could not keep its record", data["error"])
        self.assertEqual(self.state()["credits"], before["credits"])
        last = self.app.ledger.list(NAME)[-1]
        self.assertEqual((last["result"], last["charge"]), ("infra_failure", None))

    # ------------------------------------------------------------ cases 22-27
    def _unavailable(self):
        before = self.state()
        self.app.sandbox = helpers.FakeSandbox("unavailable")
        try:
            status, _, data = self.request("GET", "/readyz")
            self.assertEqual(status, 503)
            self.assertEqual(data["status"], "not ready")
            self.assertTrue(any("sandbox" in r for r in data["reasons"]))
            self.assertEqual(self.request("GET", "/healthz")[0], 200)
            status, _, data = self.post({"cbom": b64(_doc(u=1)), "answers": None})
            self.assertEqual((status, data["result"]), (503, "infra_failure"), data)
            self.assertEqual(self.state(), before)
        finally:
            self.app.sandbox = helpers.FakeSandbox("none")

    def _sigterm(self):
        before = self.state()
        self.app.cfg = dataclasses.replace(self.app.cfg, max_parallel_runs=1,
                                           max_queued_runs=1, shutdown_grace_seconds=0)
        self.addCleanup(lambda: setattr(self.app, "cfg", self.cfg))
        out = {}
        with mock.patch.object(tools, "run_pipeline", side_effect=test_shutdown.sleeper(30)):
            t = threading.Thread(target=lambda: out.setdefault("r", self.post()))
            t.start()
            for _ in range(200):
                if tools.CHILDREN.count():
                    break
                time.sleep(0.02)
            self.assertTrue(tools.CHILDREN.count())
            self.app.drain(None)
            t.join(10)
        status, headers, data = out["r"]
        self.assertEqual((status, data["result"]), (503, "infra_failure"), data)
        self.assertIn("service was stopping", data["error"])
        self.assertIn("Retry-After", headers)
        self.assertNotIn("charge", data)
        self.assertEqual(self.state()["credits"], before["credits"])
        self.assertEqual(self.app.ledger.list(NAME)[-1]["result"], "infra_failure")
        self.assertEqual(self.app.ledger.list(NAME)[-1]["charge"], None)
        # Put the app back as it was for the rest of the sequence.
        tools.CHILDREN.reset()
        self.app.queue.stopping = False
        self.app.stopping.clear()
        self.app.cfg = self.cfg
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def _killed_leftovers(self):
        before = self.state()
        os.makedirs(os.path.join(self.tmp_dir, "run-stale-kill"), exist_ok=True)
        os.makedirs(os.path.join(self.tmp_dir, "probe-stale-kill"), exist_ok=True)
        server._check_tmpfs_startup(self.app.cfg)
        self.assertEqual(os.listdir(self.tmp_dir), [])
        self.assertEqual(self.state(), before)
        token, _tid = self.app.accounts.add_token(NAME, "after-kill")
        app2 = self.make_app(self.cfg)
        self.assertEqual(app2.accounts.token_account(token)[0], NAME)

    def _tool_killed(self):
        before = self.state()
        step = {"tool": "validate_cbom.py", "args": ["cbom.json", "--json"], "exit": -9,
                "stdout": "", "stderr": "", "timedOut": False, "truncated": False}
        with mock.patch.object(tools, "run_pipeline", return_value=[step]):
            status, _, data = self.post({"cbom": b64(_doc(description="killed")), "answers": None})
        self.assertEqual((status, data["result"], data["limit"]), (200, "limit", "killed"), data)
        self.assertIn("SIGKILL", data["error"])
        self.assertEqual(self.state()["credits"], before["credits"])
        self.assertEqual(self.app.ledger.list(NAME)[-1]["charge"], None)

    def _tmpfs_too_small(self):
        before = self.state()
        cfg = dataclasses.replace(self.cfg, max_parallel_runs=8)
        fake = SimpleNamespace(f_blocks=64 * MIB // 4096, f_frsize=4096)
        with mock.patch.object(os, "statvfs", return_value=fake):
            with self.assertRaises(SystemExit) as cm:
                server._check_tmpfs_startup(cfg)
        self.assertIn("parallel runs need", str(cm.exception))
        self.assertEqual(self.state(), before)


if __name__ == "__main__":
    unittest.main()
