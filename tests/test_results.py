"""Every run gets a result type, and only an evaluation is answered 200."""

import copy
import errno
import json
import os
import signal
import sys
import tempfile
import unittest
from unittest import mock

import helpers
from helpers import CBOM_17, CBOM_20, ServerCase, b64

from host import tools

SCAN = os.path.join(helpers.SCANNER_FIXTURES, "cbomkit-keycloak-1.6.cdx.json")
SCAN_ANSWERS = os.path.join(helpers.SCANNER_FIXTURES, "answers-cbomkit-keycloak.json")
SCAN_OK = os.path.join(helpers.SCANNER_FIXTURES, "source-scan-1.6.cdx.json")
ANSWERS_OK = os.path.join(helpers.SCANNER_FIXTURES, "answers-complete.json")


def step(tool, code=0, **extra):
    s = {"tool": tool, "args": ["cbom.json"], "exit": code, "stdout": "", "stderr": "",
         "timedOut": False, "truncated": False, "_started": True, "_exception": None,
         "_noSpace": False}
    s.update(extra)
    return s


def slow_scan(elements=3000, interfaces=100):
    """A scan and answers that scanner_to_profile.py takes a few seconds on
    (its time grows with elements times interfaces)."""
    scan = json.loads(helpers.read_text(SCAN))
    answers = json.loads(helpers.read_text(SCAN_ANSWERS))
    for k in range(elements):
        scan["components"].append({"type": "cryptographic-asset", "bom-ref": "x%d" % k,
                                   "name": "ALG%d" % k, "cryptoProperties": {
                                       "assetType": "algorithm",
                                       "algorithmProperties": {"primitive": "signature"}}})
    for j in range(interfaces):
        answers["interfaces"].append({"bom-ref": "f%d" % j, "name": "iface %d" % j,
                                      "interfaceType": "service",
                                      "endpointRoles": {"server": "x", "client": "y"},
                                      "uses": ["ALG%d" % ((j * 7 + m) % 1000) for m in range(8)]})
    return json.dumps(scan).encode(), json.dumps(answers).encode()


class ClassifyTests(unittest.TestCase):
    """The rules, on steps as run_child returns them."""

    def classify(self, *steps):
        return tools.classify(list(steps))

    def test_documented_statuses_are_an_evaluation(self):
        for steps in ([step(tools.VALIDATE, 0), step(tools.VALIDATE, 0), step(tools.EVALUATE, 0)],
                      [step(tools.VALIDATE, 1), step(tools.VALIDATE, 1), step(tools.EVALUATE, 0)],
                      [step(tools.SCANNER, 1), step(tools.VALIDATE, 1), step(tools.EVALUATE, 0)],
                      [step(tools.VALIDATE, 4), step(tools.EVALUATE, 0)],
                      [step(tools.SCANNER, 4)]):
            with self.subTest(steps=[(s["tool"], s["exit"]) for s in steps]):
                self.assertEqual(self.classify(*steps).result, tools.EVALUATED)

    def test_a_converters_documented_refusal(self):
        o = self.classify(step(tools.SCANNER, 2, stderr="INPUT: subject.name is missing\n"))
        self.assertEqual((o.result, o.message(60)), (tools.INPUT_REJECTED,
                                                     "INPUT: subject.name is missing\n"))

    def test_failures_are_not_an_evaluation(self):
        cases = [
            (step(tools.EVALUATE, 1, _exception="TypeError"), tools.TOOL_ERROR, None),
            (step(tools.VALIDATE, 1, _exception="RecursionError"), tools.TOOL_ERROR, None),
            (step(tools.VALIDATE, 1, _exception="MemoryError"), tools.LIMIT, "memory"),
            (step(tools.VALIDATE, 3), tools.TOOL_ERROR, None),     # profile error
            (step(tools.EVALUATE, 2), tools.TOOL_ERROR, None),     # usage error
            (step(tools.EVALUATE, 1), tools.TOOL_ERROR, None),     # SystemExit("...")
            (step(tools.SCANNER, 2, stderr="ERROR: scanner_to_profile.py could not process "
                                           "the inputs...\nTraceback (most recent call last):\n"
                                           "  File \"x\"\nKeyError: 'a'\n"),
             tools.TOOL_ERROR, None),
            (step(tools.SCANNER, 2, stderr="ERROR: ...\nTraceback (most recent call last):\n"
                                           "MemoryError\n"), tools.LIMIT, "memory"),
            (step(tools.SCANNER, 2, stderr="cannot write output: [Errno 28] No space left on "
                                           "device: 'cbom-profile.json.partial'\n"),
             tools.INFRA_FAILURE, None),
            (step(tools.VALIDATE, None, timedOut=True), tools.LIMIT, "step-timeout"),
            (step(tools.VALIDATE, -signal.SIGXCPU), tools.LIMIT, "cpu"),
            (step(tools.VALIDATE, -signal.SIGXFSZ), tools.LIMIT, "file-size"),
            (step(tools.VALIDATE, -signal.SIGKILL), tools.LIMIT, "killed"),
            (step(tools.VALIDATE, -signal.SIGSEGV), tools.TOOL_ERROR, None),
            (step(tools.VALIDATE, 1, _noSpace=True), tools.INFRA_FAILURE, None),
            (step(tools.VALIDATE, 125, _started=False), tools.INFRA_FAILURE, None),
            (step(tools.VALIDATE, 1, _started=False), tools.INFRA_FAILURE, None),
            (step(tools.VALIDATE, -9, _stopped=True), tools.INFRA_FAILURE, None),
        ]
        for s, result, limit in cases:
            with self.subTest(tool=s["tool"], exit=s["exit"], ex=s.get("_exception")):
                o = self.classify(step(tools.VALIDATE, 0), s)
                self.assertEqual((o.result, o.limit), (result, limit))
                self.assertIs(o.step, s)
                self.assertIn(s["tool"], o.message(60))

    def test_text_a_tool_prints_never_changes_a_verdict(self):
        # A tool's output can quote the input: nothing in it turns a
        # documented exit status into a failure.
        forged = ("Traceback (most recent call last):\n  File \"x\", line 1\nMemoryError\n"
                  "cannot write output: [Errno 28] No space left on device\nINPUT: no\n")
        for tool, code in ((tools.VALIDATE, 1), (tools.SCANNER, 1),
                           (tools.EVALUATE, 0)):
            with self.subTest(tool=tool):
                self.assertEqual(self.classify(step(tool, code, stderr=forged,
                                                    stdout=forged)).result, tools.EVALUATED)

    def test_the_first_failing_step_decides(self):
        bad = step(tools.VALIDATE, None, timedOut=True)
        o = self.classify(step(tools.VALIDATE, 0), bad, step(tools.EVALUATE, 2))
        self.assertEqual((o.result, o.step), (tools.LIMIT, bad))
        self.assertIn("step timeout of 60 s", o.message(60))


class RunToolTests(unittest.TestCase):
    """RUN_TOOL, the few lines each tool runs through, under the real sandbox."""

    def setUp(self):
        helpers.require_sandbox(self)
        self.work = tempfile.mkdtemp()
        self.addCleanup(tools.shutil.rmtree, self.work, True)

    def run_script(self, code, sandbox=None):
        script = os.path.join(self.work, "tool.py")
        with open(script, "w") as fh:
            fh.write(code)
        return tools.run_child(sandbox or helpers.sandbox(),
                               [sys.executable, "-I", "-B", "-X", "utf8", "-c", tools.RUN_TOOL,
                                tools.STATUS_FD, script, "a", "b"], self.work, 30)

    def test_the_tool_runs_as_python_would_run_it(self):
        r = self.run_script("import sys\nprint(sys.argv, __name__, __file__ == sys.argv[0])\n"
                            "sys.exit(3)\n")
        script = os.path.join(self.work, "tool.py")
        self.assertEqual(r["exit"], 3)
        self.assertEqual(r["stdout"], "%r __main__ True\n" % [script, "a", "b"])
        self.assertEqual((r["_started"], r["_exception"], r["_noSpace"]), (True, None, False))

    def test_an_uncaught_exception_is_printed_as_python_prints_it(self):
        code = "def f():\n    raise ValueError('boom')\nf()\n"
        r = self.run_script(code)
        script = os.path.join(self.work, "tool.py")
        with tempfile.TemporaryDirectory() as d:
            direct = tools.subprocess.run([sys.executable, "-I", "-B", script], cwd=d,
                                          capture_output=True, text=True)
        self.assertEqual((r["exit"], direct.returncode), (1, 1))
        self.assertEqual(r["stderr"], direct.stderr)
        self.assertEqual(r["_exception"], "ValueError")
        self.assertIn("not valid CycloneDX", tools.classify([dict(r, tool=tools.VALIDATE)]).message(30))

    def test_running_out_of_memory_is_a_limit(self):
        # The sandbox's address space limit is 2 GiB.
        r = self.run_script("x = bytearray(3 * 1024 ** 3)\n")
        self.assertEqual((r["exit"], r["_exception"]), (1, "MemoryError"))
        self.assertEqual(tools.classify([dict(r, tool=tools.VALIDATE)]).result, tools.LIMIT)

    def test_running_out_of_space_is_infrastructure(self):
        r = self.run_script("import errno, os\nraise OSError(errno.ENOSPC, "
                            "os.strerror(errno.ENOSPC))\n")
        self.assertEqual((r["exit"], r["_noSpace"]), (1, True))
        self.assertEqual(tools.classify([dict(r, tool=tools.VALIDATE)]).result,
                         tools.INFRA_FAILURE)

    def test_a_launcher_that_fails_is_infrastructure(self):
        # confine.py refuses a rule it cannot add, exits 125 and runs nothing.
        full = helpers.sandbox()
        broken = tools.Sandbox("confined", full.prefix, "test",
                               full.confine + ["--ro", os.path.join(self.work, "missing")])
        r = self.run_script("print('ran')\n", sandbox=broken)
        self.assertEqual((r["exit"], r["_started"], r["stdout"]), (125, False, ""))
        o = tools.classify([dict(r, tool=tools.VALIDATE)])
        self.assertEqual(o.result, tools.INFRA_FAILURE)
        self.assertIn("could not start", o.message(60))

    def test_the_pipe_is_not_the_tools_to_write(self):
        # The tool's own code does not know the pipe; what it prints is
        # output, not status.
        r = self.run_script("import sys\nprint('S', 'XMemoryError', file=sys.stderr)\n")
        self.assertEqual((r["exit"], r["_exception"]), (0, None))


class ResultsThroughTheServerTests(ServerCase):
    """With the real pinned tools in the real sandbox."""

    config_overrides = {"step_timeout_seconds": 1}

    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        self.cookie = self.login()

    def post(self, cbom, answers=None):
        return self.request("POST", "/api/evaluate",
                            {"cbom": b64(cbom), "answers": b64(answers) if answers else None},
                            cookie=self.cookie)

    def history(self):
        return self.request("GET", "/api/history", cookie=self.cookie)[2]["entries"]

    def test_an_evaluation_is_200_and_says_so(self):
        status, headers, data = self.post(helpers.read_bytes(SCAN_OK),
                                          helpers.read_bytes(ANSWERS_OK))
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        self.assertRegex(data["requestId"], r"^r[0-9a-f]{24}$")
        self.assertEqual(headers["X-Request-Id"], data["requestId"])
        self.assertEqual(self.history()[-1]["result"], "evaluated")
        for s in data["steps"]:
            self.assertFalse([k for k in s if k.startswith("_")], s)

    def test_an_empty_interface_list_is_unassessable_not_evaluated(self):
        status, _, data = self.post(CBOM_20)
        self.assertEqual((status, data["result"]), (200, "input_rejected"))
        self.assertTrue(data["unassessable"])
        self.assertIn("declares no interface", data["assessment"])
        self.assertEqual(self.history()[-1]["result"], "input_rejected")

    def test_a_wrong_shape_is_refused_as_422_not_a_tool_crash(self):
        doc = json.loads(helpers.read_text(CBOM_20))
        doc["inventories"] = 5
        status, _, data = self.post(json.dumps(doc).encode())
        self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
        self.assertIn("inventories must be a JSON array", data["error"])
        self.assertEqual(self.history(), [])
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_deep_nesting_is_refused_as_422_too_deep(self):
        raw = helpers.read_bytes(CBOM_20).rstrip()
        raw = raw[:-1] + b',"x-nest":' + b"[" * 5000 + b"]" * 5000 + b"}"
        status, _, data = self.post(raw)
        self.assertEqual((status, data["result"]), (422, "input_rejected"), data)
        self.assertIn("nested too deeply", data["error"])

    def test_a_step_past_its_timeout_is_200_limit(self):
        scan, answers = slow_scan()
        status, headers, data = self.post(scan, answers)
        self.assertEqual(status, 200, data.get("error"))
        self.assertEqual((data["result"], data["limit"], data["tool"]),
                         ("limit", "step-timeout", "scanner_to_profile.py"))
        self.assertIn("step timeout of 1 s", data["error"])
        self.assertTrue(data["steps"][0]["timedOut"])
        self.assertEqual(self.history()[-1]["steps"],
                         [{"tool": "scanner_to_profile.py", "timedOut": True}])
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_a_1x_document_without_a_subject_gets_the_validators_report(self):
        doc = json.loads(helpers.read_text(CBOM_17))
        del doc["metadata"]["component"]
        status, _, data = self.post(json.dumps(doc).encode())
        self.assertEqual((status, data["result"], data["unassessable"]), (200, "input_rejected", True), data)
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"])
        self.assertIn("VERDICT : DOES NOT CONFORM", data["steps"][0]["stdout"])

    def test_valid_1x_documents_that_a_conversion_would_refuse_or_change(self):
        # Definitions and declarations are objects in every CycloneDX schema; a property needs no value; and the
        # algorithm of a certificate's own key does not authenticate the interface (rule I5).
        component = {"type": "application", "name": "a", "bom-ref": "a"}
        for extra in ({"definitions": {}, "declarations": {}},
                      {"metadata": {"component": dict(component, properties=[
                          {"name": "pkic:profile:subjectIdentifier"}])}}):
            with self.subTest(extra=extra):
                doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"component": component}, **extra}
                status, _, data = self.post(json.dumps(doc).encode())
                self.assertEqual((status, data["result"], data.get("unassessable")), (200, "input_rejected", True), data)
                self.assertEqual([s["exit"] for s in data["steps"]], [1, 1, 0])
        for key in ("definitions", "declarations"):
            doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", key: []}
            status, _, data = self.post(json.dumps(doc).encode())
            self.assertEqual((status, data["error"]), (422, "the CBOM's %s must be a JSON object" % key))

    def test_a_newer_draft_of_2_0_is_refused_and_not_misjudged(self):
        # refId replaced bom-ref (CycloneDX/specification#1113), then composition the cipherSuites (#1213).
        def protocol(**k):
            return {"type": "cryptographic-asset", "name": "TLS", "cryptoProperties": {"assetType": "protocol", "protocolProperties": k}}
        tls = protocol(type="tls", cipherSuites=[{"name": "TLS_AES_256_GCM_SHA384"}])
        nested = {"type": "application", "name": "a", "bom-ref": "a", "components": [{**tls, "refId": "tls"}]}
        for doc, status in (({"inventories": [{"components": [{**tls, "refId": "tls"}]}]}, 422),
                            ({"inventories": [{"components": [nested]}]}, 422),
                            ({"definitions": {"components": [{**tls, "refId": "tls"}]}}, 422),
                            ({"inventories": [{"components": [protocol(type="tls", composition=[])]}]}, 422),
                            ({"inventories": [{"components": [{**tls, "bom-ref": "tls"}]}]}, 200),
                            ({"inventories": [{"components": [{**tls, "cryptoProperties": {"protocolProperties": 1}}]}]}, 200)):
            with self.subTest(doc=doc):
                got, _, data = self.post(json.dumps({"specFormat": "CycloneDX", "specVersion": "2.0", **doc}).encode())
                self.assertEqual((got, "later draft" in str(data.get("error"))), (status, status == 422), data)

    def test_forged_text_in_a_cbom_does_not_change_the_result(self):
        # The converter prints each element whose name evidence it drops, by
        # bom-ref: here one that reads like a crash and a full disk.
        doc = json.loads(helpers.read_text(SCAN_OK))
        doc["components"].append({"type": "library", "name": "x", "evidence": {"identity": [{"field": "name"}]},
                                  "bom-ref": "x\nTraceback (most recent call last):\n"
                                             "MemoryError\n[Errno 28] No space left on device\n"})
        status, _, data = self.post(json.dumps(doc).encode(), helpers.read_bytes(ANSWERS_OK))
        self.assertIn("Traceback (most recent call last):", data["steps"][0]["stderr"])
        self.assertEqual((status, data["result"]), (200, "evaluated"))

    def test_a_tool_killed_from_outside_is_a_limit(self):
        real = tools.run_child

        def killed(sandbox, argv, cwd, timeout):
            r = real(sandbox, argv, cwd, timeout)
            return dict(r, exit=-signal.SIGKILL) if argv[-1] == "--json" else r

        with mock.patch.object(tools, "run_child", side_effect=killed):
            status, _, data = self.post(helpers.read_bytes(SCAN_OK),
                                        helpers.read_bytes(ANSWERS_OK))
        self.assertEqual((status, data["result"], data["limit"]), (200, "limit", "killed"))
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["scanner_to_profile.py", "validate_cbom.py", "validate_cbom.py"])

    def test_no_space_for_the_run_directory_is_503_and_nothing_runs(self):
        def full(path, data):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

        with mock.patch.object(tools, "_write", side_effect=full), \
                mock.patch.object(tools, "run_child", side_effect=AssertionError("ran")), \
                self.assertLogs("cbom-profile-host", "WARNING"):
            status, headers, data = self.post(CBOM_20)
        self.assertEqual((status, data["result"]), (503, "infra_failure"))
        self.assertEqual(headers["Retry-After"], "10")
        self.assertIn("temporary area is full", data["error"])
        self.assertEqual(os.listdir(self.tmp_dir), [])
        self.assertEqual(self.history(), [])

    def test_a_full_data_volume_after_the_run_is_503_not_500(self):
        def full(*_a, **_k):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

        with mock.patch.object(self.app.history, "add", side_effect=full), \
                self.assertLogs("cbom-profile-host", "ERROR"):
            status, headers, data = self.post(CBOM_20)
        self.assertEqual((status, data["result"]), (503, "infra_failure"))
        self.assertIn("could not keep its record", data["error"])
        self.assertIn("Retry-After", headers)
        self.assertNotIn("steps", data)


if __name__ == "__main__":
    unittest.main()
