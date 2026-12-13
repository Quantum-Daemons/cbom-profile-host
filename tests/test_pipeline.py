"""End to end with the real pinned pkic/cbom tools, in the real sandbox."""

import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers
from helpers import CBOM_17, CBOM_20, NAME, ServerCase, b64

from host import history, tools

M = helpers.config.DEFAULT_TOOLS_DIR


def direct(args_by_step, cbom_path):
    """Run the same tool commands directly, outside the server, for comparison."""
    work = tempfile.mkdtemp()
    try:
        shutil.copy(cbom_path, os.path.join(work, "cbom.json"))
        out = []
        for tool, args in args_by_step:
            full = [os.path.join(M, a) if a.endswith(".rules.json") or a.startswith("policies/")
                    else a for a in args]
            p = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", os.path.join(M, tool)] + full,
                               cwd=work, capture_output=True, env={"PATH": "/usr/bin:/bin", "TZ": "UTC"})
            out.append((p.returncode, p.stdout.decode(), p.stderr.decode()))
        return out
    finally:
        shutil.rmtree(work)


def strings(obj):
    """Every key and string value in a JSON document that is long enough to be
    recognised (version numbers and short words aside)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if len(k) >= 6:
                yield k
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)
    elif isinstance(obj, str) and len(obj) >= 6:
        yield obj


class PipelineTests(ServerCase):
    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        self.cookie = self.login()

    def run_cbom(self, path, answers=None):
        body = {"cbom": b64(path), "answers": b64(answers) if answers else None}
        status, _, data = self.request("POST", "/api/evaluate", body, cookie=self.cookie)
        self.assertEqual(status, 200, data)
        return data

    def check_verbatim(self, data, path):
        steps = [s for s in data["steps"] if "args" in s]
        for (code, out, err), s in zip(direct([(s["tool"], s["args"]) for s in steps], path), steps):
            with self.subTest(tool=s["tool"], args=s["args"]):
                self.assertEqual(s["exit"], code)
                self.assertEqual(s["stdout"], out)
                self.assertEqual(s["stderr"], err)

    def test_a_17_cbom_end_to_end(self):
        data = self.run_cbom(CBOM_17)
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        self.assertEqual(data["sha256"], hashlib.sha256(helpers.read_bytes(CBOM_17)).hexdigest())
        self.assertEqual(data["date"], today)
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["cdx17_to_20.py", "validate_cbom.py", "validate_cbom.py",
                          "evaluate_policy.py"])
        convert, text, report, policy = data["steps"]
        self.assertEqual(convert["args"], ["cbom.json", "cbom-2.0.json"])
        self.assertEqual(convert["exit"], 0)
        self.assertEqual(json.loads(convert["outputFile"]["text"])["specVersion"], "2.0")
        self.assertEqual(text["args"], ["cbom-2.0.json", "profile-interface-disclosure.rules.json",
                                        "--as-of", today])
        self.assertIn("Interface Disclosure Baseline", text["stdout"])
        self.assertEqual(json.loads(report["stdout"])["profile"], "pkic.example.interface-disclosure")
        self.assertEqual(policy["args"], ["policies/policy-algorithm-transition.policy.json",
                                          "cbom-2.0.json", "--date", today])
        self.assertEqual(json.loads(policy["stdout"])["resultFormat"], "pkic.cbom.policy-result")
        self.check_verbatim(data, CBOM_17)

    def test_a_20_cbom_end_to_end(self):
        data = self.run_cbom(CBOM_20)
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"])
        self.assertEqual(data["steps"][0]["args"][0], "cbom.json")
        self.check_verbatim(data, CBOM_20)

    def test_the_history_counts_come_from_the_tools_own_output(self):
        data = self.run_cbom(CBOM_17)
        report = json.loads(data["steps"][2]["stdout"])
        rows = report["report"]["product"] + report["report"]["references"]
        for i in report["report"]["interfaces"]:
            rows += i["rows"]
        want = {lvl: sum(1 for r in rows if r["ok"] is False and r["level"] == lvl)
                for lvl in ("MUST", "SHOULD", "MAY")}
        steps = data["history"]["steps"]
        self.assertEqual([s["tool"] for s in steps],
                         ["cdx17_to_20.py", "validate_cbom.py", "evaluate_policy.py"])
        self.assertEqual(steps[1], {"tool": "validate_cbom.py", "exit": data["steps"][2]["exit"],
                                    "failedRows": want})
        self.assertEqual(steps[2]["summary"], json.loads(data["steps"][3]["stdout"])["summary"])

    def test_the_temp_dir_is_gone_after_a_run(self):
        seen = []
        real = tools.run_child

        def spy(sandbox, argv, cwd, timeout):
            seen.append((cwd, sorted(os.listdir(cwd))))
            return real(sandbox, argv, cwd, timeout)

        with mock.patch.object(tools, "run_child", side_effect=spy):
            self.run_cbom(CBOM_17)
        self.assertTrue(seen)
        work = seen[0][0]
        self.assertEqual(os.path.dirname(work), self.tmp_dir)
        self.assertEqual(seen[0][1], ["cbom.json"])
        self.assertFalse(os.path.exists(work))
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_the_temp_dir_is_gone_when_a_run_fails(self):
        calls = []
        real = tools.run_child

        def fail_second(sandbox, argv, cwd, timeout):
            calls.append(cwd)
            if len(calls) == 2:
                raise RuntimeError("stop")
            return real(sandbox, argv, cwd, timeout)

        with mock.patch.object(tools, "run_child", side_effect=fail_second), \
                self.assertLogs("cbom-profile-host", "ERROR"):
            status, _, _ = self.request("POST", "/api/evaluate",
                                        {"cbom": b64(CBOM_17), "answers": None}, cookie=self.cookie)
        self.assertEqual(status, 500)
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_a_failed_conversion_stops_the_run(self):
        bad = b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": "not a list"}'
        data = self.run_cbom(bad)
        self.assertEqual([s["tool"] for s in data["steps"]], ["cdx17_to_20.py"])
        step = data["steps"][0]
        self.assertNotEqual(step["exit"], 0)
        self.assertIn("Traceback", step["stderr"])
        self.assertNotIn("outputFile", step)
        self.assertEqual(data["history"]["steps"], [{"tool": "cdx17_to_20.py", "exit": step["exit"]}])
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_the_logs_hold_no_upload_and_no_password(self):
        serial = json.loads(helpers.read_text(CBOM_17))["serialNumber"]
        with self.assertLogs("cbom-profile-host", "DEBUG") as logs:
            self.login()
            self.run_cbom(CBOM_17)
            with mock.patch.object(tools, "_summary", side_effect=KeyError(serial)):
                status, _, _ = self.request("POST", "/api/evaluate",
                                            {"cbom": b64(CBOM_17), "answers": None},
                                            cookie=self.cookie)
            self.assertEqual(status, 500)
        text = "\n".join(logs.output)
        self.assertIn("POST /api/evaluate 200", text)
        self.assertIn("unhandled KeyError", text)
        self.assertNotIn(helpers.PASSWORD, text)
        for needle in strings(json.loads(helpers.read_text(CBOM_17))):
            self.assertNotIn(needle, text)

    def test_an_answers_file_is_refused_while_the_converter_is_missing(self):
        if self.app.toolset.has_scanner:
            self.skipTest("the pinned commit has scanner_to_profile.py")
        answers = b'{"subject": {"name": "a name only the answers carry"}}'
        with mock.patch.object(tools, "run_pipeline", side_effect=AssertionError("ran")):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(CBOM_20), "answers": b64(answers)},
                                           cookie=self.cookie)
        self.assertEqual(status, 400)
        self.assertIn("cannot be used yet", data["error"])
        self.assertIn("scanner_to_profile.py", data["error"])
        self.assertIn("Send the CBOM alone", data["error"])
        # Nothing was kept of the refused request, and nothing was left behind.
        self.assertEqual(self.request("GET", "/api/history", cookie=self.cookie)[2],
                         {"entries": []})
        self.assertEqual(os.listdir(self.tmp_dir), [])
        # The same CBOM alone is run.
        self.assertEqual(len(self.run_cbom(CBOM_20)["steps"]), 3)

    def test_the_pipeline_itself_refuses_answers_without_the_converter(self):
        if self.app.toolset.has_scanner:
            self.skipTest("the pinned commit has scanner_to_profile.py")
        with self.assertRaises(ValueError):
            tools.run_pipeline(self.app.toolset, self.app.sandbox, helpers.read_bytes(CBOM_20),
                               "2.0", b"{}", "2026-12-13", 30, self.tmp_dir)
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_the_status_says_whether_answers_can_be_used(self):
        status, _, data = self.request("GET", "/api/status", cookie=self.cookie)
        self.assertEqual(data["scannerToProfile"], self.app.toolset.has_scanner)
        self.assertEqual(data["scannerToProfile"],
                         os.path.isfile(os.path.join(self.app.toolset.dir, tools.SCANNER)))

    def test_the_history_holds_no_cbom_content(self):
        self.run_cbom(CBOM_17)
        self.run_cbom(CBOM_20)
        path = os.path.join(self.cfg.data_dir, "history", NAME + ".json")
        text = helpers.read_text(path)
        for src in (CBOM_17, CBOM_20):
            for needle in strings(json.loads(helpers.read_text(src))):
                self.assertNotIn(needle, text)
        entries = json.loads(text)["entries"]
        self.assertEqual(len(entries), 2)
        for e in entries:
            self.assertEqual(set(e), {"sha256", "date", "toolCommit", "steps"})
            for s in e["steps"]:
                self.assertLessEqual(set(s), {"tool", "exit", "failedRows", "summary"})
        self.assertEqual(entries[1]["sha256"], hashlib.sha256(helpers.read_bytes(CBOM_20)).hexdigest())

    def test_the_user_can_delete_the_history(self):
        self.run_cbom(CBOM_20)
        status, _, data = self.request("GET", "/api/history", cookie=self.cookie)
        self.assertEqual((status, len(data["entries"])), (200, 1))
        status, _, data = self.request("DELETE", "/api/history", cookie=self.cookie)
        self.assertEqual((status, data), (200, {"deleted": 1}))
        self.assertEqual(self.request("GET", "/api/history", cookie=self.cookie)[2], {"entries": []})
        self.assertFalse(os.path.exists(os.path.join(self.cfg.data_dir, "history", NAME + ".json")))


class RetentionTests(unittest.TestCase):
    def test_entries_past_the_retention_period_are_purged(self):
        with tempfile.TemporaryDirectory() as d:
            h = history.History(d, retention_days=365)
            today = datetime.date(2026, 12, 13)
            for date in ("2025-12-12", "2025-12-13", "2026-12-13"):
                h.add("alice", {"sha256": "0" * 64, "date": date, "toolCommit": "unknown", "steps": []})
            h.add("bob", {"sha256": "1" * 64, "date": "2024-01-01", "toolCommit": "unknown", "steps": []})
            self.assertEqual(h.purge(today), 2)
            self.assertEqual([e["date"] for e in h.list("alice")], ["2025-12-13", "2026-12-13"])
            self.assertEqual(h.list("bob"), [])
            self.assertFalse(os.path.exists(os.path.join(d, "history", "bob.json")))

    def test_an_entry_with_other_fields_is_refused_or_cut(self):
        with tempfile.TemporaryDirectory() as d:
            h = history.History(d, retention_days=365)
            with self.assertRaises(ValueError):
                h.add("alice", {"sha256": "not a hash", "date": "2026-12-13", "toolCommit": "unknown"})
            e = h.add("alice", {"sha256": "0" * 64, "date": "2026-12-13", "toolCommit": "unknown",
                                "cbom": {"x": 1},
                                "steps": [{"tool": "validate_cbom.py", "exit": 1, "stdout": "x",
                                           "failedRows": {"MUST": 1, "bad key!": 2}}]})
            self.assertEqual(e, {"sha256": "0" * 64, "date": "2026-12-13", "toolCommit": "unknown",
                                 "steps": [{"tool": "validate_cbom.py", "exit": 1,
                                            "failedRows": {"MUST": 1}}]})


class ConverterPathTests(ServerCase):
    """Runs only when CBOM_HOST_TEST_SCANNER_TOOLS names a pkic/cbom methodology
    directory that has scanner_to_profile.py (pkic/cbom#126 is not merged yet)."""

    def setUp(self):
        d = os.environ.get("CBOM_HOST_TEST_SCANNER_TOOLS")
        if not d or not os.path.isfile(os.path.join(d, tools.SCANNER)):
            self.skipTest("CBOM_HOST_TEST_SCANNER_TOOLS is not set")
        helpers.require_sandbox(self)
        self.config_overrides = {"tools_dir": d}
        super().setUp()
        self.cookie = self.login()

    def test_answers_go_through_the_converter(self):
        answers = json.dumps({
            "subject": {"type": "product", "name": "TLS Lab", "version": "1",
                        "identifier": "tag:example.org,2026:tls-lab", "author": "Example"},
            "lifecycleStage": "implemented", "coverage": "partial",
            "interfaces": [{"bom-ref": "iface-tls", "name": "TLS", "interfaceType": "service",
                            "endpointRoles": {"client": "browser", "server": "lab"},
                            "uses": ["x25519"]}]}).encode()
        status, _, data = self.request("POST", "/api/evaluate",
                                       {"cbom": b64(CBOM_17), "answers": b64(answers)},
                                       cookie=self.cookie)
        self.assertEqual(status, 200, data)
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["cdx17_to_20.py", "scanner_to_profile.py", "validate_cbom.py",
                          "validate_cbom.py", "evaluate_policy.py"])
        scanner = data["steps"][1]
        self.assertEqual(scanner["args"], ["cbom-2.0.json", "answers.json", "cbom-profile.json"])
        self.assertIn("outputFile", scanner)
        self.assertEqual(data["steps"][2]["args"][0], "cbom-profile.json")
        self.assertEqual(os.listdir(self.tmp_dir), [])
        history_text = helpers.read_text(os.path.join(self.cfg.data_dir, "history",
                                                      NAME + ".json"))
        self.assertNotIn("tag:example.org,2026:tls-lab", history_text)
        self.assertEqual([s["tool"] for s in json.loads(history_text)["entries"][0]["steps"]],
                         ["cdx17_to_20.py", "scanner_to_profile.py", "validate_cbom.py",
                          "evaluate_policy.py"])


if __name__ == "__main__":
    unittest.main()
