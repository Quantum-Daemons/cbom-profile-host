"""The answers path: scanner_to_profile.py on its own fixtures from the pinned
pkic/cbom commit, end to end through the server and the real sandbox."""

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, SCANNER_FIXTURES, UPSTREAM_FIXTURES, ServerCase, b64

from host import tools

M = helpers.config.DEFAULT_TOOLS_DIR
SCAN_16 = os.path.join(SCANNER_FIXTURES, "source-scan-1.6.cdx.json")
ANSWERS = os.path.join(SCANNER_FIXTURES, "answers-complete.json")
NET_ANSWERS = os.path.join(SCANNER_FIXTURES, "answers-network-scan.json")
CDXGEN_17 = os.path.join(UPSTREAM_FIXTURES, "cdx17", "cdxgen-ssh2-1.7.cdx.json")
CDXGEN_ANSWERS = os.path.join(SCANNER_FIXTURES, "answers-cdxgen-ssh2.json")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def direct(steps, files):
    """Run the same tool commands directly, unconfined and outside the server,
    in a directory holding the given files ({name: path}), for comparison."""
    work = tempfile.mkdtemp()
    try:
        for name, path in files.items():
            shutil.copy(path, os.path.join(work, name))
        out = []
        for tool, args in steps:
            full = [os.path.join(M, a) if a.endswith(".rules.json") or a.startswith("policies/")
                    else a for a in args]
            p = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", os.path.join(M, tool)]
                               + full, cwd=work, capture_output=True,
                               env={"PATH": "/usr/bin:/bin", "TZ": "UTC"})
            out.append((p.returncode, p.stdout.decode(), p.stderr.decode()))
        return out
    finally:
        shutil.rmtree(work)


def values(obj):
    """Every string value in a JSON document long enough to be recognised."""
    if isinstance(obj, dict):
        for v in obj.values():
            yield from values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from values(v)
    elif isinstance(obj, str) and len(obj) >= 8:
        yield obj


class LinkedAlgorithmTests(unittest.TestCase):
    """What the note in the page's starter answers file says of algorithms a protocol points to."""

    def test_they_count_as_used_until_the_interface_no_longer_names_the_protocol(self):
        algorithms = [("kex", "ECDH", "key-agree"), ("enc", "AES-256-CBC", "block-cipher"), ("sig", "RSASSA-PSS", "signature")]
        protocol = {"type": "other", "version": "1", "cryptoRefArray": [ref for ref, _, _ in algorithms]}
        cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                "metadata": {"component": {"type": "library", "name": "lib", "purl": "pkg:generic/lib@1"}},
                "components": [{"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": {
                    "assetType": "algorithm", "algorithmProperties": {"primitive": primitive}}}
                    for ref, name, primitive in algorithms] + [
                    {"type": "cryptographic-asset", "bom-ref": "policy", "name": "policy", "cryptoProperties": {
                        "assetType": "protocol", "protocolProperties": protocol}}]}
        interface = {"bom-ref": "interface-1", "name": "listener", "interfaceType": "service", "uses": [],
                     "endpointRoles": {"client": "a", "server": "b"}}
        for named, state in (({"scannerElement": {"bom-ref": "policy"}}, "PASS"), ({}, "UNKN")):
            answers = {"producer": {"name": "p", "timestamp": "2026-12-26T00:00:00Z"}, "subject": {"type": "product"},
                       "lifecycleStage": "implemented", "coverage": "partial", "interfaces": [{**interface, **named}]}
            with self.subTest(state), tempfile.TemporaryDirectory() as d:
                files = {}
                for name, doc in (("cbom.json", cbom), ("answers.json", answers)):
                    files[name] = os.path.join(d, name)
                    with open(files[name], "w", encoding="utf-8") as f:
                        json.dump(doc, f)
                (_, out, err), = direct([("scanner_to_profile.py", [
                    "cbom.json", "answers.json", "out.json", "--profile", tools.PROFILE])], files)
                for rule in ("I3", "I4", "I5"):
                    self.assertRegex(out, r"\[%s\] interface-disclosure#%s " % (state, rule), err)


class AnswersEndToEndTests(ServerCase):
    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        self.cookie = self.login()
        self.listings = []
        real = tools.run_child

        def spy(sandbox, argv, cwd, timeout):
            self.listings.append((cwd, sorted(os.listdir(cwd))))
            return real(sandbox, argv, cwd, timeout)

        patcher = mock.patch.object(tools, "run_child", side_effect=spy)
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, cbom, answers):
        body = {"cbom": b64(cbom), "answers": b64(answers)}
        return self.request("POST", "/api/evaluate", body, cookie=self.cookie)

    def history(self):
        return self.request("GET", "/api/history", cookie=self.cookie)[2]["entries"]

    def assertNothingLeft(self):
        self.assertTrue(self.listings)
        for cwd, _ in self.listings:
            self.assertEqual(os.path.dirname(cwd), self.tmp_dir)
            self.assertFalse(os.path.exists(cwd))
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def assertHistoryHoldsNothingOf(self, *paths):
        text = helpers.read_text(os.path.join(self.cfg.data_dir, "history", NAME + ".json"))
        for path in paths:
            for needle in values(json.loads(helpers.read_text(path))):
                self.assertNotIn(needle, text)

    def check_verbatim(self, data, files):
        steps = data["steps"]
        for (code, out, err), s in zip(direct([(s["tool"], s["args"]) for s in steps], files),
                                       steps):
            with self.subTest(tool=s["tool"], args=s["args"]):
                self.assertEqual(s["exit"], code)
                self.assertEqual(s["stdout"], out)
                self.assertEqual(s["stderr"], err)

    def test_a_scan_and_its_answers_conform(self):
        # The pair the converter's own tests convert to a conforming record.
        cbom, answers = helpers.read_bytes(SCAN_16), helpers.read_bytes(ANSWERS)
        status, _, data = self.post(SCAN_16, ANSWERS)
        self.assertEqual(status, 200, data)
        self.assertEqual((data["sha256"], data["answersSha256"]), (sha256(cbom), sha256(answers)))
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["scanner_to_profile.py", "validate_cbom.py", "validate_cbom.py",
                          "evaluate_policy.py"])
        scanner, text, report, policy = data["steps"]
        # The 1.6 upload goes to the converter as it is: it has no subject, which
        # the answers supply.
        self.assertEqual(scanner["args"], ["cbom.json", "answers.json", "cbom-profile.json",
                                           "--profile", "profile-interface-disclosure.rules.json"])
        self.assertEqual(scanner["exit"], 0, scanner["stderr"])
        self.assertIn("VERDICT : CONFORMS", scanner["stdout"])
        out = json.loads(scanner["outputFile"]["text"])
        self.assertEqual((scanner["outputFile"]["name"], out["specVersion"]),
                         ("cbom-profile.json", "2.0"))
        self.assertIn({"type": "bom", "url": "urn:cdx:2f6c1a90-5b7e-4d0a-9c3e-5ca9000a0001/1",
                       "comment": "The scanner's CBOM this document was converted from.",
                       "hashes": [{"alg": "SHA-256", "content": sha256(cbom)}]},
                      out["externalReferences"])
        for s in (text, report):
            self.assertEqual(s["args"][0], "cbom-profile.json")
        self.assertEqual(policy["args"][1], "cbom-profile.json")
        self.assertEqual((report["exit"], json.loads(report["stdout"])["verdict"]), (0, "conforms"))
        self.check_verbatim(data, {"cbom.json": SCAN_16, "answers.json": ANSWERS})

        # The converter's directory held the two uploads and nothing else, and
        # is gone.
        self.assertEqual(self.listings[0][1], ["answers.json", "cbom.json"])
        self.assertIn("cbom-profile.json", self.listings[1][1])
        self.assertNothingLeft()
        entries = self.history()
        self.assertEqual(len(entries), 1)
        self.assertEqual(set(entries[0]), {"sha256", "answersSha256", "date", "toolCommit",
                                           "result", "requestId", "steps"})
        self.assertEqual((entries[0]["result"], entries[0]["requestId"]),
                         ("evaluated", data["requestId"]))
        self.assertEqual(entries[0]["answersSha256"], sha256(answers))
        self.assertEqual([s["tool"] for s in entries[0]["steps"]],
                         ["scanner_to_profile.py", "validate_cbom.py", "evaluate_policy.py"])
        self.assertEqual(entries[0]["steps"][0], {"tool": "scanner_to_profile.py", "exit": 0})
        self.assertEqual(entries[0]["steps"][1]["failedRows"]["MUST"], 0)
        self.assertHistoryHoldsNothingOf(SCAN_16, ANSWERS)

    def test_a_17_scan_that_does_not_conform_goes_on_to_the_validator(self):
        status, _, data = self.post(CDXGEN_17, CDXGEN_ANSWERS)
        self.assertEqual(status, 200, data)
        self.assertEqual([s["tool"] for s in data["steps"]],
                         ["scanner_to_profile.py", "validate_cbom.py", "validate_cbom.py",
                          "evaluate_policy.py"])
        scanner = data["steps"][0]
        self.assertEqual(scanner["exit"], 1)
        self.assertIn("VERDICT : DOES NOT CONFORM", scanner["stdout"])
        self.assertIn("from the scan: nothing; every interface fact is the producer's answer",
                      scanner["stdout"])
        # The converter read the 1.7 document itself.
        self.assertIn("identity evidence for the name is dropped", scanner["stderr"])
        self.assertIn("outputFile", scanner)
        self.assertEqual(data["steps"][2]["exit"], 1)
        self.check_verbatim(data, {"cbom.json": CDXGEN_17, "answers.json": CDXGEN_ANSWERS})
        self.assertNothingLeft()
        self.assertHistoryHoldsNothingOf(CDXGEN_17, CDXGEN_ANSWERS)

    def test_a_refused_input_returns_the_converters_message_as_is(self):
        # Another of the converter's fixtures, for a different scan: its
        # scannerElement names an element the source scan does not have.
        with self.assertLogs("cbom-profile-host", "DEBUG") as logs:
            status, _, data = self.post(SCAN_16, NET_ANSWERS)
            # The server logs the request line once it has sent the response.
            for _ in range(100):
                if any("POST /api/evaluate" in line for line in logs.output):
                    break
                time.sleep(0.05)
        self.assertEqual(status, 422, data)
        # The log has the request line, and nothing of the files or the message.
        text = "\n".join(logs.output)
        self.assertIn("POST /api/evaluate 422", text)
        for needle in list(values(json.loads(helpers.read_text(NET_ANSWERS)))) + ["INPUT"]:
            self.assertNotIn(needle, text)
        [(code, out, err)] = direct([(tools.SCANNER, ["cbom.json", "answers.json",
                                                      "cbom-profile.json", "--profile",
                                                      tools.PROFILE])],
                                    {"cbom.json": SCAN_16, "answers.json": NET_ANSWERS})
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("INPUT: "), err)
        self.assertEqual(data["error"], err)
        self.assertEqual((data["tool"], data["exit"]), ("scanner_to_profile.py", 2))
        self.assertEqual(set(data), {"error", "tool", "exit", "sha256", "answersSha256", "date",
                                     "toolCommit", "history", "result", "requestId"})
        self.assertEqual(data["result"], "input_rejected")
        # Only the converter ran; the history keeps the line and nothing else.
        self.assertEqual(len(self.listings), 1)
        self.assertNothingLeft()
        self.assertEqual(self.history(), [data["history"]])
        self.assertEqual(data["history"]["steps"], [{"tool": "scanner_to_profile.py", "exit": 2}])
        self.assertEqual(data["history"]["answersSha256"],
                         sha256(helpers.read_bytes(NET_ANSWERS)))
        self.assertHistoryHoldsNothingOf(SCAN_16, NET_ANSWERS)

    def test_the_converter_reads_its_schema_in_the_sandbox(self):
        # subject.componentType is checked against the CycloneDX 2.0 schema's
        # component types, which the converter reads from the pinned schema
        # (tests/schemas/cyclonedx-2.0): refused here, so it read them.
        answers = json.loads(helpers.read_text(ANSWERS))
        answers["subject"]["componentType"] = "app"
        raw = json.dumps(answers).encode()
        status, _, data = self.post(SCAN_16, raw)
        self.assertEqual(status, 422, data)
        self.assertTrue(data["error"].startswith(
            "INPUT: subject.componentType 'app' is not in the vocabulary of componentType ("),
            data["error"])
        self.assertIn("application", data["error"])
        self.assertNothingLeft()

        # The control: where the tools cannot read the schema, the converter
        # skips that check and the same answers are taken.
        toolset = self.app.toolset
        blind = tools.Sandbox.detect(allow_none=False, read_only=[toolset.dir])
        self.assertEqual(blind.mode, "confined", blind.detail)
        steps = tools.run_pipeline(toolset, blind, helpers.read_bytes(SCAN_16), raw,
                                   "2026-12-14", 60, self.tmp_dir)
        self.assertEqual(steps[0]["exit"], 0, steps[0]["stderr"])
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_nothing_is_left_when_a_run_with_answers_fails(self):
        with mock.patch.object(tools, "run_child", side_effect=RuntimeError("stop")), \
                self.assertLogs("cbom-profile-host", "ERROR"):
            status, _, _ = self.post(SCAN_16, ANSWERS)
        self.assertEqual(status, 500)
        self.assertEqual(os.listdir(self.tmp_dir), [])
        self.assertEqual(self.history(), [])

    def test_an_oversized_or_malformed_answers_file_never_reaches_a_tool(self):
        too_big = b'{"$comment": "' + b"x" * self.cfg.max_answers_bytes + b'"}'
        for raw, want in ((too_big, 413), (b'{"producer": {"name": "a", "name": "b"}}', 422),
                          (b"{not json", 422)):
            with self.subTest(want=want, raw=raw[:30]):
                status, _, data = self.post(SCAN_16, raw)
                self.assertEqual(status, want, data)
        self.assertEqual(self.listings, [])
        self.assertEqual(self.history(), [])
        self.assertEqual(os.listdir(self.tmp_dir), [])


# Imports the converter as its own command line does, from the tools'
# directory, then tries to reach the network. argv: the tools' directory and a
# loopback port.
CONVERTER_PROBE = r"""
import errno, json, socket, sys
sys.path.insert(0, sys.argv[1])
import scanner_to_profile as S
enums = S.schema_enums()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(("127.0.0.1", int(sys.argv[2])))
    connect = "connected"
except OSError as e:
    connect = errno.errorcode.get(e.errno, str(e.errno))
try:
    socket.getaddrinfo("example.org", 443)
    resolved = True
except OSError:
    resolved = False
print(json.dumps({"componentTypes": bool(enums["componentType"]),
                  "referenceTypes": bool(enums["referenceType"]),
                  "connect": connect, "resolved": resolved}))
"""


class ConverterSandboxTests(unittest.TestCase):
    def setUp(self):
        helpers.require_sandbox(self)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.5)
        self.addCleanup(self.listener.close)
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work, True)

    def probe(self, sandbox):
        r = tools.run_child(sandbox, [sys.executable, "-I", "-B", "-c", CONVERTER_PROBE, M,
                                      str(self.listener.getsockname()[1])], self.work, 30)
        self.assertEqual(r["exit"], 0, r["stderr"])
        return json.loads(r["stdout"])

    def accepted(self):
        try:
            conn, _ = self.listener.accept()
            conn.close()
            return True
        except socket.timeout:
            return False

    def test_the_converter_has_no_network_and_reads_its_schema(self):
        want = "EACCES" if helpers.landlock_abi() >= 4 else "ENETUNREACH"
        self.assertEqual(self.probe(helpers.sandbox()),
                         {"componentTypes": True, "referenceTypes": True, "connect": want,
                          "resolved": False})
        self.assertFalse(self.accepted())
        self.assertEqual(os.listdir(self.work), [])

    def test_unconfined_the_same_probe_connects(self):
        # The control: the test above means something only if this connects.
        seen = self.probe(helpers.FakeSandbox("none"))
        self.assertEqual((seen["connect"], seen["componentTypes"]), ("connected", True))
        self.assertTrue(self.accepted())


if __name__ == "__main__":
    unittest.main()
