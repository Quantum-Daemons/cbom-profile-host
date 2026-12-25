import base64
import json
import socket
import unittest
from unittest import mock

import helpers
from helpers import ServerCase, b64

from host import tools


def doc(**fields):
    base = {"bomFormat": "CycloneDX", "specVersion": "1.7"}
    base.update(fields)
    return json.dumps(base).encode()


class UploadLimitTests(ServerCase):
    """Every refusal here happens before any tool is run."""

    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"max_cbom_bytes": 2000, "max_answers_bytes": 500, "max_body_bytes": 4000}

    def setUp(self):
        super().setUp()
        self.cookie = self.login()
        patcher = mock.patch.object(tools, "run_pipeline", side_effect=AssertionError("ran"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, body=None, **kw):
        return self.request("POST", "/api/evaluate", body, cookie=self.cookie, **kw)

    def assertRefused(self, status, response):
        self.assertEqual(response[0], status, response[2])
        self.assertIn("error", response[2])

    def test_body_over_the_limit(self):
        self.assertRefused(413, self.post({"cbom": "A" * 5000, "answers": None}))

    def test_cbom_over_the_limit(self):
        self.assertRefused(413, self.post({"cbom": b64(doc(pad="x" * 2100)), "answers": None}))

    def test_answers_over_the_limit(self):
        self.assertRefused(413, self.post({"cbom": b64(doc()), "answers": b64(b"{" + b" " * 600 + b"}")}))

    def test_only_json_requests(self):
        self.assertRefused(415, self.post(raw=b"cbom=x", headers={"Content-Type": "text/plain"}))
        self.assertRefused(415, self.post(raw=b"{}", headers={"Content-Type": "multipart/form-data"}))
        self.assertRefused(400, self.post(raw=b"not json", headers={"Content-Type": "application/json"}))
        self.assertRefused(400, self.post(raw=b"[]", headers={"Content-Type": "application/json"}))

    def test_a_request_without_a_length(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(b"POST /api/evaluate HTTP/1.1\r\nHost: x\r\nCookie: " + self.cookie.encode()
                     + b"\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        reply = sock.recv(200)
        sock.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 411"), reply)

    def test_only_the_two_fields(self):
        self.assertRefused(400, self.post({"answers": None}))
        self.assertRefused(400, self.post({"cbom": b64(doc()), "answers": None, "url": "x"}))

    def test_files_must_be_base64_json_objects(self):
        self.assertRefused(400, self.post({"cbom": "%%%", "answers": None}))
        self.assertRefused(400, self.post({"cbom": {"bomFormat": "CycloneDX"}, "answers": None}))
        self.assertRefused(422, self.post({"cbom": b64(b"<xml/>"), "answers": None}))
        self.assertRefused(422, self.post({"cbom": b64(b"[1, 2]"), "answers": None}))
        self.assertRefused(422, self.post({"cbom": b64(b"\xff\xfe{}"), "answers": None}))
        self.assertRefused(422, self.post({"cbom": b64(doc()), "answers": b64(b"not json")}))
        self.assertRefused(422, self.post({"cbom": b64(b"[" * 1500), "answers": None}))

    def test_only_cyclonedx_16_17_20(self):
        self.assertRefused(422, self.post({"cbom": b64(doc(bomFormat="SPDX")), "answers": None}))
        for version in ("1.5", "1.4", "2.1", 1.7, None):
            with self.subTest(version=version):
                self.assertRefused(422, self.post({"cbom": b64(doc(specVersion=version)),
                                                   "answers": None}))

    def test_answers_must_be_strict_json(self):
        # Refused before the converter sees them: a key twice in one object
        # (json.loads would keep the last one), NaN and Infinity, which JSON
        # does not have, and anything that is not one JSON object in UTF-8.
        for raw, says in ((b'{"producer": {"name": "a", "name": "b"}}', 'the key "name" appears twice'),
                          (b'{"coverage": "all", "coverage": "partial"}', 'the key "coverage" appears twice'),
                          (b'{"x": NaN}', "NaN is not JSON"),
                          (b'{"x": [-Infinity]}', "-Infinity is not JSON"),
                          (b'{"producer": ', "not a JSON file"),
                          (b'["producer"]', "not a JSON object"),
                          (b'\xef\xbb\xbf{}', "not a JSON file"),
                          (b'{"name": "\xff"}', "not a JSON file"),
                          (b"[" * 200 + b"]" * 200, "not a JSON object")):
            with self.subTest(raw=raw[:40]):
                status, _, data = self.post({"cbom": b64(doc()), "answers": b64(raw)})
                self.assertEqual(status, 422, data)
                self.assertTrue(data["error"].startswith("the answers file"), data["error"])
                self.assertIn(says, data["error"])

    def test_the_same_constructs_in_the_cbom_are_left_to_the_tools(self):
        # Only the answers file is parsed strictly here; a CBOM is read as
        # before and judged by the tools.
        seen = []
        with mock.patch.object(tools, "run_pipeline",
                               side_effect=lambda *a, **k: seen.append(a) or helpers.verdict_steps()):
            raw = b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "version": 2}'
            status, _, data = self.post({"cbom": b64(raw), "answers": None})
        self.assertEqual(status, 200, data)
        self.assertEqual(seen[0][2], raw)

    def test_get_is_not_a_run(self):
        self.assertEqual(self.request("GET", "/api/evaluate", cookie=self.cookie)[0], 405)


class AcceptedShapesTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def test_accepted_versions_reach_the_tools(self):
        cookie = self.login()
        seen = []

        def fake(toolset, sandbox, cbom_bytes, answers, date, timeout, tmp_root=None, policy_bytes=None):
            seen.append((json.loads(cbom_bytes)["specVersion"], cbom_bytes, answers))
            return helpers.verdict_steps()

        with mock.patch.object(tools, "run_pipeline", side_effect=fake):
            for fmt, version in (("bomFormat", "1.6"), ("bomFormat", "1.7"), ("specFormat", "2.0")):
                raw = json.dumps({fmt: "CycloneDX", "specVersion": version}).encode()
                status, _, data = self.request("POST", "/api/evaluate",
                                               {"cbom": base64.b64encode(raw).decode(),
                                                "answers": None}, cookie=cookie)
                self.assertEqual(status, 200, data)
        self.assertEqual([s[0] for s in seen], ["1.6", "1.7", "2.0"])
        # The bytes reach the tools as they were uploaded.
        self.assertEqual(seen[2][1], json.dumps({"specFormat": "CycloneDX",
                                                 "specVersion": "2.0"}).encode())


if __name__ == "__main__":
    unittest.main()
