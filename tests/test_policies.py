"""A policy the user sends: what is accepted, and that the pinned evaluator then judges by it."""

import copy
import hashlib
import json
import os
import unittest

import helpers
from helpers import NAME, SCANNER_FIXTURES, ServerCase, b64

from host import policies, tools

EXAMPLE = os.path.join(helpers.config.DEFAULT_TOOLS_DIR, tools.POLICY)
SCAN = os.path.join(SCANNER_FIXTURES, "source-scan-1.6.cdx.json")
ANSWERS = os.path.join(SCANNER_FIXTURES, "answers-complete.json")


def example(**changes):
    policy = json.loads(helpers.read_text(EXAMPLE))
    policy.update(copy.deepcopy(changes))
    return {k: v for k, v in policy.items() if v is not None}


#: Everything quantum-vulnerable refused since 2020: every verdict on such an algorithm changes from the example's.
STRICT = example(policyId="my.policy", version="1", schedule=[
    {"when": {"quantumVulnerable": True}, "disallowedAfter": "2020-12-31"},
    {"when": {"quantumVulnerable": False}, "status": "acceptable"}])


class CheckTests(unittest.TestCase):
    def test_the_working_groups_example_and_a_policy_with_its_own_list_are_accepted(self):
        policies.check(example(), EXAMPLE)
        policies.check(STRICT, EXAMPLE)
        policies.check(example(classificationSource=None, classification=[
            {"names": ["ML-KEM-768"], "quantumVulnerable": False, "securityStrength": 192},
            {"names": ["X25519"], "quantumVulnerable": True}]), EXAMPLE)

    def test_the_only_file_a_policy_may_name_is_the_pinned_set(self):
        pinned = example()["classificationSource"]
        for change in ({"file": "/etc/hostname"}, {"file": "../../../../etc/passwd"}, {"version": "9"},
                       {"digest": {"alg": "SHA-256", "value": "0" * 64}}, {"extra": 1}):
            with self.subTest(change), self.assertRaisesRegex(ValueError, "classificationSource must be the one"):
                policies.check(example(classificationSource={**pinned, **change}), EXAMPLE)
        with self.assertRaisesRegex(ValueError, "classificationSource must be the one"):
            policies.check(example(classificationSource="x"), EXAMPLE)

    def test_what_the_evaluator_cannot_use_is_refused_with_the_place_named(self):
        rule = {"when": {"quantumVulnerable": True}, "status": "disallowed"}
        for changes, says in (
                ({"policyFormat": "x"}, "policyFormat"), ({"method": "readiness-gap"}, "method must be"),
                ({"policyId": None}, "policyId"), ({"version": 1}, "version"), ({"version": "1\n"}, "version"),
                ({"inputs": None}, "inputs.attributes"), ({"inputs": {"attributes": "x"}}, "inputs.attributes"),
                ({"classificationSource": None}, "classifies no algorithm"),
                ({"classification": [{"names": "RSA", "quantumVulnerable": True}]}, "classification entry 1"),
                ({"classification": [{"names": ["RSA"], "quantumVulnerable": 1}]}, "classification entry 1"),
                ({"classification": [{"names": ["RSA"], "quantumVulnerable": True, "securityStrength": "112"}]},
                 "classification entry 1"),
                ({"classification": [{"names": ["RSA"], "quantumVulnerable": True, "family": "x" * 501}]}, "longer than 500"),
                ({"schedule": [dict(rule, basis={"text": "x" * 501})]}, "longer than 500"),
                ({"schedule": []}, "1 to 100 rules"), ({"schedule": [rule] * 101}, "1 to 100 rules"),
                ({"inputs": {"attributes": ["a%d" % i for i in range(51)]}}, "1 to 50 different"),
                ({"inputs": {"attributes": ["keyExchange", "keyExchange"]}}, "1 to 50 different"),
                ({"schedule": [rule, {}]}, "schedule rule 2"),
                ({"schedule": [{"when": {"family": "RSA"}, "status": "disallowed"}]}, "schedule rule 1"),
                ({"schedule": [{"when": {"securityStrength": True}, "status": "disallowed"}]}, "schedule rule 1"),
                ({"schedule": [{**rule, "status": "banned"}]}, "schedule rule 1"),
                ({"schedule": [{"when": {}}]}, "schedule rule 1"),
                ({"schedule": [{"when": {}, "disallowedAfter": "2030-13-01"}]}, "YYYY-MM-DD"),
                ({"schedule": [{"when": {}, "disallowedAfter": "20301231"}]}, "YYYY-MM-DD")):
            with self.subTest(changes), self.assertRaisesRegex(ValueError, says):
                policies.check(example(**changes), EXAMPLE)


class EndToEndTests(ServerCase):
    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        self.cookie = self.login()

    def post(self, policy=None, key=None):
        body = {"cbom": b64(SCAN), "answers": b64(ANSWERS)}
        if policy is not None:
            body["policy"] = b64(json.dumps(policy).encode())
        return self.request("POST", "/api/evaluate", body, cookie=self.cookie,
                            headers={"Idempotency-Key": key} if key else None)

    def test_the_evaluator_judges_by_the_policy_sent_and_it_is_not_kept(self):
        by_example = json.loads(self.post()[2]["steps"][-1]["stdout"])
        status, _, data = self.post(STRICT)
        self.assertEqual(status, 200, data)
        mine = json.loads(data["steps"][-1]["stdout"])
        self.assertEqual((mine["policy"]["policyId"], mine["policy"]["version"]), ("my.policy", "1"))
        self.assertEqual(by_example["policy"]["policyId"], "pkic.example.policy.algorithm-transition")
        # The same algorithms, and every quantum-vulnerable one of them disallowed.
        self.assertEqual([f["value"] for f in mine["findings"]], [f["value"] for f in by_example["findings"]])
        vulnerable = [f["status"] for f in mine["findings"] if f.get("quantumVulnerable")]
        self.assertTrue(vulnerable)
        self.assertEqual(set(vulnerable), {"disallowed"})
        self.assertNotEqual(mine["summary"], by_example["summary"])

        digest = hashlib.sha256(json.dumps(STRICT).encode()).hexdigest()
        self.assertEqual((data["policySha256"], mine["policy"]["digest"]["value"]), (digest, digest))
        entries = self.request("GET", "/api/history", cookie=self.cookie)[2]["entries"]
        self.assertEqual([e.get("policySha256") for e in entries], [None, digest])
        self.assertEqual(os.listdir(self.tmp_dir), [])
        self.assertNotIn("my.policy", helpers.read_text(os.path.join(self.cfg.data_dir, "history", NAME + ".json")))

    def test_a_refused_policy_runs_nothing_and_a_key_belongs_to_its_policy(self):
        status, _, data = self.post(example(classificationSource={**STRICT["classificationSource"], "file": "/etc/hostname"}))
        self.assertEqual((status, data["result"]), (422, "input_rejected"))
        self.assertIn("the policy: classificationSource must be the one", data["error"])
        self.assertEqual(self.request("GET", "/api/history", cookie=self.cookie)[2]["entries"], [])
        self.assertEqual(self.post(STRICT, key="k1")[0], 200)
        self.assertTrue(self.post(STRICT, key="k1")[2]["replayed"])
        self.assertEqual(self.post(key="k1")[0], 422)
        self.assertEqual(self.post(example(version="2"), key="k1")[0], 422)


if __name__ == "__main__":
    unittest.main()
