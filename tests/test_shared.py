"""The public page of a check that its account shared: who can make it, what it shows, and when it ends."""

import datetime
import json
import os
import re
import subprocess
import tempfile

import helpers
from helpers import NAME, SCANNER_FIXTURES, ServerCase

EXAMPLES = os.path.join(helpers.REPO, "submodules", "pkic-cbom", "docs", "methodology", "examples")
GOOD = os.path.join(EXAMPLES, "cbom-examplegate-4.3.0-product.cdx.json")
BAD = os.path.join(EXAMPLES, "cbom-keycloak-product-fail-R5.cdx.json")
SCAN = os.path.join(SCANNER_FIXTURES, "source-scan-1.6.cdx.json")


class SharedPageTests(ServerCase):
    sandbox_factory = staticmethod(helpers.sandbox)
    config_overrides = {"account_rate_per_minute": 1000}

    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        self.cookie = self.login()

    def run_check(self, cbom, answers=None):
        body = {"cbom": helpers.b64(cbom), "answers": helpers.b64(os.path.join(SCANNER_FIXTURES, answers)) if answers else None}
        return self.request("POST", "/api/evaluate", body, self.cookie)[2]

    def share(self, run, method="POST"):
        status, _h, r = self.request(method, "/api/history/%s/share" % run["requestId"], None, self.cookie)
        self.assertEqual(status, 200, r)
        return r["share"]

    def page(self, page_id):
        return self.request("GET", "/api/shared/" + page_id)   # no cookie: anyone

    def test_it_shows_the_result_and_the_hashes_and_nothing_else(self):
        for cbom, answers, conforms, must in ((GOOD, None, True, 0), (BAD, None, False, 1), (SCAN, "answers-complete.json", True, 0)):
            with self.subTest(os.path.basename(cbom)):
                run = self.run_check(cbom, answers)
                self.assertEqual(run["result"], "evaluated")
                page_id = self.share(run)
                self.assertRegex(page_id, r"^[A-Za-z0-9_-]{22}$")
                self.assertEqual(self.share(run), page_id)     # asked twice, the same page
                status, _h, shown = self.page(page_id)
                self.assertEqual(status, 200)
                self.assertEqual(set(shown), {"date", "sha256", "toolCommit", "conforms", "notMet"} | ({"answersSha256"} if answers else set()))
                self.assertEqual((shown["sha256"], shown["conforms"], shown["notMet"]["MUST"]), (run["sha256"], conforms, must))
                self.assertEqual(set(shown["notMet"]), {"MUST", "SHOULD", "MAY"})

    def test_it_ends_when_sharing_stops_and_when_the_entry_the_history_or_the_account_goes(self):
        runs = [self.run_check(GOOD) for _ in range(4)]
        pages = [self.share(r) for r in runs]
        self.assertEqual(len(set(pages)), 4)
        self.assertIsNone(self.share(runs[0], "DELETE"))
        self.assertNotEqual(self.share(runs[0]), pages[0])     # shared again, the earlier link stays dead
        self.request("DELETE", "/api/history/" + runs[1]["requestId"], None, self.cookie)
        self.assertEqual([self.page(p)[0] for p in pages], [404, 404, 200, 200])
        self.app.history.purge(today=datetime.date.today() + datetime.timedelta(days=400))
        self.assertEqual(self.page(pages[2])[0], 404)
        last = self.share(self.run_check(GOOD))
        self.assertEqual(self.page(last)[0], 200)
        os.unlink(os.path.join(self.app.history.dir, NAME + ".json"))    # as the operator's own command removes it
        self.assertEqual(self.page(last)[0], 404)

    def test_only_an_evaluated_check_and_only_its_account_can_share(self):
        refused = self.run_check(SCAN)                          # no interface is declared
        self.assertEqual(refused["result"], "input_rejected")
        path = "/api/history/%s/share"
        self.assertEqual(self.request("POST", path % refused["requestId"], None, self.cookie)[0], 404)
        self.assertEqual(self.request("POST", path % ("r" + "0" * 24), None, self.cookie)[0], 404)
        run = self.run_check(GOOD)
        self.assertEqual(self.request("POST", path % run["requestId"])[0], 401)
        token = self.app.accounts.add_token(NAME, "ci")[0]
        self.assertEqual(self.request("POST", path % run["requestId"], token=token)[0], 403)
        self.assertEqual(self.request("GET", path % run["requestId"], None, self.cookie)[0], 405)
        self.assertEqual(self.request("POST", path % run["requestId"], None, self.cookie, {"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertNotIn("share", self.app.history.list(NAME)[-1])

    def test_an_unknown_id_reads_no_account_file(self):
        self.share(self.run_check(GOOD))
        self.page("A" * 22)
        read, self.app.history._read = self.app.history._read, None    # a call would fail
        try:
            for wrong in ("A" * 22, "", "..", "%2e%2e%2f" + NAME, NAME):
                self.assertEqual(self.page(wrong)[0], 404)
        finally:
            self.app.history._read = read

    def test_the_example_makes_a_record_from_the_reply_alone(self):
        def record(cbom, reply):
            with tempfile.TemporaryDirectory() as work:
                with open(os.path.join(work, "report.json"), "w", encoding="utf-8") as fh:
                    json.dump(reply, fh)
                return subprocess.run(["jq", "-r", "--slurpfile", "cbom", cbom, "--arg", "title", "a | b", "-f",
                                       os.path.join(helpers.REPO, "examples", "record.jq"), "report.json"],
                                      cwd=work, text=True, capture_output=True, timeout=30)
        bad = self.run_check(BAD)
        text = record(BAD, bad).stdout
        for part in ("# CBOM record: a \\| b\n", "| SHA-256 | %s |" % bad["sha256"], "| Result | does not conform |",
                     "| Not met | MUST 1,", "| R5 | "):
            self.assertIn(part, text)
        self.assertTrue(re.search(r"^\| .* \| keyExchange \| ", text, re.M), text)
        self.assertIn("| Result | conforms |", record(GOOD, self.run_check(GOOD)).stdout)
        refused = record(SCAN, self.run_check(SCAN))
        self.assertEqual((refused.returncode, refused.stdout), (5, ""))
