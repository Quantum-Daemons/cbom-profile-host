"""The billing pieces: the ledger, Idempotency-Key, accounts, credits and
API tokens. No real payment provider is involved."""

import contextlib
import datetime
import hashlib
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from unittest import mock

import helpers
from helpers import CBOM_17, CBOM_20, NAME, PASSWORD, ServerCase, b64

from host import accounts as accounts_mod
from host import config, ledger as ledger_mod, tools, users

UTC = datetime.timezone.utc


class Wall:
    def __init__(self, moment):
        self.now = moment

    def __call__(self):
        return self.now


def sha(path):
    return hashlib.sha256(helpers.read_bytes(path)).hexdigest()


class BillingCase(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"billing": True}

    def setUp(self):
        super().setUp()
        users.save(self.cfg.users_file, {n: users.hash_password(PASSWORD, n=2 ** 12)
                                         for n in (NAME, "other")})
        helpers.sign_up(self.app.accounts, "other")
        self.cookie = self.login()
        self.steps = helpers.verdict_steps()
        patcher = mock.patch.object(tools, "run_pipeline",
                                    side_effect=lambda *a, **k: [dict(s) for s in self.steps])
        self.pipeline = patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, path=CBOM_20, key=None, cookie=None, token=None, answers=None):
        headers = {"Idempotency-Key": key} if key is not None else None
        return self.request("POST", "/api/evaluate",
                            {"cbom": b64(path), "answers": b64(answers) if answers else None},
                            cookie=None if token else (cookie or self.cookie), headers=headers,
                            token=token)

    def ledger_lines(self):
        out = []
        for month in self.app.ledger.months():
            out += self.app.ledger.lines(month)
        return out


class LedgerTests(BillingCase):
    def test_no_plan_and_no_credits_is_402_and_nothing_runs(self):
        status, _, data = self.post()
        self.assertEqual((status, data["result"]), (402, "input_rejected"), data)
        self.assertEqual(data["balance"]["available"], 0)
        self.assertEqual(self.pipeline.call_count, 0)
        self.assertEqual(self.ledger_lines(), [])

    def test_an_evaluation_uses_a_credit_and_is_recorded_without_its_content(self):
        self.app.accounts.grant(NAME, 2, note="trial")
        status, headers, data = self.post(key="ci-run-1")
        self.assertEqual((status, data["result"]), (200, "evaluated"), data)
        self.assertEqual(data["charge"]["from"], "credits")
        self.assertEqual(data["balance"]["available"], 1)
        lines = self.ledger_lines()
        self.assertEqual([l["kind"] for l in lines], ["grant", "evaluation"])
        ev = lines[1]
        self.assertEqual(set(ev), {"kind", "at", "account", "request", "key", "result",
                                   "charge", "via"})
        self.assertEqual((ev["account"], ev["request"], ev["key"], ev["result"], ev["via"]),
                         (NAME, data["requestId"], "ci-run-1", "evaluated", "session"))
        self.assertEqual(ev["charge"], {"from": "credits", "grant": lines[0]["grant"]})
        self.assertRegex(ev["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        text = "\n".join(helpers.read_text(os.path.join(self.app.ledger.dir, f))
                         for f in os.listdir(self.app.ledger.dir))
        self.assertNotIn(sha(CBOM_20), text)
        mode = stat.S_IMODE(os.stat(os.path.join(self.app.ledger.dir, ev["at"][:7] + ".jsonl"))
                            .st_mode)
        self.assertEqual(mode, 0o600)

    def test_deleting_the_history_keeps_the_ledger(self):
        self.app.accounts.grant(NAME, 5)
        for _ in range(3):
            self.assertEqual(self.post()[0], 200)
        before = self.ledger_lines()
        status, _, data = self.request("DELETE", "/api/history", cookie=self.cookie)
        self.assertEqual((status, data), (200, {"deleted": 3}))
        self.assertEqual(self.ledger_lines(), before)
        self.assertEqual(sum(l["kind"] == "evaluation" for l in before), 3)

    def test_runs_that_are_not_evaluations_are_recorded_and_not_charged(self):
        self.app.accounts.grant(NAME, 1)
        cases = [
            (dict(self.steps[0], exit=1, _exception="TypeError"), 200, "tool_error"),
            (dict(self.steps[0], exit=None, timedOut=True), 200, "limit"),
            (dict(self.steps[0], exit=125, _started=False), 200, "infra_failure"),
            (dict(self.steps[0], tool=tools.SCANNER, exit=2, stderr="INPUT: no\n"), 422,
             "input_rejected"),
        ]
        for bad, status_want, result in cases:
            with self.subTest(result=result):
                self.steps = [bad]
                status, _, data = self.post()
                self.assertEqual((status, data["result"]), (status_want, result))
                self.assertIsNone(data["charge"])
                self.assertEqual(data["balance"]["available"], 1)
        lines = [l for l in self.ledger_lines() if l["kind"] == "evaluation"]
        self.assertEqual([l["result"] for l in lines],
                         ["tool_error", "limit", "infra_failure", "input_rejected"])
        self.assertTrue(all(l["charge"] is None for l in lines))

    def test_with_billing_on_a_run_not_counted_returns_only_the_failing_step(self):
        self.app.accounts.grant(NAME, 1)
        self.steps = [dict(self.steps[0], stdout="the validator's report"),
                      dict(self.steps[1], exit=1, _exception="KeyError", stderr="Traceback ...")]
        status, _, data = self.post()
        self.assertEqual(status, 200)
        first, failing = data["steps"]
        self.assertTrue(first["outputWithheld"])
        self.assertNotIn("stdout", first)
        self.assertEqual(failing["stderr"], "Traceback ...")
        self.assertNotIn("outputWithheld", failing)

    def test_the_allowance_is_used_first_then_credits_soonest_to_expire(self):
        acc = self.app.accounts
        acc.set_plan(NAME, "monthly-2", 2)
        acc.grant(NAME, 1, months=6)
        acc.grant(NAME, 1, months=1)
        soon = acc.read()["accounts"][NAME]["credits"][1]["id"]
        def unique(n):
            doc = json.loads(helpers.read_text(CBOM_20))
            doc["metadata"]["variant"] = n
            return self.post(json.dumps(doc).encode())

        charges = [unique(i)[2]["charge"] for i in range(4)]
        self.assertEqual([c["from"] for c in charges], ["allowance", "allowance", "credits",
                                                        "credits"])
        self.assertEqual(charges[2]["grant"], soon)
        status, _, data = unique(4)
        self.assertEqual(status, 402)

    def test_expired_credits_are_not_used(self):
        wall = Wall(datetime.datetime(2026, 1, 31, 12, tzinfo=UTC))
        self.app.accounts.clock = self.app.ledger.clock = wall
        self.app.accounts.grant(NAME, 3, months=1)
        self.assertEqual(self.app.accounts.read()["accounts"][NAME]["credits"][0]["expires"],
                         "2026-02-28T12:00:00.000000Z")
        self.assertEqual(self.post()[0], 200)
        wall.now = datetime.datetime(2026, 2, 28, 12, 0, 1, tzinfo=UTC)
        status, _, data = self.post()
        self.assertEqual(status, 402)
        self.assertEqual(data["balance"]["creditsLeft"], 0)

    def test_the_allowance_month_follows_the_configured_offset(self):
        acc = self.app.accounts
        acc.offset = config._offset({"X": "+09:00"}, "X", "+00:00")
        acc.set_plan(NAME, "monthly-1", 1)
        # 2026-12-31 16:00 UTC is already January at +09:00.
        wall = Wall(datetime.datetime(2026, 12, 31, 14, tzinfo=UTC))
        acc.clock = self.app.ledger.clock = wall
        def unique(n):
            doc = json.loads(helpers.read_text(CBOM_20))
            doc["metadata"]["variant"] = n
            return self.post(json.dumps(doc).encode())
        self.assertEqual(unique(0)[2]["charge"], {"from": "allowance", "month": "2026-12"})
        self.assertEqual(unique(1)[0], 402)
        wall.now = datetime.datetime(2026, 12, 31, 16, tzinfo=UTC)
        self.assertEqual(unique(2)[2]["charge"], {"from": "allowance", "month": "2027-01"})

    def test_parallel_runs_cannot_use_more_than_is_left(self):
        self.app.accounts.grant(NAME, 1)
        self.app.accounts.grant("other", 1)
        go, started = threading.Event(), threading.Event()

        def slow(*a, **k):
            started.set()
            go.wait(10)
            return helpers.verdict_steps()

        self.pipeline.side_effect = slow
        other = self.login("other")
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.post()))
        t.start()
        self.assertTrue(started.wait(10))
        # The account's one credit is held by the running run.
        status, _, data = self.post()
        self.assertEqual((status, data["balance"]["available"]), (402, 0))
        go.set()
        t.join(10)
        self.assertEqual(out["r"][0], 200)
        self.assertEqual(self.post(cookie=other)[0], 200)
        self.assertEqual(self.app.accounts.reserved, {})

    def test_a_failed_ledger_write_charges_nothing(self):
        self.app.accounts.grant(NAME, 1)
        with mock.patch.object(self.app.ledger, "append", side_effect=OSError(28, "full")), \
                self.assertLogs("cbom-profile-host", "ERROR"):
            status, _, data = self.post()
        self.assertEqual((status, data["result"]), (503, "infra_failure"))
        self.assertEqual(self.app.accounts.balance(NAME)["available"], 1)

    def test_the_ledger_keeps_months_for_the_retention_period(self):
        with tempfile.TemporaryDirectory() as d:
            led = ledger_mod.Ledger(d, retention_days=400)
            for when in ("2025-01-31T23:59:59.000000Z", "2025-02-01T00:00:00.000000Z",
                         "2026-12-20T00:00:00.000000Z"):
                led.append({"kind": "plan", "at": when, "account": "a", "plan": None,
                            "monthlyAllowance": 0, "source": "admin"})
            removed = led.purge(datetime.datetime(2026, 3, 8, tzinfo=UTC))
            self.assertEqual(removed, ["2025-01"])
            self.assertEqual(led.months(), ["2025-02", "2026-12"])
            with self.assertRaises(ValueError):
                led.append({"kind": "evaluation", "account": "a", "sha256": "0" * 64,
                            "result": "evaluated"})
            with self.assertRaises(ValueError):
                config.from_env({"CBOM_HOST_LEDGER_RETENTION_DAYS": "30"})


class BillingOffTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def test_off_by_default_credits_and_ledger_are_kept_without_paid_billing(self):
        self.assertFalse(self.cfg.billing)
        cookie = self.login()
        with mock.patch.object(tools, "run_pipeline", return_value=helpers.verdict_steps()):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(CBOM_20), "answers": None}, cookie=cookie)
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        self.assertNotIn("charge", data)
        self.assertTrue(os.path.exists(os.path.join(self.cfg.data_dir, "ledger")))
        status, _, data = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(data["billing"]["enabled"], False)
        self.assertEqual(data["account"]["creditsRemaining"], self.cfg.beta_credits - 1)


class IdempotencyTests(BillingCase):
    def setUp(self):
        super().setUp()
        self.app.accounts.grant(NAME, 10)
        self.app.accounts.grant("other", 10)

    def test_a_retry_is_counted_once_and_answered_from_the_first(self):
        first = self.post(key="build-42")
        again = self.post(key='"build-42"')     # the quoted form of the same key
        self.assertEqual((first[0], again[0]), (200, 200))
        self.assertEqual(self.pipeline.call_count, 1)
        a, b = first[2], again[2]
        self.assertTrue(b["replayed"])
        self.assertEqual((b["requestId"], b["result"], b["sha256"], b["history"]),
                         (a["requestId"], "evaluated", a["sha256"], a["history"]))
        self.assertNotIn("steps", b)
        evals = [l for l in self.ledger_lines() if l["kind"] == "evaluation"]
        self.assertEqual(len(evals), 1)
        self.assertEqual(self.app.accounts.balance(NAME)["available"], 9)

    def test_the_same_key_for_another_upload_is_422(self):
        self.assertEqual(self.post(key="k1")[0], 200)
        status, _, data = self.post(CBOM_17, key="k1")
        self.assertEqual((status, data["result"]), (422, "input_rejected"))
        self.assertIn("different upload", data["error"])
        self.assertEqual(self.pipeline.call_count, 1)

    def test_keys_are_per_account(self):
        self.assertEqual(self.post(key="same")[0], 200)
        status, _, data = self.post(key="same", cookie=self.login("other"))
        self.assertEqual(status, 200)
        self.assertNotIn("replayed", data)
        self.assertEqual(self.pipeline.call_count, 2)

    def test_while_the_first_runs_a_second_is_409(self):
        go, started = threading.Event(), threading.Event()

        def slow(*a, **k):
            started.set()
            go.wait(10)
            return helpers.verdict_steps()

        self.pipeline.side_effect = slow
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.post(key="k")))
        t.start()
        self.assertTrue(started.wait(10))
        status, headers, data = self.post(key="k")
        go.set()
        t.join(10)
        self.assertEqual((status, data["result"]), (409, "limit"))
        self.assertIn("Retry-After", headers)
        self.assertEqual(out["r"][0], 200)

    def test_an_infrastructure_result_may_be_sent_again(self):
        self.steps = [dict(self.steps[0], exit=125, _started=False)]
        self.assertEqual(self.post(key="k")[0], 200)
        self.steps = helpers.verdict_steps()
        status, _, data = self.post(key="k")
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        self.assertNotIn("replayed", data)

    def test_a_failure_is_replayed_too_and_not_charged(self):
        self.steps = [dict(self.steps[0], exit=1, _exception="TypeError")]
        self.assertEqual(self.post(key="k")[0], 200)
        status, _, data = self.post(key="k")
        self.assertEqual((status, data["result"], data["replayed"]), (200, "tool_error", True))
        self.assertIn("output is not kept", data["error"])
        self.assertEqual(self.pipeline.call_count, 1)

    def test_after_the_window_the_key_runs_again(self):
        wall = Wall(datetime.datetime(2026, 12, 20, 9, tzinfo=UTC))
        self.app.idempotency.clock = wall
        self.assertEqual(self.post(key="k")[0], 200)
        wall.now += datetime.timedelta(hours=self.cfg.idempotency_hours, seconds=1)
        status, _, data = self.post(key="k")
        self.assertNotIn("replayed", data)
        self.assertEqual(self.pipeline.call_count, 2)

    def test_deleting_the_history_keeps_the_count_but_not_the_summary(self):
        self.assertEqual(self.post(key="k")[0], 200)
        self.request("DELETE", "/api/history", cookie=self.cookie)
        text = helpers.read_text(os.path.join(self.cfg.data_dir, "idempotency", NAME + ".json"))
        self.assertNotIn(sha(CBOM_20), text)
        status, _, data = self.post(key="k")
        self.assertEqual((status, data["replayed"]), (200, True))
        self.assertNotIn("history", data)
        self.assertEqual(self.pipeline.call_count, 1)

    def test_keys_that_are_not_keys_or_hold_an_uploads_digest(self):
        for key in ("", "two words", 'a"b', "x" * 129, "é"):
            with self.subTest(key=key):
                status, _, data = self.post(key=key)
                self.assertEqual((status, data["result"]), (400, "input_rejected"))
        status, _, data = self.post(key="sha-" + sha(CBOM_20).upper())
        self.assertEqual(status, 400)
        self.assertIn("SHA-256", data["error"])
        self.assertEqual(self.pipeline.call_count, 0)


class TokenTests(BillingCase):
    def setUp(self):
        super().setUp()
        self.app.accounts.grant(NAME, 5)
        self.token, self.token_id = self.app.accounts.add_token(NAME, "ci")

    def test_a_token_runs_an_evaluation_and_reads_the_status(self):
        status, _, data = self.post(token=self.token)
        self.assertEqual((status, data["result"]), (200, "evaluated"), data)
        ev = [l for l in self.ledger_lines() if l["kind"] == "evaluation"][-1]
        self.assertEqual(ev["via"], "token " + self.token_id)
        status, _, data = self.request("GET", "/api/status", token=self.token)
        self.assertEqual((status, data["name"], data["auth"]), (200, NAME, "token"))
        self.assertEqual(data["billing"]["available"], 4)
        self.assertEqual(self.request("GET", "/api/history", token=self.token)[0], 200)

    def test_a_token_cannot_delete_the_history(self):
        status, _, _ = self.request("DELETE", "/api/history", token=self.token)
        self.assertEqual(status, 403)

    def test_the_file_keeps_only_the_tokens_hash(self):
        text = helpers.read_text(self.app.accounts.path)
        self.assertNotIn(self.token, text)
        self.assertIn(hashlib.sha256(self.token.encode()).hexdigest(), text)
        self.assertEqual(stat.S_IMODE(os.stat(self.app.accounts.path).st_mode), 0o600)

    def test_wrong_revoked_or_orphaned_tokens_are_refused(self):
        for token in ("cph_" + "x" * 43, self.token + "x", "", "Basic abc"):
            with self.subTest(token=token):
                self.assertEqual(self.request("GET", "/api/status", token=token)[0], 401)
        # A wrong token does not fall back to the session's cookie.
        status, _, _ = self.request("GET", "/api/status", cookie=self.cookie,
                                    headers={"Authorization": "Bearer nope"})
        self.assertEqual(status, 401)
        self.app.accounts.revoke_token(NAME, self.token_id)
        self.assertEqual(self.request("GET", "/api/status", token=self.token)[0], 401)
        token, _ = self.app.accounts.add_token(NAME, "ci2")
        users.save(self.cfg.users_file, {"other": users.hash_password(PASSWORD, n=2 ** 12)})
        self.assertEqual(self.request("GET", "/api/status", token=token)[0], 401)

    def test_a_token_works_after_a_restart(self):
        app = self.make_app(self.cfg)
        auth = app._auth({"HTTP_AUTHORIZATION": "Bearer " + self.token})
        self.assertEqual((auth.name, auth.via, auth.token_id), (NAME, "token", self.token_id))


class AccountsCommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(helpers.shutil.rmtree, self.dir, True)
        users.save(os.path.join(self.dir, "users.json"),
                   {"alice": users.hash_password(PASSWORD, n=2 ** 12)})
        self.env = {"CBOM_HOST_DATA_DIR": self.dir}

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = accounts_mod.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_grant_plan_token_and_usage(self):
        code, out, _ = self.run_cli("grant", "alice", "100", "--note", "beta")
        self.assertEqual(code, 0)
        self.assertIn("granted 100 credits to alice", out)
        self.assertEqual(self.run_cli("grant", "alice", "1", "--months", "7")[0], 1)
        self.assertEqual(self.run_cli("grant", "alice", "0")[0], 1)
        self.assertEqual(self.run_cli("plan", "alice", "monthly-50", "50")[0], 0)
        code, out, _ = self.run_cli("token", "add", "alice", "github-actions")
        self.assertEqual(code, 0)
        token = out.strip().splitlines()[-1]
        self.assertTrue(token.startswith("cph_"))
        self.assertEqual(self.run_cli("token", "add", "nobody", "x")[0], 1)
        code, out, _ = self.run_cli("show", "alice")
        self.assertIn("plan monthly-50, 0 of 50", out)
        self.assertIn("1100 credits left, 1150 evaluations available", out)
        self.assertNotIn(token, out)
        acc = accounts_mod.from_config(config.from_env(self.env))
        kinds = [l["kind"] for l in acc.ledger.lines(acc.ledger.months()[-1])]
        self.assertEqual(kinds, ["grant", "plan", "token"])
        self.assertEqual(self.run_cli("usage", acc.ledger.months()[-1])[1].strip(), "{}")
        self.assertEqual(self.run_cli("bogus")[0], 2)

    def test_credits_expire_at_most_six_months_after_they_are_granted(self):
        acc = accounts_mod.from_config(config.from_env(self.env))
        acc.clock = Wall(datetime.datetime(2026, 8, 31, 10, tzinfo=UTC))
        [line] = acc.grant("alice", 1)
        self.assertEqual(line["expires"], "2027-02-28T10:00:00.000000Z")
        with self.assertRaises(ValueError):
            acc.grant("alice", 1, months=7)
        # A start in the past does not move the expiry later, nor a start
        # in the future.
        [line] = acc.grant("alice", 1, months=6,
                           start=datetime.datetime(2026, 9, 30, tzinfo=UTC))
        self.assertEqual(line["expires"], "2027-02-28T10:00:00.000000Z")


if __name__ == "__main__":
    unittest.main()
