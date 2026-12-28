"""Stage 1-3 paid-readiness parts on the main #6 base: accounts, credits,
products, history, legal, screening, tokens, backup, duplicate, abandon."""

import base64
import dataclasses
import datetime
import io
import json
import os
import socket
import threading
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase, b64

from host import accounts as accounts_mod, backup, config, history, ledger, legal, tools, users
from host.server import Auth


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


class FakeCase(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("none"))
    config_overrides = {"beta_credits": 5}

    def setUp(self):
        super().setUp()
        self.cookie = self.login()
        patcher = mock.patch.object(tools, "run_pipeline",
                                    side_effect=lambda *a, **k: _steps())
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, body=None, cookie=None, headers=None, raw=None, token=None):
        body = body if body is not None else {"cbom": b64(_doc()), "answers": None}
        return self.request("POST", "/api/evaluate", body,
                            cookie=None if token else (cookie or self.cookie),
                            headers=headers, raw=raw, token=token)

    def account(self):
        status, _, data = self.request("GET", "/api/account", cookie=self.cookie)
        self.assertEqual(status, 200, data)
        return data["account"]

    def led(self):
        status, _, data = self.request("GET", "/api/ledger", cookie=self.cookie)
        self.assertEqual(status, 200, data)
        return data

    def hist(self):
        status, _, data = self.request("GET", "/api/history", cookie=self.cookie)
        self.assertEqual(status, 200, data)
        return data

    def add_other(self, name="other"):
        records = users.load(self.cfg.users_file)
        records[name] = users.hash_password(PASSWORD, n=2 ** 10)
        users.save(self.cfg.users_file, records)
        return self.login(name)


class AccountAndLedgerTests(FakeCase):
    def test_beta_account_plan_credits_and_ledger_agree(self):
        acct = self.account()
        self.assertEqual((acct["plan"], acct["creditsRemaining"], acct["termsVersion"]),
                         ("beta", 5, legal.TERMS_VERSION))
        self.assertTrue(acct["consentedAt"])
        old = acct["consentedAt"]
        time.sleep(0.01)
        status, _, data = self.request("POST", "/api/account/consent",
                                       {"version": "wrong"}, cookie=self.cookie)
        self.assertEqual((status, data["result"]), (422, "input_rejected"))
        status, _, data = self.request("POST", "/api/account/consent",
                                       {"version": legal.TERMS_VERSION}, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(data["account"]["consentedAt"], old)
        status, _, data = self.post()
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        led = self.led()
        self.assertEqual((len(led["rows"]), led["chargedTotal"]), (1, 1))
        self.assertEqual(led["rows"][0]["result"], "evaluated")
        self.assertEqual(self.account()["creditsRemaining"], 4)
        self.assertEqual(led["daily"][0]["rows"], 1)
        self.assertEqual(self.request("GET", "/api/status", cookie=self.cookie)[2]["account"]
                         ["creditsRemaining"], 4)

    def test_natural_duplicate_uses_no_second_credit(self):
        body = {"cbom": b64(_doc(description="dup")), "answers": None}
        self.assertEqual(self.post(body)[0], 200)
        status, _, data = self.post(body)
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        self.assertEqual(self.account()["creditsRemaining"], 4)
        rows = self.led()["rows"]
        self.assertEqual(len(rows), 2)
        self.assertEqual([bool(r["charge"]) for r in rows], [True, False])
        self.assertEqual(self.led()["chargedTotal"], 1)

    def test_balance_and_rate_limit(self):
        self.app.rate.limit = 2
        self.assertEqual(self.post({"cbom": b64(_doc(a=1)), "answers": None})[0], 200)
        self.assertEqual(self.post({"cbom": b64(_doc(a=2)), "answers": None})[0], 200)
        status, _, data = self.post({"cbom": b64(_doc(a=3)), "answers": None})
        self.assertEqual((status, data["result"]), (429, "limit"))
        self.assertEqual(self.account()["creditsRemaining"], 3)

    def test_close_account_keeps_ledger_and_removes_data_login_tokens(self):
        self.assertEqual(self.post()[0], 200)
        status, _, product = self.request("POST", "/api/products", {"name": "p"}, cookie=self.cookie)
        self.assertEqual(status, 200)
        pid = product["product"]["id"]
        token, _tid = self.app.accounts.add_token(NAME, "ci")
        status, _, data = self.request("DELETE", "/api/account", cookie=self.cookie)
        self.assertEqual((status, data["closed"], data["historyDeleted"]), (200, True, 1))
        self.assertEqual(self.app.history.list(NAME), [])
        self.assertEqual(self.app.products.list(NAME), [])
        self.assertEqual(self.app.ledger.list(NAME)[0]["result"], "evaluated")
        self.assertEqual(self.request("GET", "/api/status", cookie=self.cookie)[0], 401)
        self.assertEqual(self.request("GET", "/api/status",
                                      headers={"Authorization": "Bearer " + token})[0], 401)
        self.assertEqual(self.request("POST", "/auth/login",
                                      {"name": NAME, "password": PASSWORD})[0], 401)
        rec = self.app.accounts.read()["accounts"][NAME]
        self.assertTrue(rec["deleted"])
        self.assertFalse(rec["active"])


class ProductHistoryTests(FakeCase):
    def test_products_are_account_private_and_link_history(self):
        other = self.add_other()
        helpers.sign_up(self.app.accounts, "other")
        status, _, created = self.request("POST", "/api/products", {"name": "my-product"},
                                          cookie=self.cookie)
        self.assertEqual(status, 200, created)
        pid = created["product"]["id"]
        status, _, data = self.request("GET", "/api/products", cookie=other)
        self.assertEqual((status, data["products"]), (200, []))
        self.assertEqual(self.request("GET", "/api/products/%s/history" % pid, cookie=other)[0], 404)
        self.assertEqual(self.request("DELETE", "/api/products/%s" % pid, cookie=other)[0], 404)
        status, _, data = self.post({"cbom": b64(_doc(description="p")), "answers": None,
                                     "product": pid})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["productId"], pid)
        status, _, hist = self.request("GET", "/api/products/%s/history" % pid, cookie=self.cookie)
        self.assertEqual((status, len(hist["entries"])), (200, 1))
        self.assertNotIn("previous", data)
        _, _, again = self.post({"cbom": b64(_doc(description="q")), "answers": None, "product": "my-product"})
        self.assertEqual(again["previous"], data["history"])
        self.assertNotIn("previous", self.post({"cbom": b64(_doc(description="r")), "answers": None})[2])
        self.assertEqual(self.request("POST", "/api/evaluate", {"cbom": b64(_doc(description="s")), "product": "my-product"},
                                      cookie=other)[0], 404)
        _, _, third = self.post({"cbom": b64(_doc(description="t")), "answers": None, "product": pid})
        self.assertEqual(third["previous"], again["history"])
        status, _, data = self.request("DELETE", "/api/products/%s" % pid, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/products/%s/history" % pid,
                                      cookie=self.cookie)[0], 404)
        self.assertEqual(self.post({"cbom": b64(_doc(p=2)), "answers": None,
                                    "product": pid})[0], 404)

    def test_a_check_without_an_interface_is_compared_and_a_refused_one_is_not(self):
        self.request("POST", "/api/products", {"name": "p"}, cookie=self.cookie)
        refused = [dict(_steps()[0], tool=tools.SCANNER, exit=2, stdout="", stderr="INPUT: no")]
        got = []
        for n, steps in enumerate((_steps(False), refused, _steps(False), _steps())):
            with mock.patch.object(tools, "run_pipeline", side_effect=lambda *a, **k: steps):
                got.append(self.post({"cbom": b64(_doc(description=str(n))), "answers": None, "product": "p"})[2])
        self.assertEqual([d["result"] for d in got], ["input_rejected", "input_rejected", "input_rejected", "evaluated"])
        self.assertEqual([d.get("previous") for d in got], [None, None, got[0]["history"], got[2]["history"]])

    def test_product_name_and_body_errors(self):
        status, _, data = self.request("POST", "/api/products", {"name": ""}, cookie=self.cookie)
        self.assertEqual((status, data["result"]), (422, "input_rejected"))
        status, _, data = self.request("POST", "/api/products", {"name": "p", "extra": 1},
                                       cookie=self.cookie)
        self.assertEqual((status, data["result"]), (400, "input_rejected"))

    def test_history_paging_export_individual_delete_and_retention(self):
        for i in range(3):
            self.assertEqual(self.post({"cbom": b64(_doc(description="item-%d" % i)),
                                        "answers": None})[0], 200)
        status, _, data = self.request("GET", "/api/history?per_page=2", cookie=self.cookie)
        self.assertEqual((status, data["total"], len(data["entries"]), data["pages"]),
                         (200, 3, 2, 2))
        status, _, data = self.request("GET", "/api/history?page=1&per_page=2", cookie=self.cookie)
        self.assertEqual(len(data["entries"]), 1)
        status, _, data = self.request("GET", "/api/history/daily", cookie=self.cookie)
        self.assertEqual((status, data["days"][0]["entries"]), (200, 3))
        status, headers, exp = self.request("GET", "/api/history/export", cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
        self.assertEqual(len(exp["entries"]), 3)
        status, _, data = self.request("DELETE", "/api/history/0", cookie=self.cookie)
        self.assertEqual((status, data), (200, {"deleted": 1}))
        self.assertEqual(len(self.hist()["entries"]), 2)
        old = {"sha256": "a" * 64, "date": "2020-01-01", "toolCommit": "unknown", "steps": []}
        self.app.history.add(NAME, old)
        status, _, data = self.request("PATCH", "/api/account", {"retentionDays": 1},
                                       cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.hist()["entries"]), 2)
        self.assertNotIn("2020-01-01", [e["date"] for e in self.hist()["entries"]])

    def test_delete_history_keeps_ledger_without_sha_or_body(self):
        answers = b'{"purpose":"CPH-ANS-MARK"}'
        status, _, data = self.post({"cbom": b64(_doc(description="CPH-CBOM-MARK")),
                                     "answers": b64(answers)})
        self.assertEqual(status, 200)
        cbom_sha = data["sha256"]
        status, _, data = self.request("DELETE", "/api/history", cookie=self.cookie)
        self.assertEqual((status, data["deleted"]), (200, 1))
        self.assertEqual(self.hist()["entries"], [])
        led = self.led()
        self.assertEqual((len(led["rows"]), led["chargedTotal"]), (1, 1))
        text = ""
        for month in os.listdir(os.path.join(self.cfg.data_dir, "ledger")):
            text += helpers.read_text(os.path.join(self.cfg.data_dir, "ledger", month))
        for needle in (cbom_sha, "CPH-CBOM-MARK", "CPH-ANS-MARK",
                       base64.b64encode(answers).decode()[:12]):
            self.assertNotIn(needle, text)


class LegalAndScreeningTests(FakeCase):
    def test_legal_pages_and_links(self):
        status, _, body = self.request("GET", "/legal")
        text = body.decode()
        self.assertEqual(status, 200)
        self.assertNotIn("qualified invoice", text.lower())
        for phrase in ("Terms of service", "Privacy notice", "legal notice",
                       "not endorsed by, or affiliated with", "migration advice",
                       "uptime target", "Export control", "governing law is Japan",
                       "pkic/cbom is MIT", "FastSpring"):
            self.assertIn(phrase, text)
        for where in (text, self.app.static["/"][0].decode()):
            self.assertIn('href="/contact"', where)
            self.assertNotIn("quantum.daemons.jp/#contact", where)
        status, _, body = self.request("GET", "/order")
        self.assertEqual(status, 200)
        self.assertIn('href="/legal"', body.decode())
        status, _, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn('href="/legal"', page.decode())
        self.assertIn('href="/legal"', self.app.static["/"][0].decode())

    def test_a_new_account_gives_its_details_and_accepts_the_terms_before_a_run(self):
        cookie = self.add_other("fresh")
        account = lambda: self.request("GET", "/api/status", cookie=cookie)[2]["account"]
        view = self.request("GET", "/api/account", cookie=cookie)[2]["account"]
        self.assertEqual((view["country"], view["company"], view["termsVersion"], view["consentedAt"]), ("", "", None, None))
        run = {"cbom": b64(_doc(fresh=1)), "answers": None}
        status, _, data = self.request("POST", "/api/evaluate", run, cookie=cookie)
        self.assertEqual((status, data["result"]), (403, "input_rejected"))
        self.assertIn("details are not complete", data["error"])
        self.assertEqual((account()["usable"], account()["reason"]), (False, data["error"]))
        for field, value in helpers.DETAILS.items():
            self.assertIn("details are not complete", account()["reason"])
            self.assertEqual(self.request("PATCH", "/api/account", {field: value}, cookie=cookie)[0], 200)
        self.assertIn("terms of service are not accepted", account()["reason"])
        self.assertEqual(self.request("POST", "/api/evaluate", run, cookie=cookie)[0], 403)
        self.request("POST", "/api/account/consent", {"version": legal.TERMS_VERSION}, cookie=cookie)
        self.assertEqual((account()["usable"], account()["reason"]), (True, None))
        self.assertEqual(self.request("POST", "/api/evaluate", run, cookie=cookie)[0], 200)
        self.assertEqual(self.led()["rows"], [])  # the other account's

    def test_what_the_operator_does_before_the_first_login_keeps_the_beta_credits(self):
        for name, act in (("early1", lambda n: self.app.accounts.record_screening(n, "2026-12-25", "v", "clear", "op", "allow")),
                          ("early2", lambda n: self.app.accounts.add_token(n, "ci"))):
            with self.subTest(name=name):
                cookie = self.add_other(name)
                self.app.accounts.write({**self.app.accounts.read(), "accounts": {
                    k: v for k, v in self.app.accounts.read()["accounts"].items() if k != name}})
                act(name)
                helpers.sign_up(self.app.accounts, name)
                self.assertEqual(self.app.accounts.balance(name)["available"], 5)

    def test_a_new_version_of_the_terms_is_accepted_again(self):
        self.assertEqual(self.app.accounts.usable(NAME), (True, None))
        with mock.patch("host.accounts.TERMS_VERSION", "2099-01-01"):
            self.assertIn("terms of service are not accepted", self.app.accounts.usable(NAME)[1])

    def test_details_sent_again_unchanged_keep_the_screening(self):
        details = {"company": "Acme", "location": "New York", "country": "US", "purpose": "software"}
        self.request("PATCH", "/api/account", details, cookie=self.cookie)
        self.app.accounts.record_screening(NAME, "2026-12-24", "v", "clear", "operator", "allow")
        self.request("PATCH", "/api/account", details, cookie=self.cookie)
        self.assertEqual(self.app.accounts.usable(NAME), (True, None))

    def test_one_history_entry_is_deleted_by_its_request_id(self):
        ids = [self.post({"cbom": b64(_doc(h=i)), "answers": None})[2]["requestId"] for i in range(3)]
        self.assertEqual(self.request("DELETE", "/api/history/" + ids[1], cookie=self.cookie)[0], 200)
        self.assertEqual([e["requestId"] for e in self.hist()["entries"]], [ids[0], ids[2]])
        self.assertEqual(self.request("DELETE", "/api/history/" + ids[1], cookie=self.cookie)[0], 404)
        for bad in ("r123", "-1", "1e3", "..%2f"):
            self.assertEqual(self.request("DELETE", "/api/history/" + bad, cookie=self.cookie)[0], 400)

    def test_foreign_needs_profile_and_screening_record(self):
        status, _, data = self.request("PATCH", "/api/account",
                                       {"company": "Acme", "location": "New York",
                                        "country": "US", "purpose": "software supply chain"},
                                       cookie=self.cookie)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["account"]["country"], "US")
        status, _, data = self.post()
        self.assertEqual(status, 403)
        self.assertIn("screening record", data["error"])
        self.app.accounts.record_screening(NAME, "2026-12-24", "METI foreign user list 2026-12-24",
                                           "clear", "operator", "allow")
        status, _, data = self.post({"cbom": b64(_doc(s=1)), "answers": None})
        self.assertEqual((status, data["result"]), (200, "evaluated"))
        status, _, data = self.request("PATCH", "/api/account", {"purpose": "changed"},
                                       cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertIsNone(data["account"]["screening"])
        status, _, data = self.post({"cbom": b64(_doc(s=2)), "answers": None})
        self.assertEqual(status, 403)
        self.assertIn("screening record", data["error"])

    def test_listed_and_wmd_purposes_are_refused(self):
        self.request("PATCH", "/api/account", {"company": "A", "location": "X", "country": "US",
                                               "purpose": "software"}, cookie=self.cookie)
        self.app.accounts.record_screening(NAME, "2026-12-24", "v", "listed", "operator", "deny")
        status, _, data = self.post({"cbom": b64(_doc(l=1)), "answers": None})
        self.assertEqual(status, 403)
        self.assertIn("matches the foreign user list", data["error"])
        self.request("PATCH", "/api/account", {"country": "JP",
                                               "purpose": "weapons of mass destruction"},
                     cookie=self.cookie)
        status, _, data = self.post({"cbom": b64(_doc(w=1)), "answers": None})
        self.assertEqual(status, 403)
        self.assertIn("purpose is not allowed", data["error"])

    def test_screening_record_needs_all_fields_and_rejects_unclear_decision(self):
        self.request("PATCH", "/api/account", {"company": "A", "location": "X", "country": "US",
                                               "purpose": "software"}, cookie=self.cookie)
        with self.assertRaises(ValueError):
            self.app.accounts.record_screening(NAME, "2026-12-24", "v", "clear", "operator", "")
        self.app.accounts.record_screening(NAME, "2026-12-24", "v", "clear", "operator", "deny")
        ok, why = self.app.accounts.usable(NAME)
        self.assertFalse(ok)
        self.assertIn("decision", why)


class TokenTests(FakeCase):
    def test_ci_token_works_without_cookie_or_fetch_site_and_is_not_logged(self):
        token, _tid = self.app.accounts.add_token(NAME, "github-actions")
        with self.assertLogs("cbom-profile-host", "INFO") as logs:
            status, _, data = self.request("GET", "/api/status", token=token)
            time.sleep(0.2)  # the line is logged after the answer is sent
        self.assertEqual(status, 200)
        self.assertNotIn(token, "\n".join(logs.output))
        status, _, data = self.post(token=token)
        self.assertEqual((status, data["result"], data["history"]["result"]),
                         (200, "evaluated", "evaluated"))
        with self.assertLogs("cbom-profile-host", "INFO") as logs:
            status, _, data = self.request("GET", "/api/tokens", cookie=self.cookie)
            time.sleep(0.2)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["tokens"]), 1)
        tid = data["tokens"][0]["id"]
        self.assertNotIn(token, helpers.read_text(self.app.accounts.path))
        self.assertNotIn(token, "\n".join(logs.output))
        status, _, _ = self.request("DELETE", "/api/tokens/%s" % tid, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/status", token=token)[0], 401)

    def test_token_survives_restart_and_revoke(self):
        token, _tid = self.app.accounts.add_token(NAME, "ci")
        # Same data directory, a fresh app process: tokens live in accounts.json.
        app2 = self.make_app(self.cfg)
        self.assertEqual(app2.accounts.token_account(token)[0], NAME)
        tid = self.app.accounts.tokens_list(NAME)[0]["id"]
        self.assertEqual(self.request("POST", "/api/tokens/%s/revoke" % tid,
                                      cookie=self.cookie)[0], 200)
        self.assertEqual(self.request("GET", "/api/status", token=token)[0], 401)


class BackupTests(FakeCase):
    def test_backup_and_restore_to_new_volume_match_users_history_and_ledger(self):
        self.assertEqual(self.post({"cbom": b64(_doc(description="backup")),
                                    "answers": None})[0], 200)
        archive = os.path.join(self.root, "backup.tar.gz")
        digest = backup.backup(self.cfg.data_dir, archive)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        new = os.path.join(self.root, "restored")
        restored = backup.restore(archive, new)
        self.assertIn("users.json", restored)
        self.assertIn("accounts.json", restored)
        self.assertIn("history", restored)
        self.assertIn("ledger", restored)
        self.assertEqual(users.load(os.path.join(new, "users.json")),
                         users.load(self.cfg.users_file))
        self.assertEqual(history.History(new, 365).list(NAME), self.app.history.list(NAME))
        led = ledger.Ledger(new, 365)
        self.assertEqual(led.list(NAME), self.app.ledger.list(NAME))


class AbandonAndFullTests(FakeCase):
    def test_abandoned_run_stops_and_is_not_counted(self):
        started = threading.Event()
        release = threading.Event()

        def slow(*a, **k):
            started.set()
            release.wait(3)
            return _steps()

        raw = json.dumps({"cbom": b64(_doc(description="abandoned")), "answers": None}).encode()
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/evaluate",
               "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), "cph.gone": True}
        with mock.patch.object(tools, "run_pipeline", side_effect=slow):
            status, _headers, payload = self.app.evaluate(Auth(NAME, "session"), env)
        self.assertEqual(status, 503)
        data = json.loads(payload)
        self.assertTrue(data["abandoned"])
        self.assertEqual(data["result"], "limit")
        self.assertTrue(started.wait(1))
        release.set()
        self.assertTrue(self.app.wait_runs(3))
        self.assertEqual(self.led()["rows"], [])
        self.assertEqual(self.hist()["entries"], [])
        self.assertEqual(self.account()["creditsRemaining"], 5)
        self.assertEqual(os.listdir(self.tmp_dir), [])

    def test_tmp_full_in_tool_is_503_storage_full(self):
        def enospc(*a, **k):
            raise OSError(28, "No space left on device")

        with mock.patch.object(tools, "run_pipeline", side_effect=enospc):
            status, _, data = self.post({"cbom": b64(_doc(description="tmp")), "answers": None})
        self.assertEqual(status, 503)
        self.assertEqual(data["result"], "infra_failure")
        self.assertIn("storage is full", data["error"])
        self.assertEqual(self.account()["creditsRemaining"], 5)

    def test_data_full_in_history_is_503_and_refunds(self):
        with mock.patch.object(self.app.history, "add",
                               side_effect=OSError(28, "No space left on device")):
            status, _, data = self.post({"cbom": b64(_doc(description="data")), "answers": None})
        self.assertEqual(status, 503)
        self.assertEqual(data["result"], "infra_failure")
        self.assertIn("could not keep its record", data["error"])
        self.assertEqual(self.account()["creditsRemaining"], 5)


if __name__ == "__main__":
    unittest.main()
