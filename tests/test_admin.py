"""The operator's page (host.admin): who gets in, what it makes, and that the public service has none of it."""

import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

import helpers
from host import admin, httpd, tools, users

JP = {"company": "Example KK", "location": "Tokyo", "country": "JP", "purpose": "our own CBOMs", "days": 14}
CHECK = {"date": admin.utc_now().date().isoformat(), "listVersion": "2025-09-29", "result": "clear", "checker": "Operator", "decision": "allow"}


class AdminCase(helpers.ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def setUp(self):
        super().setUp()
        self.now = 0.0
        self.admin = admin.Admin(self.cfg, clock=lambda: self.now)
        server = httpd.http_server(self.admin, "127.0.0.1", 0)
        self.admin_port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.key = self.admin.key
        self.session = self.call("POST", "/login", {"key": self.key}, session=None)[1]["session"]

    def call(self, method, path, body=None, session=""):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=30)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if session is not None:
            headers["Authorization"] = "Bearer " + (session or self.session)
        conn.request(method, path, body=None if body is None else json.dumps(body), headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw) if "json" in resp.headers["Content-Type"] else raw

    def account(self, name):
        return next((a for a in self.call("GET", "/api/accounts")[1]["accounts"] if a["name"] == name), None)

    def accept(self, link, password="several unrelated words here"):
        name, token = re.search(r"#invite=([a-z0-9-]+)\.(.+)$", link).groups()
        status, headers, _ = self.request("POST", "/auth/invite", {"name": name, "token": token, "password": password})
        return status, (headers["Set-Cookie"] or "").split(";", 1)[0]


class AccessTests(AdminCase):
    def test_every_route_needs_the_session_and_the_key_works_once(self):
        for method, path, body in (("GET", "/api/accounts", None), ("POST", "/api/accounts", JP),
                                   ("DELETE", "/api/accounts/" + helpers.NAME, None),
                                   ("POST", "/api/accounts/%s/invite" % helpers.NAME, {"days": 3}), ("POST", "/api/end", {})):
            for session in (None, "wrong", self.key):
                with self.subTest(path=path, session=session):
                    self.assertEqual(self.call(method, path, body, session)[0], 401)
        self.assertEqual(self.call("POST", "/login", {"key": self.key}, None)[0], 401)
        self.assertEqual(self.call("POST", "/login", {"key": None}, None)[0], 401)
        self.assertFalse(self.admin.stop_event.is_set())
        self.assertIsNotNone(self.account(helpers.NAME))

    def test_it_ends_when_it_is_not_used_and_after_two_hours(self):
        for step in range(8):
            self.now += admin.IDLE_SECONDS - 60
            self.assertEqual(self.call("GET", "/api/accounts")[0], 200, step)
        self.now = admin.MAX_SECONDS + 1.0
        self.assertEqual(self.call("GET", "/api/accounts")[0], 401)
        self.assertTrue(self.admin.stop_event.is_set())

    def test_it_ends_when_not_used(self):
        self.now = admin.IDLE_SECONDS + 1.0
        self.assertEqual(self.call("GET", "/api/accounts")[0], 401)
        self.assertTrue(self.admin.stop_event.is_set())

    def test_the_public_service_has_none_of_it(self):
        for path in ("/admin", "/admin.html", "/static/admin.html", "/static/admin.js", "/api/accounts", "/login"):
            for headers in ({}, {"Authorization": "Bearer " + self.session}):
                with self.subTest(path=path):
                    self.assertIn(self.request("GET", path, headers=headers)[0], (401, 404))

    def command(self):
        """The command as a process, and the key it prints."""
        env = dict(os.environ, CBOM_HOST_DATA_DIR=self.cfg.data_dir, CBOM_HOST_ADMIN_PORT="18099")
        proc = subprocess.Popen([sys.executable, "-B", "-m", "host.admin"], cwd=helpers.REPO, env=env, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            self.addCleanup(stream.close)
        self.addCleanup(proc.kill)
        line = proc.stdout.readline()
        self.assertRegex(line, r"^http://127\.0\.0\.1:18099/#key=[\w-]{43}\n$")
        return proc, line.strip().partition("#key=")[2]

    def test_the_command_ends_with_its_input(self):
        proc, _ = self.command()
        out, err = proc.communicate(timeout=20)     # closes its input
        self.assertEqual((proc.returncode, out), (0, ""))
        self.assertNotIn("key=", err)

    def test_the_command_ends_with_the_button_while_its_input_is_open(self):
        proc, key = self.command()
        self.admin_port = 18099
        session = self.call("POST", "/login", {"key": key}, None)[1]["session"]
        self.assertEqual(self.call("POST", "/api/end", {}, session), (200, {"ended": True}))
        self.assertEqual(proc.wait(timeout=20), 0)


class AccountTests(AdminCase):
    def test_an_account_in_japan_from_the_form_to_its_first_login(self):
        status, made = self.call("POST", "/api/accounts", dict(JP, name="example-k3x9"))
        self.assertEqual(status, 200, made)
        self.assertTrue(made["link"].startswith("https://cbom-profile.daemons.jp/#invite=example-k3x9."))
        row = self.account("example-k3x9")
        self.assertEqual((row["password"], row["termsAccepted"], row["usable"]), (False, None, False))
        status, cookie = self.accept(made["link"])
        self.assertEqual(status, 200)
        self.assertEqual(self.accept(made["link"])[0], 401)
        view = self.request("GET", "/api/account", cookie=cookie)[2]["account"]
        self.assertEqual({k: view[k] for k in ("company", "country", "purpose")}, {k: JP[k] for k in ("company", "country", "purpose")})
        self.assertIsNone(view["consentedAt"])      # the holder's alone
        self.request("POST", "/api/account/consent", {"version": admin.legal.TERMS_VERSION}, cookie=cookie)
        self.assertTrue(self.account("example-k3x9")["usable"])

    def test_outside_japan_it_needs_a_check_and_a_country_the_beta_takes(self):
        bg = dict(JP, name="example-bg", country="BG")
        for body in (bg, dict(bg, screening=dict(CHECK, result="listed")), dict(bg, screening=dict(CHECK, date="today")),
                     dict(bg, screening=dict(CHECK, date="2099-01-01")), dict(bg, screening=dict(CHECK, listVersion="x" * 121)),
                     dict(bg, screening=CHECK, company="Exam\u200bple"), dict(bg, screening=CHECK, company="Exam\u3164ple"),
                     dict(bg, screening=CHECK, company="Exam\ufe0fple"), dict(bg, screening=CHECK, location="x" * 301),
                     dict(bg, screening=dict(CHECK, checker=" ")), dict(bg, country="CN", screening=CHECK),
                     dict(bg, screening=CHECK, days=15), dict(bg, screening=CHECK, purpose=""), dict(bg, screening=CHECK, name="A b")):
            with self.subTest(body=body):
                self.assertEqual(self.call("POST", "/api/accounts", body)[0], 422)
                self.assertNotIn("example-bg", self.admin.accounts.read()["accounts"])      # all of it or nothing
        self.assertEqual(self.call("POST", "/api/accounts", dict(bg, screening=CHECK))[0], 200)
        row = self.account("example-bg")
        self.assertEqual(row["screening"], CHECK)
        self.assertEqual(self.call("GET", "/api/accounts")[1]["listVersion"], "2025-09-29")
        self.admin.accounts.update_profile("example-bg", {"company": "Another"})
        self.assertIsNone(self.account("example-bg")["screening"])
        self.assertEqual(self.check("example-bg", decision="deny")[0], 200)
        self.assertEqual(self.account("example-bg")["screening"]["decision"], "deny")
        self.admin.accounts.update_profile("example-bg", {"country": "CN"})
        self.assertEqual(self.check("example-bg")[0], 422)

    def check(self, name, about=None, **changes):
        """Record a check of the details that the page shows, or of about."""
        row = self.account(name)
        about = about or {k: row[k] for k in admin.DETAILS}
        return self.call("POST", "/api/accounts/%s/screening" % name, dict(CHECK, about=about, **changes))

    def test_a_check_counts_only_for_the_details_that_were_checked(self):
        self.call("POST", "/api/accounts", dict(JP, name="example-bg", country="BG", screening=dict(CHECK, decision="deny")))
        seen = {k: self.account("example-bg")[k] for k in admin.DETAILS}
        self.admin.accounts.update_profile("example-bg", {"company": "Listed Org"})
        self.assertEqual(self.check("example-bg", about=seen)[0], 422)
        self.assertEqual(self.call("POST", "/api/accounts/example-bg/screening", CHECK)[0], 422)
        record = self.admin.accounts.read()["accounts"]["example-bg"]
        self.assertEqual((record["screening"], len(record["screenings"])), (None, 1))
        self.assertEqual(self.check("example-bg")[0], 200)

    def test_moving_to_japan_does_not_end_a_refusal(self):
        made = self.call("POST", "/api/accounts", dict(JP, name="example-bg", country="BG", screening=dict(CHECK, result="listed", decision="deny")))[1]
        cookie = self.accept(made["link"])[1]
        self.request("POST", "/api/account/consent", {"version": admin.legal.TERMS_VERSION}, cookie=cookie)
        self.assertFalse(self.account("example-bg")["usable"])
        self.assertEqual(self.request("PATCH", "/api/account", {"country": "JP"}, cookie=cookie)[0], 200)
        row = self.account("example-bg")
        self.assertEqual((row["usable"], row["needsCheck"]), (False, True))
        self.request("PATCH", "/api/account", {"location": "Osaka"}, cookie=cookie)
        self.assertFalse(self.account("example-bg")["usable"])
        self.assertEqual(self.check("example-bg")[0], 200)
        self.assertTrue(self.account("example-bg")["usable"])

    def test_nothing_stays_when_the_link_cannot_be_made(self):
        with mock.patch.object(users, "save", side_effect=OSError(28, "no space")):
            self.assertEqual(self.call("POST", "/api/accounts", dict(JP, name="example-jp"))[0], 500)
        self.assertNotIn("example-jp", self.admin.accounts.read()["accounts"])
        self.assertEqual(self.call("POST", "/api/accounts", dict(JP, name="example-jp"))[0], 200)

    def test_a_name_in_use_or_used_before_is_refused(self):
        self.assertEqual(self.call("POST", "/api/accounts", dict(JP, name=helpers.NAME))[0], 422)
        self.call("DELETE", "/api/accounts/" + helpers.NAME)
        self.assertEqual(self.call("POST", "/api/accounts", dict(JP, name=helpers.NAME))[0], 422)

    def test_a_new_link_replaces_the_password_only_when_it_is_used(self):
        cookie = self.login()
        status, made = self.call("POST", "/api/accounts/%s/invite" % helpers.NAME, {"days": 1})
        self.assertEqual(status, 200)
        self.login()
        self.assertEqual(self.accept(made["link"])[0], 200)
        self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[0], 401)
        self.assertEqual(self.request("POST", "/auth/login", {"name": helpers.NAME, "password": helpers.PASSWORD})[0], 401)

    def test_a_token_works_until_it_is_revoked(self):
        path = "/api/accounts/%s/tokens" % helpers.NAME
        status, made = self.call("POST", path, {"label": "ci"})
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/status", token=made["token"])[0], 200)
        self.assertNotIn(made["token"], json.dumps(self.call("GET", "/api/accounts")[1]))
        self.assertEqual(self.call("DELETE", path + "/" + made["id"])[0], 200)
        self.assertEqual(self.request("GET", "/api/status", token=made["token"])[0], 401)
        self.assertEqual(self.call("DELETE", path + "/" + made["id"])[0], 422)

    def test_it_shows_who_is_logged_in_now(self):
        self.assertEqual(self.account(helpers.NAME)["sessions"], [])
        cookie = self.login()
        self.login()
        [first, second] = self.account(helpers.NAME)["sessions"]
        self.assertEqual(set(first), {"since", "lastUsed"})
        self.assertLess(abs(first["lastUsed"] - time.time()), 60)
        self.request("POST", "/auth/logout", {}, cookie=cookie)
        self.assertEqual(len(self.account(helpers.NAME)["sessions"]), 1)
        with mock.patch.object(admin.time, "time", return_value=time.time() + self.cfg.session_idle_seconds + 5):
            self.assertEqual(self.account(helpers.NAME)["sessions"], [])

    def test_closing_an_account_ends_its_session_in_the_service(self):
        cookie = self.login()
        self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[0], 200)
        self.assertEqual(self.call("DELETE", "/api/accounts/" + helpers.NAME)[0], 200)
        self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[0], 401)
        self.assertIsNone(self.account(helpers.NAME))
        self.assertEqual(self.call("DELETE", "/api/accounts/" + helpers.NAME)[0], 404)

    def test_the_old_session_does_not_come_back_with_a_new_password(self):
        cookie = self.login()
        users.remove(self.cfg.users_file, helpers.NAME)
        users.set_password(self.cfg.users_file, helpers.NAME, "a password made on the command line")
        self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[0], 401)

    def test_a_run_that_ends_after_the_account_was_closed_leaves_nothing(self):
        cookie, started, go = self.login(), threading.Event(), threading.Event()

        def pipeline(*_args, **_kwargs):
            started.set()
            go.wait(20)
            return helpers.verdict_steps()
        answers = []
        with mock.patch.object(tools, "run_pipeline", side_effect=pipeline):
            thread = threading.Thread(target=lambda: answers.append(self.request(
                "POST", "/api/evaluate", {"cbom": helpers.b64(helpers.CBOM_20)}, cookie=cookie,
                headers={"Idempotency-Key": "one-key"})))
            thread.start()
            self.assertTrue(started.wait(20))
            self.assertEqual(self.call("DELETE", "/api/accounts/" + helpers.NAME)[0], 200)
            go.set()
            thread.join(20)
        self.assertEqual(len(answers), 1)
        for folder in ("history", "idempotency", "products"):
            path = os.path.join(self.cfg.data_dir, folder)
            self.assertEqual([f for f in (os.listdir(path) if os.path.isdir(path) else []) if helpers.NAME in f], [], folder)

    def test_a_wrong_shape_is_refused_without_a_stack(self):
        for method, path, body in (("POST", "/api/accounts", {"name": 3}), ("POST", "/api/accounts", {}),
                                   ("POST", "/api/accounts/%s/invite" % helpers.NAME, {"days": True}),
                                   ("POST", "/api/accounts/%s/tokens" % helpers.NAME, {"label": []}),
                                   ("POST", "/api/accounts/%s/screening" % helpers.NAME, {"date": 1}),
                                   ("DELETE", "/api/accounts/%s/tokens/none" % helpers.NAME, None)):
            with self.subTest(path=path, body=body):
                self.assertEqual(self.call(method, path, body)[0], 422)
        for path in ("/api/accounts/..%2f", "/api/accounts/nobody", "/api/accounts/%s/other" % helpers.NAME):
            self.assertEqual(self.call("POST", path, {})[0], 404)


class LockTests(unittest.TestCase):
    def test_changes_from_several_processes_are_all_kept(self):
        import shutil
        import tempfile
        root = tempfile.mkdtemp(prefix="cph-lock-")
        self.addCleanup(shutil.rmtree, root, True)
        path = os.path.join(root, "users.json")
        code = ("import sys; sys.path.insert(0, %r)\nfrom host import users\n"
                "for i in range(40): users.invite(%r, 'u%%s-%%d' %% (sys.argv[1], i))" % (helpers.REPO, path))
        procs = [subprocess.Popen([sys.executable, "-B", "-c", code, str(n)]) for n in range(4)]
        self.assertEqual([p.wait(timeout=60) for p in procs], [0] * 4)
        self.assertEqual(len(users.load(path)), 160)


if __name__ == "__main__":
    unittest.main()
