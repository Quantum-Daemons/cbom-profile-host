import base64
import concurrent.futures
import contextlib
import io
import json
import os
import re
import stat
import tempfile
import time
import types
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase

from host import accounts, config, server, sessions, users

API_ROUTES = [("GET", "/api/status"), ("POST", "/api/evaluate"), ("GET", "/api/history"),
              ("DELETE", "/api/history"), ("GET", "/api/unknown"), ("PUT", "/api/history")]


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class LoginTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def test_every_api_route_needs_a_session(self):
        for method, path in API_ROUTES:
            for cookie in (None, "session=not-a-real-token"):
                with self.subTest(method=method, path=path, cookie=cookie):
                    body = {"cbom": helpers.b64(helpers.CBOM_20)} if method == "POST" else None
                    status, _, data = self.request(method, path, body, cookie=cookie)
                    self.assertEqual(status, 401)
                    self.assertEqual(data, {"error": "log in first"})

    def test_wrong_password_is_refused(self):
        status, headers, _ = self.request("POST", "/auth/login",
                                          {"name": NAME, "password": PASSWORD + "x"})
        self.assertEqual(status, 401)
        self.assertNotIn("Set-Cookie", headers)

    def test_unknown_name_is_refused(self):
        status, _, _ = self.request("POST", "/auth/login", {"name": "nobody", "password": PASSWORD})
        self.assertEqual(status, 401)

    def test_no_answer_says_whether_a_name_exists(self):
        # The same words, the same limit, and the same one scrypt, which is nearly all of the time an answer takes.
        users.invite(self.cfg.users_file, "invited")
        seen = {}
        for name in (NAME, "invited", "nobody"):
            with mock.patch.object(users, "verify", side_effect=users.verify) as scrypt:
                answers = [self.request("POST", "/auth/login", {"name": name, "password": "wrong password"})[::2]
                           for _ in range(7)]
            seen[name] = (answers, scrypt.call_count)
        self.assertEqual(seen[NAME], seen["nobody"])
        self.assertEqual(seen[NAME], seen["invited"])
        self.assertEqual([status for status, _ in seen[NAME][0]], [401] * 5 + [429] * 2)
        self.assertEqual(seen[NAME][1], 5)

    def test_login_sets_a_strict_http_only_cookie(self):
        status, headers, data = self.request("POST", "/auth/login",
                                             {"name": NAME, "password": PASSWORD})
        self.assertEqual((status, data), (200, {"name": NAME}))
        cookie = headers["Set-Cookie"]
        self.assertTrue(cookie.startswith("session="))
        for part in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(part, cookie)
        self.assertNotIn("Secure", cookie)  # off in this test's configuration
        token = cookie.split(";", 1)[0].split("=", 1)[1]
        self.assertGreaterEqual(len(token), 40)
        status, _, data = self.request("GET", "/api/status", cookie=cookie.split(";", 1)[0])
        self.assertEqual((status, data["name"]), (200, NAME))

    def test_logout_ends_the_session(self):
        cookie = self.login()
        self.assertEqual(self.request("POST", "/auth/logout", {}, cookie=cookie)[0], 200)
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)

    def test_a_new_login_ends_the_browser_s_earlier_session(self):
        old, other = self.login(), self.login()
        status, headers, _ = self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD}, cookie=old)
        new = headers["Set-Cookie"].split(";", 1)[0]
        self.assertEqual([self.request("GET", "/api/status", cookie=c)[0] for c in (new, old, other)], [200, 401, 200])

    def test_too_many_failures_lock_the_name(self):
        for _ in range(5):
            self.assertEqual(self.request("POST", "/auth/login",
                                          {"name": NAME, "password": "wrong"})[0], 401)
        status, _, _ = self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD})
        self.assertEqual(status, 429)

    def test_an_invite_sets_the_password_once_and_logs_in(self):
        path = self.app.cfg.users_file
        old = self.login()
        token = users.invite(path, NAME)
        self.assertNotIn(token, helpers.read_text(path))
        self.login()  # the password in use works until the invite is used
        new = {"name": NAME, "token": token, "password": "a new long password"}
        for bad, want in (({"password": "short"}, 422), ({"token": token[:-1] + "!"}, 401), ({"name": "nobody"}, 401),
                          ({"name": "../users"}, 401), ({"token": None}, 401)):
            with self.subTest(bad=bad):
                self.assertEqual(self.request("POST", "/auth/invite", {**new, **bad})[0], want)
        self.assertEqual(self.request("POST", "/auth/invite", new, headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        status, headers, _ = self.request("POST", "/auth/invite", new)
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[2]["name"], NAME)
        self.assertEqual(self.request("GET", "/api/status", cookie=old)[0], 401)  # earlier sessions end
        self.assertEqual(self.request("POST", "/auth/invite", new)[0], 401)       # it works once
        self.login(password="a new long password")
        self.assertEqual(self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD})[0], 401)

    def test_an_invited_name_has_no_password_until_the_invite_is_used_and_an_invite_ends(self):
        path = self.app.cfg.users_file
        users.invite(path, "new.name")
        for password in ("", "anything at all"):
            self.assertEqual(self.request("POST", "/auth/login", {"name": "new.name", "password": password})[0], 401)
        token = users.invite(path, "new.name", now=1000)
        self.assertFalse(users.accept(path, "new.name", token, "a new long password", now=1000 + 3 * 86400))
        self.assertTrue(users.accept(path, "new.name", token, "a new long password", now=999 + 3 * 86400))

    def test_the_owner_can_make_an_account_ready_and_only_the_consent_is_left(self):
        def cli(module, *argv):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"CBOM_HOST_DATA_DIR": self.cfg.data_dir}), contextlib.redirect_stdout(out):
                self.assertEqual(module.main(list(argv)), 0, argv)
            return out.getvalue()

        for bad in ("0", "15", "x"):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(users.main(["invite", "guest", bad]), 2)
        out = cli(users, "invite", "guest", "14")
        self.assertIn("for 14 days", out)
        link = re.search(r"#invite=guest\.(\S+)", out).group(1)
        cli(accounts, "details", "guest", "Example GmbH", "Berlin", "de", "to check our own CBOMs")
        cli(accounts, "screen", "guest", "2026-12-25", "list of 2025-09-29", "clear", "operator", "allow")

        path = self.app.cfg.users_file
        self.assertFalse(users.accept(path, "guest", link, "a new long password", now=time.time() + 14 * 86400))
        self.assertTrue(users.accept(path, "guest", link, "a new long password", now=time.time() + 14 * 86400 - 60))
        cookie = self.login("guest", "a new long password")
        account = self.request("GET", "/api/account", cookie=cookie)[2]["account"]
        self.assertEqual((account["company"], account["country"]), ("Example GmbH", "DE"))
        ready = lambda: self.request("GET", "/api/status", cookie=cookie)[2]["account"]
        self.assertFalse(ready()["usable"])
        self.assertIn("terms of service are not accepted", ready()["reason"])
        # The page sends the details with the consent; left as they are, the check of the list stands.
        self.request("PATCH", "/api/account", {k: account[k] for k in ("company", "location", "country", "purpose")}, cookie=cookie)
        self.request("POST", "/api/account/consent", {"version": accounts.TERMS_VERSION}, cookie=cookie)
        self.assertTrue(ready()["usable"])

        # A changed detail asks for a new check; the record of the earlier one outlives it and the account.
        self.request("PATCH", "/api/account", {"company": "Another GmbH"}, cookie=cookie)
        self.assertIn("no screening record", ready()["reason"])
        cli(accounts, "screen", "guest", "2026-12-26", "list of 2025-09-29", "listed", "operator", "deny")
        self.app.accounts.close("guest")
        left = self.app.accounts.read()["accounts"]["guest"]
        self.assertEqual([left[k] for k in ("company", "location", "country", "purpose", "screening")], ["", "", "", "", None])
        self.assertEqual([(s["company"], s["country"], s["date"], s["result"], s["decision"]) for s in left["screenings"]],
                         [("Example GmbH", "DE", "2026-12-25", "clear", "allow"), ("Another GmbH", "DE", "2026-12-26", "listed", "deny")])

    def test_two_uses_of_one_invite_at_once_set_one_password(self):
        path = self.app.cfg.users_file
        token = users.invite(path, "new.name")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            done = list(pool.map(lambda i: users.accept(path, "new.name", token, "password number %d" % i), range(4)))
        self.assertEqual(done.count(True), 1)
        self.assertTrue(users.check(path, "new.name", "password number %d" % done.index(True)))

    def test_a_password_is_changed_with_the_current_one_and_other_sessions_end(self):
        other, cookie = self.login(), self.login()
        change = {"current": PASSWORD, "new": "four unrelated words here"}
        self.assertEqual(self.request("POST", "/api/account/password", change)[0], 401)  # no session
        self.assertEqual(self.request("POST", "/api/account/password", change, cookie=cookie,
                                      headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        for bad, want in (({"current": "wrong"}, 401), ({"current": None}, 401), ({"new": "too short"}, 422),
                          ({"new": "passwordpassword"}, 422), ({"new": "MailCreated5240"}, 422), ({"new": None}, 422)):
            with self.subTest(bad=bad):
                self.assertEqual(self.request("POST", "/api/account/password", {**change, **bad}, cookie=cookie)[0], want)
        status, headers, _ = self.request("POST", "/api/account/password", change, cookie=cookie)
        self.assertEqual(status, 200)
        new = headers["Set-Cookie"].split(";", 1)[0]
        self.assertEqual([self.request("GET", "/api/status", cookie=c)[0] for c in (new, cookie, other)], [200, 401, 401])
        self.login(password="four unrelated words here")
        self.assertEqual(self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD})[0], 401)

    def test_guessing_the_current_password_locks_the_name(self):
        cookie = self.login()
        body = {"current": "wrong", "new": "four unrelated words here"}
        codes = [self.request("POST", "/api/account/password", body, cookie=cookie)[0] for _ in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])

    def test_the_list_of_common_passwords_is_whole(self):
        self.assertEqual({len(users.COMMON)} | {len(h) for h in users.COMMON}, {3000, 8})

    def test_an_api_token_cannot_change_the_password(self):
        self.login()
        token, _ = self.app.accounts.add_token(NAME, "ci")
        self.assertEqual(self.request("POST", "/api/account/password",
                                      {"current": PASSWORD, "new": "four unrelated words here"}, token=token)[0], 403)

    def test_what_a_password_may_be(self):
        for password in ("fourteen chars", "123456789012345", "QWERTYUIOPASDFGH", "a-long-account-name", "x" * 1025, 15 * ["x"]):
            with self.subTest(password=password):
                self.assertIsNotNone(users.problem("a-long-account-name", password))
        for password in ("fifteen chars ok", "x" * 1024, "\u5bc6\u7801" * 8):
            with self.subTest(password=password):
                self.assertIsNone(users.problem("alice", password))

    def test_a_cross_site_request_is_refused(self):
        status, _, _ = self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD},
                                    headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)

    def test_the_page_is_served_with_a_strict_policy(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertIn(b"<script src=\"/static/app.js\"", body)
        self.assertNotIn(b"<script>", body)  # no inline script
        self.assertEqual(self.request("GET", "/healthz")[0], 200)

    def test_the_page_has_no_inline_script_or_style_and_no_outside_resource(self):
        for path, ctype in (("/", "text/html"), ("/static/app.js", "text/javascript"),
                            ("/static/app.css", "text/css"), ("/static/theme.js", "text/javascript"),
                            ("/legal", "text/html"), ("/order", "text/html"), ("/contact", "text/html"),
                            ("/contact/sent?receipt=abcd-2345", "text/html")):
            with self.subTest(path=path):
                status, headers, body = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith(ctype))
                self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
                text = body.decode("utf-8")
                for needle in ("<style", " style=", "javascript:", "@import", "innerHTML",
                               "insertAdjacentHTML", "document.write", "eval(", ".style.",
                               "<script>", " on" + "click=", "url(http", "src=\"http"):
                    self.assertNotIn(needle, text)

    def test_the_page_names_no_file_of_the_service_or_the_server(self):
        # The report names pkic/cbom's tools, so that a step can be repeated; the page and its diagram do not.
        page = self.request("GET", "/")[2].decode()
        for needle in (".py", "host/", "/usr", "unshare", "Landlock", "cbom-profile-host"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, page)


class TwoStepTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def setUp(self):
        super().setUp()
        clock = mock.patch.object(users, "time", types.SimpleNamespace(time=lambda: 1.8e9))    # no step ends in a test
        clock.start()
        self.addCleanup(clock.stop)

    def test_the_codes_are_those_of_rfc_6238(self):
        secret = base64.b32encode(b"12345678901234567890").decode()      # appendix B, SHA-1; the last six of its eight digits
        for seconds, digits in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(users.totp(secret, seconds // 30), digits[2:])

    def code(self, secret, off=0):
        return users.totp(secret, int(1.8e9) // 30 + off)

    def turn_on(self):
        cookie = self.login()
        path = "/api/account/two-step/"
        self.assertEqual(self.request("POST", path + "start", {"current": "wrong password here"}, cookie=cookie)[0], 401)
        secret = self.request("POST", path + "start", {"current": PASSWORD}, cookie=cookie)[2]["secret"]
        self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[2]["twoStep"], False)
        status, headers, _ = self.request("POST", path + "confirm", {"code": self.code(secret, -1)}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)    # the other sessions end
        return secret, headers["Set-Cookie"].split(";", 1)[0]

    def log_in(self, **more):
        return self.request("POST", "/auth/login", {"name": NAME, "password": PASSWORD, **more})

    def test_a_login_needs_password_and_code_and_a_code_works_once(self):
        secret, _ = self.turn_on()
        status, headers, data = self.log_in()
        self.assertEqual((status, data["needsCode"], headers["Set-Cookie"]), (401, True, None))
        self.assertEqual(self.log_in(code=self.code(secret, -1))[0], 401)       # used to turn it on
        self.assertEqual(self.log_in(code=self.code(secret, -5))[0], 401)
        code = self.code(secret)
        self.assertNotIn("needsCode", self.request("POST", "/auth/login", {"name": NAME, "password": "no", "code": code})[2])
        self.assertEqual(self.log_in(code=code)[0], 200)
        self.assertEqual(self.log_in(code=code)[0], 401)

    def test_wrong_codes_are_limited_like_wrong_passwords(self):
        secret, _ = self.turn_on()
        for _ in range(5):
            self.assertEqual(self.log_in(code="00000x")[0], 401)
        self.assertEqual(self.log_in(code=self.code(secret))[0], 429)

    def test_the_password_alone_does_not_clear_the_count_of_wrong_codes(self):
        secret, cookie = self.turn_on()
        same = {"current": PASSWORD, "new": PASSWORD}
        for _ in range(5):
            self.assertEqual(self.request("POST", "/api/account/two-step/stop", {"current": PASSWORD, "code": "000000"}, cookie=cookie)[0], 401)
            self.assertIn(self.request("POST", "/api/account/password", same, cookie=cookie)[0], (401, 429))
        self.assertEqual(self.request("POST", "/api/account/two-step/stop", {"current": PASSWORD, "code": self.code(secret)}, cookie=cookie)[0], 429)
        self.assertTrue(users.two_step(self.cfg.users_file, NAME))

    def test_a_login_checked_before_a_change_gives_no_session_after_it(self):
        """The password was right and two-step login off when the login was checked; it is on when the session begins."""
        succeeded = self.app.throttle.succeeded
        def between(name):
            self.app.throttle.succeeded = succeeded
            secret = base64.b32encode(b"12345678901234567890").decode()
            self.assertTrue(users.turn_on(self.cfg.users_file, NAME, secret, self.code(secret)))
            self.assertFalse(users.turn_on(self.cfg.users_file, NAME, secret, self.code(secret, 1)))     # it is on already
        self.app.throttle.succeeded = between
        status, headers, _ = self.log_in()
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/status", cookie=headers["Set-Cookie"].split(";", 1)[0])[0], 401)

    def test_a_new_password_checked_before_a_change_is_refused_after_it(self):
        cookie, secret = self.login(), base64.b32encode(b"12345678901234567890").decode()
        change = {"current": PASSWORD, "new": "another long password"}
        set_password = users.set_password
        def between(*args, **kwargs):
            self.assertTrue(users.turn_on(self.cfg.users_file, NAME, secret, self.code(secret)))
            return set_password(*args, **kwargs)
        with mock.patch.object(users, "set_password", between):
            status, headers, _ = self.request("POST", "/api/account/password", change, cookie=cookie)
        self.assertEqual((status, headers["Set-Cookie"]), (409, None))
        self.assertTrue(users.check(self.cfg.users_file, NAME, PASSWORD))

    def test_digits_as_a_japanese_keyboard_types_them(self):
        secret, _ = self.turn_on()
        wide = self.code(secret).translate({48 + d: 0xFF10 + d for d in range(10)})
        for wrong in ("\ud83d\ude00" * 3, "\ud800" * 6, "１２３", 123456):
            self.assertEqual(self.log_in(code=wrong)[0], 401)
        self.assertEqual(self.log_in(code=wide)[0], 200)

    def test_a_new_password_keeps_it_and_a_new_link_turns_it_off(self):
        secret, cookie = self.turn_on()
        change = {"current": PASSWORD, "new": "another long password"}
        status, headers, data = self.request("POST", "/api/account/password", change, cookie=cookie)
        self.assertEqual((status, data["needsCode"], headers["Set-Cookie"]), (401, True, None))
        self.assertEqual(self.request("POST", "/api/account/password", {**change, "code": self.code(secret)}, cookie=cookie)[0], 200)
        self.assertTrue(users.two_step(self.cfg.users_file, NAME))
        token = users.invite(self.cfg.users_file, NAME)
        self.assertTrue(users.two_step(self.cfg.users_file, NAME))
        self.assertEqual(self.request("POST", "/auth/invite", {"name": NAME, "token": token, "password": PASSWORD})[0], 200)
        self.assertEqual(self.log_in()[0], 200)

    def test_turning_it_off_needs_both(self):
        secret, cookie = self.turn_on()
        path = "/api/account/two-step/"
        self.assertEqual(self.request("POST", path + "start", {"current": PASSWORD}, cookie=cookie)[0], 422)
        self.assertEqual(self.request("POST", path + "stop", {"current": PASSWORD, "code": "00000x"}, cookie=cookie)[0], 401)
        self.assertEqual(self.request("POST", path + "stop", {"current": PASSWORD, "code": self.code(secret)}, cookie=cookie)[0], 200)
        self.assertEqual(self.log_in()[0], 200)
        token, _ = self.app.accounts.add_token(NAME, "ci")
        self.assertEqual(self.request("POST", path + "start", {"current": PASSWORD}, token=token)[0], 403)


class SessionExpiryTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def make_app(self, cfg, clock=None):
        self.clock = Clock()
        return super().make_app(cfg, clock=self.clock)

    def test_an_idle_session_expires(self):
        cookie = self.login()
        self.clock.now += self.cfg.session_idle_seconds - 1
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 200)
        self.clock.now += self.cfg.session_idle_seconds + 1
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)

    def test_a_session_ends_after_its_maximum_age(self):
        cookie = self.login()
        for _ in range(self.cfg.session_max_seconds // (self.cfg.session_idle_seconds - 60) + 1):
            self.clock.now += self.cfg.session_idle_seconds - 60
            self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)


class RestartTests(ServerCase):
    """What an update of the service does: a new process on the same data."""
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def restart(self):
        self.app = self.make_app(self.cfg)
        self.httpd.set_app(self.app)

    def test_a_session_outlives_the_process_and_ends_as_before(self):
        cookie, other = self.login(), self.login()
        with open(self.cfg.sessions_file, encoding="utf-8") as fh:
            kept = fh.read()
        self.assertNotIn(cookie.split("=", 1)[1], kept)
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg.sessions_file).st_mode), 0o600)
        self.restart()
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 200)
        self.assertEqual(self.request("POST", "/auth/logout", {}, cookie=cookie)[0], 200)
        self.restart()
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)
        self.assertEqual(self.request("GET", "/api/status", cookie=other)[0], 200)
        users.set_password(self.cfg.users_file, NAME, "changed while the service was down")
        self.restart()
        self.assertEqual(self.request("GET", "/api/status", cookie=other)[0], 401)

    def test_the_times_go_on_and_an_ended_session_leaves_the_file(self):
        cookie = self.login()
        for age in ({"seen": -self.cfg.session_idle_seconds - 5}, {"created": -self.cfg.session_max_seconds - 5}):
            items = sessions.load(self.cfg.sessions_file)
            [key] = items
            before = dict(items[key])
            items[key].update({k: v + before[k] for k, v in age.items()})
            with open(self.cfg.sessions_file, "w", encoding="utf-8") as fh:
                json.dump({"format": sessions.FORMAT, "sessions": items}, fh)
            self.restart()
            self.app.sessions.expire(self.app.mark)
            self.assertEqual(sessions.load(self.cfg.sessions_file), {})
            self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)
            cookie = self.login()

    def test_a_file_that_cannot_be_read_or_written_only_costs_the_login(self):
        cookie = self.login()
        for text in ("", "[]", '{"sessions": {"x": 1}}', '{"sessions": {"x": {"name": 1, "mark": "", "created": 0, "seen": 0}}}'):
            with open(self.cfg.sessions_file, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.restart()
            self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)
        kept = self.login()
        with mock.patch.object(sessions.tempfile, "mkstemp", side_effect=OSError(28, "no space")):
            cookie = self.login()
            self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 200)
            self.assertEqual(self.request("POST", "/auth/logout", {}, cookie=kept)[0], 200)
        self.restart()
        self.assertEqual(self.request("GET", "/api/status", cookie=kept)[0], 401)      # a logout that was not written

    def test_a_time_that_lies_ahead_or_is_no_number_ends_the_session(self):
        for wrong in ({"seen": time.time() + 9e6}, {"created": time.time() + 9e6}, {"seen": float("nan")}, {"created": float("inf")}):
            cookie = self.login()
            items = sessions.load(self.cfg.sessions_file)
            for v in items.values():
                v.update(wrong)
            with open(self.cfg.sessions_file, "w", encoding="utf-8") as fh:
                json.dump({"format": sessions.FORMAT, "sessions": items}, fh)
            self.restart()
            self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0], 401)

    def look(self):
        """What the operator sees before an update: (exit code, text)."""
        with mock.patch.object(sessions.config, "from_env", return_value=self.cfg), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            return sessions.main(), out.getvalue()

    def test_the_look_before_an_update(self):
        code, text = self.look()
        self.assertEqual((code, text.count("nobody")), (0, 1))
        self.login()
        code, text = self.look()
        self.assertEqual(code, 1)
        self.assertRegex(text, "(?m)^logged in: %s, last used [01] min ago$" % NAME)
        idle = time.time() + sessions.QUIET_SECONDS + 61
        with mock.patch.object(sessions.time, "time", return_value=idle):
            self.assertEqual(self.look()[0], 0)
        self.app.sessions.drop_account(NAME)
        self.assertEqual(self.look()[0], 0)
        self.app.history.add(NAME, {"sha256": "a" * 64, "date": "2026-12-25", "toolCommit": "unknown", "steps": []})     # sent with a token
        code, text = self.look()
        self.assertEqual((code, "nobody" in text), (1, True))

    def test_a_background_step_that_fails_runs_again(self):
        steps = []
        def step():
            steps.append(1)
            if len(steps) == 1:
                raise OSError(5, "input/output error")
        stop = types.SimpleNamespace(wait=lambda _seconds: len(steps) == 2)
        server._every(60, step)(stop)
        self.assertEqual(len(steps), 2)

    def test_what_the_file_holds(self):
        self.login()
        [kept] = sessions.load(self.cfg.sessions_file).values()
        self.assertEqual((kept["created"] % 60, kept["seen"] % 60), (0, 0))
        self.assertNotIn(users.load(self.cfg.users_file)[NAME]["scrypt"]["salt"], json.dumps(kept))
        left = os.path.join(self.cfg.data_dir, ".sessions-killed")
        open(left, "w").close()
        self.restart()
        self.assertFalse(os.path.exists(left))
        users.remove(self.cfg.users_file, NAME)     # as the operator does when an account is closed
        self.app.sessions.expire(self.app.mark)
        self.assertEqual(sessions.load(self.cfg.sessions_file), {})


class SecureCookieTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"cookie_secure": True}

    def test_secure_cookie_uses_the_host_prefix(self):
        status, headers, _ = self.request("POST", "/auth/login",
                                          {"name": NAME, "password": PASSWORD})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"]
        self.assertTrue(cookie.startswith("__Host-session="))
        self.assertIn("Secure", cookie)


class PasswordFileTests(unittest.TestCase):
    def test_hashes_are_salted_and_checked_in_constant_time(self):
        a = users.hash_password("same password here", n=2 ** 12)
        b = users.hash_password("same password here", n=2 ** 12)
        self.assertNotEqual(a["scrypt"]["salt"], b["scrypt"]["salt"])
        self.assertNotEqual(a["scrypt"]["hash"], b["scrypt"]["hash"])
        self.assertTrue(users.verify(a, "same password here"))
        self.assertFalse(users.verify(a, "same password herE"))
        with mock.patch("hmac.compare_digest", wraps=users.hmac.compare_digest) as cmp:
            users.verify(a, "x")
        cmp.assert_called_once()

    def test_the_command_line_writes_a_private_users_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "users.json")
            env = {"CBOM_HOST_USERS_FILE": path}
            with mock.patch.dict(os.environ, env), \
                    mock.patch("getpass.getpass", side_effect=["fifteen chars ok", "fifteen chars ok"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(users.main(["add", "alice"]), 0)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            text = helpers.read_text(path)
            self.assertNotIn("fifteen chars ok", text)
            self.assertTrue(users.check(path, "alice", "fifteen chars ok"))
            self.assertFalse(users.check(path, "alice", "fifteen chars no"))
            with mock.patch.dict(os.environ, env), \
                    mock.patch("getpass.getpass", side_effect=["short", "short"]), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(users.main(["add", "bob"]), 1)
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
                self.assertEqual(users.main(["invite", "carol"]), 0)
            self.assertRegex(out.getvalue(), r"\n/#invite=carol\.[A-Za-z0-9_-]{43}\n$")
            with mock.patch.dict(os.environ, env), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(users.main(["add", "Bad Name"]), 2)
                self.assertEqual(users.main(["remove", "alice"]), 0)
            self.assertFalse(users.check(path, "alice", "fifteen chars ok"))

    def test_the_command_line_refuses_a_closed_name(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"CBOM_HOST_USERS_FILE": os.path.join(d, "users.json"), "CBOM_HOST_DATA_DIR": d}
            with mock.patch.dict(os.environ, env):
                accounts.from_config(config.from_env()).close("alice")
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(users.main(["invite", "alice"]), 1)
                self.assertIn("alice was closed", err.getvalue())
                self.assertFalse(os.path.exists(env["CBOM_HOST_USERS_FILE"]))


if __name__ == "__main__":
    unittest.main()
