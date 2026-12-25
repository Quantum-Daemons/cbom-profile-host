import concurrent.futures
import contextlib
import io
import os
import re
import stat
import tempfile
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase

from host import accounts, users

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
                          ({"new": "passwordpassword"}, 422), ({"new": None}, 422)):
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
                            ("/legal", "text/html"), ("/order", "text/html")):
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


if __name__ == "__main__":
    unittest.main()
