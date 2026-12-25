"""Logging in, invites, passwords, two-step login, API tokens and closing, in
a random order for two accounts. A small model says what each request must
answer and, after every step, which sessions and tokens still work. The seeds
are fixed; a failure names its seed and the steps that led to it."""
import random
import types
import unittest
from unittest import mock

import helpers
from host import users

SEEDS, STEPS = range(12), 150
# How often each step comes: enough logins and two-step logins to reach the limit on failures, few ends.
WEIGHTS = {"do_login": 8, "do_accept": 5, "do_two_step": 5, "do_invite": 3, "do_token": 3, "do_password": 2,
           "do_logout": 1, "do_days_pass": 1, "do_close": 1}
QUICK = {"n": 2 ** 4, "r": 8, "p": 1}


class Model:
    """What is true of one account."""

    def __init__(self):
        self.password = self.invite = self.secret = self.enrolling = None
        self.sessions, self.tokens, self.old = set(), {}, []
        self.failures, self.closed = 0, False


class RandomOrderTests(helpers.ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"account_rate_per_minute": 10 ** 6}

    def setUp(self):
        self.now = 1.8e9
        for patch in (mock.patch.object(users, "SCRYPT_DEFAULT", QUICK),
                      mock.patch.object(users, "_DUMMY", users.hash_password("x", n=2 ** 4)),
                      mock.patch.object(users, "time", types.SimpleNamespace(time=lambda: self.now))):
            patch.start()
            self.addCleanup(patch.stop)
        super().setUp()

    def ask(self, want, method, path, body=None, cookie=None):
        status, headers, answer = self.request(method, path, body, cookie)
        self.assertEqual(status, want, (path, answer))
        cookie = headers.get("Set-Cookie", "").split(";")[0]
        return cookie if cookie.partition("=")[2] else answer

    def code(self, m, right=True):
        self.now += 60          # each code works once, so take the next one
        good = users.totp(m.secret or m.enrolling, int(self.now) // 30)
        return good if right else "%06d" % ((int(good) + 1) % 10 ** 6)

    def new_session(self, m, cookie):
        m.sessions, m.failures = {cookie}, 0
        self.all_sessions.append((m, cookie))

    # ------------------------------------------------------------- the steps
    def do_invite(self, r, name, m):
        if not m.closed:
            m.old += [m.invite] if m.invite else []
            m.invite = users.invite(self.cfg.users_file, name)

    def do_days_pass(self, r, name, m):
        self.now += 4 * 86400       # longer than an invite lasts
        for other in self.models.values():
            other.old += [other.invite] if other.invite else []
            other.invite = None

    def do_accept(self, r, name, m):
        new = "a password of %d words" % r.randrange(10 ** 9)
        if m.old and r.random() < .5:
            self.ask(401, "POST", "/auth/invite", {"name": name, "token": r.choice(m.old), "password": new})
        elif m.invite:
            cookie = self.ask(200, "POST", "/auth/invite", {"name": name, "token": m.invite, "password": new})
            m.old.append(m.invite)
            m.password, m.invite, m.secret = new, None, None
            self.new_session(m, cookie)

    def do_login(self, r, name, m):
        right = m.password is not None and r.random() < .7
        body = {"name": name, "password": m.password if right else "not the password at all"}
        if m.failures >= 5:
            self.ask(429, "POST", "/auth/login", body)
        elif not right:
            self.ask(401, "POST", "/auth/login", body)
            m.failures += 1
        elif m.secret and r.random() < .5:
            self.ask(401, "POST", "/auth/login", body)      # no code
            for _ in range(min(r.choice((1, 5)), 5 - m.failures)):
                self.ask(401, "POST", "/auth/login", dict(body, code=self.code(m, False)))
                m.failures += 1
        else:
            body.update({"code": self.code(m)} if m.secret else {})
            cookie = self.ask(200, "POST", "/auth/login", body)
            self.all_sessions.append((m, cookie))
            m.sessions.add(cookie)
            m.failures = 0
            if m.secret and m.failures < 5:
                self.ask(401, "POST", "/auth/login", body)  # the same code again
                m.failures += 1

    def do_password(self, r, name, m):
        new = "a password of %d words" % r.randrange(10 ** 9)
        if m.sessions and m.failures < 5:
            body = {"current": m.password, "new": new, **({"code": self.code(m)} if m.secret else {})}
            cookie = self.ask(200, "POST", "/api/account/password", body, r.choice(sorted(m.sessions)))
            m.password = new
            m.old += [m.invite] if m.invite else []     # a new password also ends an invite that was not used
            m.invite = None
            self.new_session(m, cookie)

    def do_two_step(self, r, name, m):
        if not m.sessions or m.failures >= 5:
            return
        cookie = r.choice(sorted(m.sessions))
        if m.secret:
            body = {"current": m.password, "code": self.code(m)}
            self.ask(422, "POST", "/api/account/two-step/start", body, cookie)
            cookie = self.ask(200, "POST", "/api/account/two-step/stop", body, cookie)
            m.secret = None
            self.new_session(m, cookie)
        else:
            m.enrolling = self.ask(200, "POST", "/api/account/two-step/start", {"current": m.password}, cookie)["secret"]
            right = r.random() < .7
            answer = self.ask(200 if right else 422, "POST", "/api/account/two-step/confirm",
                              {"code": self.code(m, right)}, cookie)
            if right:
                m.secret = m.enrolling
                self.new_session(m, answer)
            m.enrolling = None

    def do_token(self, r, name, m):
        if not m.sessions:
            return
        cookie = r.choice(sorted(m.sessions))
        if m.tokens and r.random() < .5:
            token = r.choice(sorted(m.tokens))
            self.ask(200, "DELETE", "/api/tokens/" + m.tokens.pop(token), None, cookie)
        elif len(m.tokens) < 20:
            made = self.ask(200, "POST", "/api/tokens", {"label": "t"}, cookie)
            m.tokens[made["token"]] = made["id"]
            self.all_tokens.append((m, made["token"]))

    def do_logout(self, r, name, m):
        if m.sessions:
            cookie = r.choice(sorted(m.sessions))
            self.request("POST", "/auth/logout", {}, cookie)
            m.sessions.discard(cookie)

    def do_close(self, r, name, m):
        if m.sessions and r.random() < .2:
            self.ask(200, "DELETE", "/api/account", None, r.choice(sorted(m.sessions)))
            old, m.closed = m.old + ([m.invite] if m.invite else []), True
            m.password = m.invite = m.secret = None
            m.sessions, m.tokens, m.old = set(), {}, old

    # ----------------------------------------------------- after every step
    def check(self):
        for m, cookie in self.all_sessions[-12:]:
            self.assertEqual(self.request("GET", "/api/account", cookie=cookie)[0], 200 if cookie in m.sessions else 401)
        for m, token in self.all_tokens[-6:]:
            self.assertEqual(self.request("GET", "/api/history", token=token)[0], 200 if token in m.tokens else 401)

    def test_what_works_is_what_the_model_says(self):
        self.assertEqual(set(WEIGHTS), {n for n in dir(self) if n.startswith("do_")})
        seen, locked_with_two_steps = set(), 0
        for seed in SEEDS:
            r = random.Random(seed)
            self.models = {"%s-%d" % (n, seed): Model() for n in ("ann", "bob")}
            self.all_sessions, self.all_tokens, trail = [], [], []
            for name, m in self.models.items():
                self.do_invite(r, name, m)
            with self.subTest(seed=seed, trail=trail):
                for _ in range(STEPS):
                    name = r.choice(sorted(self.models))
                    [step] = r.choices(list(WEIGHTS), list(WEIGHTS.values()))
                    trail.append((name[:3], step[3:]))
                    del trail[:-15]
                    getattr(self, step)(r, name, self.models[name])
                    self.check()
                    m = self.models[name]
                    seen |= {step} | ({"locked"} if m.failures >= 5 else set()) | ({"closed"} if m.closed else set()) \
                        | ({"two steps"} if m.secret else set())
                    locked_with_two_steps += m.failures >= 5 and m.secret is not None
                    if m.failures >= 5 and r.random() < .2:
                        self.app.throttle.succeeded(name)       # as after the 15 minutes
                        m.failures = 0
        self.assertEqual(seen, set(WEIGHTS) | {"locked", "closed", "two steps"})
        self.assertGreater(locked_with_two_steps, 20)


if __name__ == "__main__":
    unittest.main()
