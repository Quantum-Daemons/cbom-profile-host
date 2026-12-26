"""Every route of the API, called by one account with the ids of another:
nothing of the other account is shown, changed or deleted."""
import json
import os
import re
import unittest

import helpers
from helpers import NAME, PASSWORD
from host import server, users

MARK = "zq-first-account"
CBOM = os.path.join(helpers.REPO, "submodules", "pkic-cbom", "docs", "methodology", "examples",
                    "cbom-bastion-deployment-configured-fail-I1.cdx.json")


class OtherAccount(helpers.ServerCase):
    config_overrides = {"account_rate_per_minute": 1000}

    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()
        records = users.load(self.cfg.users_file)
        records["other"] = users.hash_password(PASSWORD, n=2 ** 12)
        users.save(self.cfg.users_file, records)
        helpers.sign_up(self.app.accounts, "other")
        self.first, self.second = self.login(), self.login("other")
        self.ids = self.fill(self.first, MARK)
        self.fill(self.second, "second")

    def fill(self, cookie, mark):
        """A product, a token and a run, so that each kind of data is there."""
        ask = lambda *a: self.request(*a, cookie)[2]  # noqa: E731
        product = ask("POST", "/api/products", {"name": mark + " product"})["product"]["id"]
        token = ask("POST", "/api/tokens", {"label": mark + " token"})
        run = ask("POST", "/api/evaluate", {"cbom": helpers.b64(CBOM), "answers": None, "product": product})
        self.assertEqual(run["result"], "evaluated", run)
        return {"product": product, "token": token["id"], "secret": token["token"], "run": run["requestId"]}

    def state(self):
        """All that is stored for the first account."""
        app = self.app
        return json.dumps([app.accounts.read()["accounts"][NAME], app.history.list(NAME), app.products.list(NAME),
                           app.accounts.tokens_list(NAME), app.ledger.list(NAME),
                           users.load(self.cfg.users_file)[NAME]], sort_keys=True)

    def calls(self):
        i = self.ids
        cbom = helpers.b64(CBOM)
        return [
            ("GET", "/api/ready", None), ("GET", "/api/status", None), ("GET", "/api/account", None),
            ("GET", "/api/ledger", None), ("GET", "/api/history", None), ("GET", "/api/history?page=0&per_page=1000", None),
            ("GET", "/api/history/daily", None), ("GET", "/api/history/export", None),
            ("GET", "/api/products", None), ("GET", "/api/products/%s/history" % i["product"], None),
            ("GET", "/api/tokens", None),
            ("POST", "/api/evaluate", {"cbom": cbom, "answers": None, "product": i["product"]}),
            ("POST", "/api/history/%s/share" % i["run"], None), ("DELETE", "/api/history/%s/share" % i["run"], None),
            ("GET", "/api/shared/" + i["run"], None),
            ("DELETE", "/api/history/" + i["run"], None),
            ("DELETE", "/api/products/" + i["product"], None),
            ("DELETE", "/api/tokens/" + i["token"], None),
            ("POST", "/api/tokens/%s/revoke" % i["token"], None), ("POST", "/api/tokens/%s/delete" % i["token"], None),
            ("POST", "/api/products", {"name": "mine"}), ("POST", "/api/tokens", {"label": "mine"}),
            ("PATCH", "/api/account", {"purpose": "mine", "retentionDays": 1}),
            ("POST", "/api/account/consent", {"version": server.legal_mod.TERMS_VERSION}),
            ("POST", "/api/account/two-step/start", {"current": PASSWORD}),
            ("POST", "/api/account/two-step/confirm", {"code": "000000"}),
            ("POST", "/api/account/two-step/stop", {"current": PASSWORD, "code": "000000"}),
            ("DELETE", "/api/history", None),
            ("POST", "/api/account/password", {"current": PASSWORD, "new": "another long test password"}),
            ("DELETE", "/api/account", {"password": PASSWORD}),
        ]

    def test_no_route_reaches_another_account(self):
        before, refused = self.state(), 0
        for method, path, body in self.calls():
            with self.subTest(method=method, path=path):
                if self.request("GET", "/api/status", cookie=self.second)[0] == 401:
                    self.second = self.login("other", "another long test password")
                status, _h, answer = self.request(method, path, body, self.second)
                self.assertNotIn(status, (405, 500), answer)
                text = json.dumps(answer)
                for secret in (MARK, self.ids["run"], self.ids["secret"], '"%s"' % NAME):
                    self.assertNotIn(secret, text)
                self.assertEqual(self.state(), before)
                if any(v in path for v in self.ids.values()):
                    self.assertEqual(status, 404, answer)
                    refused += 1
        self.assertEqual(refused, 9)
        self.assertEqual(self.request("GET", "/api/history", cookie=self.first)[2]["entries"][-1]["requestId"], self.ids["run"])
        self.assertEqual(self.request("GET", "/api/history", token=self.ids["secret"])[0], 200)

    def test_the_list_above_names_every_route(self):
        source = helpers.read_text(os.path.join(helpers.REPO, "host", "server.py"))
        routes = {r.rstrip("/") for r in re.findall(r'path(?: in|\.startswith| ==)[^:]*', source)
                  for r in re.findall(r'"(/api/[a-z/-]+)"', r)}
        called = {p.split("?")[0] for _m, p, _b in self.calls()}
        missing = {r for r in routes if not any(c == r or c.startswith(r + "/") for c in called)}
        self.assertGreater(len(routes), 12)
        self.assertEqual(missing, set())


if __name__ == "__main__":
    unittest.main()
