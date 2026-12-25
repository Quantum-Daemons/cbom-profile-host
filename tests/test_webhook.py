"""The FastSpring webhook receiver, with synthetic payloads signed with a
test secret. Nothing is sent to or fetched from FastSpring."""

import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, b64

from host import accounts as accounts_mod
from host import config, httpd, tools, users, webhook

HMAC_KEY = b"a test secret, not FastSpring's"
PRODUCTS = {"format": webhook.PRODUCTS_FORMAT,
            "products": {"cbom-credits-100": {"credits": 100, "months": 6},
                         "cbom-monthly-50": {"plan": "monthly-50", "monthlyAllowance": 50}}}
# 2026-12-20T00:00:00Z, in milliseconds, as FastSpring sends times.
T0 = 1797724800000


def event(eid, kind, data, live=True, created=T0):
    return {"id": eid, "type": kind, "live": live, "processed": False, "created": created,
            "data": data}


def order(oid, product="cbom-credits-100", quantity=1, account="FSACCT1", tags=None,
          subscription=None):
    item = {"product": product, "quantity": quantity, "display": "x", "subtotal": 10.0}
    if subscription:
        item["subscription"] = subscription
    data = {"order": oid, "id": oid, "reference": "REF-" + oid, "completed": True,
            "changed": T0, "live": True, "account": {"id": account}, "items": [item]}
    if tags is not None:
        data["tags"] = tags
    return data


class WebhookCase(unittest.TestCase):
    mode = "live"

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cph-webhook-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.data = os.path.join(self.root, "data")
        users.save(os.path.join(self.data, "users.json"),
                   {n: users.hash_password(PASSWORD, n=2 ** 12) for n in (NAME, "other")})
        secret_file = os.path.join(self.root, "secret")
        with open(secret_file, "wb") as fh:
            fh.write(HMAC_KEY + b"\n")
        os.chmod(secret_file, 0o600)
        products = os.path.join(self.data, "fastspring-products.json")
        with open(products, "w") as fh:
            json.dump(PRODUCTS, fh)
        self.cfg = config.from_env({"CBOM_HOST_DATA_DIR": self.data,
                                    "CBOM_HOST_FASTSPRING_SECRET_FILE": secret_file,
                                    "CBOM_HOST_FASTSPRING_MODE": self.mode})
        self.wall = [datetime.datetime(2026, 12, 20, 1, tzinfo=datetime.timezone.utc)]
        self.receiver = webhook.build(self.cfg)
        self.receiver.clock = self.receiver.accounts.clock = self.receiver.ledger.clock = \
            lambda: self.wall[0]
        self.httpd = httpd.http_server(self.receiver, "127.0.0.1", 0, 16)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.accounts = self.receiver.accounts

    def send(self, events=None, raw=None, sig=True, header="X-FS-Signature", method="POST",
             path="/fastspring"):
        raw = raw if raw is not None else json.dumps({"events": events}).encode()
        headers = {"Content-Type": "application/json"}
        if sig is True:
            headers[header] = base64.b64encode(hmac.new(HMAC_KEY, raw, hashlib.sha256)
                                               .digest()).decode()
        elif sig:
            headers[header] = sig
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=30)
        conn.request(method, path, body=raw if method == "POST" else None, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def account(self, name=NAME):
        return self.accounts.read()["accounts"].get(name)

    def lines(self):
        out = []
        for m in self.receiver.ledger.months():
            out += self.receiver.ledger.lines(m)
        return out


class SignatureTests(WebhookCase):
    def test_a_good_signature_in_any_case_is_taken(self):
        for i, header in enumerate(("X-FS-Signature", "x-fs-signature", "X-Fs-Signature")):
            with self.subTest(header=header):
                ev = event("ev%d" % i, "order.completed", order("O%d" % i, tags={"cbomAccount": NAME}))
                self.assertEqual(self.send([ev], header=header), (200, b"ok\n"))
        self.assertEqual(len(self.account()["credits"]), 3)

    def test_a_wrong_or_missing_signature_changes_nothing(self):
        ev = event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}))
        raw = json.dumps({"events": [ev]}).encode()
        good = base64.b64encode(hmac.new(HMAC_KEY, raw, hashlib.sha256).digest()).decode()
        other = base64.b64encode(hmac.new(b"another secret!!", raw, hashlib.sha256).digest())
        respaced = json.dumps({"events": [ev]}, indent=2).encode()   # the same JSON, other bytes
        with self.assertLogs("cbom-profile-host", "WARNING") as logs:
            for kwargs in ({"raw": raw, "sig": False}, {"raw": raw, "sig": other.decode()},
                           {"raw": raw, "sig": good[:-4] + "AAAA"},
                           {"raw": respaced, "sig": good}, {"raw": raw, "sig": "not base64"}):
                self.assertEqual(self.send(**kwargs)[0], 401)
        self.assertIn("signature does not match", "\n".join(logs.output))
        self.assertNotIn("O1", "\n".join(logs.output))
        self.assertFalse(os.path.exists(self.accounts.path))
        self.assertEqual(self.lines(), [])

    def test_the_secret_file_must_be_private_and_long_enough(self):
        path = os.path.join(self.root, "secret2")
        with open(path, "wb") as fh:
            fh.write(HMAC_KEY)
        os.chmod(path, 0o644)
        with self.assertRaises(ValueError):
            webhook.read_secret(path)
        os.chmod(path, 0o600)
        self.assertEqual(webhook.read_secret(path), HMAC_KEY)
        with open(path, "wb") as fh:
            fh.write(b"short")
        with self.assertRaises(ValueError):
            webhook.read_secret(path)
        with self.assertRaises(ValueError):
            webhook.read_secret("")

    def test_what_is_not_a_webhook(self):
        self.assertEqual(self.send(method="GET")[0], 405)
        self.assertEqual(self.send([], path="/elsewhere")[0], 404)
        self.assertEqual(self.send(raw=b"not json")[0], 400)
        self.assertEqual(self.send(raw=b'{"events": 5}')[0], 400)
        # Refused from the declared length, before the body is read.
        sock = socket.create_connection(("127.0.0.1", self.httpd.server_address[1]), timeout=10)
        sock.sendall(b"POST /fastspring HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
                     % (webhook.MAX_BODY + 1))
        reply = sock.recv(200)
        sock.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 413"), reply)


class OrderTests(WebhookCase):
    def test_an_order_grants_credits_to_the_tagged_account_and_links_it(self):
        ev = event("ev1", "order.completed", order("O1", quantity=2,
                                                   tags={"cbomAccount": NAME}))
        self.assertEqual(self.send([ev])[0], 200)
        acct = self.account()
        [c] = acct["credits"]
        self.assertEqual((c["credits"], c["remaining"], c["order"], c["source"]),
                         (200, 200, "O1", "fastspring"))
        # Six months after the order.
        self.assertEqual(c["expires"], "2027-06-20T00:00:00.000000Z")
        self.assertEqual(acct["fastspring"]["accounts"], ["FSACCT1"])
        self.assertEqual([(l["kind"], l.get("event")) for l in self.lines()],
                         [("link", "ev1"), ("grant", "ev1")])
        # A later order from the same FastSpring account needs no tag.
        self.assertEqual(self.send([event("ev2", "order.completed", order("O2"))])[0], 200)
        self.assertEqual(len(self.account()["credits"]), 2)

    def test_an_event_is_applied_once_and_an_order_granted_once(self):
        ev = event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}))
        for _ in range(3):
            self.assertEqual(self.send([ev])[0], 200)      # FastSpring's retries
        # A manual resend has a new event id: the order is still granted once.
        self.assertEqual(self.send([dict(ev, id="ev1-manual")])[0], 200)
        self.assertEqual(len(self.account()["credits"]), 1)
        events = self.accounts.read()["fastspringEvents"]
        self.assertIn("already granted", events["ev1-manual"]["outcome"])
        self.assertEqual(sum(l["kind"] == "grant" for l in self.lines()), 1)

    def test_an_unknown_buyer_or_product_is_recorded_and_changes_nothing(self):
        evs = [event("ev1", "order.completed", order("O1", account="FSNOBODY")),
               event("ev2", "order.completed", order("O2", tags={"cbomAccount": "nobody"})),
               event("ev3", "order.completed", order("O3", product="unknown",
                                                     tags={"cbomAccount": NAME})),
               event("ev4", "quote.created", {"quote": "Q1"})]
        self.assertEqual(self.send(evs)[0], 200)
        events = self.accounts.read()["fastspringEvents"]
        self.assertIn("unmatched buyer", events["ev1"]["outcome"])
        self.assertIn("unmatched buyer", events["ev2"]["outcome"])
        self.assertIn("no mapping for unknown", events["ev3"]["outcome"])
        self.assertIn("not handled", events["ev4"]["outcome"])
        self.assertEqual(self.account()["credits"], [])

    def test_a_test_event_is_not_applied_by_a_live_receiver(self):
        ev = event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}), live=False)
        self.assertEqual(self.send([ev])[0], 200)
        self.assertIsNone(self.account())
        self.assertIn("ignored", self.accounts.read()["fastspringEvents"]["ev1"]["outcome"])

    def test_a_full_refund_or_a_chargeback_revokes_what_is_left(self):
        self.send([event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME})),
                   event("ev2", "order.completed", order("O2"))])
        acct = self.account()
        self.assertEqual([c["remaining"] for c in acct["credits"]], [100, 100])
        partial = {"return": "R0", "live": True, "original": {"id": "O1", "order": "O1"},
                   "type": "RETURN", "items": [{"product": "cbom-credits-100", "quantity": 1,
                                                "refundType": "Partial Refund"}]}
        full = dict(partial, **{"return": "R1",
                                "items": [dict(partial["items"][0], refundType="Full Refund")]})
        self.assertEqual(self.send([event("ev3", "return.created", partial)])[0], 200)
        self.assertEqual([c["remaining"] for c in self.account()["credits"]], [100, 100])
        self.assertIn("partial refund", self.accounts.read()["fastspringEvents"]["ev3"]["outcome"])
        self.assertEqual(self.send([event("ev4", "return.created", full)])[0], 200)
        self.assertEqual(self.send([event("ev5", "chargeback.created",
                                          {"order": "O2", "id": "O2", "status": "NEW"})])[0], 200)
        self.assertEqual([c["remaining"] for c in self.account()["credits"]], [0, 0])
        revokes = [l for l in self.lines() if l["kind"] == "revoke"]
        self.assertEqual([(l["order"], l["credits"]) for l in revokes], [("O1", 100), ("O2", 100)])


class SubscriptionTests(WebhookCase):
    def sub(self, sid="SUB1", product="cbom-monthly-50", account="FSACCT1"):
        return {"id": sid, "subscription": sid, "active": True, "state": "active",
                "account": {"id": account}, "product": {"product": product}, "quantity": 1,
                "live": True}

    def test_a_subscription_gives_its_allowance_while_it_is_not_deactivated(self):
        self.accounts.link(NAME, "FSACCT1")
        self.send([event("ev1", "subscription.activated", self.sub(), created=T0)])
        self.assertEqual(self.accounts.balance(NAME)["monthlyAllowance"], 50)
        self.send([event("ev2", "subscription.canceled", self.sub(), created=T0 + 1000)])
        self.assertEqual(self.accounts.balance(NAME)["monthlyAllowance"], 50)
        self.send([event("ev3", "subscription.deactivated", self.sub(), created=T0 + 2000)])
        self.assertEqual(self.accounts.balance(NAME)["monthlyAllowance"], 0)
        states = [l["state"] for l in self.lines() if l["kind"] == "subscription"]
        self.assertEqual(states, ["active", "canceled", "deactivated"])

    def test_events_that_arrive_out_of_order_do_not_undo_later_ones(self):
        self.accounts.link(NAME, "FSACCT1")
        self.send([event("ev3", "subscription.deactivated", self.sub(), created=T0 + 2000)])
        self.send([event("ev1", "subscription.activated", self.sub(), created=T0)])
        self.send([event("ev0", "order.completed", order("O1", product="cbom-monthly-50",
                                                        subscription="SUB1"), created=T0 - 10)])
        subs = self.account()["fastspring"]["subscriptions"]
        self.assertEqual(subs["SUB1"]["state"], "deactivated")
        self.assertEqual(self.accounts.balance(NAME)["monthlyAllowance"], 0)
        self.assertIn("stale", self.accounts.read()["fastspringEvents"]["ev1"]["outcome"])


class RecordedBeforeAnsweredTests(WebhookCase):
    def test_nothing_written_means_not_2xx_and_the_retry_applies_it(self):
        ev = event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}))
        with mock.patch.object(accounts_mod.Accounts, "write", side_effect=OSError(28, "full")), \
                self.assertLogs("cbom-profile-host", "ERROR"):
            self.assertEqual(self.send([ev])[0], 503)
        self.assertFalse(os.path.exists(self.accounts.path))
        self.assertEqual(self.send([ev])[0], 200)
        self.assertEqual(len(self.account()["credits"]), 1)

    def test_an_event_that_cannot_be_applied_is_left_for_a_retry(self):
        good = event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}))
        nameless = {"active": True, "state": "active", "account": {"id": "FSACCT1"},
                    "product": {"product": "cbom-monthly-50"}, "quantity": 1, "live": True}
        bad = [event("ev2", "return.created", {"return": "R1", "live": True, "items": []}),
               event("ev3", "order.completed", {}), event("ev4", "subscription.activated", nameless)]
        bad[1]["data"] = "not an object"
        with self.assertLogs("cbom-profile-host", "ERROR"):
            status, body = self.send([good] + bad)
        self.assertEqual((status, body), (202, b"ev1\n"))
        self.assertEqual(list(self.accounts.read()["fastspringEvents"]), ["ev1"])
        self.assertFalse(self.account().get("fastspring", {}).get("subscriptions"))


class ReadyTests(WebhookCase):
    def test_ready_until_the_product_map_breaks(self):
        self.assertEqual(self.send(method="GET", path="/readyz")[0], 200)
        self.assertEqual(self.send(method="GET", path="/healthz"), (200, b"ok\n"))
        whole = {"format": webhook.PRODUCTS_FORMAT, "products": {}}
        for broken in [dict(whole, format="another")] + [dict(whole, products={"x": what}) for what in (
                {"credits": 5, "months": 7}, "5 credits", {}, {"plan": "monthly"}, {"plan": "", "monthlyAllowance": 5})]:
            with self.subTest(broken=broken), open(self.cfg.fastspring_products_file, "w") as fh:
                json.dump(broken, fh)
                fh.flush()
                with self.assertLogs("cbom-profile-host", "WARNING"):
                    self.assertEqual(self.send(method="GET", path="/readyz")[0], 503)


class TestModeTests(WebhookCase):
    mode = "test"

    def test_a_test_receiver_takes_test_events_only(self):
        evs = [event("ev1", "order.completed", order("O1", tags={"cbomAccount": NAME}),
                     live=False),
               event("ev2", "order.completed", order("O2", tags={"cbomAccount": NAME}))]
        self.assertEqual(self.send(evs)[0], 200)
        self.assertEqual([c["order"] for c in self.account()["credits"]], ["O1"])


class TheEvaluationServiceUsesWhatTheReceiverRecordsTests(helpers.ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"billing": True}

    def test_credits_from_an_order_pay_for_an_evaluation(self):
        cookie = self.login()
        with mock.patch.object(tools, "run_pipeline", return_value=helpers.verdict_steps()):
            self.assertEqual(self.request("POST", "/api/evaluate",
                                          {"cbom": b64(helpers.CBOM_20), "answers": None},
                                          cookie=cookie)[0], 402)
        products = os.path.join(self.cfg.data_dir, "fastspring-products.json")
        with open(products, "w") as fh:
            json.dump(PRODUCTS, fh)
        receiver = webhook.Receiver(self.cfg, HMAC_KEY, webhook.load_products(products))
        done, failed = receiver.receive([event("ev1", "order.completed",
                                               order("O1", tags={"cbomAccount": NAME}))])
        self.assertEqual((done, failed), (["ev1"], []))
        with mock.patch.object(tools, "run_pipeline", return_value=helpers.verdict_steps()):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(helpers.CBOM_20), "answers": None},
                                           cookie=cookie)
        self.assertEqual((status, data["charge"]), (200, {"from": "credits", "grant": "fs-O1-0"}))
        self.assertEqual(data["balance"]["creditsLeft"], 99)


class SeparateFromTheEvaluationServiceTests(unittest.TestCase):
    def test_the_evaluation_server_neither_imports_nor_routes_it(self):
        code = ("import sys; sys.path.insert(0, %r); import host.server; "
                "print('host.webhook' in sys.modules)" % helpers.REPO)
        out = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True,
                             text=True, check=True).stdout.strip()
        self.assertEqual(out, "False")

    def test_the_receiver_makes_no_outbound_connection(self):
        with tempfile.TemporaryDirectory() as root:
            data = os.path.join(root, "data")
            users.save(os.path.join(data, "users.json"),
                       {NAME: users.hash_password(PASSWORD, n=2 ** 12)})
            secret = os.path.join(root, "secret")
            with open(secret, "wb") as fh:
                fh.write(HMAC_KEY)
            os.chmod(secret, 0o600)
            with open(os.path.join(data, "fastspring-products.json"), "w") as fh:
                json.dump(PRODUCTS, fh)
            events_file, port_file = os.path.join(root, "events"), os.path.join(root, "port")
            open(events_file, "w").close()
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CBOM_HOST_DATA_DIR": data,
                   "CBOM_HOST_WEBHOOK_PORT": "0", "CBOM_HOST_FASTSPRING_SECRET_FILE": secret}
            proc = subprocess.Popen([sys.executable, "-I", "-B",
                                     os.path.join(helpers.REPO, "tests", "audit_server.py"),
                                     events_file, port_file, "webhook"], env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(200):
                    if os.path.exists(port_file):
                        break
                    time.sleep(0.05)
                port = int(helpers.read_text(port_file))
                raw = json.dumps({"events": [event("ev1", "order.completed",
                                                   order("O1", tags={"cbomAccount": NAME}))]})
                sig = base64.b64encode(hmac.new(HMAC_KEY, raw.encode(), hashlib.sha256).digest())
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                conn.request("POST", "/fastspring", raw, {"X-FS-Signature": sig.decode()})
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()
            finally:
                proc.terminate()
                self.assertEqual(proc.wait(10), 0)
            self.assertEqual(helpers.read_text(events_file), "")


if __name__ == "__main__":
    unittest.main()
