"""Who may run now: a cap per account, a bounded queue that refuses at once,
no upload held while waiting, and bounded logins and connections."""

import json
import socket
import threading
import time
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, ServerCase, b64

from host import runs, server, tools, users

OTHERS = ("other", "third")


class Blocking:
    """A run_pipeline that waits until released, as a slow run would."""

    def __init__(self):
        self.started = threading.Semaphore(0)
        self.go = threading.Event()

    def __call__(self, *a, **k):
        self.started.release()
        self.go.wait(30)
        return helpers.verdict_steps()


class AdmissionCase(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())

    def setUp(self):
        super().setUp()
        cheap = {n: users.hash_password(PASSWORD, n=2 ** 12) for n in (NAME,) + OTHERS}
        users.save(self.cfg.users_file, cheap)
        for name in OTHERS:
            helpers.sign_up(self.app.accounts, name)
        self.cookies = {n: self.login(n) for n in (NAME,) + OTHERS}
        self.blocking = Blocking()
        patcher = mock.patch.object(tools, "run_pipeline", side_effect=self.blocking)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.blocking.go.set)

    def post(self, name, **kw):
        return self.request("POST", "/api/evaluate", {"cbom": b64(helpers.CBOM_20),
                                                      "answers": None},
                            cookie=self.cookies[name], **kw)

    def in_thread(self, name):
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.post(name)))
        t.start()
        self.addCleanup(t.join, 30)
        return t, out

    def timed(self, name):
        t0 = time.monotonic()
        r = self.post(name)
        return r, time.monotonic() - t0


class PerAccountTests(AdmissionCase):
    config_overrides = {"max_parallel_runs": 2}

    def test_a_second_run_of_the_same_account_is_429_at_once(self):
        t, out = self.in_thread(NAME)
        self.assertTrue(self.blocking.started.acquire(timeout=10))
        (status, headers, data), took = self.timed(NAME)
        self.assertEqual(status, 429, data)
        self.assertEqual((data["result"], headers["Retry-After"]), ("limit", "10"))
        self.assertLess(took, 2)
        # Another account runs meanwhile.
        t2, out2 = self.in_thread("other")
        self.assertTrue(self.blocking.started.acquire(timeout=10))
        self.blocking.go.set()
        t.join(10)
        t2.join(10)
        self.assertEqual((out["r"][0], out2["r"][0]), (200, 200))
        # And once the first has finished, the account may run again.
        self.assertEqual(self.post(NAME)[0], 200)


class QueueTests(AdmissionCase):
    config_overrides = {"max_parallel_runs": 1, "max_queued_runs": 1, "queue_wait_seconds": 30}

    def test_a_full_queue_is_503_at_once(self):
        t1, out1 = self.in_thread(NAME)
        self.assertTrue(self.blocking.started.acquire(timeout=10))
        t2, out2 = self.in_thread("other")          # waits in the queue
        for _ in range(100):
            if self.app.queue.counts()["waiting"] == 1:
                break
            time.sleep(0.02)
        (status, headers, data), took = self.timed("third")
        self.assertEqual(status, 503, data)
        self.assertEqual(data["result"], "limit")
        self.assertIn("queue is full", data["error"])
        self.assertEqual(headers["Retry-After"], "10")
        self.assertLess(took, 2)
        self.blocking.go.set()
        t1.join(10)
        t2.join(10)
        self.assertEqual((out1["r"][0], out2["r"][0]), (200, 200))

    def test_the_upload_is_read_only_once_a_slot_is_held(self):
        order = []
        real_wait, real_read = self.app.queue.wait, server._read

        def wait(ticket):
            order.append(("waiting", ticket.account))
            real_wait(ticket)
            order.append(("slot", ticket.account))

        def read(environ, length, result=None):
            order.append(("read", self.app.sessions.find(self.app._token(environ))[0]))
            return real_read(environ, length, result)

        with mock.patch.object(self.app.queue, "wait", side_effect=wait), \
                mock.patch.object(server, "_read", side_effect=read):
            t1, _ = self.in_thread(NAME)
            self.assertTrue(self.blocking.started.acquire(timeout=10))
            t2, _ = self.in_thread("other")
            for _ in range(100):
                if ("waiting", "other") in order:
                    break
                time.sleep(0.02)
            time.sleep(0.2)
            self.assertNotIn(("read", "other"), order)
            self.blocking.go.set()
            t1.join(10)
            t2.join(10)
        self.assertLess(order.index(("slot", "other")), order.index(("read", "other")))


class WaitTests(AdmissionCase):
    config_overrides = {"max_parallel_runs": 1, "max_queued_runs": 2, "queue_wait_seconds": 1}

    def test_no_slot_in_time_is_503(self):
        t1, _ = self.in_thread(NAME)
        self.assertTrue(self.blocking.started.acquire(timeout=10))
        (status, headers, data), took = self.timed("other")
        self.assertEqual((status, data["result"]), (503, "limit"))
        self.assertIn("no run slot was free for 1 s", data["error"])
        self.assertGreaterEqual(took, 0.9)
        self.assertLess(took, 5)
        self.blocking.go.set()


class SlowBodyTests(AdmissionCase):
    config_overrides = {"max_parallel_runs": 1, "queue_wait_seconds": 10, "body_seconds": 1}

    def test_a_body_that_trickles_in_gives_its_slot_back(self):
        self.blocking.go.set()
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall(("POST /api/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                      "Cookie: %s\r\nContent-Length: 1000\r\n\r\n{" % self.cookies[NAME]).encode())
        for _ in range(100):
            if self.app.queue.counts()["running"] == 1:
                break
            time.sleep(0.01)
        stop = threading.Event()
        self.addCleanup(stop.set)

        def trickle():   # a byte every 0.2 s: no single wait is long
            while not stop.wait(0.2):
                try:
                    sock.sendall(b" ")
                except OSError:
                    return
        threading.Thread(target=trickle, daemon=True).start()
        (status, _, data), took = self.timed("other")
        self.assertEqual(status, 200, data)
        self.assertLess(took, 5)
        self.assertTrue(sock.recv(500).startswith(b"HTTP/1.0 408"))


class BeforeLoginTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"max_parallel_logins": 1, "login_wait_seconds": 0}

    def test_an_unauthenticated_upload_is_refused_without_reading_it(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(b"POST /api/evaluate HTTP/1.1\r\nHost: x\r\nContent-Type: application/json"
                     b"\r\nContent-Length: 5000000\r\n\r\n{")
        reply = sock.recv(500)
        sock.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 401"), reply)

    def test_a_login_body_is_bounded(self):
        status, _, data = self.request("POST", "/auth/login",
                                       {"name": NAME, "password": "x" * 5000})
        self.assertEqual(status, 413, data)

    def test_only_so_many_passwords_are_checked_at_once(self):
        go = threading.Event()
        real = users.check

        def slow(*a):
            go.wait(10)
            return real(*a)

        out = {}
        with mock.patch.object(users, "check", side_effect=slow):
            t = threading.Thread(target=lambda: out.setdefault("r", self.request(
                "POST", "/auth/login", {"name": NAME, "password": PASSWORD})))
            t.start()
            for _ in range(100):
                if self.app.logins._value == 0:
                    break
                time.sleep(0.02)
            status, headers, data = self.request("POST", "/auth/login",
                                                 {"name": "nobody", "password": "wrong"})
            go.set()
            t.join(10)
        self.assertEqual((status, data["result"]), (503, "limit"))
        self.assertEqual(headers["Retry-After"], "10")
        self.assertEqual(out["r"][0], 200)


class ConnectionCapTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"max_connections": 2}

    def test_connections_past_the_cap_are_answered_503_and_closed(self):
        idle = []
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            s.sendall(b"GET /healthz HTTP/1.1\r\n")   # and nothing more yet
            idle.append(s)
        time.sleep(0.2)
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        reply = sock.recv(1000)
        sock.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 503"), reply)
        self.assertIn(b"Retry-After: 10", reply)
        self.assertEqual(json.loads(reply.split(b"\r\n\r\n", 1)[1])["result"], "limit")
        for s in idle:
            s.sendall(b"Host: x\r\n\r\n")
            self.assertTrue(s.recv(100).startswith(b"HTTP/1.0 200"))
            s.close()
        for _ in range(50):
            if self.request("GET", "/healthz")[0] == 200:
                break
            time.sleep(0.05)
        self.assertEqual(self.request("GET", "/healthz")[0], 200)


class RunQueueTests(unittest.TestCase):
    def test_the_counts_come_back_whatever_happens(self):
        q = runs.RunQueue(1, 1, 1, 0, 10)
        a = q.admit("a")
        q.wait(a)
        b = q.admit("b")
        with self.assertRaises(runs.Refused):
            q.wait(b)                       # no slot at once (wait 0 s)
        c = q.admit("c")                     # b left the queue
        q.release(c)                         # left without waiting
        q.release(a)
        self.assertEqual(q.counts(), {"running": 0, "waiting": 0})
        self.assertEqual(q.by_account, {})
        q.stop()
        with self.assertRaises(runs.Refused) as cm:
            q.admit("a")
        self.assertEqual(cm.exception.result, "infra_failure")

    def test_a_free_slot_goes_to_the_first_admitted(self):
        q = runs.RunQueue(1, 1, 2, 5, 10)
        a = q.admit("a")
        q.wait(a)
        b, c = q.admit("b"), q.admit("c")
        late = threading.Thread(target=q.wait, args=(c,), daemon=True)
        late.start()                         # c waits before b does
        q.release(a)
        late.join(0.7)                       # longer than wait()'s own 0.5 s tick
        self.assertFalse(c.running)
        q.wait(b)
        self.assertTrue(b.running)
        q.release(b)
        late.join(5)
        self.assertTrue(c.running)
        q.release(c)
        self.assertEqual(q.counts(), {"running": 0, "waiting": 0})


if __name__ == "__main__":
    unittest.main()
