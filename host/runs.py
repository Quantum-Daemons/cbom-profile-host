"""Who may run now: the run slots, a short bounded queue, and a cap for each
account.

A request is admitted first (it counts against its account's cap and takes a
place in the queue, or is refused at once), and only then waits for a slot.
Waiting tickets are served in arrival order, so a completed account's next
request cannot jump ahead of older waiters. The server reads the request's
body after it holds a slot, so a request that waits holds no upload in memory.
"""

import collections
import threading
import time


class Refused(Exception):
    """Not admitted, or not given a slot: status, message, and Retry-After."""

    def __init__(self, status, message, retry_after, result="limit"):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = retry_after
        self.result = result


class Ticket:
    def __init__(self, account):
        self.account = account
        self.waiting = True
        self.running = False
        self.done = False


class RunQueue:
    def __init__(self, slots, per_account, max_waiting, wait_seconds, retry_after,
                 clock=time.monotonic):
        self.slots = slots
        self.per_account = per_account
        self.max_waiting = max_waiting
        self.wait_seconds = wait_seconds
        self.retry_after = retry_after
        self.clock = clock
        self.cond = threading.Condition()
        self.running = 0
        self.waiting = 0
        self.queue = collections.deque()   # waiting tickets, arrival order
        self.by_account = {}      # admitted requests (waiting or running) per account
        self.stopping = False

    def _stopping(self):
        return Refused(503, "the service is restarting; send the request again shortly",
                       self.retry_after, result="infra_failure")

    def admit(self, account):
        """A ticket, or Refused at once: 429 when the account already has
        its cap of requests admitted, 503 when every slot is taken and the
        queue is full."""
        with self.cond:
            if self.stopping:
                raise self._stopping()
            if self.by_account.get(account, 0) >= self.per_account:
                raise Refused(429, "this account already has %d evaluation%s running or "
                                   "waiting; send the next one when it has finished"
                              % (self.per_account, "" if self.per_account == 1 else "s"),
                              self.retry_after)
            if self.running + self.waiting >= self.slots + self.max_waiting:
                raise Refused(503, "busy: every run slot is taken and the queue is full; "
                                   "try again shortly", self.retry_after)
            ticket = Ticket(account)
            self.by_account[account] = self.by_account.get(account, 0) + 1
            self.waiting += 1
            self.queue.append(ticket)
            return ticket

    def wait(self, ticket):
        """Wait for a slot, at most wait_seconds. Raises Refused (503) when
        none is free in time, or when the service begins to stop."""
        deadline = self.clock() + self.wait_seconds
        with self.cond:
            try:
                while True:
                    if self.stopping:
                        raise self._stopping()
                    if self.queue and self.queue[0] is ticket and self.running < self.slots:
                        self.queue.popleft()
                        self.waiting -= 1
                        ticket.waiting = False
                        self.running += 1
                        ticket.running = True
                        return
                    left = deadline - self.clock()
                    if left <= 0:
                        raise Refused(503, "busy: no run slot was free for %d s; try again "
                                           "shortly" % self.wait_seconds, self.retry_after)
                    self.cond.wait(min(left, 0.5))
            except BaseException:
                try:
                    self.queue.remove(ticket)
                except ValueError:
                    pass
                self._unwait(ticket)
                self._leave(ticket)
                self.cond.notify_all()
                raise

    def release(self, ticket):
        with self.cond:
            self._unwait(ticket)
            if ticket.running:
                self.running -= 1
                ticket.running = False
            self._leave(ticket)
            self.cond.notify_all()

    def _unwait(self, ticket):
        if ticket.waiting:
            ticket.waiting = False
            self.waiting -= 1

    def _leave(self, ticket):
        if ticket.done:
            return
        ticket.done = True
        n = self.by_account.get(ticket.account, 0) - 1
        if n > 0:
            self.by_account[ticket.account] = n
        else:
            self.by_account.pop(ticket.account, None)
        self.cond.notify_all()

    def stop(self):
        """Admit no more requests and wake those that wait, which are then
        refused."""
        with self.cond:
            self.stopping = True
            self.cond.notify_all()

    def counts(self):
        with self.cond:
            return {"running": self.running, "waiting": self.waiting}

    def wait_idle(self, seconds):
        """Wait until no run holds a slot, at most seconds. True if none does."""
        deadline = self.clock() + seconds
        with self.cond:
            while self.running or self.waiting:
                left = deadline - self.clock()
                if left <= 0:
                    return False
                self.cond.wait(left)
            return True


class RateLimiter:
    """At most `limit` evaluation attempts per account in a rolling minute."""

    def __init__(self, limit, clock=time.monotonic):
        self.limit = limit
        self.clock = clock
        self.lock = threading.Lock()
        self.hits = {}

    def allowed(self, name):
        if self.limit <= 0:
            return True
        now = self.clock()
        with self.lock:
            q = self.hits.setdefault(name, collections.deque())
            while q and now - q[0] >= 60:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True
