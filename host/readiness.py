"""Whether a run started now would run as the service promises.

    GET /healthz   liveness: the process answers HTTP. Nothing else.
    GET /readyz    readiness: 200 only when every check below holds, else 503.

The checks:

- sandbox: the start-up check found both layers (network namespace and
  Landlock at ABI 3 or later), and repeating it (a child started through
  both, as a run starts one) still holds. It is repeated at most once every
  CBOM_HOST_READY_RECHECK_SECONDS, whoever asks; between repeats the last
  answer is given. A run is refused while the last repeat failed.
- data: free space on the data volume is at least CBOM_HOST_MIN_FREE_DATA_BYTES.
- tmp: the temporary area can hold CBOM_HOST_TMP_BYTES_PER_RUN for each run
  slot not now in use, and in all CBOM_HOST_MAX_PARALLEL_RUNS runs at once.
- files: the users file (and, with billing on, the accounts file) can be read.
- stopping: the service is not shutting down.

The answer names each check and a short fixed reason; the details (paths,
byte counts) go to the log when a check changes state.
"""

import logging
import os
import tempfile
import threading
import time

log = logging.getLogger("cbom-profile-host")

REASONS = {
    "sandbox": "the sandbox is not available, or no longer holds",
    "data": "free space on the data volume is below the threshold",
    "tmp": "the temporary area cannot hold the runs that may start",
    "files": "a file the service reads cannot be read",
    "stopping": "the service is shutting down",
}


def free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def total_bytes(path):
    st = os.statvfs(path)
    return st.f_blocks * st.f_frsize


class Readiness:
    def __init__(self, app, clock=time.monotonic):
        self.app = app
        self.clock = clock
        self.lock = threading.Lock()
        self.probing = threading.Lock()
        self.sandbox_checked = None   # monotonic time of the last repeat
        self.sandbox_problem = None   # its answer
        self.last = {}                # check -> ok, to log changes

    @property
    def tmp_root(self):
        return self.app.cfg.tmp_dir or tempfile.gettempdir()

    # ------------------------------------------------------------- the checks
    def sandbox(self, refresh=True):
        """None while the sandbox holds, or what is wrong. With refresh, the
        start-up check is repeated when the last repeat is too old."""
        sandbox = self.app.sandbox
        if sandbox.mode != "confined":
            return sandbox.recheck()
        due = (self.sandbox_checked is None
               or self.clock() - self.sandbox_checked >= self.app.cfg.ready_recheck_seconds)
        if refresh and due and self.probing.acquire(blocking=self.sandbox_checked is None):
            try:
                problem = sandbox.recheck()
                with self.lock:
                    self.sandbox_checked = self.clock()
                    self.sandbox_problem = problem
            finally:
                self.probing.release()
        with self.lock:
            return self.sandbox_problem

    def data(self):
        cfg = self.app.cfg
        try:
            os.makedirs(cfg.data_dir, exist_ok=True)
            free = free_bytes(cfg.data_dir)
        except OSError as exc:
            return "the data directory cannot be read (%s)" % exc.strerror
        if free < cfg.min_free_data_bytes:
            return "%d bytes free on the data volume, below %d" % (free, cfg.min_free_data_bytes)
        return None

    def tmp(self):
        cfg = self.app.cfg
        try:
            free, total = free_bytes(self.tmp_root), total_bytes(self.tmp_root)
        except OSError as exc:
            return "the temporary area cannot be read (%s)" % exc.strerror
        need_all = cfg.tmp_bytes_per_run * cfg.max_parallel_runs + cfg.tmpfs_margin_bytes
        if total < need_all:
            return ("the temporary area holds %d bytes; %d parallel runs need up to %d"
                    % (total, cfg.max_parallel_runs, need_all))
        idle = max(0, cfg.max_parallel_runs - self.app.queue.counts()["running"])
        need = cfg.tmp_bytes_per_run * idle
        if free < need:
            return ("%d bytes free in the temporary area; %d free run slots need %d"
                    % (free, idle, need))
        return None

    def files(self):
        return self.app.files_problem()

    def stopping(self):
        return "the service is shutting down" if self.app.stopping.is_set() else None

    # ---------------------------------------------------------------- answers
    def report(self):
        """(ready, {check: ok}, [reasons]) with the sandbox check refreshed
        when due."""
        problems = {"sandbox": self.sandbox(refresh=True), "data": self.data(),
                    "tmp": self.tmp(), "files": self.files(), "stopping": self.stopping()}
        self._log_changes(problems)
        checks = {name: problem is None for name, problem in problems.items()}
        reasons = [REASONS[name] for name, problem in problems.items() if problem is not None]
        return not reasons, checks, reasons

    def _sandbox_for_runs(self):
        sandbox = self.app.sandbox
        if not sandbox.usable:
            return "the sandbox is not available, so nothing is run"
        if sandbox.mode == "confined" and self.sandbox(refresh=False) is not None:
            return "the sandbox no longer holds (its last check failed), so nothing is run"
        return None  # confined, or CBOM_HOST_ALLOW_NO_SANDBOX=1 for local development

    def before_run(self):
        """What stops a run from starting now, or None. Cheap: the sandbox
        check is not repeated here, only its last answer read."""
        for name, problem in (("stopping", self.stopping()), ("sandbox", self._sandbox_for_runs()),
                              ("data", self.data()), ("tmp", self.tmp())):
            if problem is not None:
                self._log_changes({name: problem})
                return name, problem
        return None

    def _log_changes(self, problems):
        with self.lock:
            for name, problem in problems.items():
                ok = problem is None
                if self.last.get(name) != ok:
                    if ok:
                        if name in self.last:
                            log.info("ready: %s holds again", name)
                    else:
                        (log.info if name == "stopping" else log.warning)(
                            "not ready: %s: %s", name, problem)
                    self.last[name] = ok
