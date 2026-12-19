"""/healthz says the process answers; /readyz says a run would run as
promised."""

import os
import re
import unittest
from unittest import mock

import helpers
from helpers import ServerCase, b64

from host import readiness, tools


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def statvfs_with(free, total, path_prefix):
    """os.statvfs, with `free` and `total` bytes for paths under path_prefix."""
    real = os.statvfs

    def fake(path):
        st = real(path)
        if not os.path.realpath(path).startswith(path_prefix):
            return st
        return os.statvfs_result((4096, 4096, total // 4096, free // 4096, free // 4096,
                                  st.f_files, st.f_ffree, st.f_favail, st.f_flag, st.f_namemax))
    return fake


class ReadyTests(ServerCase):
    def setUp(self):
        helpers.require_sandbox(self)
        super().setUp()

    def ready(self):
        return self.request("GET", "/readyz")

    def test_ready_with_the_real_sandbox(self):
        status, headers, data = self.ready()
        self.assertEqual(status, 200, data)
        self.assertEqual(data, {"ready": True, "checks": {"sandbox": True, "data": True,
                                                          "tmp": True, "files": True,
                                                          "stopping": True}})
        self.assertIn("Cache-Control", headers)
        # No session needed, and nothing about the machine in the answer.
        self.assertNotIn(self.root, str(data))

    def test_the_sandbox_check_is_repeated_at_most_once_a_period(self):
        clock = Clock()
        self.app.readiness.clock = clock
        real = self.app.sandbox.recheck
        with mock.patch.object(self.app.sandbox, "recheck", side_effect=real) as rc:
            for _ in range(3):
                self.assertEqual(self.ready()[0], 200)
            self.assertEqual(rc.call_count, 1)
            clock.now += self.cfg.ready_recheck_seconds
            self.assertEqual(self.ready()[0], 200)
            self.assertEqual(rc.call_count, 2)

    def test_a_sandbox_that_no_longer_holds_is_not_ready_and_runs_are_refused(self):
        cookie = self.login()
        with mock.patch.object(self.app.sandbox, "recheck",
                               return_value="Landlock ABI 6 is not enforced as expected"), \
                self.assertLogs("cbom-profile-host", "WARNING") as logs:
            status, headers, data = self.ready()
        self.assertEqual(status, 503)
        self.assertEqual(headers["Retry-After"], str(self.cfg.retry_after_seconds))
        self.assertFalse(data["ready"])
        self.assertFalse(data["checks"]["sandbox"])
        self.assertEqual(data["reasons"], [readiness.REASONS["sandbox"]])
        self.assertIn("not enforced as expected", "\n".join(logs.output))
        # Until the next check, runs are refused, and /healthz still answers.
        with mock.patch.object(tools, "run_pipeline", side_effect=AssertionError("ran")):
            status, _, data = self.request("POST", "/api/evaluate",
                                           {"cbom": b64(helpers.CBOM_20), "answers": None},
                                           cookie=cookie)
        self.assertEqual((status, data["result"]), (503, "infrastructure"))
        self.assertIn("sandbox", data["error"])
        self.assertEqual(self.request("GET", "/healthz")[0], 200)

    def test_low_free_space_on_the_data_volume(self):
        data_dir = os.path.realpath(self.cfg.data_dir)
        with mock.patch.object(os, "statvfs", statvfs_with(1024 * 1024, 10 ** 9, data_dir)), \
                self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.ready()
        self.assertEqual(status, 503)
        self.assertEqual(data["checks"]["data"], False)
        self.assertEqual(data["reasons"], [readiness.REASONS["data"]])

    def test_low_free_space_in_the_temporary_area(self):
        tmp = os.path.realpath(self.tmp_dir)
        with mock.patch.object(os, "statvfs", statvfs_with(4 * 1024 * 1024, 10 ** 10, tmp)), \
                self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.ready()
        self.assertEqual((status, data["checks"]["tmp"]), (503, False))

    def test_a_temporary_area_too_small_for_the_parallel_runs(self):
        # 64 MiB holds two runs of 5 MiB CBOMs, not eight.
        tmp = os.path.realpath(self.tmp_dir)
        self.app.cfg = helpers.dataclasses.replace(self.cfg, max_parallel_runs=8)
        with mock.patch.object(os, "statvfs", statvfs_with(64 << 20, 64 << 20, tmp)), \
                self.assertLogs("cbom-profile-host", "WARNING") as logs:
            status, _, data = self.ready()
        self.assertEqual((status, data["checks"]["tmp"]), (503, False))
        self.assertTrue(re.search(r"8 parallel runs need up to \d+", "\n".join(logs.output)))
        self.app.cfg = self.cfg
        with mock.patch.object(os, "statvfs", statvfs_with(64 << 20, 64 << 20, tmp)):
            self.assertEqual(self.ready()[0], 200)

    def test_an_unreadable_users_file(self):
        with open(self.cfg.users_file, "w") as fh:
            fh.write('{"format": "something else"}')
        with self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.ready()
        self.assertEqual((status, data["checks"]["files"]), (503, False))

    def test_while_stopping(self):
        self.app.stopping.set()
        with self.assertLogs("cbom-profile-host", "INFO"):
            status, _, data = self.ready()
        self.assertEqual((status, data["checks"]["stopping"]), (503, False))


class NotReadyWithoutTheSandboxTests(ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("unavailable"))

    def test_healthz_is_200_and_readyz_is_503(self):
        self.assertEqual(self.request("GET", "/healthz")[:1], (200,))
        with self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.request("GET", "/readyz")
        self.assertEqual((status, data["checks"]["sandbox"]), (503, False))


class NotReadyUnconfinedTests(ServerCase):
    """CBOM_HOST_ALLOW_NO_SANDBOX=1 runs the tools (local development), but
    the service is not ready in the sense a monitor needs."""

    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox("none"))

    def test_runs_but_is_not_ready(self):
        with self.assertLogs("cbom-profile-host", "WARNING"):
            status, _, data = self.request("GET", "/readyz")
        self.assertEqual((status, data["checks"]["sandbox"]), (503, False))
        self.assertIsNone(self.app.readiness.before_run())


class ImageHealthCheckTests(unittest.TestCase):
    def test_the_containers_health_check_asks_readyz(self):
        text = helpers.read_text(os.path.join(helpers.REPO, "Dockerfile"))
        check = text[text.index("HEALTHCHECK"):]
        check = check[:check.index("\n\n")]
        self.assertIn("/readyz", check)
        self.assertNotIn("/healthz", check)


if __name__ == "__main__":
    unittest.main()
