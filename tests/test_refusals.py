"""Refusals that no other test would miss. Each was found by taking one
raise out of the service at a time and running the whole suite."""
import contextlib
import errno
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

import helpers
from helpers import NAME, PASSWORD, b64
from host import accounts, admin, backup, config, confine, history, server, tools

ENTRY = {"sha256": "a" * 64, "date": "2026-12-25", "toolCommit": "b" * 40, "steps": []}


class Case(helpers.ServerCase):
    sandbox_factory = staticmethod(lambda: helpers.FakeSandbox())
    config_overrides = {"max_cbom_bytes": 1000, "account_rate_per_minute": 1000}


class RequestTests(Case):
    def test_each_wrong_request_gets_its_status_and_changes_nothing(self):
        cookie = self.login()
        for _ in range(accounts.MAX_TOKENS):
            self.app.accounts.add_token(NAME, "t")
        cbom = b64(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7"}).encode())
        before = json.dumps(self.app.accounts.read(), sort_keys=True)
        for status, method, path, body in (
                (405, "POST", "/", {}),
                (404, "GET", "/api/nothing", None),
                (405, "PUT", "/api/account", {}),
                (405, "GET", "/api/tokens/x", None),
                (404, "GET", "/api/products/x/y", None),
                (404, "DELETE", "/api/products/x/y", None),
                (422, "GET", "/api/history?date=yesterday", None),
                (400, "GET", "/api/history?page=x", None),
                (400, "GET", "/api/history?date=2026-12-25&per_page=0", None),
                (400, "POST", "/api/account/consent", {"version": "x", "more": 1}),
                (400, "PATCH", "/api/account", {}),
                (400, "PATCH", "/api/account", {"company": "x", "plan": "paid"}),
                (422, "PATCH", "/api/account", {"country": "1A"}),
                (422, "PATCH", "/api/account", {"retentionDays": 0}),
                (422, "PATCH", "/api/account", {"retentionDays": True}),
                (422, "PATCH", "/api/account", {"retentionDays": 10 ** 6}),
                (422, "POST", "/api/tokens", {"label": "one too many"}),
                (400, "POST", "/api/products", ["not an object"]),
                (401, "POST", "/auth/login", {"name": "../" + NAME, "password": PASSWORD}),
                (401, "POST", "/auth/login", {"name": 5, "password": PASSWORD}),
                (400, "POST", "/auth/login", ["not an object"]),
                (400, "POST", "/api/evaluate", {"cbom": cbom, "answers": None, "product": "a", "productId": "b"}),
                (404, "POST", "/api/evaluate", {"cbom": cbom, "answers": None, "product": 5}),
                # too long to be read at all: refused before it is decoded
                (413, "POST", "/api/evaluate", {"cbom": "*" * 5000, "answers": None})):
            with self.subTest(method=method, path=path, body=str(body)[:60]):
                got, _h, answer = self.request(method, path, body, cookie)
                self.assertEqual(got, status, answer)
                self.assertEqual(json.dumps(self.app.accounts.read(), sort_keys=True), before)

    def test_a_retry_is_checked_like_the_first_request(self):
        with self.assertRaises(server.HTTPError) as caught:
            self.app._replay({}, {"cbom": "", "more": 1})
        self.assertEqual(caught.exception.status, 400)

    def test_a_full_disk_is_said_and_not_counted(self):
        cbom = b64(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7"}).encode())
        with mock.patch.object(tools, "run_pipeline", side_effect=OSError(errno.ENOSPC, "full")):
            status, _h, answer = self.request("POST", "/api/evaluate", {"cbom": cbom, "answers": None}, self.login())
        self.assertEqual((status, answer["result"]), (503, "infra_failure"), answer)
        self.assertIn("no space left", answer["error"])
        self.assertEqual([row["charge"] for row in self.app.ledger.list(NAME)], [None] * len(self.app.ledger.list(NAME)))

    def test_wrong_codes_run_out(self):
        for _ in range(10):
            self.app.throttle.failed(NAME)
        with self.assertRaises(server.HTTPError) as caught:
            self.app._check_code(NAME, "000000")
        self.assertEqual(caught.exception.status, 429)


class StoreTests(Case):
    def test_each_store_refuses_what_it_cannot_hold(self):
        acc, bad = self.app.accounts, "../" + NAME
        acc.ensure("second")
        acc.link("second", "fs-1")
        before = json.dumps(acc.read(), sort_keys=True)
        for call in (
                lambda: acc.ensure(bad), lambda: acc.ensure(5), lambda: acc.set_plan(bad, "p", 1),
                lambda: acc.set_plan(NAME, "", 1), lambda: acc.set_plan(NAME, "p", -1),
                lambda: acc.update_profile(NAME, {}), lambda: acc.update_profile(NAME, {"plan": "x"}),
                lambda: acc.revoke(NAME, "g0"), lambda: acc.link(NAME, ""), lambda: acc.link(NAME, "fs-1"),
                lambda: self.app.products.list(bad), lambda: self.app.products.create(bad, "x"),
                lambda: self.app.idempotency._path(bad), lambda: self.app.history.list(bad),
                lambda: self.app.history.delete_one(NAME, -1), lambda: self.app.history.delete_one(NAME, True),
                lambda: history.clean_entry(dict(ENTRY, steps=[{"tool": "<b>"}])),
                lambda: history.clean_entry(dict(ENTRY, policySha256="x")),
                # "$" in a pattern lets a line break at the end through; "\Z" does not
                lambda: acc.ensure(NAME + "\n"), lambda: self.app.history.list(NAME + "\n"),
                lambda: history.clean_entry(dict(ENTRY, date="2026-12-25\n")),
                lambda: admin.Admin(self.cfg).create({"name": bad})):
            with self.assertRaises((ValueError, KeyError)):
                call()
        self.assertEqual(json.dumps(acc.read(), sort_keys=True), before)
        self.assertEqual(history.clean_entry(ENTRY)["steps"], [])

    def test_a_wrong_setting_stops_the_start(self):
        for name, value, says in (("COOKIE_SECURE", "maybe", "1 or 0"), ("MAX_CONNECTIONS", "1", "at least"),
                                  ("IDEMPOTENCY_HOURS", "169", "at most"), ("BILLING_UTC_OFFSET", "9", "like"),
                                  ("BILLING_UTC_OFFSET", "+15:00", "like"), ("FASTSPRING_MODE", "both", "one of")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, says):
                config.from_env({"CBOM_HOST_" + name: value})

    def test_a_backup_is_restored_only_into_an_empty_place_and_stays_in_it(self):
        with self.assertRaises(SystemExit):
            backup.backup(self.root + "/none", self.root + "/b.tar.gz")
        self.assertFalse(os.path.exists(self.root + "/b.tar.gz"))
        archive, target = self.root + "/evil.tar.gz", self.root + "/restored"
        for name, kind in (("../out", tarfile.REGTYPE), (self.root + "/out", tarfile.REGTYPE), ("a/../../out", tarfile.REGTYPE),
                           ("link", tarfile.SYMTYPE), ("hard", tarfile.LNKTYPE), ("pipe", tarfile.FIFOTYPE)):
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo(name)
                member.type, member.linkname = kind, "/etc/passwd"
                tar.addfile(member)
            with self.subTest(name=name), self.assertRaises(SystemExit):
                backup.restore(archive, target)
            self.assertEqual(os.listdir(target), [])
            self.assertFalse(os.path.lexists(self.root + "/out"))
        good = self.root + "/good.tar.gz"
        backup.backup(self.cfg.data_dir, good)
        with self.assertRaises(SystemExit):
            backup.restore(good, self.cfg.data_dir)

    def test_the_ledger_takes_only_its_own_kinds_of_line(self):
        with self.assertRaisesRegex(ValueError, "kind"):
            self.app.ledger.append({"kind": "note"})

    def test_a_file_of_another_format_is_not_read(self):
        self.app.products.create(NAME, "x")
        for path, read in ((self.app.accounts.path, self.app.accounts.read),
                           (self.app.products.path, lambda: self.app.products.list(NAME))):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"format": "something else"}, fh)
            with self.assertRaises(ValueError):
                read()

    def test_the_command_line_refuses_an_unknown_option(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, CBOM_HOST_DATA_DIR=self.cfg.data_dir), contextlib.redirect_stderr(err):
            self.assertEqual(accounts.main(["grant", NAME, "5", "--moths", "1"]), 1)
        self.assertIn("--moths", err.getvalue())


class StartTests(unittest.TestCase):
    def test_the_service_does_not_start_without_its_tools_or_its_schema(self):
        good = helpers.toolset()
        with tempfile.TemporaryDirectory() as empty:
            with self.assertRaisesRegex(SystemExit, "tools not found"):
                tools.Toolset(empty, "")
            alone = os.path.join(empty, "docs", "methodology")
            shutil.copytree(good.dir, alone)
            with self.assertRaisesRegex(SystemExit, "schema"):
                tools.Toolset(alone, "")

    def test_a_temporary_area_that_cannot_be_used_is_said(self):
        cfg = mock.Mock(tmp_dir="/nonexistent/x")
        with self.assertRaisesRegex(SystemExit, "cannot be read"):
            server._check_tmpfs_startup(cfg)
        with mock.patch.object(tools.tempfile, "mkdtemp", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(tools.NoSpace):
                tools.run_pipeline(helpers.toolset(), helpers.FakeSandbox(), b"{}", None, "2026-12-25", 5)


class ConfineTests(unittest.TestCase):
    """A step of Landlock that fails must stop the tool from starting, never let it start unconfined."""

    def kernel(self, *answers):
        return mock.patch.object(confine, "_syscall", side_effect=list(answers))

    def test_a_kernel_without_landlock_is_an_error(self):
        for answer, says in (((0, 0), "ABI 0"), ((-1, errno.ENOSYS), "no Landlock"),
                             ((-1, errno.EOPNOTSUPP), "disabled"), ((-1, errno.EPERM), "EPERM")):
            with self.kernel(answer), self.assertRaisesRegex(confine.Error, says):
                confine.abi()

    def test_every_step_that_fails_is_an_error(self):
        def ruleset():
            return os.open("/dev/null", os.O_RDONLY), 0
        refused, version, libc = (-1, errno.EPERM), (3, 0), mock.Mock()
        for answers, prctl, says in (
                ([version, refused], 0, "create_ruleset"), ([version, ruleset(), refused], 0, "add_rule"),
                ([version, ruleset(), (0, 0)], 1, "NO_NEW_PRIVS"), ([version, ruleset(), (0, 0), refused], 0, "restrict_self")):
            libc.prctl.return_value = prctl
            with self.subTest(says=says), self.kernel(*answers), mock.patch.object(confine, "_libc", libc), \
                    self.assertRaisesRegex(confine.Error, says):
                confine.enforce(["/usr"], [])

    def test_the_command_is_an_absolute_path(self):
        for argv in (["--ro", "/usr", "--"], ["--", "python"]):
            with self.assertRaisesRegex(confine.Error, "absolute path"):
                confine._parse(argv)


if __name__ == "__main__":
    unittest.main()
