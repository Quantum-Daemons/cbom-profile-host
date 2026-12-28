"""The documents name the pkic/cbom commit the submodule pins, so that a bump
of the submodule is seen in them too."""

import json
import os
import re
import subprocess
import unittest

import helpers

from host import tools


class PinnedCommitTests(unittest.TestCase):
    def test_the_readme_and_the_deploy_guide_name_the_pinned_commit(self):
        commit = tools.read_commit(helpers.config.DEFAULT_TOOLS_DIR)
        self.assertRegex(commit or "", r"^[0-9a-f]{40}$", "the submodule's commit cannot be read")
        for name in ("README.md", os.path.join("docs", "deploy.md")):
            with self.subTest(name):
                self.assertIn(commit, helpers.read_text(os.path.join(helpers.REPO, name)))


class StageTests(unittest.TestCase):
    def test_the_page_names_the_stages_the_profile_accepts_and_no_other(self):
        with open(os.path.join(helpers.config.DEFAULT_TOOLS_DIR, tools.PROFILE), encoding="utf-8") as f:
            stages = json.load(f)["scope"]["lifecycleStages"]
        static = os.path.join(helpers.REPO, "host", "static")
        script, page = (helpers.read_text(os.path.join(static, n)) for n in ("app.js", "index.html"))
        hint = re.search(r'lifecycleStage: what the CBOM(.*?)coverage: ', script, re.S).group(1)
        self.assertEqual(re.findall(r"\b(intended|implemented|configured|observed)\b", hint), stages)
        self.assertIn("<dt>" + ", ".join(stages) + "</dt>", page)


class SettingsTests(unittest.TestCase):
    def test_every_setting_is_in_the_deploy_guide(self):
        source = helpers.read_text(os.path.join(helpers.REPO, "host", "config.py"))
        names = set(re.findall(r'"(CBOM_HOST_[A-Z_]+)"', source))
        self.assertGreater(len(names), 30)
        guide = helpers.read_text(os.path.join(helpers.REPO, "docs", "deploy.md"))
        self.assertEqual(sorted(n for n in names if n not in guide), [])
        self.assertIn("CBOM_HOST_HEALTH_URL", guide)


if __name__ == "__main__":
    unittest.main()


class AddressTests(unittest.TestCase):
    ADDRESS = re.compile(r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")

    def test_no_file_holds_an_email_address(self):
        """Contact is by the form. Addresses in examples use a reserved name (RFC 2606)."""
        listed = subprocess.run(["git", "-C", helpers.REPO, "ls-files", "-z"], capture_output=True, check=False)
        if listed.returncode:
            self.skipTest("not a git checkout")
        found = []
        for name in filter(None, listed.stdout.decode().split("\0")):
            path = os.path.join(helpers.REPO, name)
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    found += [name for m in self.ADDRESS.findall(fh.read()) if "example" not in m.split("@")[1].split(".")]
        self.assertEqual(found, [], "an email address in these files")
