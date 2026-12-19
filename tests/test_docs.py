"""The documents name the pkic/cbom commit the submodule pins, so that a bump
of the submodule is seen in them too."""

import os
import re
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
