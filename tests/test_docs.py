"""The documents name the pkic/cbom commit the submodule pins, so that a bump
of the submodule is seen in them too."""

import os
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


if __name__ == "__main__":
    unittest.main()
