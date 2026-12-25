"""docs/ci.md's example, run as written against the service: only its address is another."""

import html
import os
import re
import shutil
import subprocess
import tempfile
import textwrap

import helpers
from helpers import NAME, SCANNER_FIXTURES, ServerCase

EXAMPLE = re.search(r"```yaml\n(.*?)```", helpers.read_text(os.path.join(helpers.REPO, "docs", "ci.md")), re.S).group(1)
SCRIPT = textwrap.dedent(re.search(r"        run: \|\n((?: {10}.*\n)+)", EXAMPLE).group(1))
PUBLIC = "https://cbom-profile.daemons.jp"


class CiExampleTests(ServerCase):
    sandbox_factory = staticmethod(helpers.sandbox)

    def run_example(self, answers, token):
        helpers.require_sandbox(self)
        self.assertEqual(SCRIPT.count(PUBLIC), 1)
        with tempfile.TemporaryDirectory() as work:
            shutil.copy(os.path.join(SCANNER_FIXTURES, "source-scan-1.6.cdx.json"), os.path.join(work, "cbom.json"))
            shutil.copy(os.path.join(SCANNER_FIXTURES, answers), os.path.join(work, "answers.json"))
            return subprocess.run(["bash", "-e", "-c", SCRIPT.replace(PUBLIC, "http://127.0.0.1:%d" % self.port)], cwd=work, text=True,
                                  capture_output=True, timeout=60, env={"PATH": os.environ["PATH"], "HOME": work,
                                  "CBOM_PROFILE_TOKEN": token, "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": answers[:12]})

    def test_the_page_shows_the_same_job(self):
        page = self.request("GET", "/")[2].decode()
        shown = page.split('<details id="ci-example">')[1].split('<pre tabindex="0">')[1].split("</pre>")[0]
        self.assertEqual(html.unescape(shown), EXAMPLE)

    def test_the_job_passes_when_the_cbom_conforms_and_fails_when_it_does_not_or_is_refused(self):
        token = self.app.accounts.add_token(NAME, "ci")[0]
        for answers, code, says in (("answers-complete.json", 0, "validate_cbom.py: exit 0"),
                                    ("answers-network-scan.json", 1, "input_rejected")):
            with self.subTest(answers):
                r = self.run_example(answers, token)
                self.assertEqual(r.returncode, code, r.stdout + r.stderr)
                self.assertIn(says, r.stdout)
        r = self.run_example("answers-complete.json", "cph_wrong")
        self.assertNotEqual(r.returncode, 0)
