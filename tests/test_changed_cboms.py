"""Real CBOMs with a few changes, through the real pipeline. Whatever the
tools make of them, the service classifies the run, writes its history counts
and leaves nothing behind. The seed is fixed, so a failure repeats."""
import concurrent.futures
import copy
import glob
import json
import os
import random
import tempfile
import unittest

import helpers
from host import tools

RUNS = 300
SEED = "2026-12-25"
ODD = [None, "", 0, True, [], {}, [None], "x" * 5000, "../../etc/passwd", "\x00", "\ud800", 10 ** 30, [["a"]] * 50]
ANSWERS = os.path.join(helpers.SCANNER_FIXTURES, "answers-lab-tls.json")
LAB = os.path.join(helpers.SCANNER_FIXTURES, "lab-tls-1.7.cdx.json")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def nodes(value):
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, child in items:
        yield value, key
        yield from nodes(child)


def change(doc, rnd):
    """One to three changes, each at a random place."""
    for _ in range(rnd.randint(1, 3)):
        places = list(nodes(doc))
        if not places:
            return
        box, key = rnd.choice(places)
        op = rnd.choice(("drop", "odd", "swap", "wrap", "repeat", "deep"))
        if op == "drop":
            del box[key]
        elif op == "odd":
            box[key] = copy.deepcopy(rnd.choice(ODD))
        elif op == "swap":
            other, at = rnd.choice(places)
            box[key] = copy.deepcopy(other[at])
        elif op == "wrap":
            box[key] = [box[key]]
        elif op == "repeat":
            box[key] = [copy.deepcopy(box[key]) for _ in range(30)]
        else:
            for _ in range(80):
                box[key] = {"components": [box[key]]}


class ChangedCboms(unittest.TestCase):
    def setUp(self):
        helpers.require_sandbox(self)
        examples = os.path.join(helpers.REPO, "submodules", "pkic-cbom", "docs", "methodology", "examples")
        self.cboms = sorted(p for p in glob.glob(os.path.join(examples, "**", "*.cdx.json"), recursive=True)) + [
            helpers.CBOM_17, helpers.CBOM_20]
        self.assertGreater(len(self.cboms), 10)

    def run_one(self, n):
        rnd = random.Random("%s %d" % (SEED, n))
        with_answers = n % 3 == 0
        docs = [load(p) for p in ([LAB, ANSWERS] if with_answers else [rnd.choice(self.cboms)])]
        change(rnd.choice(docs), rnd)
        cbom, answers = (json.dumps(d).encode() for d in (docs + [None])[:2])
        steps = tools.run_pipeline(helpers.toolset(), helpers.sandbox(), cbom, answers if with_answers else None,
                                   "2026-12-25", 60, tmp_root=self.tmp)
        tools.history_steps(steps)
        outcome = tools.classify(steps)
        return n, outcome.result, outcome.message(60)

    def test_every_run_ends_with_a_result_and_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as self.tmp:
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                ended = list(pool.map(self.run_one, range(RUNS)))
            self.assertEqual(os.listdir(self.tmp), [])
        results = {r for _n, r, _m in ended}
        self.assertEqual([e for e in ended if e[1] in (tools.LIMIT, tools.INFRA_FAILURE)], [])
        self.assertEqual(results, {tools.EVALUATED, tools.INPUT_REJECTED, tools.TOOL_ERROR})


if __name__ == "__main__":
    unittest.main()
