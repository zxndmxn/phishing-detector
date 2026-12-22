import sys
import unittest
from pathlib import Path

from phishing_detector.score import SUSPICIOUS

from .support import run

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "samples"))
import evaluate  # noqa: E402

README = (ROOT / "README.md").read_text(encoding="utf-8")


class Readme(unittest.TestCase):
    def test_opens_with_a_true_example_then_the_author(self):
        title, rest = README.split("\n\n", 1)
        self.assertEqual(title, "# phishing-detector")
        self.assertTrue(rest.startswith("```\n$ phishing-detector "))
        block, after = rest[4:].split("\n```\n", 1)
        command, shown = block.split("\n", 1)
        self.assertEqual(run([command.split()[-1]])[1], shown + "\n")
        self.assertTrue(after.lstrip().startswith("By [zxndmxn]"))

    def test_says_a_low_score_is_not_safety(self):
        self.assertIn("A low score does not mean a link is safe.", README)

    def test_sample_numbers_are_the_real_ones(self):
        rows = list(evaluate.evaluate())
        phishing = [s for label, _, s in rows if label == "phishing"]
        benign = [s for label, _, s in rows if label == "benign"]
        missed = sum(s < SUSPICIOUS for s in phishing)
        alarms = sum(s >= SUSPICIOUS for s in benign)
        self.assertIn(f"| Phishing samples | {len(phishing)} | {missed} missed |", README)
        self.assertIn(f"| Benign samples | {len(benign)} | {alarms} false alarms |", README)
        self.assertIn(f"holds {len(rows)} made-up", README)
