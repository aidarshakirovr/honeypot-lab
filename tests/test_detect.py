import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import detect  # noqa: E402

LOGS = ROOT / "docs/logs/cowrie.json"
RULES = ROOT / "sigma"


class RealLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.alerts = detect.analyze(LOGS, RULES)
        cls.by_rule = Counter(a["rule"] for a in cls.alerts)

    def count(self, part):
        return sum(v for k, v in self.by_rule.items() if part in k)

    def test_logs_are_real_cowrie(self):
        self.assertGreater(len(self.events), 200)
        self.assertTrue(all(e["src_ip"] == "127.0.0.1" for e in self.events))
        self.assertTrue(all("eventid" in e and "session" in e for e in self.events))

    def test_rule_count(self):
        self.assertGreaterEqual(len(detect.load_rules(RULES)), 5)

    def test_rules_have_attack_mapping(self):
        for r in detect.load_rules(RULES):
            self.assertTrue(detect.attack_tags(r), r["title"])

    def test_bruteforce(self):
        self.assertEqual(self.count("brute force"), 1)

    def test_success_after_failures(self):
        self.assertEqual(self.count("после серии"), 4)

    def test_download(self):
        self.assertGreaterEqual(self.count("Загрузка файла"), 3)

    def test_persistence(self):
        self.assertGreaterEqual(self.count("cron"), 1)
        self.assertGreaterEqual(self.count("authorized_keys"), 1)

    def test_discovery(self):
        self.assertGreaterEqual(self.count("Разведка"), 10)

    def test_chmod(self):
        self.assertEqual(self.count("Выдача прав"), 1)

    def test_read_authorized_keys(self):
        self.assertGreaterEqual(self.count("Чтение authorized_keys"), 1)


class SyntheticTests(unittest.TestCase):
    def test_no_false_positive_on_benign(self):
        ev = [{"eventid": "cowrie.command.input", "input": "echo hello", "session": "s", "src_ip": "1.1.1.1",
               "timestamp": "2026-01-01T00:00:00Z"}]
        for r in detect.load_rules(RULES):
            self.assertEqual(detect.run_rule(r, ev), [], r["title"])

    def test_condition_not(self):
        rule = {"detection": {"a": {"x|contains": "k"}, "b": {"x|startswith": "cat"}, "condition": "a and not b"}}
        self.assertTrue(detect.rule_matches(rule, {"x": "echo k"}))
        self.assertFalse(detect.rule_matches(rule, {"x": "cat k"}))


if __name__ == "__main__":
    unittest.main()
