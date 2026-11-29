import unittest

from vss_gate.model import load
from vss_gate.rules import audit


class TestMessy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = audit(load("examples/vss_messy.json"))

    def _rule(self, rule):
        return [f for f in self.findings if f.rule == rule]

    def test_no_recipe_is_critical(self):
        f = self._rule("VSG001")
        self.assertEqual(len(f), 1)
        self.assertIn("batch-workers", f[0].message)

    def test_overdue_and_never_scanned(self):
        f = self._rule("VSG002")
        self.assertEqual(len(f), 2)

    def test_open_critical_flagged(self):
        f = self._rule("VSG003")
        self.assertEqual(len(f), 2)

    def test_missing_alarm_flagged(self):
        f = self._rule("VSG004")
        self.assertEqual(len(f), 1)

    def test_disabled_target_skipped(self):
        self.assertFalse(any("retired-2024" in f.message
                             for f in self.findings))

    def test_sorted_critical_first(self):
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        keys = [order[f.severity] for f in self.findings]
        self.assertEqual(keys, sorted(keys))

    def test_total_count(self):
        self.assertEqual(len(self.findings), 6)


class TestBoundaries(unittest.TestCase):
    def _doc(self, last_scan, schedule, cves=0, alarm=True):
        from datetime import date
        t = {"name": "t", "state": "ACTIVE", "scan_recipe": "r",
             "schedule_days": schedule,
             "last_scan": date.fromisoformat(last_scan) if last_scan else None,
             "open_critical_cves": cves}
        return {"today": date(2026, 11, 30), "alarm_on_critical": alarm,
                "targets": [t]}

    def test_scan_on_schedule_is_clean(self):
        # exactly schedule_days old is not overdue
        self.assertEqual(audit(self._doc("2026-11-23", 7)), [])

    def test_one_day_overdue_flagged(self):
        f = audit(self._doc("2026-11-22", 7))
        self.assertEqual([x.rule for x in f], ["VSG002"])

    def test_alarm_wired_suppresses_vsg004(self):
        f = audit(self._doc("2026-11-27", 7, cves=2, alarm=True))
        self.assertEqual([x.rule for x in f], ["VSG003"])


class TestClean(unittest.TestCase):
    def test_clean_export_has_no_findings(self):
        self.assertEqual(audit(load("examples/vss_clean.json")), [])


if __name__ == "__main__":
    unittest.main()
