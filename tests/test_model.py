import json
import os
import tempfile
import unittest

from vss_gate.model import ModelError, load


def _write(payload):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(payload, fh)
    return path


class TestLoad(unittest.TestCase):
    def test_load_ok(self):
        doc = load("examples/vss_messy.json")
        self.assertEqual(len(doc["targets"]), 4)
        self.assertIsNone(doc["targets"][1]["scan_recipe"])

    def test_rejects_missing_file(self):
        with self.assertRaises(ModelError):
            load("/no/such.json")

    def test_rejects_bad_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.write(fd, b"{nope")
        os.close(fd)
        with self.assertRaises(ModelError):
            load(path)

    def test_rejects_missing_targets(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30"}))

    def test_rejects_bad_state(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30", "targets": [
                {"name": "t", "state": "PAUSED", "schedule_days": 7}]}))

    def test_rejects_bad_schedule(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30", "targets": [
                {"name": "t", "state": "ACTIVE", "schedule_days": 0}]}))

    def test_rejects_negative_cves(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30", "targets": [
                {"name": "t", "state": "ACTIVE", "schedule_days": 7,
                 "open_critical_cves": -1}]}))


if __name__ == "__main__":
    unittest.main()
