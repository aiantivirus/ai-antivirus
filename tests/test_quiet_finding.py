"""FR-06: спокойное решение модели относится к конкретной находке. Порядок A (подозрение), B (угроза или новое
содержимое), поздний ответ модели за A — B остаётся открытой в инцидентах."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class QuietFindingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.a = aiav
        (self.root / "logs").mkdir()
        (self.root / "q").mkdir()
        for name, value in (("DATA", self.root), ("DB_FILE", self.root / "aiav.db"), ("QDIR", self.root / "q")):
            self.enterContext(patch.object(aiav, name, value))
        self.enterContext(patch.object(aiav, "autorun_disabled_list", return_value=[]))
        self.enterContext(patch.object(aiav, "is_excluded", return_value=False))
        self.path = str(self.root / "tool.exe")
        Path(self.path).write_bytes(b"MZ")  # файл на месте: инцидент закрывает только решение, а не пропажа

    def detect(self, when, level, sha):
        self.a.log("detect", _time=when, source="watch", path=self.path, level=level, score=5, sha256=sha, reasons=["x"])

    def quiet(self, when, of, sha):
        self.a.log("triage", _time=when, path=self.path, level="quiet", verdict="скорее безопасно", risk=1, of=of, sha256=sha)

    def incident(self):
        rows = [r for r in self.a.incidents(days=3650) if r["path"] == self.path]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_late_quiet_does_not_close_newer_threat(self):
        self.detect("2026-12-03 10:00:00", "suspicious", "a" * 64)
        self.detect("2026-12-03 10:00:05", "threat", "b" * 64)
        self.quiet("2026-12-03 10:00:30", "2026-12-03 10:00:00", "a" * 64)
        r = self.incident()
        self.assertEqual(r["level"], "threat")
        self.assertFalse(r["quiet"])
        self.assertFalse(r["closed"])

    def test_late_quiet_does_not_close_new_content(self):
        self.detect("2026-12-03 10:00:00", "suspicious", "a" * 64)
        self.detect("2026-12-03 10:00:00", "suspicious", "c" * 64)  # та же секунда, другое содержимое
        self.quiet("2026-12-03 10:00:30", "2026-12-03 10:00:00", "a" * 64)
        self.assertFalse(self.incident()["closed"])

    def test_quiet_closes_its_own_finding(self):
        self.detect("2026-12-03 10:00:00", "suspicious", "a" * 64)
        self.quiet("2026-12-03 10:00:30", "2026-12-03 10:00:00", "a" * 64)
        r = self.incident()
        self.assertTrue(r["quiet"])
        self.assertTrue(r["closed"])

    def test_newer_finding_after_quiet_reopens(self):
        self.detect("2026-12-03 10:00:00", "suspicious", "a" * 64)
        self.quiet("2026-12-03 10:00:30", "2026-12-03 10:00:00", "a" * 64)
        self.detect("2026-12-03 11:00:00", "suspicious", "a" * 64)
        self.assertFalse(self.incident()["closed"])

    def test_legacy_quiet_never_closes_threat(self):
        self.detect("2026-12-03 10:00:00", "threat", "b" * 64)
        self.a.log("triage", _time="2026-12-03 10:00:30", path=self.path, level="quiet", verdict="скорее безопасно")
        self.assertFalse(self.incident()["closed"])

    def test_quiet_covers_rules(self):
        q = {"t": "2026-12-03 10:00:30", "of": "2026-12-03 10:00:00", "sha256": "a"}
        c = self.a.quiet_covers
        self.assertTrue(c(q, "2026-12-03 10:00:00", "suspicious", "a"))
        self.assertFalse(c(q, "2026-12-03 10:00:00", "threat", "a"))
        self.assertFalse(c(q, "2026-12-03 10:00:01", "suspicious", "a"))
        self.assertFalse(c(q, "2026-12-03 10:00:00", "suspicious", "b"))
        self.assertFalse(c(None, "2026-12-03 10:00:00", "suspicious", "a"))


if __name__ == "__main__":
    unittest.main()
