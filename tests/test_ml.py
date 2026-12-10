"""Статическая модель PE в сканере: вес находки по порогам, подписанное и своё модель не трогает (aiav.core.ml)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aiav.core import ml, scan, signature


def _pe(folder, name="tool.exe"):
    p = Path(folder) / name
    p.write_bytes(b"MZ" + b"\x00" * 4000)
    return p


class ModelWeightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pe = _pe(self.tmp.name)

    def _scan(self, value, signed=False):
        info = {"signed": signed, "signer": "", "status": ""}
        with patch.object(ml, "pe_score", return_value=value) as score, \
                patch.object(signature, "signature_info", return_value=info),                 patch.object(scan, "file_facts", return_value=[]):
            return scan.scan_file(self.pe), score

    def test_high_score_makes_unsigned_program_a_threat(self):
        r, _ = self._scan(0.995)
        self.assertEqual(r["level"], "threat")
        self.assertEqual(r["ml"], 0.995)
        self.assertNotIn("certain", r)   # по модели программа сама ничего не уносит

    def test_middle_score_is_suspicious(self):
        r, _ = self._scan(0.7)
        self.assertEqual(r["level"], "suspicious")

    def test_low_score_adds_nothing(self):
        r, _ = self._scan(0.2)
        self.assertEqual(r["level"], "clean")
        self.assertFalse([t for t in r["reasons"] if "модель" in t])

    def test_validly_signed_program_is_not_scored(self):
        r, score = self._scan(0.999, signed=True)
        score.assert_not_called()
        self.assertEqual(r["level"], "clean")

    def test_own_build_is_not_scored(self):
        with patch.object(signature, "own_build", return_value=True):
            r, score = self._scan(0.999)
        score.assert_not_called()
        self.assertEqual(r["level"], "clean")

    def test_no_model_leaves_rules_working(self):
        r, _ = self._scan(None)
        self.assertEqual(r["level"], "clean")
        self.assertNotIn("ml", r)


class ModelWrapperTests(unittest.TestCase):
    def test_large_file_is_not_scored(self):
        self.assertIsNone(ml.pe_score("C:/nowhere.exe", ml.MAX_SIZE + 1))

    def test_broken_file_gives_no_score(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(ml.pe_score(_pe(d), 4002))

    @unittest.skipUnless(ml.available(), "numpy и pefile не установлены: модель не подключена")
    def test_real_program_gets_a_low_score(self):
        value = ml.pe_score(sys.executable, os.path.getsize(sys.executable))
        self.assertIsNotNone(value)
        self.assertLess(value, ml.SUSPICIOUS)


if __name__ == "__main__":
    unittest.main()
