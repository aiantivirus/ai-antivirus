"""Содержимое zip проверяется в памяти (aiav.core.archive): худший файл внутри решает за архив."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from aiav.core import archive, ml, rules, scan

EICAR = rules.EICAR_MARK.join([b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$", b"!$H+H*"])
DROPPER = b'var s = new ActiveXObject("WScript.Shell"); s.Run("powershell -c calc", 0);'


def make_zip(folder, members, name="post.zip"):
    p = Path(folder) / name
    with zipfile.ZipFile(p, "w") as z:
        for n, data in members.items():
            z.writestr(n, data)
    return p


class ZipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_script_dropper_inside_zip_makes_archive_a_threat(self):
        r = scan.scan_file(make_zip(self.tmp.name, {"readme.txt": b"hello", "invoice.js": DROPPER}))
        self.assertEqual(r["level"], "threat")
        self.assertTrue(any("invoice.js" in t for t in r["reasons"]))

    def test_eicar_inside_zip_is_an_exact_match(self):
        r = scan.scan_file(make_zip(self.tmp.name, {"docs/test.com": EICAR}))
        self.assertEqual(r["level"], "threat")
        self.assertEqual(r.get("certain"), "eicar")

    def test_clean_zip_is_clean(self):
        r = scan.scan_file(make_zip(self.tmp.name, {"a.txt": b"text", "b.js": b"console.log(1);"}))
        self.assertEqual(r["level"], "clean")

    def test_program_inside_zip_is_scored_by_the_model(self):
        p = make_zip(self.tmp.name, {"setup.exe": b"MZ" + b"\x00" * 600})
        with patch.object(ml, "pe_score_bytes", return_value=0.999):
            self.assertEqual(scan.scan_file(p)["level"], "threat")
        with patch.object(ml, "pe_score_bytes", return_value=0.1):
            self.assertEqual(scan.scan_file(p)["level"], "clean")

    def test_double_extension_inside_zip_counts(self):
        found, _ = archive.member_reasons("scan.pdf.exe", b"MZ" + b"\x00" * 100)
        self.assertTrue(any("двойное расширение" in t for _, t in found))

    def test_broken_zip_does_not_break_the_scan(self):
        p = Path(self.tmp.name) / "broken.zip"
        p.write_bytes(b"PK\x03\x04" + b"\x00" * 50)
        self.assertEqual(scan.scan_file(p)["level"], "clean")

    def test_huge_member_is_skipped(self):
        p = make_zip(self.tmp.name, {"big.js": DROPPER})
        with patch.object(archive, "MAX_MEMBER", 10):
            self.assertEqual(scan.scan_file(p)["level"], "clean")


if __name__ == "__main__":
    unittest.main()
