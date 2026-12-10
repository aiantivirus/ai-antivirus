"""Неподписанные файлы установленной программы (Git for Windows) в Program Files: слабые признаки не тревожат."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiav.core import acl, ml, places, scan


def _pe(section):
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0x22)
    sec = struct.pack("<8sIIIIIIHHI", b".text", len(section), 0x1000, len(section), 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = bytes(dos) + pe + sec
    return hdr + b"\0" * (0x200 - len(hdr)) + section


class InstalledUnsignedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.progs = self.root / "program files"
        self.enterContext(mock.patch.object(places, "windows_dirs", lambda: {
            "win": "c:\\windows", "progs": (str(self.progs).lower(),), "pf": str(self.progs)}))
        self.owner = acl.ADMINS
        self.enterContext(mock.patch.object(acl, "owner", lambda p: self.owner))
        self.score = 0.8
        self.enterContext(mock.patch.object(ml, "pe_score", lambda p, s: self.score))

    def _scan(self, folder):
        path = folder / "usr" / "bin" / "lab-helper.exe"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_pe(os.urandom(64 * 1024)))
        return scan.scan_file(path)

    def test_unsigned_program_files_file_is_clean(self):
        r = self._scan(self.progs / "Git")
        self.assertEqual(r["level"], "clean", r["reasons"])

    def test_confident_model_still_reports(self):
        self.score = 0.99
        self.assertEqual(self._scan(self.progs / "Git")["level"], "threat")

    def test_user_owned_file_in_program_files_still_reported(self):
        self.owner = "S-1-5-21-1-2-3-1001"
        self.assertNotEqual(self._scan(self.progs / "Git")["level"], "clean")

    def test_same_file_outside_program_files_reported(self):
        self.assertNotEqual(self._scan(self.root / "elsewhere")["level"], "clean")


if __name__ == "__main__":
    unittest.main()
