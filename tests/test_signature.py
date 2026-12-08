import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


class SignatureTests(unittest.TestCase):
    """is_signed видит и встроенную подпись, и подпись по каталогу Windows (почти вся System32 подписана так)."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.app = aiav
        self.system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

    def test_catalog_signed_system_file(self):
        # notepad.exe и kernel32.dll не несут встроенной подписи: только каталог
        for name in ("notepad.exe", "kernel32.dll"):
            with self.subTest(name=name):
                self.assertIs(self.app.is_signed(self.system32 / name), True)

    def test_copy_of_catalog_file_keeps_catalog_signature(self):
        # каталог хранит хэш содержимого, а не путь: та же программа в Temp остаётся подписанной Microsoft
        copy = self.root / "notepad.exe"
        shutil.copyfile(self.system32 / "notepad.exe", copy)
        self.assertIs(self.app.is_signed(copy), True)

    def test_unsigned_and_tampered_files(self):
        fake = self.root / "fake.exe"
        fake.write_bytes(b"MZ" + os.urandom(8192))
        self.assertIs(self.app.is_signed(fake), False)
        tampered = self.root / "tampered.exe"
        data = bytearray((self.system32 / "notepad.exe").read_bytes())
        data[len(data) // 2] ^= 0xFF
        tampered.write_bytes(bytes(data))
        self.assertIs(self.app.is_signed(tampered), False)

    def test_missing_file_is_unknown(self):
        self.assertIsNone(self.app.is_signed(self.root / "nope.exe"))

    def test_scan_does_not_flag_catalog_signed_file(self):
        with patch.object(self.app, "log"), patch.object(self.app, "load_bad_hashes"), \
                patch.dict(self.app.BASES, rules=None, hashes=b""):
            res = self.app.scan_file(self.system32 / "notepad.exe")
        self.assertNotIn("нет цифровой подписи", res["reasons"])


if __name__ == "__main__":
    unittest.main()
