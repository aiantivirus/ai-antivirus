import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.app = aiav
        self.enterContext(patch.object(aiav, "log"))
        self.enterContext(patch.object(aiav, "load_bad_hashes"))
        self.enterContext(patch.dict(aiav.BASES, rules=None, hashes=b""))

    def test_large_file_reports_standard_sha256(self):
        import win32file
        import winioctlcon
        path = self.root / "large.com"
        h = win32file.CreateFile(str(path), win32file.GENERIC_WRITE, 0, None, 1, 0, None)
        try:
            win32file.DeviceIoControl(h, winioctlcon.FSCTL_SET_SPARSE, None, 0)
        finally:
            h.Close()
        with path.open("r+b") as stream:
            stream.seek(302 << 20)
            stream.write(b"last byte matters")
            stream.seek(0)
            expected = hashlib.file_digest(stream, "sha256").hexdigest()
        self.assertEqual(self.app.scan_file(path)["sha256"], expected)

    def test_unreadable_file_is_error_not_clean(self):
        import msvcrt
        folder = self.root / "busy"
        folder.mkdir()
        path = folder / "locked.bat"
        path.write_bytes(b"@echo off\r\n")
        with open(path, "r+b") as fh:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 11)
            try:
                single = self.app.scan_file(path)
                found, summary = self.app.scan_paths([folder])
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 11)
        self.assertEqual(single["level"], "error")
        self.assertFalse(self.app.is_finding(single))
        self.assertEqual(found, [])
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["error_samples"][0][0], str(path))
        self.assertFalse(summary["stopped"])

    def test_stopped_scan_is_marked_partial(self):
        import threading
        folder = self.root / "many"
        folder.mkdir()
        for i in range(3):
            (folder / f"n{i}.bat").write_bytes(b"echo\r\n")
        stop = threading.Event()
        stop.set()
        found, summary = self.app.scan_paths([folder], stop=stop)
        self.assertTrue(summary["stopped"])
        self.assertEqual(summary["files"], 0)
