"""Рецензия 0.2.9 (Sonnet, второй круг): P2-1 и P2-9."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import unittest
from unittest.mock import patch

from aiav import compat as aiav


class WindowsProgramTests(unittest.TestCase):
    """P2-1: «Завершить и в карантин» прячется только у программ настоящей папки Windows."""
    def setUp(self):
        self.enterContext(patch.dict(aiav._sysdirs, {"win": "c:\\windows", "pf": "C:\\Program Files",
                                                      "progs": {"c:\\program files"}}))

    def test_real_windows_only(self):
        self.assertTrue(aiav.is_windows_program("C:\\Windows\\System32\\notepad.exe"))
        self.assertFalse(aiav.is_windows_program("C:\\Windows\\Temp\\x.exe"))
        self.assertFalse(aiav.is_windows_program("D:\\Windows\\upd.exe"))
        self.assertFalse(aiav.is_windows_program("E:\\Windows\\System32\\x.exe"))

    def test_kill_quarantine_refuses_only_real_windows(self):
        with self.assertRaisesRegex(OSError, "программа Windows"):
            aiav.kill_and_quarantine(1, "C:\\Windows\\explorer.exe", expect_sha="0" * 64)
        with self.assertRaises(OSError) as e:
            aiav.kill_and_quarantine(1, "D:\\Windows\\upd.exe", expect_sha="")
        self.assertNotIn("программа Windows", str(e.exception))


class MeiTests(unittest.TestCase):
    """P2-9: «_MEI<n>» пропускается только прямо в настоящей временной папке."""
    def setUp(self):
        self.enterContext(patch.dict(aiav._sysdirs, {"win": "c:\\windows", "pf": "C:\\Program Files",
                                                      "progs": {"c:\\program files"}}))
        self.enterContext(patch.object(aiav, "moved_hot_dirs", return_value=("d:\\temp\\",)))

    def test_real_temp_roots(self):
        for p in ("c:\\users\\me\\appdata\\local\\temp\\_mei1234\\python313.dll",
                  "c:\\windows\\temp\\_mei5\\x.pyd", "d:\\temp\\_mei77\\libssl.dll"):
            self.assertTrue(aiav.mei_noise(p), p)

    def test_lookalike_temp_is_checked(self):
        for p in ("c:\\users\\me\\downloads\\tmp\\_mei1\\version.dll", "e:\\temp\\_mei1\\x.dll",
                  "c:\\users\\me\\appdata\\local\\temp\\_mei1\\run.exe", "d:\\temp\\sub\\_mei1\\x.dll"):
            self.assertFalse(aiav.mei_noise(p), p)


if __name__ == "__main__":
    unittest.main()
