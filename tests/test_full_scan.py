"""Полная проверка берёт только постоянные диски (aiav.core.scan.full_targets)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from aiav.core import scan


class FullTargetsTests(unittest.TestCase):
    def test_system_drive_is_included(self):
        system = Path(os.environ.get("SystemDrive", "C:") + "\\")
        self.assertIn(system, scan.full_targets())

    def test_network_removable_and_optical_drives_are_left_out(self):
        kinds = {"C:\\": 3, "D:\\": 2, "E:\\": 5, "Z:\\": 4}   # постоянный, съёмный, оптический, сетевой

        class Kernel:
            @staticmethod
            def GetLogicalDrives():
                return sum(1 << (ord(root[0]) - ord("A")) for root in kinds)

            @staticmethod
            def GetDriveTypeW(root):
                return kinds[root]

        import ctypes
        with patch.object(ctypes.windll, "kernel32", Kernel):
            self.assertEqual(scan.full_targets(), [Path("C:\\")])


if __name__ == "__main__":
    unittest.main()
