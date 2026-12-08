# -*- coding: utf-8 -*-
"""Рецензия 0.2.7, P1 №6: пропускаются только .pyd/.dll во временной папке распаковки PyInstaller (\\Temp\\_MEI<n>\\),
а не любой путь с «_mei». Рецензия 0.2.9, P2-9: временная папка — настоящая (профиля, Windows или перенесённая TEMP).

Где у машины Windows и перенесённая TEMP, тест задаёт сам: раньше он проходил только там, где TEMP лежит в D:\\Temp."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import unittest
from unittest.mock import patch

from aiav.core import exclusions, places


class MeiNoiseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(places, "windows_dirs", lambda: {"win": "c:\\windows"}))
        self.moved = {"d:\\temp\\"}
        self.enterContext(patch.object(places, "moved_hot_dirs", lambda: self.moved))

    def test_only_pyinstaller_libraries_in_temp(self):
        skip = ("c:\\users\\u\\appdata\\local\\temp\\_mei123\\python311.dll",
                "d:\\temp\\_mei4567\\_ssl.pyd", "c:\\windows\\temp\\_mei1\\x.dll")
        keep = ("c:\\users\\u\\downloads\\_mei1\\payload.exe", "c:\\users\\u\\downloads\\_mei1\\x.dll",
                "c:\\users\\u\\appdata\\local\\temp\\_mei123\\run.exe", "c:\\users\\u\\appdata\\local\\temp\\_meix\\a.dll",
                "c:\\tools\\_mei_helper.dll")
        for p in skip:
            self.assertTrue(exclusions.mei_noise(p), p)
        for p in keep:
            self.assertFalse(exclusions.mei_noise(p), p)

    def test_temp_named_folder_that_is_not_the_moved_temp_is_checked(self):
        self.moved = set()
        self.assertFalse(exclusions.mei_noise("d:\\temp\\_mei4567\\_ssl.pyd"))
        self.assertTrue(exclusions.mei_noise("c:\\windows\\temp\\_mei1\\x.dll"))


if __name__ == "__main__":
    unittest.main()
