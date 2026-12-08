# -*- coding: utf-8 -*-
"""Рецензия 0.2.7, P2 №8: отладочные переменные не действуют в собранном окне вне режима проверки."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import sys
import unittest
from unittest import mock

from aiav.core import svcclient

ENV = {"AIAV_PIPE": r"\\.\pipe\fake", "AIAV_NO_SERVICE": "1", "AIAV_DATA": r"D:\evil"}


class DebugEnvTests(unittest.TestCase):
    def run_as(self, exe, argv, frozen=True):
        with mock.patch.dict(os.environ, ENV), mock.patch.object(sys, "executable", exe), \
                mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "frozen", frozen, create=True):
            return {k: svcclient.debug_env(k) for k in ENV}, svcclient.test_pipe(), svcclient.state()[0]

    def test_built_window_ignores(self):
        got, pipe, st = self.run_as(r"C:\dev\ai-antivirus\dist\AIAntivirus.exe", ["AIAntivirus.exe", "--watch"])
        self.assertEqual(got, {k: "" for k in ENV})
        self.assertEqual(pipe, "")

    def test_built_window_test_modes_keep(self):
        for arg in svcclient.TEST_ARGS:
            got, pipe, _ = self.run_as(r"C:\x\AIAntivirus.exe", ["AIAntivirus.exe", arg])
            self.assertEqual(got, ENV, arg)
            self.assertEqual(pipe, ENV["AIAV_PIPE"])

    def test_sources_and_service_keep(self):
        got, _, _ = self.run_as(sys.executable, ["aiav.py"], frozen=False)
        self.assertEqual(got, ENV)
        got, _, _ = self.run_as(r"C:\Program Files\AI Antivirus\AIAntivirusService.exe", ["x", "--debug"])
        self.assertEqual(got, ENV)


if __name__ == "__main__":
    unittest.main()
