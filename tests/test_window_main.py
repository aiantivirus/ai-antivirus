"""Окно не открылось (нет WebView2, сбой страницы): человек получает причину, процесс выходит с ненулевым кодом.
Запасного окна на tkinter с 0.2.13 нет."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import importlib.util
import sys
import unittest
from unittest.mock import patch

from aiav.core import journal
from aiav.window import main, startup, webui


class Exited(Exception):
    pass


class WindowMainTests(unittest.TestCase):
    def start(self, argv, run):
        with patch.object(sys, "argv", argv), patch.object(startup, "hand_off_to_installed", return_value=False), \
                patch.object(startup, "single_instance", return_value=True), patch.object(webui, "run", side_effect=run), \
                patch.object(journal, "log") as log, patch.object(main, "message") as message, \
                patch.object(main.os, "_exit", side_effect=Exited) as leave:
            try:
                main.main()
            except Exited:
                pass
        return log, message, leave

    def test_failed_window_tells_the_reason_and_exits(self):
        for argv in (["AIAntivirus.exe"], ["AIAntivirus.exe", "--watch"]):
            log, message, leave = self.start(argv, RuntimeError("WebView2 не найден"))
            log.assert_called_once_with("error", where="webui", error="WebView2 не найден")
            text, icon = message.call_args.args
            self.assertIn("WebView2 не найден", text)
            self.assertIn("WebView2 Runtime", text)
            self.assertEqual(icon, 0x10)
            leave.assert_called_once_with(1)

    def test_working_window_ends_quietly(self):
        log, message, leave = self.start(["AIAntivirus.exe", "--watch"], None)
        message.assert_not_called()
        leave.assert_not_called()

    def test_no_tkinter_fallback(self):
        self.assertIsNone(importlib.util.find_spec("aiav.window.classic"))
        self.assertFalse(hasattr(main, "classic"))


if __name__ == "__main__":
    unittest.main()
