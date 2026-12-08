"""Рецензия 0.2.7, P2 №3: повышенный установщик сам показывает, что сделает, и без «Да» ничего не меняет."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import ctypes
import sys
import unittest
from unittest.mock import MagicMock, patch

from aiav.service import svc_main
from aiav.core import svcclient
from aiav.service import svcsetup


class ConfirmTests(unittest.TestCase):
    def box(self, answer):
        return patch.object(ctypes.windll.user32, "MessageBoxTimeoutW", MagicMock(return_value=answer))

    def test_yes_passes_no_and_timeout_decline(self):
        with patch.object(svcsetup, "interactive", return_value=True):
            with self.box(6) as b:
                svcsetup.confirm("t", "текст")
            flags = b.call_args.args[3]
            self.assertTrue(flags & 0x100, "по умолчанию должна быть выбрана кнопка «Нет»")
            for answer in (7, 32000):  # «Нет» и истёкшее время
                with self.box(answer), self.assertRaises(svcsetup.Declined):
                    svcsetup.confirm("t", "текст")

    def test_session_zero_has_no_window(self):
        with patch.object(svcsetup, "interactive", return_value=False), self.box(7) as b:
            svcsetup.confirm("t", "текст")
        b.assert_not_called()

    def test_this_test_runs_interactive(self):
        self.assertIsInstance(svcsetup.interactive(), bool)


class ControlTests(unittest.TestCase):
    def run_control(self, args, declined=True):
        call = MagicMock(return_value={})
        answer = MagicMock(side_effect=svcsetup.Declined("отменено") if declined else None)
        with patch.object(sys, "argv", ["svc", "--control", *args]), \
                patch.object(ctypes.windll.shell32, "IsUserAnAdmin", MagicMock(return_value=1)), \
                patch.object(svcsetup, "confirm", answer), patch.object(svcsetup, "message") as msg, \
                patch.object(svcclient, "call", call), patch.object(svcclient, "reg_value", return_value=""):
            code = None
            try:
                svc_main.main()
            except SystemExit as e:
                code = e.code
        return code, call, answer, msg

    def test_declined_exclude_changes_nothing(self):
        code, call, answer, msg = self.run_control(["exclude", "D:\\Games\\tool"])
        self.assertEqual(code, svcsetup.DECLINED_EXIT)
        call.assert_not_called()
        msg.assert_not_called()  # человек сам нажал «Нет»: окна с ошибкой нет
        self.assertIn("D:\\Games\\tool", answer.call_args.args[1])

    def test_exclude_refused_before_window(self):
        # рецензия 0.2.9, P2-2 и P2-3: больше 25 объектов, невидимые символы и широкие папки — отказ без окна
        many = ["D:\\x\\%d" % i for i in range(26)]
        for args in (many, ["D:\\a\nВсё хорошо"], ["D:\\a\u202eexe.txt"], ["C:\\Users"], ["C:\\"],
                     ["C:\\Users\\me"], ["C:\\Users\\me\\Downloads"], ["C:\\Windows"], ["relative\\x"],
                     ["C:\\Program Files"], ["\\\\server\\share"], ["C:\\ProgramData"]):
            code, call, answer, msg = self.run_control(["exclude", *args], declined=False)
            self.assertEqual(code, 1, args)
            answer.assert_not_called()
            call.assert_not_called()

    def test_exclude_all_items_shown(self):
        items = ["D:\\x\\%d" % i for i in range(24)] + ["a" * 64]
        code, call, answer, _ = self.run_control(["exclude", *items])
        for item in items:
            self.assertIn(item, answer.call_args.args[1])
        self.assertNotIn("…и ещё", answer.call_args.args[1])

    def test_narrow_paths_are_not_broad(self):
        for p in ("C:\\Users\\me\\Downloads\\tool", "D:\\Games", "C:\\Program Files\\App\\x.exe",
                  "C:\\Users\\me\\AppData\\Local\\Temp\\x"):
            self.assertFalse(svcsetup.broad_exclusion(p), p)

    def test_confirmed_watch_off_runs(self):
        code, call, answer, _ = self.run_control(["watch-off"], declined=False)
        self.assertIsNone(code)
        call.assert_called_once_with("set_watch", on=False)
        self.assertIn("Выключить слежение", answer.call_args.args[1])

    def test_unknown_action_refused_without_window(self):
        code, call, answer, msg = self.run_control(["format", "C:"])
        self.assertEqual(code, 1)
        answer.assert_not_called()
        call.assert_not_called()
        msg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
