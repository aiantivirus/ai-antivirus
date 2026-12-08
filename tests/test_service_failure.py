"""0.2.11: служба не стоит молча после отказа при старте — причина в журнал Windows, ненулевой код остановки,
а установщик включает действия при сбое и для таких отказов (FailureActionsOnNonCrashFailures)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
from pathlib import Path
import threading
import types
import unittest
from unittest.mock import patch

from aiav.service import svc_main
from aiav.core import svcclient
from aiav.service import svcsetup


class StartFailureTests(unittest.TestCase):
    def test_no_data_dir_refused(self):
        with patch.object(svcclient, "reg_value", return_value=""):
            with self.assertRaisesRegex(svc_main.StartRefused, "DataDir"):
                svc_main.check_data_dir()

    def test_unsafe_data_dir_refused(self):
        with patch.object(svcclient, "reg_value", return_value="D:\\ai-antivirus-service"), \
                patch.object(svcsetup, "is_protected", side_effect=lambda p, private=False: not private):
            with self.assertRaisesRegex(svc_main.StartRefused, "права небезопасны"):
                svc_main.check_data_dir()

    def test_safe_data_dir_returned(self):
        with patch.object(svcclient, "reg_value", return_value="D:\\ai-antivirus-service"), \
                patch.object(svcsetup, "is_protected", return_value=True):
            self.assertEqual(svc_main.check_data_dir(), "D:\\ai-antivirus-service")

    def test_refusal_logged_and_raised(self):
        # раньше SvcDoRun ловил ошибку и штатно возвращался: SERVICE_STOPPED с кодом 0, перезапуска нет
        logged = []
        with patch.object(svc_main, "check_data_dir", side_effect=svc_main.StartRefused("права небезопасны")), \
                patch.object(svc_main, "start_core") as core:
            with self.assertRaises(svc_main.StartRefused):
                svc_main.service_run(threading.Event(), logged.append)
        core.assert_not_called()
        self.assertEqual(len(logged), 1)
        self.assertIn("права небезопасны", logged[0])

    def test_core_crash_raised(self):
        logged = []
        with patch.object(svc_main, "check_data_dir", return_value="D:\\x"), \
                patch.object(svc_main, "start_core", side_effect=OSError("канал журнала пропал")):
            with self.assertRaises(OSError):
                svc_main.service_run(threading.Event(), logged.append)
        self.assertIn("канал журнала пропал", logged[0])

    def test_error_during_requested_stop_not_raised(self):
        halt = threading.Event()
        halt.set()
        logged = []
        with patch.object(svc_main, "check_data_dir", return_value="D:\\x"), \
                patch.object(svc_main, "start_core", side_effect=OSError("поток не дождался")):
            svc_main.service_run(halt, logged.append)
        self.assertEqual(len(logged), 1)

    def test_normal_stop_quiet(self):
        logged = []
        with patch.object(svc_main, "check_data_dir", return_value="D:\\x"), patch.object(svc_main, "start_core"):
            svc_main.service_run(threading.Event(), logged.append)
        self.assertEqual(logged, [])


class FailureFlagTests(unittest.TestCase):
    """_register_and_start с подменённым диспетчером служб: какие настройки получает служба."""

    def fake_win32service(self):
        calls = self.calls = []
        m = types.SimpleNamespace(
            SERVICE_WIN32_OWN_PROCESS=0x10, SERVICE_AUTO_START=2, SERVICE_ERROR_NORMAL=1, SERVICE_ALL_ACCESS=0xF01FF,
            SC_MANAGER_ALL_ACCESS=0xF003F, SERVICE_CONFIG_DESCRIPTION=1, SERVICE_CONFIG_FAILURE_ACTIONS=2,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG=4, SC_ACTION_RESTART=1, SC_ACTION_NONE=0, SERVICE_RUNNING=4)
        m.OpenSCManager = lambda *a: "scm"
        m.OpenService = lambda *a: "svc"
        m.CreateService = lambda *a: "svc"
        m.ChangeServiceConfig = lambda *a: None
        m.CloseServiceHandle = lambda h: None
        m.ChangeServiceConfig2 = lambda h, level, value: calls.append((level, value))
        m.StartService = lambda h, args: calls.append(("start", None))
        m.QueryServiceStatus = lambda h: (0x10, 4)
        return m

    def test_non_crash_failures_restart(self):
        fake = self.fake_win32service()
        pywintypes = types.SimpleNamespace(error=OSError)
        lines = []
        with patch.dict("sys.modules", {"win32service": fake, "pywintypes": pywintypes}):
            running = svcsetup._register_and_start(Path("C:/Program Files/AI Antivirus"), True, lines.append)
        self.assertTrue(running)
        levels = dict((lv, v) for lv, v in self.calls if lv != "start")
        self.assertIs(levels[fake.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG], True)
        # три перезапуска за сутки, дальше — ничего (Windows повторяет последнее действие списка)
        self.assertEqual(levels[fake.SERVICE_CONFIG_FAILURE_ACTIONS]["Actions"],
                         [(fake.SC_ACTION_RESTART, 60000)] * 3 + [(fake.SC_ACTION_NONE, 0)])
        flag_at = [lv for lv, _ in self.calls].index(fake.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)
        self.assertLess(flag_at, [lv for lv, _ in self.calls].index("start"))  # флаг стоит до запуска
        self.assertTrue(any("отказа при старте" in x for x in lines))

    def test_real_pywin32_has_the_flag(self):
        import win32service
        self.assertEqual(win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, 4)
        self.assertEqual(win32service.SC_ACTION_NONE, 0)


if __name__ == "__main__":
    unittest.main()
