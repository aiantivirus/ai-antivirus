"""BACKLOG A4, A5, A9, A12: любая неудача действия администратора пишется в квитанцию; любое исключение потока
связи со службой доходит как OSError; тайм-аут чтения журнала не роняет сбор; докачка баз не принимает обрезок
за целый файл, а bases_status не падает без файлов правил. Сеть, служба, реестр и журналы подменены."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import ctypes
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from aiav.core import autorun_admin, bases, logging_admin, svcclient, winevents
from aiav.service import svc_main, svcsetup

STAMP = "0123456789abcdef"


class ControlReceiptTests(unittest.TestCase):
    def run_control(self, args, mod):
        write = MagicMock()
        with patch.object(sys, "argv", ["svc", "--control", *args]), \
                patch.object(ctypes.windll.shell32, "IsUserAnAdmin", MagicMock(return_value=1)), \
                patch.object(svcsetup, "confirm", MagicMock()), patch.object(svcsetup, "message"), \
                patch.object(svcsetup, "is_protected", return_value=True), \
                patch.object(svcclient, "reg_value", return_value="C:\\fake-root"), \
                patch.object(mod, "write_result", write):
            try:
                svc_main.main()
            except SystemExit as e:
                return e.code, write
        return None, write

    def test_a4_autorun_timeout_writes_receipt(self):
        err = subprocess.TimeoutExpired("schtasks", 60)
        with patch.object(autorun_admin, "control", side_effect=err):
            code, write = self.run_control(["autorun-restore", "x", STAMP], autorun_admin)
        self.assertEqual(code, 1)
        write.assert_called_once()
        self.assertEqual(write.call_args.args[1], STAMP)
        self.assertTrue(write.call_args.kwargs.get("error"))

    def test_a4_logging_unexpected_error_writes_receipt(self):
        with patch.object(logging_admin, "control", side_effect=subprocess.TimeoutExpired("auditpol", 60)):
            code, write = self.run_control(["enable-logging", "x", STAMP], logging_admin)
        self.assertEqual(code, 1)
        write.assert_called_once()
        self.assertTrue(write.call_args.kwargs.get("error"))


class SvcCallThreadTests(unittest.TestCase):
    def test_a5_any_exception_of_thread_becomes_oserror(self):
        with patch.object(svcclient, "test_pipe", return_value="\\\\.\\pipe\\fake"), \
                patch.object(svcclient, "_open", return_value=1), patch.object(svcclient, "_k32", MagicMock()), \
                patch.object(svcclient, "_exchange", side_effect=ValueError("сбой")):
            with self.assertRaises(OSError):
                svcclient.call("ping")


class WinEventsTimeoutTests(unittest.TestCase):
    def test_a9_timeout_does_not_break_collect(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("wevtutil", 120)):
            status = {}
            rows, notes = winevents.collect_events(1, status)
        self.assertEqual(rows, [])
        self.assertEqual(status["failed"], 2)
        self.assertEqual(status["read"], 0)


class Resp:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, io.BytesIO(body), headers

    def read(self, n):
        return self.body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class BasesTests(unittest.TestCase):
    def test_a12a_truncated_200_is_not_complete(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        dest = root / "full.zip"
        Path(str(dest) + ".part").write_bytes(b"0123")
        # сервер проигнорировал Range и прислал 200 с заявленной длиной 100, но связь оборвалась на 10 байтах
        resp = Resp(200, b"x" * 10, {"Content-Length": "100"})
        with patch("urllib.request.urlopen", lambda req, timeout=60: resp), \
                patch.object(bases.time, "sleep", lambda s: None), patch.object(bases.time, "time") as clock:
            ticks = iter([0, 0, 0, 0, 0, 0, 0, 0, 0, 0] + [10 ** 6] * 50)
            clock.side_effect = lambda: next(ticks)
            done, size = bases.download_resume("https://example.invalid/x", dest, budget=100)
        self.assertFalse(done)
        self.assertFalse(dest.exists())

    def test_a12a_full_200_is_complete_and_not_appended(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        dest = root / "full.zip"
        Path(str(dest) + ".part").write_bytes(b"OLD")
        resp = Resp(200, b"x" * 10, {"Content-Length": "10"})
        with patch("urllib.request.urlopen", lambda req, timeout=60: resp):
            done, size = bases.download_resume("https://example.invalid/x", dest, budget=100)
        self.assertTrue(done)
        self.assertEqual(dest.read_bytes(), b"x" * 10)

    def test_a12b_status_without_rule_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "rules").mkdir()
        (root / "hashes").mkdir()
        self.enterContext(patch.object(bases, "RULES_DIR", root / "rules"))
        self.enterContext(patch.object(bases, "HASH_DIR", root / "hashes"))
        self.enterContext(patch.object(bases, "HASH_BIN", root / "hashes" / "known-bad.bin"))
        self.enterContext(patch.object(bases, "ABUSE_KEY", root / "no-key.txt"))
        self.enterContext(patch.object(bases, "load_bases", lambda force=False: None))
        self.enterContext(patch.dict(bases.BASES, {"loaded": True, "rules": object(), "rule_count": 3,
                                                   "yara_error": "", "hashes": b""}))
        text = bases.bases_status()
        self.assertIsInstance(text, str)
        self.assertIn("Правила YARA", text)


if __name__ == "__main__":
    unittest.main()
