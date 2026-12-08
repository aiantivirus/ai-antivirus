"""Исправления по REVIEW-2026-12-FULL.md, FR-11…FR-23 (кроме FR-19 — он в test_bundle.py)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.a = aiav
        (self.root / "logs").mkdir()
        (self.root / "q").mkdir()
        for name, value in (("DATA", self.root), ("DB_FILE", self.root / "aiav.db"), ("QDIR", self.root / "q"),
                            ("AUTORUN_OFF", self.root / "autoruns-disabled.json"),
                            ("AI_CACHE", self.root / "ai-cache.json"), ("AI_CONFIG", self.root / "ai.json")):
            self.enterContext(patch.object(aiav, name, value))


class LabMarksTests(Base):
    """FR-20: учебные объекты узнаются по метке своего запуска, а не по куску имени."""
    def setUp(self):
        super().setUp()
        from aiav.core import labmarks
        self.m = labmarks
        self.enterContext(patch.object(labmarks, "FILE", self.root / "lab-marks.json"))
        self.enterContext(patch.object(labmarks, "SHOW", ()))
        labmarks._cache.update(mtime=None, marks={})

    M = "aiav-lab-0123456789abcdef"

    def test_marked_run_is_lab_and_lookalike_is_not(self):
        self.m.mark(self.M)
        self.assertTrue(self.m.is_lab("C:\\Temp\\" + self.M + "-x\\eicar.com"))
        self.assertTrue(self.m.is_lab("HKCU\\Run\\" + self.M + "-ar"))
        self.assertFalse(self.m.is_lab(r"C:\Users\me\Downloads\selftest.exe"))
        self.assertFalse(self.m.is_lab(r"C:\Temp\aiav-lab-fedcba9876543210-x\eicar.com"))
        self.assertFalse(self.m.is_lab("C:\\Temp\\evil" + self.M + "\\a.exe"))  # метка не в начале элемента
        self.assertFalse(self.m.is_lab("C:\\Temp\\" + self.M + "0\\a.exe"))

    def test_broad_or_foreign_marks_refused(self):
        """Рецензия 0.2.7, P1 №5: строка вроде «c:\\users\\x\\» не может спрятать весь профиль."""
        for bad in ("test", "c:\\users\\someone\\", "\\appdata\\local\\", "aiav-test-12345-", "aiav-lab-0123"):
            with self.assertRaises(ValueError):
                self.m.mark(bad)
        self.m.FILE.write_text(json.dumps({"c:\\users\\": time.time() + 999, self.M: time.time() + 999}), encoding="utf-8")
        self.m._cache.update(mtime=None, marks={})
        self.assertFalse(self.m.is_lab(r"C:\Users\me\AppData\Local\x\payload.exe"))
        self.assertTrue(self.m.is_lab("C:\\x\\" + self.M + "\\a.exe"))

    def test_show_and_expiry(self):
        self.m.mark(self.M)
        with patch.object(self.m, "SHOW", (self.M,)):
            self.assertFalse(self.m.is_lab("C:\\x\\" + self.M + "\\a.exe"))
        with patch.object(self.m.time, "time", return_value=time.time() + self.m.TTL + 60):
            self.assertFalse(self.m.is_lab("C:\\x\\" + self.M + "\\a.exe"))

    def test_incidents_mark_lab_but_never_hide(self):
        # P1 №5: учебная находка видна и считается открытой, только с пометкой «lab»
        self.m.mark(self.M)
        for p in (self.root / (self.M + "-a.exe"), self.root / "selftest.exe"):
            p.write_bytes(b"MZ")
            self.a.log("detect", source="watch", path=str(p), level="threat", score=9, reasons=["x"])
        with patch.object(self.a, "autorun_disabled_list", return_value=[]):
            rows = {Path(r["path"]).name: r for r in self.a.incidents()}
        self.assertEqual(set(rows), {self.M + "-a.exe", "selftest.exe"})
        self.assertTrue(rows[self.M + "-a.exe"]["lab"])
        self.assertFalse(rows["selftest.exe"]["lab"])
        self.assertFalse(rows[self.M + "-a.exe"]["closed"])


class SnapshotTests(Base):
    """FR-15: действие выполняется только над тем, что человек видел."""
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(self.a, "log"))

    def test_quarantine_refuses_changed_file(self):
        p = self.root / "tool.exe"
        p.write_bytes(b"new content")
        with self.assertRaises(OSError):
            self.a.quarantine(p, expect_sha="0" * 64)
        self.assertTrue(p.exists())
        self.assertEqual(list(self.a.QDIR.iterdir()), [])
        import hashlib
        sha = hashlib.sha256(b"new content").hexdigest()
        with self.assertRaises(OSError):
            self.a.quarantine(p, expect_sha=sha[:8])  # слишком короткий отпечаток не принимается за совпадение
        self.assertTrue(self.a.quarantine(p, expect_sha=sha[:16].upper())["id"])
        self.assertFalse(p.exists())

    def test_file_card_has_full_sha_even_for_unscanned_types(self):
        import hashlib
        p = self.root / "notes.txt"  # не из SCAN_EXT: scan_file суммы не считает
        p.write_bytes(b"hello")
        card = self.a.file_card(p)
        self.assertEqual(card["sha256"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(card["path"], str(p))

    def test_kill_refuses_without_or_with_wrong_sha_before_killing(self):
        # рецензия 0.2.7, P2 №6: без отпечатка из подтверждения или с чужим — процессы не трогаются
        p = self.root / "tool.exe"
        p.write_bytes(b"payload")
        fake = MagicMock()
        with patch.dict("sys.modules", {"psutil": fake}):
            for sha in ("", "ab" * 8, "0" * 64):
                with self.assertRaises(OSError):
                    self.a.kill_and_quarantine(1234, str(p), [], expect_sha=sha)
        fake.process_iter.assert_not_called()
        self.assertTrue(p.exists())

    def test_webui_quarantine_without_sha_asks_again(self):
        from aiav.window import webui
        p = self.root / "tool.exe"
        p.write_bytes(b"payload")
        api = webui.Api.__new__(webui.Api)
        r = api.quarantine_add({"path": str(p), "reasons": ["x"]})
        self.assertIn("recheck", r)
        self.assertTrue(p.exists())  # ничего не перенесено
        self.assertTrue(api.quarantine_add({"path": str(p), "reasons": ["x"], "sha256": r["recheck"]["sha256"]})["ok"])
        self.assertFalse(p.exists())

    def test_file_digests_match_snapshot_digest_for_big_files(self):
        import hashlib
        p = self.root / "big.exe"
        p.write_bytes(os.urandom((1 << 22) + 12345))  # больше 4 МБ: отпечаток снимка ≠ начало полного SHA-256
        head, full = self.a._file_digests(p)
        self.assertEqual(head, self.a._file_digest(p))
        self.assertEqual(full, hashlib.sha256(p.read_bytes()).hexdigest())
        small = self.root / "small.lnk"
        small.write_bytes(b"lnk")
        self.assertEqual(self.a._file_digests(small)[0], self.a._file_digest(small))

    def test_autorun_file_without_digest_refused(self):
        p = self.root / "startup.lnk"
        p.write_bytes(b"lnk")
        spec = {"kind": "file", "file": str(p), "ident": "file:" + str(p)}
        with patch.object(self.a, "autorun_parse", return_value=spec), patch.object(self.a, "_autorun_guard"), \
                patch.object(self.a, "autorun_disabled_list", return_value=[]):
            with self.assertRaises(OSError) as e:
                self.a.autorun_disable("Папка автозагрузки (me)\\startup.lnk", str(p))
            self.assertIn("нет отпечатка", str(e.exception))
            with self.assertRaises(OSError):
                self.a.autorun_disable("Папка автозагрузки (me)\\startup.lnk", f"{p} [0000000000000000]")
            self.assertTrue(p.exists())
            self.a.autorun_disable("Папка автозагрузки (me)\\startup.lnk", f"{p} [{self.a._file_digest(p)}]")
        self.assertFalse(p.exists())

    def test_autorun_seen_and_digest(self):
        seen = self.a._autorun_seen
        self.assertTrue(seen("", "что угодно"))
        self.assertTrue(seen("C:\\a.exe /s", "C:\\a.exe /s\nвторая строка"))
        self.assertFalse(seen("C:\\a.exe /s", "C:\\evil.exe"))
        long = "x" * 600
        self.assertTrue(seen(long, long + "tail"))
        self.assertFalse(seen("x" * 100, "x" * 100 + "tail"))
        self.assertEqual(self.a._startup_digest("C:\\S\\a.lnk [0123456789abcdef]"), "0123456789abcdef")
        self.assertEqual(self.a._startup_digest("C:\\S\\a.lnk"), "")


class AutorunListTests(Base):
    """FR-16: повреждённый список убранных не читается как пустой; запись задачи пишется до выключения."""
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(self.a, "log"))

    def test_corrupt_list_uses_backup_and_keeps_broken(self):
        self.a._autorun_off_save([{"id": "one"}])
        self.a._autorun_off_save([{"id": "one"}, {"id": "two"}])  # копия .bak не отстаёт (рецензия 0.2.7, P2 №5)
        self.a.AUTORUN_OFF.write_text("{битый", encoding="utf-8")
        self.assertEqual(self.a.autorun_off_warning(), "")
        self.assertEqual(self.a._autorun_off_load(), [{"id": "one"}, {"id": "two"}])
        self.assertEqual(len(list(self.root.glob("autoruns-disabled.broken-*.json"))), 1)
        self.assertIn("восстановлен из копии", self.a.autorun_off_warning())  # окно покажет возможную потерю
        self.a.autorun_off_warning_clear()
        self.assertEqual(self.a.autorun_off_warning(), "")

    def test_corrupt_list_not_moved_aside_refuses_and_keeps_file(self):
        # рецензия 0.2.7, P2 №5: не удалось отложить повреждённый файл — он не затирается копией
        self.a._autorun_off_save([{"id": "one"}])
        self.a.AUTORUN_OFF.write_text("{битый", encoding="utf-8")
        with patch.object(self.a.os, "replace", side_effect=PermissionError("занят")), \
                self.assertRaises(OSError) as e:
            self.a._autorun_off_load()
        self.assertIn("не отложен", str(e.exception))
        self.assertNotIn("broken", str(e.exception))
        self.assertEqual(self.a.AUTORUN_OFF.read_text(encoding="utf-8"), "{битый")

    def test_corrupt_list_without_backup_refuses(self):
        self.a.AUTORUN_OFF.write_text("[1, 2", encoding="utf-8")
        with self.assertRaises(OSError) as e:
            self.a._autorun_off_load()
        self.assertIn("broken", str(e.exception))
        self.assertEqual(self.a._autorun_off_load(), [])  # битый отложен, новые записи его не затрут

    def test_missing_list_is_empty(self):
        self.assertEqual(self.a._autorun_off_load(), [])

    def task_disable(self, try_result, admin=None, still_on=True):
        seen = []

        def try_off(tn, on):
            seen.append([r["id"] for r in self.a._autorun_off_load()])  # запись уже сохранена до выключения
            if isinstance(try_result, BaseException):
                raise try_result
            return try_result
        states = iter([(True, "a" * 64), (still_on, "a" * 64)])
        with patch.object(self.a.autorun_admin, "task_state", side_effect=lambda tn, run: next(states)), \
                patch.object(self.a, "_task_try", side_effect=try_off), \
                patch.object(self.a, "_admin_do", side_effect=admin or (lambda run, args: {"id": "20261204-000000-abcdef12"})):
            try:
                rec = self.a.autorun_disable("Задача \\Updater", "C:\\u.exe")
            except Exception as e:
                return seen, e
        return seen, rec

    def test_task_record_saved_before_disable(self):
        seen, rec = self.task_disable(True)
        self.assertEqual(seen, [[rec["id"]]])
        self.assertEqual([r["id"] for r in self.a._autorun_off_load()], [rec["id"]])

    def test_task_failure_removes_record_when_still_enabled(self):
        seen, err = self.task_disable(False, admin=lambda run, args: (_ for _ in ()).throw(OSError("отказ")))
        self.assertIsInstance(err, OSError)
        self.assertEqual(len(seen[0]), 1)
        self.assertEqual(self.a._autorun_off_load(), [])

    def test_task_receipt_updates_record(self):
        seen, rec = self.task_disable(False)
        self.assertEqual(self.a._autorun_off_load()[0]["receipt"], "20261204-000000-abcdef12")


class ServiceImportTests(Base):
    """FR-17: повторная выдача находок службы после сбоя не даёт второй записи и второго уведомления."""
    def setUp(self):
        super().setUp()
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav.window import webui
        self.api = webui.Api()
        for name in ("push", "notify", "deliver"):
            setattr(self.api, name, MagicMock())

    def rows(self, n, level="threat"):
        return [{"id": i, "source": "watch", "path": str(self.root / f"f{i}.exe"), "level": level, "score": 9,
                 "reasons": ["x"], "time": "2026-12-04 01:00:00"} for i in range(1, n + 1)]

    def count(self):
        return self.a.db_rows("SELECT COUNT(*) AS n FROM log WHERE event = 'detect'")[0]["n"]

    def test_db_ident_is_stable_and_seeded(self):
        first = self.a.db_ident("old-id")
        self.assertEqual(first, self.a.db_ident("other"))

    def test_repeat_batch_is_imported_once(self):
        self.api._svc_rows(self.rows(6), "db1")
        self.api._svc_rows(self.rows(6), "db1")
        self.assertEqual(self.count(), 6)
        self.assertEqual(self.api.notify.call_count, 1)  # FR-13: сводка с угрозой — и в уведомление Windows
        self.api._svc_rows(self.rows(6), "db2")  # пересозданная база службы: те же номера — новые находки
        self.assertEqual(self.count(), 12)

    def test_lab_threat_still_notifies_lab_suspicious_does_not(self):
        # P1 №5: учебная метка гасит только всплывающее сообщение о подозрительном, угрозу — никогда
        from aiav.core import labmarks
        mark = "aiav-lab-0123456789abcdef"
        self.enterContext(patch.object(labmarks, "FILE", self.root / "lab-marks.json"))
        self.enterContext(patch.object(labmarks, "SHOW", ()))
        labmarks._cache.update(mtime=None, marks={})
        labmarks.mark(mark)
        lab = lambda i, level: {"id": i, "source": "watch", "path": str(self.root / f"{mark}-{i}.exe"), "level": level,
                                "score": 9, "reasons": ["x"], "time": "2026-12-04 01:00:00"}
        self.api._svc_rows([lab(1, "threat"), lab(2, "suspicious")], "db1")
        self.assertEqual(self.count(), 2)  # в журнал попадают обе
        self.assertEqual([c.args[0]["level"] for c in self.api.deliver.call_args_list], ["threat"])
        # рецензия 0.2.9, P2-4: автозагрузку учебная метка не гасит никогда — ни «подозрительно», ни спокойную
        self.api.deliver.reset_mock()
        ar = lambda i, level: {"id": i, "source": "autoruns", "path": f"Реестр HKCU\\Run\\{mark}-upd", "level": level,
                               "text": "C:\\signed\\app.exe", "time": "2026-12-04 01:00:00"}
        self.api._svc_rows([ar(3, "suspicious")], "db1")
        self.assertEqual([c.args[0]["id"] for c in self.api.deliver.call_args_list], [3])
        self.api.push.reset_mock()
        self.api._svc_rows([ar(4, "info")], "db1")
        self.assertTrue(any(c.kwargs.get("title") == "Новая запись автозагрузки" for c in self.api.push.call_args_list))

    def test_lab_mark_with_far_expiry_is_ignored(self):
        # P2-4: срок метки задаёт тот, кто пишет файл; метка дольше TTL не действует
        from aiav.core import labmarks
        mark = "aiav-lab-0123456789abcdef"
        self.enterContext(patch.object(labmarks, "FILE", self.root / "lab-marks.json"))
        self.enterContext(patch.object(labmarks, "SHOW", ()))
        labmarks._cache.update(mtime=None, marks={})
        labmarks.FILE.write_text(json.dumps({mark: time.time() + 10 * 365 * 86400}), encoding="utf-8")
        self.assertFalse(labmarks.is_lab("C:\\x\\" + mark + "\\a.exe"))
        labmarks.mark(mark)
        self.assertTrue(labmarks.is_lab("C:\\x\\" + mark + "\\a.exe"))

    def test_single_rows_delivered_once(self):
        self.api._svc_rows(self.rows(2), "db1")
        self.api._svc_rows(self.rows(2), "db1")
        self.assertEqual(self.api.deliver.call_count, 2)

    def test_restored_autorun_change_is_not_suppressed(self):
        # FR-22: эхо возврата подавляется, а изменение содержимого той же записи — нет
        ident = self.a.autorun_ident("Задача \\Updater")
        self.api._restored[ident] = (time.time(), "C:\\good.exe")
        echo = {"id": 1, "source": "autoruns", "path": "Задача \\Updater", "text": "C:\\good.exe", "level": "suspicious"}
        changed = dict(echo, id=2, text="C:\\evil.exe")
        self.api._svc_rows([echo, changed], "db1")
        texts = [json.loads(r["data"]).get("text") for r in self.a.db_rows("SELECT data FROM log WHERE event = 'detect'")]
        self.assertEqual(texts, ["C:\\evil.exe"])


class IncidentPageTests(Base):
    """FR-21: открытые отбираются до ограничения, страницы режет окно."""
    def test_open_incident_behind_many_closed(self):
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav.window import webui
        live = self.root / "live.exe"
        live.write_bytes(b"MZ")
        self.a.log("detect", _time="2026-12-04 00:00:00", source="watch", path=str(live), level="threat", reasons=["x"])
        for i in range(230):  # свежие, но закрытые: файлов уже нет
            self.a.log("detect", _time="2026-12-04 01:%02d:%02d" % (i // 60, i % 60), source="watch",
                       path=str(self.root / f"gone{i}.exe"), level="suspicious", reasons=["x"])
        with patch.object(self.a, "autorun_disabled_list", return_value=[]):
            r = webui.Api().incidents()
            self.assertEqual([x["path"] for x in r["rows"]], [str(live)])
            self.assertEqual((r["total"], r["closed"]), (1, 230))
            page = webui.Api().incidents(True, 200, 200)
            self.assertEqual((page["total"], len(page["rows"])), (231, 31))
            self.assertEqual(page["rows"][-1]["path"], str(live))


class ProcessRepeatTests(unittest.TestCase):
    """FR-22: повтор процесса учитывает уровень, причины и файл."""
    def test_key(self):
        from aiav.service import svc_core as service
        k = service.proc_key
        base = k("C:\\A.exe", "suspicious", ["b", "a"], "1:2")
        self.assertEqual(base, k("c:\\a.exe", "suspicious", ["a", "b"], "1:2"))
        self.assertNotEqual(base, k("c:\\a.exe", "threat", ["a", "b"], "1:2"))
        self.assertNotEqual(base, k("c:\\a.exe", "suspicious", ["a", "b", "c"], "1:2"))
        self.assertNotEqual(base, k("c:\\a.exe", "suspicious", ["a", "b"], "3:4"))


class AiPolicyTests(Base):
    """FR-23: политика действующего уровня правил применяется и к кэшу; угрозе не советуют «оставить»."""
    SAFE = '{"risk": 1, "verdict": "скорее безопасно", "explain": "Похоже на обычную программу.", "action": "оставить"}'

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(self.a, "log"))

    def test_cached_answer_respects_new_level(self):
        f = {"kind": "файл", "path": "C:\\x\\a.exe", "reasons": ["правило"], "level": "suspicious"}
        first = self.a.ai_explain(f, ask=lambda p, c: self.SAFE)
        self.assertEqual(first["action"], "оставить")
        again = self.a.ai_explain(dict(f, level="threat"), ask=lambda p, c: self.SAFE)
        self.assertTrue(again["cached"])
        self.assertEqual(again["action"], "проверить вручную")
        self.assertGreaterEqual(again["risk"], 7)
        self.assertNotEqual(again["verdict"], "скорее безопасно")
        self.assertIn("модель оценила", again["policy"])
        cached = json.loads(self.a.AI_CACHE.read_text(encoding="utf-8"))
        self.assertEqual(next(iter(cached.values()))["action"], "оставить")  # ответ модели в кэше не искажён

    def test_policy_leaves_agreeing_answer(self):
        res = {"risk": 9, "verdict": "вредоносно", "action": "карантин", "explain": "."}
        self.assertNotIn("policy", self.a.ai_policy(res, "threat"))
        self.assertEqual(self.a.ai_policy({"risk": 1, "action": "оставить"}, "suspicious")["action"], "оставить")


class EventsStatusTests(Base):
    """FR-12: окно узнаёт, сколько журналов прочитано и сколько нет."""
    def test_failed_logs_counted(self):
        import types
        fake = types.SimpleNamespace(OpenEventLog=MagicMock(side_effect=OSError("нет доступа")))
        st = {}
        with patch.dict("sys.modules", {"win32evtlog": fake}), \
                patch.object(self.a, "_read_channel", side_effect=OSError("нет доступа"), create=True):
            try:
                self.a.collect_events(1, st)
            except Exception:
                pass
        self.assertIn("read", st)
        self.assertIn("failed", st)


if __name__ == "__main__":
    unittest.main()
