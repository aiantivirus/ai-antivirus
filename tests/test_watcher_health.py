"""FR-07: отказ датчика новых файлов виден, охват восстанавливается после разрыва, а ошибка записи журнала не
останавливает проверку. Доступ к папке и журнал подменены: разрыв, переполнение и полный диск изображаются без
настоящего ReadDirectoryChangesW."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import ctypes
import os
from pathlib import Path
import queue
import struct
import tempfile
import time
import unittest
from unittest.mock import patch


def fake_watcher_class(aiav):
    class FakeWatcher(aiav.Watcher):
        RETRY = (0.02, 0.05)
        LOG_RETRY = 0.05

        def __init__(self, dirs, on_found):
            super().__init__(dirs, on_found)
            self.events = queue.Queue()
            self.can_open = True

        def _open(self, folder):
            return 101 if self.can_open else None

        def _read(self, handle, buf, got):
            item = self.events.get()
            if item is None:  # разрыв подписки
                return False
            if isinstance(item, Exception):  # неожиданный сбой посреди чтения
                raise item
            if item == "overflow":  # очередь событий переполнилась
                got.value = 0
                return True
            name = item.encode("utf-16-le")
            data = struct.pack("<III", 0, 1, len(name)) + name
            ctypes.memmove(buf, data, len(data))
            got.value = len(data)
            return True

        def _cancel(self, handle):
            self.events.put(None)

        def _close(self, handle):
            pass

    return FakeWatcher


class WatcherHealthTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(root / "data")}):
            from aiav import compat as aiav
        self.folder = root / "Downloads"
        self.folder.mkdir()
        self.records = []
        self.disk_full = False
        self.broken = set()
        self.found = []
        self.enterContext(patch.object(aiav, "DATA", root / "data"))
        self.enterContext(patch.object(aiav, "log", self.fake_log))
        self.enterContext(patch.object(aiav, "scan_file", self.fake_scan))
        self.enterContext(patch.object(aiav, "load_bad_hashes", lambda: None))
        self.w = fake_watcher_class(aiav)([self.folder], self.found.append)
        self.addCleanup(self.w.stop)

    def fake_log(self, event, _time=None, **fields):
        if self.disk_full:
            raise OSError(28, "На диске недостаточно места")
        self.records.append({"event": event, **fields})

    def fake_scan(self, p):
        if os.path.basename(p) in self.broken:
            raise RuntimeError("сбой разбора")
        return {"path": p, "level": "threat", "score": 9, "sha256": "a" * 64, "reasons": ["тест"], "error": ""}

    def make(self, name):
        p = self.folder / name
        p.write_bytes(b"MZ")
        return str(p)

    def wait(self, cond, what):
        end = time.time() + 15
        while time.time() < end:
            if cond():
                return
            time.sleep(0.05)
        self.fail("не дождались: " + what + "; датчик: " + self.w.describe())

    def found_paths(self):
        return {r["path"] for r in self.found}

    def test_break_is_visible_and_coverage_restored(self):
        self.w.start()
        self.assertTrue(self.w.describe().startswith("следит за папками: 1"))
        self.w.can_open = False
        self.w.events.put(None)  # подписка оборвалась
        self.wait(lambda: self.w.describe().startswith("частично"), "состояние «без охвата»")
        self.assertIn(str(self.folder), self.w.health()["lost"])
        self.assertTrue(any(r["event"] == "error" and r["where"] == "watch" for r in self.records))
        during = self.make("during.exe")  # файл появился, пока папка без охвата
        self.w.can_open = True
        self.wait(lambda: during in self.found_paths(), "досмотр папки после восстановления")
        self.assertTrue(self.w.describe().startswith("следит за папками: 1"))
        self.assertTrue(any(r["event"] == "watch_restored" for r in self.records))
        after = self.make("after.exe")
        self.w.events.put("after.exe")  # после восстановления обычное событие снова доходит
        self.wait(lambda: after in self.found_paths(), "новое событие после восстановления")

    def test_folder_unavailable_at_start_is_visible(self):
        self.w.can_open = False
        self.w.start()
        self.assertTrue(self.w.describe().startswith("частично: следит за 0 из 1"))
        self.w.can_open = True
        self.wait(lambda: self.w.describe().startswith("следит"), "открытие папки повторной попыткой")

    def test_overflow_triggers_resync(self):
        self.w.start()
        lost = self.make("lost.exe")  # событие о нём потерялось при переполнении
        self.w.events.put("overflow")
        self.wait(lambda: lost in self.found_paths(), "досмотр после переполнения")
        self.assertTrue(any(r["event"] == "watch_resync" for r in self.records))

    def test_log_write_error_has_own_state_and_intake_continues(self):
        self.w.start()
        self.disk_full = True
        first = self.make("first.exe")
        self.w.events.put("first.exe")
        self.wait(lambda: first in self.found_paths(), "находка при полном диске")
        self.assertTrue(self.w.describe().startswith("не пишет журнал"))
        self.assertEqual(self.w.health()["unlogged"], 1)
        self.assertTrue(self.w.health()["worker"])
        self.disk_full = False
        self.wait(lambda: self.w.describe().startswith("следит"), "повторная запись в журнал")
        self.assertEqual([r["path"] for r in self.records if r["event"] == "detect"], [first])
        second = self.make("second.exe")
        self.w.events.put("second.exe")
        self.wait(lambda: second in self.found_paths(), "находка после освобождения диска")
        self.wait(lambda: sum(r["event"] == "detect" for r in self.records) == 2, "запись второй находки")

    def test_worker_survives_failing_file(self):
        self.w.start()
        self.broken.add("bad.exe")
        self.make("bad.exe")
        good = self.make("good.exe")
        self.w.events.put("bad.exe")
        self.w.events.put("good.exe")
        self.wait(lambda: good in self.found_paths(), "проверка следующего файла после сбоя")
        self.assertTrue(self.w.health()["worker"])
        self.assertEqual(self.w.errors, 1)

    def test_listener_crash_is_visible_and_recovers(self):
        # Kimi О2: неожиданное исключение в потоке папки (не штатный False) не оставляет зелёный статус
        self.w.start()
        self.w.can_open = False
        self.w.events.put(RuntimeError("сетевая папка отключилась посреди чтения"))
        self.wait(lambda: self.w.describe().startswith("частично"), "сбой потока виден")
        self.assertEqual(self.w.health()["live"], 0)  # подписка закрыта и убрана, а не висит открытой
        during = self.make("during.exe")
        self.w.can_open = True
        self.wait(lambda: during in self.found_paths(), "досмотр после перезапуска потока")
        self.assertTrue(self.w.describe().startswith("следит за папками: 1"))

    def test_incomplete_resync_is_not_green(self):
        # Kimi О3: досмотр упёрся в предел — подписка вернулась, но статус честно «частично»
        self.w.RESYNC_LIMIT = 2
        for n in range(5):
            self.make(f"f{n}.exe")
        self.w.start()
        self.w.events.put("overflow")
        self.wait(lambda: self.w.health()["partial"], "отметка неполного досмотра")
        self.assertTrue(self.w.describe().startswith("частично"))
        self.assertIn("не целиком", self.w.describe())
        self.w.RESYNC_LIMIT = 100
        self.w.events.put("overflow")  # следующий полный досмотр снимает предупреждение
        self.wait(lambda: self.w.describe().startswith("следит"), "полный досмотр")

    def test_dropped_records_stay_visible_after_recovery(self):
        # Kimi О5: вытесненные записи о находках не исчезают из статуса после того, как журнал снова пишется
        self.w.UNLOGGED_MAX = 1
        self.w.start()
        self.disk_full = True
        for name in ("a.exe", "b.exe"):
            self.make(name)
            self.w.events.put(name)
        self.wait(lambda: self.w.dropped == 1, "вытеснение записи")
        self.disk_full = False
        self.wait(lambda: self.w.health()["unlogged"] == 0, "запись оставшейся находки")
        self.assertTrue(self.w.describe().startswith("журнал неполон: 1"))

    def test_worker_stopped_is_not_reported_as_working(self):
        self.assertTrue(self.w.describe().startswith("не работает"))


if __name__ == "__main__":
    unittest.main()
