"""0.2.11: настройки и исключения — атомарная запись и замок на чтение-изменение-запись (jsonstore)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from aiav import compat as aiav
from aiav.core import jsonstore

ROOT = Path(__file__).resolve().parent.parent


class JsonStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.dir / "settings.json"

    def test_threads_do_not_lose_each_others_fields(self):
        def worker(n):
            for i in range(40):
                jsonstore.update(self.file, lambda d: d.update({f"t{n}": i}))
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(jsonstore.read(self.file), {f"t{n}": 39 for n in range(6)})

    def test_processes_do_not_lose_each_others_fields(self):
        # служба и окно — разные процессы: замок файлом, а не только замок потоков
        code = ("import sys\nfrom aiav.core import jsonstore\n"
                "for i in range(30):\n"
                "    jsonstore.update(sys.argv[1], lambda d: d.update({sys.argv[2]: i}))\n")
        procs = [subprocess.Popen([sys.executable, "-c", code, str(self.file), f"p{n}"], cwd=ROOT,
                                  env=dict(os.environ, PYTHONPATH=str(ROOT))) for n in range(4)]
        for p in procs:
            self.assertEqual(p.wait(timeout=120), 0)
        self.assertEqual(jsonstore.read(self.file), {f"p{n}": 29 for n in range(4)})

    def test_failed_write_keeps_old_file_whole(self):
        # выключение питания посреди записи: на диске остаётся прежний файл целиком, временных файлов нет
        jsonstore.write(self.file, {"db_id": "abc", "watch": True})
        with patch.object(jsonstore.json, "dump", side_effect=OSError("питание пропало")):
            with self.assertRaises(OSError):
                jsonstore.update(self.file, lambda d: d.update(watch=False))
        self.assertEqual(jsonstore.read(self.file), {"db_id": "abc", "watch": True})
        self.assertEqual(sorted(p.name for p in self.dir.iterdir() if p.suffix == ".tmp"), [])

    def test_corrupt_file_is_set_aside_not_overwritten(self):
        self.file.write_text('{"db_id": "abc", "wat', encoding="utf-8")
        data, aside = jsonstore.update(self.file, lambda d: d.update(theme="light"))
        self.assertEqual(data, {"theme": "light"})
        self.assertTrue(aside.name.startswith("settings.json.bad-"))
        self.assertEqual(aside.read_text(encoding="utf-8"), '{"db_id": "abc", "wat')
        self.assertEqual(jsonstore.read(self.file), {"theme": "light"})

    def test_not_utf8_file_is_set_aside(self):
        bad = '{"path": "C:\Пользователи"}'.encode("cp1251")
        self.file.write_bytes(bad)
        self.assertEqual(jsonstore.read(self.file), {})
        data, aside = jsonstore.update(self.file, lambda d: d.update(theme="light"))
        self.assertEqual(data, {"theme": "light"})
        self.assertEqual(aside.read_bytes(), bad)
        self.assertEqual(jsonstore.read(self.file), {"theme": "light"})

    def test_read_never_raises(self):
        self.assertEqual(jsonstore.read(self.dir / "нет.json"), {})
        self.file.write_text("[1, 2]", encoding="utf-8")
        self.assertEqual(jsonstore.read(self.file), {})

    def test_lock_waits_for_other_holder(self):
        order = []
        inside = threading.Event()

        def holder():
            with jsonstore.locked(self.file):
                inside.set()
                order.append("first")
                threading.Event().wait(0.3)
                order.append("first done")
        t = threading.Thread(target=holder)
        t.start()
        inside.wait(5)
        with jsonstore.locked(self.file):
            order.append("second")
        t.join()
        self.assertEqual(order, ["first", "first done", "second"])


class SettingsTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(aiav, "SETTINGS", root / "settings.json"))
        self.enterContext(patch.object(aiav, "EXCLUSIONS", root / "exclusions.json"))
        self.enterContext(patch.dict(aiav._excl, {"data": None}))
        self.enterContext(patch.object(aiav, "log"))
        self.root = root

    def test_save_settings_changes_only_given_fields(self):
        aiav.save_settings(db_id="x", watch=True)
        aiav.save_settings(theme="light")
        self.assertEqual(aiav.load_settings(), {"db_id": "x", "watch": True, "theme": "light"})

    def test_save_settings_from_threads(self):
        # потоки окна (тема, слежение, разбор ИИ) и службы (db_id, full_tried) пишут одновременно
        names = ["theme", "watch", "ai_triage", "svc_since", "full_tried", "db_id"]
        threads = [threading.Thread(target=lambda n=n: [aiav.save_settings(**{n: i}) for i in range(25)])
                   for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(aiav.load_settings(), {n: 24 for n in names})

    def test_corrupt_settings_logged_and_set_aside(self):
        aiav.SETTINGS.write_text("", encoding="utf-8")  # обрезанный выключением питания файл
        aiav.save_settings(watch=True)
        self.assertEqual(aiav.load_settings(), {"watch": True})
        self.assertEqual(len(list(self.root.glob("settings.json.bad-*"))), 1)
        aiav.log.assert_any_call("error", where="settings", error=unittest.mock.ANY)

    def test_exclusion_change_keeps_other_process_changes(self):
        # окно держит список в памяти; повышенный процесс или другой поток уже дописал своё — оно не теряется
        aiav.change_exclusion(True, sha="A" * 64)
        theirs = json.loads(aiav.EXCLUSIONS.read_text(encoding="utf-8"))
        theirs["paths"].append("c:\\games")
        jsonstore.write(aiav.EXCLUSIONS, theirs)
        aiav.change_exclusion(True, path="D:\\Work")
        on_disk = json.loads(aiav.EXCLUSIONS.read_text(encoding="utf-8"))
        self.assertEqual(on_disk, {"paths": ["c:\\games", "d:\\work"], "hashes": ["a" * 64]})
        self.assertEqual(aiav.exclusions(), on_disk)
        aiav.change_exclusion(False, sha="a" * 64)
        self.assertEqual(aiav.exclusions()["hashes"], [])

    def test_exclusions_from_threads(self):
        threads = [threading.Thread(target=aiav.change_exclusion, args=(True,), kwargs={"path": f"D:\\dir{n}"})
                   for n in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(aiav.exclusions()["paths"]), sorted(f"d:\\dir{n}" for n in range(12)))
        self.assertEqual(json.loads(aiav.EXCLUSIONS.read_text(encoding="utf-8"))["paths"], aiav.exclusions()["paths"])


if __name__ == "__main__":
    unittest.main()
