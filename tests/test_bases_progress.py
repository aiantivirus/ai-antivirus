"""Ход долгой загрузки полной базы хэшей: движок сообщает стадию и скачанные байты, окно показывает полосу.

Проверяется: докачка считает с уже скачанного; размер неизвестен — total 0; стадии «full → unpack → index» видны по
ходу обновления и сбрасываются в конце, в том числе после сбоя; мост окна отдаёт ход службы и терпит службу без него.
Сеть подменена."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from aiav.core import bases, svcclient

IDLE = {"stage": "", "done": 0, "total": 0}


class FakeResponse:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, io.BytesIO(body), headers

    def read(self, n):
        return self.body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class DownloadProgressTests(unittest.TestCase):
    def setUp(self):
        self.dest = Path(self.enterContext(tempfile.TemporaryDirectory())) / "full.zip"
        self.seen = []

    def note(self, done, total):
        self.seen.append((done, total))

    def test_resumed_download_counts_from_bytes_already_on_disk(self):
        content = bytes(range(100))
        Path(str(self.dest) + ".part").write_bytes(content[:20])

        def urlopen(req, timeout=60):  # сервер отдаёт по 30 байт с запрошенного места кодом 206
            s = int(dict((k.lower(), v) for k, v in req.header_items())["range"][6:-1])
            return FakeResponse(206, content[s:s + 30], {"Content-Range": f"bytes {s}-99/100"})
        with patch("urllib.request.urlopen", urlopen):
            done, size = bases.download_resume("https://example.invalid/x", self.dest, budget=30, on_progress=self.note)
        self.assertTrue(done)
        self.assertEqual(self.dest.read_bytes(), content)
        self.assertEqual(self.seen[0], (20, 100))   # полоса не начинается с нуля при докачке
        self.assertEqual(self.seen[-1], (100, 100))
        self.assertEqual([d for d, _ in self.seen], sorted(d for d, _ in self.seen))  # назад не идёт
        self.assertEqual({t for _, t in self.seen}, {100})

    def test_unknown_size_reports_zero_total(self):
        def urlopen(req, timeout=60):
            return FakeResponse(200, b"x" * 10, {})
        with patch("urllib.request.urlopen", urlopen):
            done, _ = bases.download_resume("https://example.invalid/x", self.dest, budget=30, on_progress=self.note)
        self.assertTrue(done)
        self.assertEqual(self.seen[0], (0, 0))
        self.assertEqual(self.seen[-1], (10, 0))

    def test_whole_file_answer_reports_content_length(self):
        def urlopen(req, timeout=60):
            return FakeResponse(200, b"y" * 40, {"Content-Length": "40"})
        with patch("urllib.request.urlopen", urlopen):
            bases.download_resume("https://example.invalid/x", self.dest, budget=30, on_progress=self.note)
        self.assertEqual((self.seen[0], self.seen[-1]), ((0, 40), (40, 40)))

    def test_works_without_listener(self):
        def urlopen(req, timeout=60):
            return FakeResponse(200, b"z" * 5, {"Content-Length": "5"})
        with patch("urllib.request.urlopen", urlopen):
            self.assertEqual(bases.download_resume("https://example.invalid/x", self.dest, budget=30), (True, 5))


class UpdateStagesTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "hashes").mkdir()
        (root / "rules").mkdir()
        key = root / "abuse.key"
        key.write_text("test-key", encoding="utf-8")
        self.stages = []
        for name, value in (("HASH_DIR", root / "hashes"), ("RULES_DIR", root / "rules"), ("ABUSE_KEY", key)):
            self.enterContext(patch.object(bases, name, value))
        self.enterContext(patch.object(bases, "_update_rules", lambda notes: True))
        self.enterContext(patch.object(bases, "_download", lambda url, limit=0: ("%064x" % 7).encode()))
        self.enterContext(patch.object(bases, "load_bases", lambda force=False: None))
        self.enterContext(patch.object(bases.journal, "log", lambda *a, **k: None))
        self.enterContext(patch.object(bases.settings, "save_settings", lambda **k: None))
        self.enterContext(patch.object(bases.settings, "load_settings", lambda: {}))
        self.enterContext(patch.object(bases, "build_hash_bin", self.fake_index))

    def fake_index(self):
        self.stages.append(bases.progress())
        return 1

    def fake_resume(self, url, dest, budget=1500, secret="", on_progress=None, verify=None):
        self.stages.append(bases.progress())
        on_progress(50, 200)
        self.stages.append(bases.progress())
        Path(dest).write_bytes(b"archive")
        return True, 200

    def fake_extract(self, archive, target):
        self.stages.append(bases.progress())
        return 12345

    def test_stages_follow_the_update_and_reset_at_the_end(self):
        with patch.object(bases, "download_resume", self.fake_resume), patch.object(bases, "_extract_full", self.fake_extract):
            note = bases.update_bases(full=True)
        self.assertIn("12345 хэшей", note)
        self.assertEqual(self.stages, [{"stage": "full", "done": 0, "total": 0}, {"stage": "full", "done": 50, "total": 200},
                                       {"stage": "unpack", "done": 0, "total": 0}, {"stage": "index", "done": 0, "total": 0}])
        self.assertEqual(bases.progress(), IDLE)
        self.assertFalse(bases.updating())

    def test_resume_shows_bytes_already_on_disk_before_the_server_answers(self):
        (bases.HASH_DIR / "malwarebazaar-full.zip.part").write_bytes(b"p" * 30)
        with patch.object(bases, "download_resume", self.fake_resume), patch.object(bases, "_extract_full", self.fake_extract):
            bases.update_bases(full=True)
        self.assertEqual(self.stages[0], {"stage": "full", "done": 30, "total": 0})

    def test_regular_update_shows_no_long_stage(self):
        bases.update_bases(full=False)
        self.assertEqual(self.stages, [IDLE])
        self.assertEqual(bases.progress(), IDLE)

    def test_failure_resets_progress(self):
        def boom(url, dest, budget=1500, secret="", on_progress=None, verify=None):
            on_progress(10, 100)
            raise OSError("сеть пропала")
        with patch.object(bases, "download_resume", boom):
            note = bases.update_bases(full=True)
        self.assertIn("не принята", note)
        self.assertEqual(bases.progress(), IDLE)

    def test_crash_inside_update_still_resets_progress(self):
        def crash(full):
            bases.set_progress("full", 1, 2)
            raise RuntimeError("сбой")
        with patch.object(bases, "_update_bases", crash), self.assertRaises(RuntimeError):
            bases.update_bases(full=True)
        self.assertEqual(bases.progress(), IDLE)
        self.assertFalse(bases.updating())


class WindowBridgeTests(unittest.TestCase):
    def api(self, svc):
        from aiav.window import webui
        api = webui.Api.__new__(webui.Api)
        api._svc = svc
        return api

    def test_service_progress_is_passed_to_the_page(self):
        st = {"updating": True, "update_progress": {"stage": "full", "done": 5, "total": 9}}
        with patch.object(svcclient, "call", lambda cmd, **k: st):
            self.assertEqual(self.api({"version": "x"}).bases_progress(), {"stage": "full", "done": 5, "total": 9, "updating": True})

    def test_older_service_without_progress_is_tolerated(self):
        with patch.object(svcclient, "call", lambda cmd, **k: {"updating": True}):
            self.assertEqual(self.api({"version": "x"}).bases_progress(), dict(IDLE, updating=True))

    def test_lost_service_link_means_idle(self):
        def down(cmd, **k):
            raise OSError("канал закрыт")
        with patch.object(svcclient, "call", down):
            self.assertEqual(self.api({"version": "x"}).bases_progress(), dict(IDLE, updating=False))

    def test_without_service_the_window_reports_its_own_download(self):
        bases.set_progress("full", 3, 4)
        try:
            self.assertEqual(self.api(None).bases_progress(), {"stage": "full", "done": 3, "total": 4, "updating": False})
        finally:
            bases.set_progress()


NODE = shutil.which("node")


@unittest.skipUnless(NODE, "нет Node.js")
class PageProgressTests(unittest.TestCase):
    def test_progress_bar_on_the_page(self):
        script = Path(__file__).with_name("ui_progress_check.js")
        r = subprocess.run([NODE, str(script)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ui_progress: 4 из 4", r.stdout)


if __name__ == "__main__":
    unittest.main()
