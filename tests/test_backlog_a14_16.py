"""Остатки раздела A бэклога (0.2.17).

A14 — ответ 200 без Content-Length и Content-Range, оборванный молча, не принимается за целый файл.
A15 — два разбора сразу не превышают суточный предел запросов к модели.
A16 — забытые файлы ai-system-*.txt убираются; чужой свежий файл не трогается."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

from aiav.core import ai, bases

ANSWER = json.dumps({"risk": 2, "verdict": "скорее безопасно", "action": "оставить", "explain": "учебный ответ"},
                    ensure_ascii=False)


class FakeResponse:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, io.BytesIO(body), headers

    def read(self, n):
        return self.body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def zip_bytes(text=b"0" * 4000):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("full.txt", text)
    return buf.getvalue()


class UnsizedDownloadTests(unittest.TestCase):
    def setUp(self):
        self.dest = Path(self.enterContext(tempfile.TemporaryDirectory())) / "full.zip"
        self.enterContext(patch.object(bases.time, "sleep", lambda s: None))

    def serve(self, bodies):
        left = list(bodies)

        def urlopen(req, timeout=60):
            return FakeResponse(200, left.pop(0) if len(left) > 1 else left[0], {})
        return patch("urllib.request.urlopen", urlopen)

    def test_truncated_unsized_answer_is_not_published(self):
        whole = zip_bytes()
        with self.serve([whole[: len(whole) // 2]]):
            done, _ = bases.download_resume("https://example.invalid/x", self.dest, budget=0.3, verify=bases._zip_whole)
        self.assertFalse(done)
        self.assertFalse(self.dest.exists())

    def test_whole_file_after_a_truncated_one_is_published(self):
        whole = zip_bytes()
        with self.serve([whole[: len(whole) // 2], whole]):
            done, size = bases.download_resume("https://example.invalid/x", self.dest, budget=30, verify=bases._zip_whole)
        self.assertEqual((done, size), (True, len(whole)))
        self.assertEqual(self.dest.read_bytes(), whole)

    def test_zip_whole(self):
        whole = zip_bytes()
        good, cut = self.dest.with_name("good.zip"), self.dest.with_name("cut.zip")
        good.write_bytes(whole)
        cut.write_bytes(whole[:-30])
        self.assertTrue(bases._zip_whole(good))
        self.assertFalse(bases._zip_whole(cut))
        self.assertFalse(bases._zip_whole(self.dest.with_name("missing.zip")))

    def test_full_export_download_is_verified(self):
        """Обновление передаёт проверку архива в докачку — иначе правка A14 не работает там, где нужна."""
        root = self.dest.parent
        (root / "hashes").mkdir()
        (root / "rules").mkdir()
        key = root / "abuse.key"
        key.write_text("test-key", encoding="utf-8")
        seen = {}

        def fake_resume(url, dest, budget=1500, secret="", on_progress=None, verify=None):
            seen["verify"] = verify
            return False, 0
        with patch.object(bases, "HASH_DIR", root / "hashes"), patch.object(bases, "RULES_DIR", root / "rules"), \
                patch.object(bases, "ABUSE_KEY", key), patch.object(bases, "_update_rules", lambda notes: True), \
                patch.object(bases, "_download", lambda url, limit=0: ("%064x" % 7).encode()), \
                patch.object(bases, "load_bases", lambda force=False: None), patch.object(bases, "build_hash_bin", lambda: 1), \
                patch.object(bases.journal, "log", lambda *a, **k: None), \
                patch.object(bases.settings, "save_settings", lambda **k: None), \
                patch.object(bases.settings, "load_settings", lambda: {}), patch.object(bases, "download_resume", fake_resume):
            bases.update_bases(full=True)
        self.assertIs(seen["verify"], bases._zip_whole)


class DailyLimitTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(ai, "AI_CACHE", root / "ai-cache.json"))
        self.enterContext(patch.object(ai.journal, "log", lambda *a, **k: None))
        self.cfg = dict(ai.AI_DEFAULTS, provider="claude", daily_limit=1)
        self.enterContext(patch.object(ai, "ai_config", lambda: dict(self.cfg)))
        self.addCleanup(lambda: self.assertEqual(ai._reserved, {"claude": 0, "auto": 0}))

    def finding(self, n):
        return {"kind": "файл", "path": f"C:\\x\\limit-{n}.ps1", "reasons": ["учебная находка"], "level": "suspicious"}

    def test_two_parallel_explains_do_not_exceed_the_limit(self):
        inside, go = threading.Event(), threading.Event()
        calls, results = [], {}

        def slow_claude(prompt, cfg):
            calls.append(1)
            inside.set()
            go.wait(10)
            return ANSWER

        def run(n):
            try:
                results[n] = ai.ai_explain(self.finding(n))
            except OSError as e:
                results[n] = e
        with patch.object(ai, "_ask_claude", slow_claude):
            first = threading.Thread(target=run, args=(1,))
            first.start()
            self.assertTrue(inside.wait(10))
            run(2)  # первый запрос ещё не ответил: место в пределе уже занято им
            go.set()
            first.join(10)
            run(3)  # ответ первого в кэше: предел считается по кэшу
        self.assertEqual(len(calls), 1)
        self.assertEqual(results[1]["verdict"], "скорее безопасно")
        for n in (2, 3):
            self.assertIsInstance(results[n], OSError)
            self.assertIn("дневной лимит", str(results[n]))

    def test_failed_request_frees_its_place(self):
        def broken(prompt, cfg):
            raise OSError("нет связи")
        with patch.object(ai, "_ask_claude", broken), self.assertRaises(OSError):
            ai.ai_explain(self.finding(4))
        with patch.object(ai, "_ask_claude", lambda p, c: ANSWER):
            self.assertEqual(ai.ai_explain(self.finding(4))["action"], "оставить")

    def test_auto_triage_limit_is_reserved_too(self):
        self.cfg.update(provider="openai", triage_limit=1)
        inside, go = threading.Event(), threading.Event()
        results = {}

        def slow_local(prompt, cfg):
            inside.set()
            go.wait(10)
            return ANSWER

        def run(n):
            try:
                results[n] = ai.ai_explain(self.finding(n), auto=True)
            except OSError as e:
                results[n] = e
        with patch.object(ai, "_ask_openai", slow_local):
            first = threading.Thread(target=run, args=(5,))
            first.start()
            self.assertTrue(inside.wait(10))
            run(6)
            go.set()
            first.join(10)
        self.assertTrue(results[5].get("auto") or results[5]["verdict"])
        self.assertIn("суточный предел", str(results[6]))


class SystemFilesTests(unittest.TestCase):
    def test_only_stale_system_files_are_removed(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old, fresh, other = root / "ai-system-old1.txt", root / "ai-system-new1.txt", root / "ai-config.json"
        for f in (old, fresh, other):
            f.write_text("x", encoding="utf-8")
        past = time.time() - 3600
        os.utime(old, (past, past))
        os.utime(other, (past, past))
        with patch.object(ai.paths, "DATA", root):
            self.assertEqual(ai.clean_system_files(), 1)
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())   # запрос, который идёт сейчас
        self.assertTrue(other.exists())   # не наш файл

    def test_selftest_cleans_cache_under_the_lock(self):
        import inspect
        from aiav.checks import selftest
        src = inspect.getsource(selftest)
        self.assertNotIn("AI_CACHE.write_text", src)
        self.assertIn("jsonstore.update(ai.AI_CACHE", src)


if __name__ == "__main__":
    unittest.main()
