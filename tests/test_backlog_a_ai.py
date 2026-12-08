"""Бэклог A6 (кэш модели и системный текст) и A8 (журнал: первая строка и разовый перенос). Только временная папка,
без сети и без настоящего claude: гонки детерминированы барьерами."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch


def _modules(root):
    with patch.dict(os.environ, {"AIAV_DATA": str(root / "data")}):
        from aiav.core import ai, journal, paths
    return ai, journal, paths


class AiCacheTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "logs").mkdir()
        self.ai, self.journal, self.paths = _modules(self.root)
        self.enterContext(patch.object(self.paths, "DATA", self.root))
        self.enterContext(patch.object(self.journal, "DB_FILE", self.root / "aiav.db"))
        self.enterContext(patch.object(self.ai, "AI_CACHE", self.root / "ai-cache.json"))
        self.enterContext(patch.object(self.ai, "AI_CONFIG", self.root / "ai.json"))

    def test_parallel_answers_are_both_kept(self):
        """Оба потока прочли пустой кэш до чьей-либо записи; после обоих в файле должны быть оба ответа."""
        barrier = threading.Barrier(2, timeout=3)  # пока под замком держится только запись, оба доходят до модели

        def ask(prompt, cfg):
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            return json.dumps({"risk": 5, "verdict": "подозрительно", "explain": "x", "action": "проверить вручную"})

        errors = []

        def run(n):
            try:
                self.ai.ai_explain({"level": "suspicious", "path": f"C:/t/f{n}.bin", "reasons": ["r"]}, ask=ask)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=run, args=(n,)) for n in (1, 2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(errors, [])
        cache = json.loads((self.root / "ai-cache.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(v["path"] for v in cache.values()), ["C:/t/f1.bin", "C:/t/f2.bin"])

    def test_each_claude_request_uses_its_own_system_text(self):
        """Оба запроса записали системный файл, и только потом любой из них его читает: каждый видит свой текст."""
        barrier = threading.Barrier(2, timeout=3)
        seen, files = {}, []
        out = json.dumps({"result": json.dumps({"risk": 1, "verdict": "скорее безопасно", "explain": "x",
                                                "action": "оставить"})})

        def fake_run(cmd, input=None, **kw):
            sysfile = Path(cmd[cmd.index("--system-prompt-file") + 1])
            files.append(sysfile)
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            seen[input.decode("utf-8")] = sysfile.read_text(encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, out.encode("utf-8"), b"")

        errors = []

        def run(n):
            try:
                cfg = {"model": "haiku", "system": f"СИСТЕМА-{n}"}
                self.ai._ask_claude(f"запрос-{n}", cfg)
            except Exception as e:
                errors.append(e)

        with patch("shutil.which", lambda name: "claude"), patch.object(self.ai.subprocess, "run", fake_run):
            threads = [threading.Thread(target=run, args=(n,)) for n in (1, 2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(seen, {"запрос-1": "СИСТЕМА-1", "запрос-2": "СИСТЕМА-2"})
        self.assertFalse(any(f.exists() for f in files), "временные системные файлы должны удаляться")


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "logs").mkdir()
        self.ai, self.journal, self.paths = _modules(self.root)
        self.enterContext(patch.object(self.paths, "DATA", self.root))
        self.db_file = self.root / "aiav.db"
        self.enterContext(patch.object(self.journal, "DB_FILE", self.db_file))

    def count(self, event=None):
        rows = self.journal.db_rows("SELECT event FROM log" + (" WHERE event = ?" if event else ""),
                                    (event,) if event else ())
        return len(rows)

    def test_first_line_written_once(self):
        self.journal.log("first", path="C:/t/a")
        self.assertEqual(self.count("first"), 1)
        lines = [f for f in (self.root / "logs").glob("*.jsonl")][0].read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.journal.log("second")
        self.assertEqual(self.count(), 2)

    def test_import_runs_once_for_two_threads(self):
        """Старый журнал JSONL, базы ещё нет. Оба потока проверяют «есть ли база» до того, как её создал любой из них."""
        (self.root / "logs" / "2026-01-01.jsonl").write_text(
            json.dumps({"time": "2026-01-01 00:00:00", "event": "old"}) + "\n", encoding="utf-8")
        real, barrier, calls = self.db_file, threading.Barrier(2, timeout=0.5), []

        class Probe:
            def exists(self):
                result = real.exists()
                if len(calls) < 2:
                    calls.append(1)
                    try:
                        barrier.wait()
                    except threading.BrokenBarrierError:
                        pass
                return result

            def __str__(self):
                return str(real)

        errors = []

        def run():
            try:
                self.journal.db().close()
            except Exception as e:
                errors.append(e)

        with patch.object(self.journal, "DB_FILE", Probe()):
            threads = [threading.Thread(target=run) for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(self.count("old"), 1)


if __name__ == "__main__":
    unittest.main()
