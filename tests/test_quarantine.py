import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.app = aiav
        storage = self.root / "quarantine"
        storage.mkdir()
        self.enterContext(patch.object(aiav, "QDIR", storage))
        self.enterContext(patch.object(aiav, "log"))

    def test_identical_files_keep_both_restore_locations(self):
        paths = [self.root / folder / "sample.txt" for folder in ("first", "second")]
        for path in paths:
            path.parent.mkdir()
            path.write_bytes(b"same")
        with patch.object(self.app.time, "strftime", return_value="same-second"):
            ids = [self.app.quarantine(path)["id"] for path in paths]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(len(self.app.quarantine_list()), 2)
        for qid, path in zip(ids, paths):
            self.assertEqual(Path(self.app.restore(qid)), path)
            self.assertEqual(path.read_bytes(), b"same")

    def test_restore_preserves_all_occupied_names(self):
        path = self.root / "note.txt"
        path.write_bytes(b"original")
        qid = self.app.quarantine(path)["id"]
        fallback = path.with_name("note.txt.restored")
        path.write_bytes(b"new note")
        fallback.write_bytes(b"older restore")
        restored = Path(self.app.restore(qid))
        self.assertEqual(fallback.read_bytes(), b"older restore")
        self.assertEqual(path.read_bytes(), b"new note")
        self.assertEqual(restored.read_bytes(), b"original")
        self.assertEqual(restored.name, "note.txt.restored-2")

    def test_restore_refuses_path_through_junction(self):
        import subprocess
        real = self.root / "real"
        real.mkdir()
        path = real / "doc.txt"
        path.write_bytes(b"doc")
        qid = self.app.quarantine(path)["id"]
        real.rmdir()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        subprocess.run(["cmd", "/c", "mklink", "/J", str(real), str(elsewhere)], check=True, capture_output=True)
        try:
            with self.assertRaises(OSError):
                self.app.restore(qid)
            self.assertEqual(list(elsewhere.iterdir()), [])
            self.assertEqual(len(self.app.quarantine_list()), 1)
        finally:
            os.rmdir(real)

    def test_changed_original_is_not_removed(self):
        path = self.root / "live.txt"
        path.write_bytes(b"before")
        real_stat = os.stat
        calls = []

        def drifting(p, *a, **k):
            st = real_stat(p, *a, **k)
            if Path(p) == path:
                calls.append(1)
                if len(calls) > 1:
                    path.write_bytes(b"after, longer")
                    st = real_stat(p, *a, **k)
            return st

        with patch.object(self.app.os, "stat", drifting):
            with self.assertRaises(OSError):
                self.app.quarantine(path)
        self.assertEqual(path.read_bytes(), b"after, longer")
        self.assertEqual(list(self.app.QDIR.iterdir()), [])

    def test_corrupt_blob_is_never_published(self):
        path = self.root / "note.txt"
        path.write_bytes(b"keep")
        qid = self.app.quarantine(path)["id"]
        blob = self.app.QDIR / (qid + ".quar")
        blob.write_bytes(b"broken")
        with self.assertRaises(OSError):
            self.app.restore(qid)
        self.assertFalse(path.exists())
        self.assertTrue(blob.exists())
        self.assertEqual(len(self.app.quarantine_list()), 1)
