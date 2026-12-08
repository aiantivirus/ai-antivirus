# -*- coding: utf-8 -*-
"""Рецензия 0.2.7, P2 №9: папки сборки закрываются до PyInstaller; открытая к концу сборки dist — без манифеста."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import subprocess
import tempfile
import unittest
from pathlib import Path

from aiav.core import acl
from aiav.service import bundle
from aiav.core import svcclient


def open_to_everyone(path):
    """Даёт «Прошедшим проверку» право изменения, как у папок на D: по умолчанию."""
    subprocess.run(["icacls", str(path), "/grant", "*S-1-5-11:(OI)(CI)M", "/Q"], check=True,
                   capture_output=True, creationflags=0x08000000)


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.me = acl.current_sid()

    def fill(self, dist):
        svc = dist / bundle.SERVICE_DIR
        svc.mkdir(parents=True)
        (svc / svcclient.EXE_NAME).write_bytes(b"service exe")
        (dist / bundle.WINDOW_EXE).write_bytes(b"window exe")
        return svc

    def test_prepare_creates_missing_dir_closed(self):
        dist = self.root / "dist"
        self.assertEqual(bundle.main(["--prepare", str(dist)]), 0)
        self.assertTrue(acl.owner_only(dist, self.me))

    def test_prepare_closes_open_dirs(self):
        dist, build = self.root / "dist", self.root / "build"
        for d in (dist, build):
            d.mkdir()
            (d / "old.txt").write_text("x", encoding="utf-8")
            open_to_everyone(d)
            self.assertFalse(acl.owner_only(d, self.me))
        self.assertEqual(bundle.main(["--prepare", str(dist), str(build)]), 0)
        for d in (dist, build):
            self.assertTrue(acl.owner_only(d, self.me), d)
            self.assertTrue(acl.owner_only(d / "old.txt", self.me, top=False), d)

    def test_open_dist_after_build_gets_no_manifest(self):
        dist = self.root / "dist"
        dist.mkdir()
        svc = self.fill(dist)
        open_to_everyone(dist)
        self.assertEqual(bundle.main([str(dist)]), 1)
        self.assertFalse((svc / bundle.MANIFEST).exists())

    def test_closed_dist_gets_manifest(self):
        dist = self.root / "dist"
        self.assertEqual(bundle.main(["--prepare", str(dist)]), 0)
        svc = self.fill(dist)
        self.assertEqual(bundle.main([str(dist)]), 0)
        self.assertTrue((svc / bundle.MANIFEST).is_file())


if __name__ == "__main__":
    unittest.main()
