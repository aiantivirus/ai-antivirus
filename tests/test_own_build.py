# -*- coding: utf-8 -*-
"""Собственная сборка без подписи узнаётся по отпечатку из манифеста установленной службы и не получает
признаков «нет цифровой подписи» и «упакован»; чужой файл с тем же содержимым, но другим отпечатком — получает."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiav import compat as aiav


class OwnBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pf = self.root / "pf"
        (self.pf / "AI Antivirus").mkdir(parents=True)
        self.exe = self.root / "work" / "AIAntivirus.exe"
        self.exe.parent.mkdir()
        self.exe.write_bytes(b"MZ" + os.urandom(16384))
        self.sha = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        aiav.windows_dirs()  # Program Files берётся из реестра, а не из окружения (рецензия 0.2.7, P2 №1)
        self.env = mock.patch.dict(aiav._sysdirs, pf=str(self.pf))
        self.env.start()
        self.own = mock.patch.object(aiav, "_own", {"key": None, "hashes": frozenset()})
        self.own.start()

    def tearDown(self):
        self.own.stop()
        self.env.stop()
        self.tmp.cleanup()

    def manifest(self, window, service=()):
        data = {"version": "0.2.7 beta", "window": window, "service": {f"f{i}": s for i, s in enumerate(service)}}
        (self.pf / "AI Antivirus" / "bundle-manifest.json").write_text(json.dumps(data), encoding="utf-8")

    def reasons(self):
        with mock.patch.object(aiav, "signature_info", return_value={"signed": False, "kind": "", "signer": ""}), \
                mock.patch.object(aiav, "is_excluded", return_value=False):
            return aiav.scan_file(self.exe)

    def test_unsigned_without_manifest_is_flagged(self):
        r = self.reasons()
        self.assertIn("нет цифровой подписи", r["reasons"])
        self.assertIn("упакован или зашифрован (высокая энтропия)", r["reasons"])

    def test_own_build_from_install_manifest(self):
        self.manifest(self.sha.upper())
        r = self.reasons()
        self.assertNotIn("нет цифровой подписи", r["reasons"])
        self.assertNotIn("упакован или зашифрован (высокая энтропия)", r["reasons"])
        self.assertTrue(any("Собственная сборка" in f for f in r.get("facts", [])))

    def test_service_file_hash_counts(self):
        self.manifest("0" * 64, [self.sha])
        self.assertTrue(aiav.own_build(self.sha))

    def test_changed_file_is_not_own(self):
        self.manifest(self.sha)
        self.exe.write_bytes(b"MZ" + os.urandom(16384))  # подменённая сборка — другой отпечаток
        self.assertIn("нет цифровой подписи", self.reasons()["reasons"])

    def test_garbage_manifest_values_ignored(self):
        self.manifest("not-a-hash", ["", None, 5])
        self.assertEqual(aiav.own_build_hashes(), frozenset())
        self.assertFalse(aiav.own_build(""))

    def test_manifest_change_is_picked_up(self):
        self.manifest("0" * 64)
        self.assertFalse(aiav.own_build(self.sha))
        self.manifest(self.sha, ["1" * 64, "2" * 64])  # другой размер файла — другой ключ кэша
        self.assertTrue(aiav.own_build(self.sha))


if __name__ == "__main__":
    unittest.main()
