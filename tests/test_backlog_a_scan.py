"""BACKLOG A1, A2, A3, A7: один набор SID, один отпечаток автозагрузки, список убранных под замком, кэш собственных
сборок без манифеста. Реестр, службу и настоящие папки данных тесты не трогают."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TI = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"  # настоящий SID TrustedInstaller


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}))


class SidTests(Base):
    def test_one_sid_set_for_installer_and_engine(self):
        from aiav.core import acl, places
        from aiav.service import svcsetup
        self.assertEqual(acl.TRUSTED_INSTALLER, TI)
        self.assertIs(svcsetup.TRUSTED, acl.TRUSTED)
        self.assertIs(svcsetup.OWNERS, acl.OWNERS)
        self.assertIn(TI, places.TRUSTED_OWNERS)

    def test_ngen_with_trustedinstaller_owner(self):
        from aiav.core import acl, places
        path = "\\".join(["C:", "Windows", "assembly", "NativeImages_v4.0.30319_64", "System", "a" * 32, "System.ni.dll"])
        with mock.patch.object(places, "windows_dirs", return_value={"win": r"c:\windows"}):
            with mock.patch.object(acl, "owner", return_value=TI):
                self.assertTrue(places.is_ngen(path))
            with mock.patch.object(acl, "owner", return_value="S-1-5-21-1-2-3-1001"):
                self.assertFalse(places.is_ngen(path))


class FingerprintTests(Base):
    def test_big_startup_file_fingerprint_matches_disable_check(self):
        from aiav.core import autorun_fix, autoruns
        d = self.root / "Startup"
        d.mkdir()
        big = d / "big.bin"
        big.write_bytes(b"A" * (5 << 20) + b"tail-1")
        with mock.patch.object(autoruns, "startup_dirs", return_value=[d]), \
                mock.patch.object(autoruns.winreg, "OpenKey", side_effect=OSError), \
                mock.patch.object(autoruns.subprocess, "run", side_effect=OSError), \
                mock.patch.object(autoruns.journal, "log"):
            items = autoruns.collect_autoruns()
        value = items["Папка автозагрузки\\big.bin"]
        seen = autorun_fix._startup_digest(value)
        head, _full = autoruns._file_digests(big)
        self.assertEqual(seen, head)  # окно без службы не скажет «файл изменился» для файла больше 4 МБ
        self.assertNotEqual(seen, hashlib.sha256(big.read_bytes()).hexdigest()[:16])


class OffListLockTests(Base):
    def test_parallel_disable_keeps_every_record(self):
        from aiav.core import autorun_admin, autorun_fix
        self.enterContext(mock.patch.object(autorun_fix, "AUTORUN_OFF", self.root / "off.json"))
        self.enterContext(mock.patch.object(autorun_fix.journal, "log"))
        self.enterContext(mock.patch.object(autorun_fix.quarantine, "quarantine_list", return_value=[]))
        self.enterContext(mock.patch.object(autorun_admin, "task_state", return_value=(True, "x" * 64)))
        self.enterContext(mock.patch.object(autorun_fix, "_task_try", return_value=True))
        real_save = autorun_fix._autorun_off_save

        def slow_save(rows, backup=True):  # расширяет окно гонки между чтением и записью списка
            time.sleep(0.05)
            real_save(rows, backup)
        self.enterContext(mock.patch.object(autorun_fix, "_autorun_off_save", slow_save))
        errors = []

        def work(i):
            try:
                autorun_fix.autorun_disable(f"Задача \\Vendor\\T{i}")
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))
        threads = [threading.Thread(target=work, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        rows = autorun_fix._autorun_off_load()
        self.assertEqual(sorted(r["ident"] for r in rows), sorted(f"task|\\vendor\\t{i}" for i in range(6)))


class OwnBuildCacheTests(Base):
    def test_no_manifest_is_cached(self):
        from aiav.core import signature
        exe = self.root / "AIAntivirus.exe"
        exe.write_bytes(b"MZ" + os.urandom(4096))
        self.enterContext(mock.patch.object(signature, "_own", {"key": None, "hashes": frozenset()}))
        self.enterContext(mock.patch.object(signature.places, "windows_dirs", return_value={"pf": str(self.root / "pf")}))
        self.enterContext(mock.patch.object(signature.sys, "frozen", True, create=True))
        self.enterContext(mock.patch.object(signature.sys, "executable", str(exe)))
        calls = []
        real = signature._sha_file
        self.enterContext(mock.patch.object(signature, "_sha_file", lambda p: calls.append(p) or real(p)))
        first = signature.own_build_hashes()
        second = signature.own_build_hashes()
        self.assertEqual(first, second)
        self.assertEqual(len(calls), 1)  # без манифеста exe не хэшируется заново на каждый вызов
        exe.write_bytes(b"MZ" + os.urandom(8192))  # exe заменили: кэш обновляется
        signature.own_build_hashes()
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
