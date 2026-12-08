# -*- coding: utf-8 -*-
"""Перенесённая временная папка и «Загрузки» (TEMP=D:\\Temp) считаются временными, а слишком широкие пути — нет."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import unittest
from unittest import mock

from aiav import compat as aiav


class MovedDirsTests(unittest.TestCase):
    def dirs(self, env):
        base = {"WINDIR": "C:\\Windows", "ProgramFiles": "C:\\Program Files", "USERPROFILE": "C:\\Users\\alex"}
        base.update(env)
        with mock.patch.dict(os.environ, base, clear=True), mock.patch.object(aiav, "_moved_dirs", None), \
                mock.patch("winreg.OpenKey", side_effect=OSError), mock.patch.object(aiav, "_link_or_missing", return_value=False):
            got = aiav.moved_hot_dirs()
            hot = aiav.hot_path("D:\\Temp\\x-run.exe")
            risky = aiav.risky_path("D:\\TEMP\\a.ps1")
        return got, hot, risky

    def test_moved_temp_is_hot(self):
        got, hot, risky = self.dirs({"TEMP": "D:\\Temp", "TMP": "D:\\Temp\\"})
        self.assertEqual(got, ("d:\\temp\\",))
        self.assertTrue(hot)
        self.assertTrue(risky)

    def test_wide_paths_ignored(self):
        for wide in ("D:\\", "C:\\Windows", "C:\\Windows\\System32", "C:\\Program Files", "C:\\Users\\alex",
                     "C:\\Users", "%TEMP%", "\\\\server\\share"):
            got, hot, _ = self.dirs({"TEMP": wide})
            self.assertEqual(got, (), wide)
            self.assertFalse(hot, wide)

    def test_default_places_still_match(self):
        self.dirs({})
        self.assertTrue(aiav.hot_path("C:\\Users\\alex\\AppData\\Local\\Temp\\a.exe"))
        self.assertTrue(aiav.hot_path("C:\\Users\\alex\\Downloads\\a.exe"))
        self.assertFalse(aiav.hot_path("C:\\Program Files\\App\\a.exe"))


class FakeKey:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class ServiceSeesUserDirsTests(unittest.TestCase):
    """Служба работает от имени системы: перенесённую TEMP пользователя она берёт из его раздела HKEY_USERS."""
    SID = "S-1-5-21-1-2-3-1001"

    def registry(self):
        import winreg
        users, hklm, hkcu = "HKU", "HKLM", "HKCU"
        values = {
            (users, self.SID + "\\Environment"): {"TEMP": "D:\\Temp", "TMP": "%USERPROFILE%\\AppData\\Local\\Temp"},
            (users, self.SID + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"):
                {"{374DE290-123F-4565-9164-39C4925E467B}": "%USERPROFILE%\\Downloads"},
            (hklm, aiav.PROFILES_KEY + "\\" + self.SID): {"ProfileImagePath": "C:\\Users\\bob"},
        }
        subkeys = {(users, ""): [self.SID, self.SID + "_Classes", "S-1-5-18"]}
        roots = {winreg.HKEY_USERS: users, winreg.HKEY_LOCAL_MACHINE: hklm, winreg.HKEY_CURRENT_USER: hkcu}

        def open_key(root, sub, *a):
            path = (roots.get(root, getattr(root, "path", (None,))[0]), sub)
            if path not in values and path not in subkeys:
                raise OSError("нет раздела")
            return FakeKey(path)

        def query(k, name):
            try:
                return values[k.path][name], 1
            except KeyError:
                raise OSError("нет значения")

        return [mock.patch("winreg.OpenKey", side_effect=open_key),
                mock.patch("winreg.QueryValueEx", side_effect=query),
                mock.patch("winreg.QueryInfoKey", side_effect=lambda k: (len(subkeys[k.path]), 0, 0)),
                mock.patch("winreg.EnumKey", side_effect=lambda k, i: subkeys[k.path][i])]

    def test_user_hive_temp_and_profile_expansion(self):
        env = {"WINDIR": "C:\\Windows", "USERPROFILE": "C:\\Windows\\system32\\config\\systemprofile"}
        patches = self.registry()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(aiav, "_moved_dirs", None), \
                mock.patch.object(aiav, "_link_or_missing", return_value=False):
            for p in patches:
                p.start()
            try:
                got = aiav.moved_hot_dirs()
            finally:
                for p in patches:
                    p.stop()
        # %USERPROFILE% раскрыт профилем пользователя, а не профилем системы
        self.assertEqual(got, ("c:\\users\\bob\\appdata\\local\\temp\\", "c:\\users\\bob\\downloads\\", "d:\\temp\\"))

    def test_service_targets_adds_moved_dir_once(self):
        with mock.patch.object(aiav, "moved_hot_dirs", return_value=("d:\\temp\\", "c:\\windows\\temp\\sub\\")), \
                mock.patch("winreg.OpenKey", side_effect=OSError), mock.patch("os.path.isdir", return_value=True), \
                mock.patch.dict(os.environ, {"WINDIR": "C:\\Windows", "PROGRAMDATA": "C:\\ProgramData"}):
            got = [str(p).lower() for p in aiav.service_targets()]
        self.assertIn("d:\\temp", got)
        self.assertNotIn("c:\\windows\\temp\\sub", got)  # уже внутри C:\Windows\Temp

    def test_watcher_add_dirs(self):
        w = aiav.Watcher(["C:\\A"], lambda r: None)
        started = []
        with mock.patch.object(w, "_open", side_effect=lambda d: None if d == "E:\\Gone" else 7), \
                mock.patch.object(w, "_listen", side_effect=lambda d, h, g=0: started.append((d, h))), \
                mock.patch.object(aiav, "log"):
            added = w.add_dirs(["c:\\a", "D:\\Temp", "E:\\Gone"])
            import time
            time.sleep(0.1)
            again = w.add_dirs(["D:\\TEMP"])
        self.assertEqual(added, ["D:\\Temp", "E:\\Gone"])
        self.assertEqual(again, [])
        self.assertEqual(w.live.get("D:\\Temp"), 7)
        self.assertIn("E:\\Gone", w.lost)
        self.assertEqual(sorted(started), [("D:\\Temp", 7), ("E:\\Gone", None)])

    def test_watcher_drops_unnamed_dirs(self):
        """Рецензия 0.2.7, P2 №2: папку, которой больше нет среди названных, служба снимает со слежения."""
        w = aiav.Watcher(["C:\\A", "D:\\Temp", "E:\\Gone"], lambda r: None)
        w.live.update({"C:\\A": 1, "D:\\Temp": 2})
        w.lost["E:\\Gone"] = 1.0
        cancelled = []
        with mock.patch.object(w, "_cancel", side_effect=cancelled.append), mock.patch.object(aiav, "log"):
            gone = w.drop_dirs(["c:\\a"])
        self.assertEqual(gone, ["D:\\Temp", "E:\\Gone"])
        self.assertEqual(w.dirs, ["C:\\A"])
        self.assertEqual(cancelled, [2])
        self.assertEqual(w.lost, {})  # удалённая папка больше не держит статус «частично»
        self.assertFalse(w._alive("D:\\Temp", 0))
        self.assertTrue(w._alive("C:\\A", 0))


class LinkAndForeignProfileTests(unittest.TestCase):
    """Рецензия 0.2.7, P2 №2: TEMP через точку соединения или в чужой профиль не становится папкой слежения."""

    def test_junction_in_chain(self):
        import subprocess
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as t:
            real, j = Path(t) / "real", Path(t) / "j"
            (real / "sub").mkdir(parents=True)
            subprocess.run(["cmd", "/c", "mklink", "/J", str(j), str(real)], check=True, capture_output=True)
            try:
                self.assertFalse(aiav._link_or_missing(str(real / "sub").lower()))
                self.assertTrue(aiav._link_or_missing(str(j / "sub").lower()))
                self.assertTrue(aiav._link_or_missing(str(j).lower()))
                self.assertTrue(aiav._link_or_missing(str(Path(t) / "nope").lower()))  # папки нет
                self.assertEqual(aiav._narrow_dir(str(j / "sub")), "")
                self.assertEqual(aiav._narrow_dir(str(real / "sub")), os.path.normpath(str(real / "sub")).lower())
            finally:
                os.rmdir(j)

    def test_foreign_profile(self):
        with mock.patch.object(aiav, "_link_or_missing", return_value=False):
            self.assertEqual(aiav._narrow_dir("C:\\Users\\other\\Downloads", "C:\\Users\\alex"), "")
            self.assertEqual(aiav._narrow_dir("C:\\Users\\alexx\\Temp", "C:\\Users\\alex"), "")
            self.assertEqual(aiav._narrow_dir("C:\\Users\\Alex\\AppData\\Local\\Temp", "C:\\Users\\alex\\"),
                             "c:\\users\\alex\\appdata\\local\\temp")
            self.assertEqual(aiav._narrow_dir("D:\\Temp", "C:\\Users\\alex"), "d:\\temp")


if __name__ == "__main__":
    unittest.main()
