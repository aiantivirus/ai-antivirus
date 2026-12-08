"""0.2.11: окно работает из Program Files — его ставит установщик службы, автозапуск указывает туда,
а окно из папки сборки той же версии передаёт работу поставленному."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiav.core import acl
from aiav import compat as aiav
from aiav.core import svcclient
from aiav.service import svcsetup
from aiav.window import startup

EXE = "AIAntivirus.exe"


class InstallWindowTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.root / "dist" / "AIAntivirusService"
        self.src.mkdir(parents=True)
        (self.src.parent / EXE).write_bytes(b"new window")
        self.digest = acl.file_sha(self.src.parent / EXE)
        self.folder = self.root / "PF" / svcclient.WINDOW_DIR
        self.folder.parent.mkdir()
        self.lines = []
        self.enterContext(patch.object(svcsetup, "window_dir", return_value=self.folder))
        self.enterContext(patch.object(svcsetup, "make_dir", side_effect=lambda p, sddl: Path(p).mkdir()))
        self.protected = True
        self.enterContext(patch.object(svcsetup, "is_protected", side_effect=lambda p, private=False: self.protected))

    def install(self):
        return svcsetup.install_window(self.src, self.digest, self.lines.append)

    def names(self):
        return sorted(p.name for p in self.folder.iterdir())

    def test_first_install(self):
        exe = self.install()
        self.assertEqual(exe, self.folder / EXE)
        self.assertEqual(exe.read_bytes(), b"new window")
        self.assertEqual(self.names(), [EXE])
        self.assertIn("сверено с манифестом", self.lines[-1])

    def test_update_replaces_old_and_cleans_leftovers(self):
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"old window")
        (self.folder / f"{EXE}.old-77").write_bytes(b"older window, was running")
        self.install()
        self.assertEqual((self.folder / EXE).read_bytes(), b"new window")
        self.assertEqual(self.names(), [EXE])

    def test_leftover_folder_of_removed_window_cleaned(self):
        old = self.folder.with_name(svcclient.WINDOW_DIR + ".old-26736")
        old.mkdir()
        (old / EXE).write_bytes(b"window of removed service")
        other = self.folder.with_name(svcclient.WINDOW_DIR + ".old-notmine")
        other.mkdir()
        self.install()
        self.assertFalse(old.exists())
        self.assertTrue(other.exists())

    def test_running_old_window_moved_aside(self):
        # файл работающего окна Windows даёт переименовать, но не удалить: он остаётся до следующей установки
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"old window")
        real_unlink = Path.unlink

        def busy(p, missing_ok=False):
            if ".old-" in p.name:
                raise PermissionError("занят")
            return real_unlink(p, missing_ok=missing_ok)
        with patch.object(Path, "unlink", busy):
            self.install()
        self.assertEqual((self.folder / EXE).read_bytes(), b"new window")
        self.assertEqual(len([n for n in self.names() if ".old-" in n]), 1)
        self.install()  # следующая установка той же сборки убирает остаток
        self.assertEqual(self.names(), [EXE])

    def test_same_build_not_copied_again(self):
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"new window")
        with patch.object(svcsetup.shutil, "copyfile") as copy:
            self.install()
        copy.assert_not_called()
        self.assertIn("уже стоит", self.lines[-1])

    def test_copy_not_matching_manifest_refused(self):
        # окно в dist подменили после сверки комплекта: копия в Program Files не совпадёт — старое окно на месте
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"old window")
        (self.src.parent / EXE).write_bytes(b"evil window")
        with self.assertRaisesRegex(RuntimeError, "не совпала с манифестом"):
            self.install()
        self.assertEqual((self.folder / EXE).read_bytes(), b"old window")
        self.assertEqual(self.names(), [EXE])

    def test_unsafe_folder_set_aside(self):
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"planted")
        states = iter([False, True, True])
        with patch.object(svcsetup, "is_protected", side_effect=lambda p, private=False: next(states)):
            self.install()
        self.assertEqual((self.folder / EXE).read_bytes(), b"new window")
        aside = [p for p in self.folder.parent.iterdir() if p.name.startswith(svcclient.WINDOW_DIR + "-old-")]
        self.assertEqual(len(aside), 1)
        self.assertEqual((aside[0] / EXE).read_bytes(), b"planted")


class AutostartValueTests(unittest.TestCase):
    exe = Path("C:/Program Files/AI Antivirus Window/AIAntivirus.exe")

    def test_old_window_paths_repointed(self):
        for old in ('"C:\\dev\\ai-antivirus\\dist\\AIAntivirus.exe" --watch',
                    '"C:\\Users\\someone\\kits\\ai-antivirus-0.2.10\\dist\\AIAntivirus.exe" --watch'):
            self.assertEqual(svcsetup.autostart_value(old, self.exe), f'"{self.exe}" --watch', old)

    def test_left_alone(self):
        for old in ("", None, '"C:\\Tools\\other.exe" --watch', '"C:\\x\\AIAntivirus.exe" --scan',
                    '"C:\\Python312\\python.exe" "C:\\dev\\ai-antivirus\\aiav.py" --watch', f'"{self.exe}" --watch'):
            self.assertIsNone(svcsetup.autostart_value(old, self.exe), old)

    def test_repoint_writes_only_when_needed(self):
        store = {"v": '"C:\\dev\\ai-antivirus\\dist\\AIAntivirus.exe" --watch'}

        def run_value(value=None, delete=False):
            if value is not None:
                store["v"] = value
            return store["v"]
        lines = []
        with patch.object(svcsetup, "_run_value", side_effect=run_value):
            svcsetup.repoint_autostart(self.exe, lines.append)
            self.assertEqual(store["v"], f'"{self.exe}" --watch')
            svcsetup.repoint_autostart(self.exe, lines.append)
        self.assertEqual(len(lines), 1)

    def test_autostart_off_stays_off(self):
        calls = []
        with patch.object(svcsetup, "_run_value", side_effect=lambda value=None, delete=False: calls.append(value) or ""):
            svcsetup.repoint_autostart(self.exe, [].append)
        self.assertEqual(calls, [None])  # только чтение


class RemoveWindowTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / svcclient.WINDOW_DIR
        self.folder.mkdir()
        (self.folder / EXE).write_bytes(b"window")
        self.enterContext(patch.object(svcsetup, "window_dir", return_value=self.folder))

    def run_remove(self, run):
        store = {"v": run, "deleted": False}

        def run_value(value=None, delete=False):
            if delete:
                store["deleted"] = True
            return store["v"]
        lines = []
        with patch.object(svcsetup, "_run_value", side_effect=run_value):
            svcsetup.remove_window(lines.append)
        return store["deleted"], lines

    def test_removes_folder_and_its_autostart(self):
        deleted, lines = self.run_remove(f'"{self.folder / EXE}" --watch')
        self.assertTrue(deleted)
        self.assertFalse(self.folder.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_running_window_reported_not_claimed_deleted(self):
        # 05.12: окно ещё работало, папку переименовали, а файл остался — отчёт не должен говорить «удалена»
        with patch.object(svcsetup.shutil, "rmtree"):
            deleted, lines = self.run_remove("")
        left = [p.name for p in self.root.iterdir()]
        self.assertEqual(len(left), 1)
        self.assertTrue(left[0].startswith(svcclient.WINDOW_DIR + ".old-"))
        self.assertIn("остался", lines[-1])

    def test_other_autostart_kept(self):
        deleted, lines = self.run_remove('"C:\\dev\\ai-antivirus\\dist\\AIAntivirus.exe" --watch')
        self.assertFalse(deleted)
        self.assertFalse(self.folder.exists())


class WindowSideTests(unittest.TestCase):
    """Окно: автозапуск — на Program Files; копия той же сборки из dist передаёт работу поставленной."""
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.installed = self.root / "PF" / EXE
        self.installed.parent.mkdir()
        self.installed.write_bytes(b"build 1")
        self.dist = self.root / "dist" / EXE
        self.dist.parent.mkdir()
        self.dist.write_bytes(b"build 1")
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(sys, "executable", str(self.dist)))
        self.enterContext(patch.object(aiav, "installed_window", return_value=self.installed))
        self.enterContext(patch.object(startup, "installed_version", return_value=""))
        self.enterContext(patch.object(startup.journal, "log", lambda *a, **k: None))
        self.popen = self.enterContext(patch.object(aiav.subprocess, "Popen"))

    def test_autostart_points_to_program_files(self):
        self.assertEqual(aiav.autostart_command(), f'"{self.installed}" --watch')
        with patch.object(aiav, "installed_window", return_value=None):
            self.assertEqual(aiav.autostart_command(), f'"{self.dist}" --watch')

    def test_same_build_hands_off(self):
        self.assertTrue(aiav.hand_off_to_installed(["--watch"]))
        args, kw = self.popen.call_args
        self.assertEqual(args[0], [str(self.installed), "--watch"])
        self.assertEqual(kw["env"]["PYINSTALLER_RESET_ENVIRONMENT"], "1")

    def test_other_build_runs_itself(self):
        self.dist.write_bytes(b"build 2, not installed yet")
        self.assertFalse(aiav.hand_off_to_installed(["--watch"]))
        self.popen.assert_not_called()

    def test_build_older_than_installed_service_hands_off(self):
        """08.12: окно 0.2.10 из забытой dist открывалось с ярлыка при установленной службе 0.2.16."""
        self.dist.write_bytes(b"old build from a forgotten dist")
        with patch.object(startup, "installed_version", return_value="99.0.0 beta"):
            self.assertTrue(aiav.hand_off_to_installed([]))            # ярлык: запуск без ключей
            self.assertEqual(self.popen.call_args[0][0], [str(self.installed)])
            self.assertTrue(aiav.hand_off_to_installed(["--watch"]))   # старая запись автозапуска
            self.popen.reset_mock()
            for mode in (["--selftest"], ["--clicktest"], ["--uitest"], ["--update"]):
                self.assertFalse(aiav.hand_off_to_installed(mode), mode)  # режимы проверки работают сами
            self.popen.assert_not_called()

    def test_build_not_older_than_installed_service_runs_itself(self):
        self.dist.write_bytes(b"fresh build before install")
        for have in ("0.0.1 beta", "", "без чисел"):
            with patch.object(startup, "installed_version", return_value=have):
                self.assertFalse(aiav.hand_off_to_installed([]), have)
                self.assertFalse(aiav.hand_off_to_installed(["--watch"]), have)
        self.popen.assert_not_called()

    def test_older_build_without_installed_window_runs_itself(self):
        self.dist.write_bytes(b"old build")
        with patch.object(startup, "installed_version", return_value="99.0.0 beta"), \
                patch.object(aiav, "installed_window", return_value=None):
            self.assertFalse(aiav.hand_off_to_installed([]))
        self.popen.assert_not_called()

    def test_failed_launch_runs_itself(self):
        self.popen.side_effect = FileNotFoundError(2, "нет файла")
        self.assertFalse(aiav.hand_off_to_installed(["--watch"]))

    def test_no_hand_off_without_watch_or_when_installed(self):
        self.assertFalse(aiav.hand_off_to_installed([]))
        self.assertFalse(aiav.hand_off_to_installed(["--clicktest"]))
        with patch.object(sys, "executable", str(self.installed)):
            self.assertFalse(aiav.hand_off_to_installed(["--watch"]))
        with patch.object(aiav, "installed_window", return_value=None):
            self.assertFalse(aiav.hand_off_to_installed(["--watch"]))
        self.popen.assert_not_called()


class InstalledWindowTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / EXE).write_bytes(b"w")

    def test_protected_folder_only(self):
        with patch.object(svcclient, "window_dir", return_value=str(self.root)):
            with patch.object(svcsetup, "is_protected", return_value=True):
                self.assertEqual(aiav.installed_window(), self.root / EXE)
            with patch.object(svcsetup, "is_protected", return_value=False):
                self.assertIsNone(aiav.installed_window())
        with patch.object(svcclient, "window_dir", return_value=""):
            self.assertIsNone(aiav.installed_window())

    def test_window_dir_next_to_service(self):
        with patch.object(svcclient, "reg_value", return_value="C:\\Program Files\\AI Antivirus"):
            self.assertEqual(svcclient.window_dir(), "C:\\Program Files\\AI Antivirus Window")
        with patch.object(svcclient, "reg_value", return_value=""):
            self.assertEqual(svcclient.window_dir(), "")


if __name__ == "__main__":
    unittest.main()
