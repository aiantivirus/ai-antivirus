"""0.2.12: окно из Program Files находит сборку для установки службы — по source.json рядом с собой или по выбору
человека; программа из папки сборки получает права администратора только из закрытой папки."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiav.service import bundle
from aiav.core import svcclient
from aiav.service import svcsetup
from aiav.window import webui

EXE = svcclient.EXE_NAME


class BundleSourceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dist = self.root / "build" / "dist"
        self.svc = self.dist / "AIAntivirusService"
        self.svc.mkdir(parents=True)
        (self.svc / EXE).write_bytes(b"service exe")
        (self.dist / bundle.WINDOW_EXE).write_bytes(b"window exe")
        bundle.make_manifest(self.dist)
        self.pf = self.root / "PF" / svcclient.WINDOW_DIR
        self.pf.mkdir(parents=True)
        (self.pf / bundle.WINDOW_EXE).write_bytes(b"window exe")
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(sys, "executable", str(self.pf / bundle.WINDOW_EXE)))
        self.enterContext(patch.dict(webui._source, clear=True))

    def record(self):
        lines = []
        svcsetup.record_source(self.pf / bundle.WINDOW_EXE, self.svc, {"version": "0.2.12 beta", "_sha": "a" * 64},
                               lines.append)
        return lines

    def test_installed_window_finds_recorded_bundle(self):
        self.record()
        self.assertEqual(webui.installer_path(), self.svc / EXE)
        with patch.object(svcsetup, "source_closed", return_value=""):
            info = webui.bundle_info()
        self.assertEqual((info["found"], Path(info["path"]), info["problem"]), (True, self.dist, ""))
        self.assertEqual(info["version"], bundle.VERSION)

    def test_recorded_path_survives_removal_of_window_folder(self):
        self.record()
        webui.recorded_source()  # run() читает его при запуске
        (self.pf / svcsetup.SOURCE_FILE).unlink()  # удаление службы убрало папку окна
        self.assertEqual(webui.installer_path(), self.svc / EXE)

    def test_long_running_window_sees_the_newer_record(self):
        """08.12: окно, запущенное до двух обновлений службы, ставило сборку, с которой стартовало."""
        self.record()
        self.assertEqual(webui.installer_path(), self.svc / EXE)
        newer = self.root / "build2" / "dist" / "AIAntivirusService"
        newer.mkdir(parents=True)
        svcsetup.record_source(self.pf / bundle.WINDOW_EXE, newer, {"version": "0.2.99 beta", "_sha": "b" * 64},
                               lambda line: None)  # установщик обновил службу при работающем окне
        self.assertEqual(webui.installer_path(), newer / EXE)

    def test_window_older_than_service(self):
        with patch.object(webui, "VERSION", "0.2.14 beta"):
            self.assertTrue(webui.window_older("0.2.16 beta"))
            self.assertFalse(webui.window_older("0.2.14 beta"))
            self.assertFalse(webui.window_older("0.2.9 beta"))
            self.assertFalse(webui.window_older(""))

    def test_old_window_does_not_start_installer_with_its_old_bundle(self):
        """Понятный отказ до запроса Windows: служба новее окна и его сборки."""
        self.record()
        api = webui.Api.__new__(webui.Api)
        with patch.object(webui, "VERSION", "0.2.14 beta"), patch.object(svcclient, "state", return_value=("running", 1)), \
                patch.object(svcclient, "reg_value", side_effect=lambda k: {"Version": "0.2.16 beta"}.get(k, "")), \
                patch.object(webui, "bundle_info", return_value={"version": "0.2.14 beta", "found": True}), \
                patch.object(webui, "run_elevated", side_effect=AssertionError("установщик не должен запускаться")):
            r = api.service_setup("install")
        self.assertFalse(r["started"])
        self.assertIn("старее службы", r["error"])
        self.assertIn("откройте заново", r["error"])

    def test_no_record_no_installer(self):
        info = webui.bundle_info()
        self.assertFalse(info["found"])

    def test_window_from_dist_uses_its_own_bundle(self):
        self.record()
        with patch.object(sys, "executable", str(self.dist / bundle.WINDOW_EXE)):
            webui._source.clear()
            self.assertEqual(webui.installer_path(), self.svc / EXE)

    def test_pick_dist_or_service_folder(self):
        self.assertIsNone(webui.pick_bundle(self.dist))
        self.assertEqual(webui.installer_path(), self.svc / EXE)
        webui._source.clear()
        self.assertIsNone(webui.pick_bundle(self.svc))
        self.assertEqual(webui.installer_path(), self.svc / EXE)

    def test_pick_wrong_folder_refused(self):
        self.assertIn("нет программы службы", webui.pick_bundle(self.root))
        (self.svc / svcsetup.MANIFEST).unlink()
        self.assertIn("манифест", webui.pick_bundle(self.dist))
        self.assertNotIn("picked", webui._source)

    def test_unreadable_build_folder_left_to_service(self):
        # папку сборки закрыл другой пользователь: окно её не читает, но и не падает — ставить будет служба
        self.record()
        real_stat = webui.os.stat

        def stat(p, *a, **k):
            if str(p).startswith(str(self.dist)):
                raise PermissionError(13, "Отказано в доступе", str(p))
            return real_stat(p, *a, **k)
        with patch.object(webui.os, "stat", side_effect=stat):
            info = webui.bundle_info()
            self.assertTrue(info["found"])
            self.assertIn("не читается", info["problem"])
            webui._source.clear()
            self.assertIsNone(webui.pick_bundle(self.dist))
            self.assertEqual(webui._source["picked"], str(self.svc))

    def test_open_build_folder_not_elevated(self):
        # служба не стоит: права администратора получила бы программа из папки сборки — только из закрытой
        self.record()
        api = webui.Api()
        with patch.object(webui, "trusted_installer", return_value=None), \
                patch.object(svcsetup, "source_closed", return_value="папка сборки открыта другим учётным записям"), \
                patch.object(webui, "run_elevated") as elevated:
            r = api.service_setup("install")
        self.assertEqual(r, {"started": False, "error": "папка сборки открыта другим учётным записям"})
        elevated.assert_not_called()

    def test_trusted_service_installs_from_recorded_bundle(self):
        self.record()
        api = webui.Api()
        trusted = self.root / "PF" / "AI Antivirus" / EXE
        trusted.parent.mkdir()
        trusted.write_bytes(b"installed service")
        with patch.object(webui, "trusted_installer", return_value=trusted), \
                patch.object(webui, "run_elevated", return_value="запрос Windows отклонён") as elevated:
            api.service_setup("install")
        elevated.assert_called_once_with(trusted, ["--install", "--from", str(self.svc), "--quiet"])


if __name__ == "__main__":
    unittest.main()
