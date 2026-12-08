"""FR-02: комплект службы сверяется с манифестом сборки в защищённой копии до остановки службы."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from aiav.service import bundle
from aiav.core import svcclient
from aiav.service import svcsetup


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dist = self.root / "dist"
        svc = self.dist / bundle.SERVICE_DIR
        (svc / "_internal").mkdir(parents=True)
        (svc / svcclient.EXE_NAME).write_bytes(b"service exe")
        (svc / "_internal" / "python312.dll").write_bytes(b"python dll")
        (self.dist / bundle.WINDOW_EXE).write_bytes(b"window exe")
        self.svc = svc
        self.data = bundle.make_manifest(self.dist)
        self.target = self.root / "PF" / "AI Antivirus"
        self.target.parent.mkdir()
        (self.root / "PFW").mkdir()
        self.open_reason = ""

    def test_clean_bundle_passes(self):
        self.assertEqual(svcsetup.verify_tree(self.svc, self.data["service"]), [])

    def test_modified_component_and_extra_file_rejected_alike(self):
        (self.svc / "_internal" / "python312.dll").write_bytes(b"evil dll")
        self.assertEqual(svcsetup.verify_tree(self.svc, self.data["service"]), ["изменён: _internal/python312.dll"])
        (self.svc / "_internal" / "python312.dll").write_bytes(b"python dll")
        (self.svc / "_internal" / "version.dll").write_bytes(b"planted")
        self.assertEqual(svcsetup.verify_tree(self.svc, self.data["service"]), ["лишний файл: _internal/version.dll"])
        (self.svc / "_internal" / "version.dll").unlink()
        (self.svc / "_internal" / "python312.dll").unlink()
        self.assertEqual(svcsetup.verify_tree(self.svc, self.data["service"]), ["нет файла: _internal/python312.dll"])

    started = True  # дошла ли подменённая служба до рабочего состояния
    trust_error = None
    declined = False  # нажал ли человек «Нет» в окне подтверждения (P2 №3)

    def answer(self, title, text):
        self.confirm_text = text
        if self.declined:
            raise svcsetup.Declined("отменено")

    def run_install(self, rename=None, installed="0.1.0", registered=True):
        """install() с подменёнными системными шагами: SCM, реестр и папка данных — тестовые адаптеры."""
        self.data_dir = self.root / "data"
        (self.data_dir / "private").mkdir(parents=True, exist_ok=True)
        self.reg_calls = []
        self.repointed = []
        self.confirm_text = None
        stop = patch.object(svcsetup, "stop_service", return_value=True)
        start = patch.object(svcsetup, "_start_quiet")
        real_rename = svcsetup._rename
        real_trust = svcsetup.trust_build
        reg = patch.object(svcsetup, "service_registered", return_value=registered)  # отдельно: with уже на пределе вложенности
        reg.start()
        self.addCleanup(reg.stop)
        with patch.object(svcsetup, "_admin", return_value=True), \
                patch.object(svcsetup, "confirm", side_effect=self.answer), \
                patch.object(svcsetup, "_own_dir", return_value=self.root / "loader"), \
                patch.object(svcsetup, "install_dir", return_value=self.target), \
                patch.object(svcsetup, "make_dir", side_effect=lambda p, sddl: Path(p).mkdir()), \
                patch.object(svcsetup, "is_protected", return_value=True), \
                patch.object(svcsetup, "source_closed", side_effect=lambda src: self.open_reason), \
                patch.object(svcsetup, "prepare_root", return_value=self.data_dir), \
                patch.object(svcsetup, "trust_build", side_effect=self.trust_error or real_trust), \
                patch.object(svcsetup, "_set_reg", side_effect=lambda v: self.reg_calls.append(dict(v))), \
                patch.object(svcsetup, "_register_and_start", side_effect=lambda *a: self.started), \
                patch.object(svcsetup, "_admin_check", return_value="канал проверен"), \
                patch.object(svcsetup, "window_dir", return_value=self.root / "PFW" / "AI Antivirus Window"), \
                patch.object(svcsetup, "_run_value", side_effect=AssertionError("настоящий HKCU\\Run в тесте")), \
                patch.object(svcsetup, "repoint_autostart", side_effect=lambda exe, note: self.repointed.append(exe)), \
                patch.object(svcsetup, "_rename", side_effect=rename or (lambda a, b, tries=40: real_rename(a, b, 1))), \
                patch.object(svcclient, "reg_value", side_effect=lambda k: {"InstallDir": "C:\\old",
                                                                            "Version": installed}.get(k, "")), \
                start as self.restarted, stop as stopped:
            try:
                svcsetup.install("0.0.0", self.svc)
            except (RuntimeError, OSError) as e:
                return stopped, e
            return stopped, None

    def leftovers(self):
        return [p.name for p in self.target.parent.iterdir() if p.name != self.target.name]

    def test_older_bundle_over_newer_service_refused(self):
        # 04.12: старое окно 0.2.0 молча откатило службу; комплект старше установленной службы не ставится
        stopped, err = self.run_install(installed="9.9.9 beta")
        self.assertIsInstance(err, RuntimeError)
        self.assertIn("более новая служба 9.9.9", str(err))
        stopped.assert_not_called()
        self.assertIsNone(self.confirm_text)
        self.assertEqual(self.leftovers(), [])

    def test_older_bundle_installs_after_the_service_was_removed(self):
        """08.12: отказ советует «откат — только через удаление службы», но версия в реестре переживает удаление,
        и отказ повторялся. Службы в Windows нет — запрет понижения не действует."""
        stopped, err = self.run_install(installed="9.9.9 beta", registered=False)
        self.assertIsNone(err)
        self.assertIsNotNone(self.confirm_text)  # человека по-прежнему спрашивают

    def test_version_compared_as_numbers(self):
        self.assertGreater(svcsetup.version_tuple("0.2.11 beta"), svcsetup.version_tuple("0.2.10 beta"))
        self.assertGreater(svcsetup.version_tuple("0.2.10 beta"), svcsetup.version_tuple("0.2.9 beta"))
        self.assertEqual(svcsetup.version_tuple(""), ())

    def test_build_0_2_10_over_installed_0_2_11_refused(self):
        # P0 (05.12): комплект 0.2.10 через установленную службу 0.2.11 не ставится, служба не тронута
        import json
        data = json.loads((self.svc / bundle.MANIFEST).read_text(encoding="utf-8"))
        data["version"] = "0.2.10 beta"
        (self.svc / bundle.MANIFEST).write_text(json.dumps(data), encoding="utf-8")
        stopped, err = self.run_install(installed="0.2.11 beta")
        self.assertIn("более новая служба 0.2.11 beta, а этот комплект — 0.2.10 beta", str(err))
        stopped.assert_not_called()
        self.assertIsNone(self.confirm_text)
        self.assertFalse(self.window_exe().exists())

    def test_same_version_reinstall_allowed(self):
        # переход с 0.2.10: вторая установка той же сборки ставит окно новым установщиком
        stopped, err = self.run_install(installed=bundle.VERSION)
        self.assertIsNone(err)
        self.assertTrue(self.window_exe().is_file())

    def test_confirm_shows_bundle_and_no_stops_service(self):
        # P2 №3: окно повышенного процесса показывает версию и отпечаток проверенного комплекта; «Нет» — ничего не тронуто
        self.declined = True
        stopped, err = self.run_install()
        self.assertIsInstance(err, svcsetup.Declined)
        stopped.assert_not_called()
        self.assertEqual(self.leftovers(), [])
        self.assertIn("Отпечаток комплекта", self.confirm_text)
        self.assertIn(str(self.svc), self.confirm_text)

    def test_tampered_bundle_refused_before_service_stops(self):
        for tamper in ("_internal/python312.dll", "_internal/extra.dll"):
            (self.svc / tamper).write_bytes(b"evil")
            stopped, err = self.run_install()
            self.assertIsNotNone(err, tamper)
            self.assertIn("служба не тронута", str(err))
            stopped.assert_not_called()
            self.assertEqual(self.leftovers(), [])
            self.assertFalse(self.target.exists())
            self.setUp()

    def test_tampered_window_refused(self):
        (self.dist / bundle.WINDOW_EXE).write_bytes(b"evil window")
        stopped, err = self.run_install()
        self.assertIn("окно программы", str(err))
        stopped.assert_not_called()

    def test_good_bundle_replaces_program_after_check(self):
        self.target.mkdir()
        (self.target / "old.txt").write_text("old", encoding="utf-8")
        stopped, err = self.run_install()
        self.assertIsNone(err)
        stopped.assert_called_once()
        self.assertTrue((self.target / svcclient.EXE_NAME).is_file())
        self.assertFalse((self.target / "old.txt").exists())
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.reg_calls[-1]["Version"], self.data.get("version") or "0.0.0")

    def window_exe(self):
        return self.root / "PFW" / "AI Antivirus Window" / bundle.WINDOW_EXE

    def test_good_bundle_installs_window_and_repoints_autostart(self):
        # 0.2.11: окно — в Program Files рядом со службой, автозапуск — туда; сверено с манифестом
        stopped, err = self.run_install()
        self.assertIsNone(err)
        self.assertEqual(self.window_exe().read_bytes(), b"window exe")
        self.assertEqual(self.repointed, [self.window_exe()])
        self.assertEqual(sorted(p.name for p in self.window_exe().parent.iterdir()),
                         sorted([bundle.WINDOW_EXE, svcsetup.SOURCE_FILE]))
        # 0.2.12: окно знает, из какой сборки его поставили — оттуда оно обновит службу
        src = json.loads((self.window_exe().parent / svcsetup.SOURCE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(Path(src["from"]), self.svc)
        self.assertRegex(src["manifest"], r"^[0-9a-f]{64}$")

    def test_window_failure_keeps_running_service(self):
        # окно — не защита: его неудача не откатывает уже работающую новую службу, но видна в отчёте
        self.old_install()
        with patch.object(svcsetup, "install_window", side_effect=OSError("файл занят")):
            stopped, err = self.run_install()
        self.assertIsNone(err)
        self.assertTrue((self.target / svcclient.EXE_NAME).is_file())
        self.assertEqual(self.repointed, [])
        log = (self.data_dir / "install.log").read_text(encoding="utf-8")
        self.assertIn("Окно программы в Program Files не поставлено: файл занят", log)

    def test_failed_service_install_does_not_touch_window(self):
        self.old_install()
        self.started = False
        stopped, err = self.run_install()
        self.assert_old_back(err)
        self.assertFalse(self.window_exe().exists())
        self.assertEqual(self.repointed, [])

    def old_install(self):
        self.target.mkdir()
        (self.target / "old.txt").write_text("old", encoding="utf-8")
        (self.root / "data" / "private").mkdir(parents=True)
        (self.root / "data" / "private" / "installed-bundle.json").write_text('{"version": "0.1.0"}', encoding="utf-8")

    def assert_old_back(self, err):
        self.assertIsInstance(err, svcsetup.InstallFailed)
        self.assertIn("возвращена прежняя версия", str(err))
        self.assertTrue((self.target / "old.txt").is_file())
        self.assertFalse((self.target / svcclient.EXE_NAME).exists())
        self.assertEqual(self.leftovers(), [])
        self.restarted.assert_called()

    def test_service_not_running_rolls_back(self):
        # FR-19: истечение ожидания запуска — не успех: прежняя версия, отпечаток и реестр возвращаются
        self.old_install()
        self.started = False
        stopped, err = self.run_install()
        self.assert_old_back(err)
        self.assertIn("не запустилась", str(err))
        self.assertEqual(self.reg_calls[-1], {"InstallDir": "C:\\old", "Version": "0.1.0"})
        self.assertEqual((self.data_dir / "private" / "installed-bundle.json").read_text(encoding="utf-8"),
                         '{"version": "0.1.0"}')
        self.assertTrue(any("Возвращена прежняя версия" in x for x in err.lines))

    def exclusions(self):
        import json
        return json.loads((self.data_dir / "private" / "exclusions.json").read_text(encoding="utf-8"))["hashes"]

    def test_rollback_removes_only_added_exclusions(self):
        # рецензия 0.2.7, P2 №7: суммы неудавшейся версии уходят из исключений, прежние остаются
        self.old_install()
        same_window = self.data["window"]
        (self.root / "data" / "private" / "exclusions.json").write_text(
            '{"paths": [], "hashes": ["%s", "%s"]}' % ("a" * 64, same_window), encoding="utf-8")
        self.started = False
        stopped, err = self.run_install()
        self.assert_old_back(err)
        self.assertEqual(self.exclusions(), ["a" * 64, same_window])
        self.assertTrue(any("убраны контрольные суммы" in x for x in err.lines))

    def test_rollback_without_old_fingerprint_removes_new_one(self):
        # рецензия 0.2.7, P2 №7: у прежней версии отпечатка не было — после отката нет и отпечатка неудавшейся
        self.old_install()
        (self.root / "data" / "private" / "installed-bundle.json").unlink()
        self.started = False
        stopped, err = self.run_install()
        self.assert_old_back(err)
        self.assertFalse((self.data_dir / "private" / "installed-bundle.json").exists())
        self.assertEqual(self.exclusions(), [])

    def test_success_keeps_new_exclusions(self):
        self.target.mkdir()
        stopped, err = self.run_install()
        self.assertIsNone(err)
        self.assertEqual(self.exclusions(), [self.data["window"], self.data["service"][svcclient.EXE_NAME]])

    def test_error_after_swap_rolls_back(self):
        self.old_install()
        self.trust_error = OSError("диск отказал")
        stopped, err = self.run_install()
        self.assert_old_back(err)
        self.assertIn("диск отказал", str(err))

    def test_copy_failure_after_stop_keeps_old_version(self):
        # FR-19: отказ при переносе новой папки после остановки службы (тестовый адаптер копирования)
        self.old_install()
        real = svcsetup._rename

        def flaky(a, b, tries=40):
            if ".stage-" in Path(a).name:
                raise OSError("файл занят")
            real(a, b, 1)
        stopped, err = self.run_install(rename=flaky)
        self.assertIn("файл занят", str(err))
        self.assertTrue((self.target / "old.txt").is_file())
        self.assertEqual(self.leftovers(), [])
        self.restarted.assert_called()

    def test_fresh_install_not_running_is_error(self):
        self.started = False
        stopped, err = self.run_install()
        self.assertIsInstance(err, svcsetup.InstallFailed)
        self.assertNotIn("возвращена", str(err))
        self.assertTrue((self.target / svcclient.EXE_NAME).is_file())

    def test_failure_report_keeps_steps(self):
        (self.root / "data").mkdir()
        err = svcsetup.InstallFailed("служба не запустилась", ["Прежняя служба остановлена."])
        with patch.object(svcclient, "reg_value", return_value=str(self.root / "data")), \
                patch.object(svcsetup, "is_protected", return_value=True):
            self.assertTrue(svcsetup.report_failure("установка службы", err))
        text = (self.root / "data" / "install.log").read_text(encoding="utf-8")
        self.assertIn("  Прежняя служба остановлена.\n  Не получилось: служба не запустилась", text)

    def test_open_build_folder_refused_before_service_stops(self):
        # Kimi FR-02: папку сборки могла менять другая учётная запись — файлы и манифест разом; ставить нельзя
        self.open_reason = "папка сборки открыта другим учётным записям"
        stopped, err = self.run_install()
        self.assertIn("служба не тронута", str(err))
        stopped.assert_not_called()
        self.assertEqual(self.leftovers(), [])

    def test_source_closed_checks_real_rights(self):
        from aiav.core import acl
        self.assertIn("открыта", svcsetup.source_closed(self.svc))  # во временной папке права наследуются
        self.assertEqual(acl.lock_dir(self.dist, acl.current_sid()), 0)
        self.assertEqual(svcsetup.source_closed(self.svc), "")

    def test_take_owner_sets_owner_when_different(self):
        from aiav.core import acl
        me = acl.current_sid()
        with patch.object(acl, "owner", return_value=acl.ADMINS),                 patch("win32security.SetNamedSecurityInfo") as setter:
            acl.take_owner(self.dist, me)
        setter.assert_called_once()
        self.assertEqual(setter.call_args.args[2], 0x1)  # OWNER_SECURITY_INFORMATION

    def test_take_owner_skips_when_already_owner(self):
        from aiav.core import acl
        me = acl.current_sid()
        with patch.object(acl, "owner", return_value=me), patch("win32security.SetNamedSecurityInfo") as setter:
            acl.take_owner(self.dist, me)
        setter.assert_not_called()

    def test_take_owner_swallows_failure(self):
        from aiav.core import acl
        me = acl.current_sid()
        with patch.object(acl, "owner", return_value=acl.ADMINS),                 patch("win32security.SetNamedSecurityInfo", side_effect=OSError("denied")):
            acl.take_owner(self.dist, me)  # не поднимает

    def test_installed_bundle_is_recorded(self):
        (self.root / "data" / "private").mkdir(parents=True)
        data = dict(self.data, _sha="f" * 64)
        lines = []
        rec = svcsetup.record_bundle(self.root / "data", data, self.svc, lines.append)
        self.assertEqual(rec["manifest"], "f" * 64)
        self.assertEqual(rec["service"], self.data["service"][svcclient.EXE_NAME])
        self.assertTrue((self.root / "data" / "private" / "installed-bundle.json").is_file())
        self.assertIn("ffffffffffffffff", lines[0])

    def test_bad_manifest_refused(self):
        (self.svc / bundle.MANIFEST).write_text('{"service": {}}', encoding="utf-8")
        stopped, err = self.run_install()
        self.assertIn("манифест", str(err))
        stopped.assert_not_called()
        shutil.rmtree(self.svc)


if __name__ == "__main__":
    unittest.main()
