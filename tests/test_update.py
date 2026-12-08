"""Обновление программы, сторона окна: проверка раз в сутки, скачивание и проверка комплекта, кнопка «установить».
Сети нет (заглушки), ничего не ставится и не требует повышения прав."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import io
import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from aiav.core import cloud, release_key, sigverify
from aiav.core import svcclient
from aiav.service import bundle
from aiav.window import update, webui
from tests.test_release_sign import GOOD, Keys

EXE = svcclient.EXE_NAME
HOUR = 3600


def build_dist(folder, version="1.0.0", window=b"window exe"):
    """Папка вида dist с манифестом сборки; в манифесте — заданная версия."""
    dist = Path(folder)
    svc = dist / "AIAntivirusService"
    (svc / "lib").mkdir(parents=True)
    (svc / EXE).write_bytes(b"service exe")
    (svc / "lib" / "x.dll").write_bytes(b"dll")
    (dist / bundle.WINDOW_EXE).write_bytes(window)
    data = bundle.make_manifest(dist)
    data["version"] = version
    (svc / bundle.MANIFEST).write_text(json.dumps(data), encoding="utf-8")
    return dist


def zip_dist(dist, extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(Path(dist).rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(dist).as_posix())
        for name, content in (extra or {}).items():
            z.writestr(name, content)
    return buf.getvalue()


class UpdateBase(Keys, unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(release_key, "PUBLIC_KEY", self.pub))
        self.enterContext(patch.object(update, "ROOT", self.tmp / "updates"))
        self.enterContext(patch.object(update, "STATE", self.tmp / "update.json"))
        update.PROGRESS.update(stage="idle", done=0, total=0, error="", version="")

    def release(self, zbytes, **changes):
        bundle_entry = {"urls": ["https://bad.example/b.zip", "https://mirror.example/b.zip"],
                        "sha256": hashlib.sha256(zbytes).hexdigest(), "size": len(zbytes)}
        return self.signed(bundle=bundle_entry, **changes)

    def fake_fetch(self, zbytes, calls=None):
        def fetch(url, dest, budget=0, on_progress=None, **kw):
            if calls is not None:
                calls.append(url)
            if "bad.example" in url:
                raise OSError("зеркало лежит")
            Path(dest).write_bytes(zbytes)
            if on_progress:
                on_progress(len(zbytes), len(zbytes))
            return True, len(zbytes)
        return fetch

    def left_over(self):
        root = self.tmp / "updates"
        return sorted(p.name for p in root.iterdir()) if root.exists() else []


class CheckTests(UpdateBase):
    def test_disabled_without_key(self):
        with patch.object(release_key, "PUBLIC_KEY", ""):
            got = update.check(fetch=lambda ch: self.fail("сеть при пустом ключе"))
        self.assertEqual(got["state"], "disabled")
        self.assertIn("ключа", got["error"])

    def test_available_none_and_error(self):
        man = self.signed()
        got = update.check(now=1000, current="0.2.17 beta", fetch=lambda ch: man)
        self.assertEqual((got["state"], got["version"], got["notes"]["en"]), ("available", "1.0.0", "What is new"))
        got = update.check(now=1000, current="1.0.0", force=True, fetch=lambda ch: man)
        self.assertEqual(got["state"], "none")

        def boom(ch):
            raise cloud.CloudError("нет связи")
        got = update.check(now=1000, force=True, fetch=boom)
        self.assertEqual((got["state"], got["error"]), ("error", "нет связи"))

    def test_too_old_for_min_from(self):
        got = update.check(now=1, current="0.2.16", fetch=lambda ch: self.signed())
        self.assertEqual(got["state"], "error")
        self.assertIn("0.2.17", got["error"])

    def test_throttle_24h(self):
        calls = []

        def fetch(ch):
            calls.append(ch)
            return self.signed()
        t0 = 1_000_000
        self.assertEqual(update.check(now=t0, current="0.2.17", fetch=fetch)["state"], "available")
        again = update.check(now=t0 + 23 * HOUR, current="0.2.17", fetch=fetch)
        self.assertEqual((again["state"], again["version"], len(calls)), ("available", "1.0.0", 1))
        # после установки та же запись без сети даёт «нового нет»
        self.assertEqual(update.check(now=t0 + HOUR, current="1.0.0", fetch=fetch)["state"], "none")
        self.assertEqual(len(calls), 1)
        update.check(now=t0 + 25 * HOUR, current="0.2.17", fetch=fetch)
        self.assertEqual(len(calls), 2)

    def test_throttle_remembers_error_and_rejects_forged_cache(self):
        calls = []

        def boom(ch):
            calls.append(1)
            raise cloud.CloudError("сервер лежит")
        update.check(now=100, fetch=boom)
        got = update.check(now=100 + HOUR, fetch=boom)
        self.assertEqual((got["state"], len(calls)), ("error", 1))
        # подделанное кэшированное сообщение: подпись не сойдётся, сервер спросят заново
        update.check(now=5, force=True, current="0.2.17", fetch=lambda ch: self.signed())
        state = json.loads((self.tmp / "update.json").read_text(encoding="utf-8"))
        state["manifest"]["bundle"]["urls"] = ["https://evil.example/x.zip"]
        (self.tmp / "update.json").write_text(json.dumps(state), encoding="utf-8")
        self.assertIsNone(update.cached_manifest())
        asked = []
        update.check(now=6, current="0.2.17", fetch=lambda ch: asked.append(1) or self.signed())
        self.assertEqual(asked, [1])


class DownloadTests(UpdateBase):
    def make(self, **dist_kw):
        self.n = getattr(self, "n", 0) + 1
        dist = build_dist(self.tmp / f"src{self.n}", **dist_kw)
        return dist, zip_dist(dist)

    def run_download(self, zbytes, man=None, calls=None, **kw):
        man = man or self.release(zbytes)
        return update.download(man, fetch=self.fake_fetch(zbytes, calls), **kw)

    def test_happy_path(self):
        dist, z = self.make()
        seen, calls = [], []
        got = self.run_download(z, calls=calls, on_progress=lambda d, t: seen.append((d, t)))
        self.assertTrue(got["ok"], got["error"])
        self.assertEqual(Path(got["source"]), self.tmp / "updates" / "1.0.0" / "AIAntivirusService")
        self.assertEqual(calls, ["https://bad.example/b.zip", "https://mirror.example/b.zip"])  # зеркала по порядку
        self.assertTrue(seen)
        self.assertEqual(update.ready_source(), got["source"])
        self.assertEqual(update.progress()["stage"], "ready")
        self.assertEqual(self.left_over(), ["1.0.0"])  # zip убран, обломков нет
        from aiav.service import svcsetup
        self.assertEqual(svcsetup.source_closed(got["source"]), "")

    def test_ready_bundle_is_not_downloaded_again(self):
        dist, z = self.make()
        self.assertTrue(self.run_download(z)["ok"])
        calls = []
        self.assertTrue(self.run_download(z, calls=calls)["ok"])
        self.assertEqual(calls, [])

    def test_old_versions_are_cleaned(self):
        root = self.tmp / "updates"
        (root / "0.9.0" / "x").mkdir(parents=True)
        (root / "0.9.0.zip").write_bytes(b"old")
        (root / "1.0.0.tmp-1").mkdir()
        dist, z = self.make()
        self.assertTrue(self.run_download(z)["ok"])
        self.assertEqual(self.left_over(), ["1.0.0"])

    def test_hash_and_size_mismatch(self):
        dist, z = self.make()
        man = self.release(z)
        man["bundle"]["sha256"] = "b" * 64
        man["sig"] = __import__("tools.release_sign", fromlist=["x"]).sign_bytes(self.key, sigverify.canonical(man))
        got = self.run_download(z, man=man)
        self.assertFalse(got["ok"])
        self.assertIn("контрольная сумма", got["error"])
        self.assertEqual(self.left_over(), [])
        self.assertEqual(update.progress()["stage"], "error")

    def test_unsigned_manifest_is_refused(self):
        dist, z = self.make()
        man = self.release(z)
        man["version"] = "1.0.1"
        got = self.run_download(z, man=man)
        self.assertFalse(got["ok"])
        self.assertEqual(self.left_over(), [])

    def test_zip_slip_and_extra_entries(self):
        dist, z = self.make()
        cases = {
            "parent": {"..\\evil.txt": b"x"},
            "parent-posix": {"AIAntivirusService/../../evil.txt": b"x"},
            "absolute": {"/evil.txt": b"x"},
            "drive": {"C:/evil.txt": b"x"},
            "backslash-abs": {"\\evil.txt": b"x"},
            "stream": {"AIAntivirusService/a.txt:evil": b"x"},
            "extra-top": {"README.txt": b"x"},
            "exe-as-dir": {"AIAntivirus.exe/x": b"x"},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                bad = zip_dist(dist, extra=extra)
                got = self.run_download(bad)
                self.assertFalse(got["ok"])
                self.assertEqual(self.left_over(), [])
                self.assertFalse((self.tmp / "evil.txt").exists())

    def test_symlink_and_encrypted_members(self):
        dist, _ = self.make()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            info = zipfile.ZipInfo("AIAntivirusService/link")
            info.external_attr = 0o120777 << 16
            z.writestr(info, "target")
        got = self.run_download(buf.getvalue())
        self.assertFalse(got["ok"])
        self.assertIn("ссылка", got["error"])

    def test_not_a_zip_and_bomb(self):
        got = self.run_download(b"this is not a zip")
        self.assertFalse(got["ok"])
        dist, z = self.make()
        with patch.object(update, "MAX_UNPACKED", 5):
            got = self.run_download(z)
        self.assertFalse(got["ok"])
        self.assertIn("слишком большой", got["error"])
        with patch.object(update, "MAX_FILES", 1):
            self.assertFalse(self.run_download(z)["ok"])
        self.assertEqual(self.left_over(), [])

    def test_bundle_manifest_mismatch(self):
        dist, z = self.make(version="0.9.9")  # версия комплекта не та, что в подписанной записи
        got = self.run_download(z)
        self.assertFalse(got["ok"])
        self.assertIn("версия комплекта", got["error"])
        self.assertEqual(self.left_over(), [])
        # файл изменён после манифеста
        dist, _ = self.make()
        (dist / "AIAntivirusService" / "lib" / "x.dll").write_bytes(b"patched")
        got = self.run_download(zip_dist(dist))
        self.assertFalse(got["ok"])
        self.assertIn("манифест", got["error"])
        # окно подменено
        dist2 = build_dist(self.tmp / "other-window")
        (dist2 / bundle.WINDOW_EXE).write_bytes(b"other window")
        self.assertFalse(self.run_download(zip_dist(dist2))["ok"])
        # лишний файл в службе
        dist3 = build_dist(self.tmp / "extra-file")
        got = self.run_download(zip_dist(dist3, extra={"AIAntivirusService/extra.dll": b"x"}))
        self.assertFalse(got["ok"])
        self.assertEqual(self.left_over(), [])

    def test_partial_cleanup_when_all_mirrors_fail(self):
        def dead(url, dest, budget=0, on_progress=None, **kw):
            Path(str(dest) + ".part").write_bytes(b"half")
            raise OSError("обрыв")
        dist, z = self.make()
        got = update.download(self.release(z), fetch=dead)
        self.assertFalse(got["ok"])
        self.assertNotIn("1.0.0", self.left_over())
        self.assertIn("Не удалось скачать", got["error"])

    def test_not_finished_in_budget(self):
        dist, z = self.make()
        got = update.download(self.release(z), fetch=lambda *a, **k: (False, 10))
        self.assertFalse(got["ok"])
        self.assertNotIn("1.0.0", self.left_over())

    def test_ready_source_requires_closed_and_intact(self):
        dist, z = self.make()
        got = self.run_download(z)
        self.assertEqual(update.ready_source(), got["source"])
        (Path(got["source"]) / "lib" / "x.dll").write_bytes(b"tamper")
        self.assertEqual(update.ready_source(), "")
        with patch.object(update.svcsetup, "source_closed", return_value="открыта"):
            self.assertEqual(update.ready_source(), "")


class BackgroundTests(UpdateBase):
    def setUp(self):
        super().setUp()
        update._bg.update(thread=None, failed=0.0)

    def join(self):
        th = update._bg["thread"]
        if th:
            th.join(10)
            self.assertFalse(th.is_alive())

    def test_first_call_returns_none_at_once_and_result_comes_later(self):
        gate, started, calls = threading.Event(), threading.Event(), []

        def fetch(ch):
            calls.append(ch)
            started.set()
            self.assertTrue(gate.wait(10))
            return self.signed()
        t0 = 1_000_000
        first = update.check_background(now=t0, current="0.2.17", fetch=fetch)  # сеть заблокирована, а вызов вернулся
        self.assertEqual((first["state"], first["version"]), ("none", ""))
        self.assertTrue(started.wait(10))
        again = update.check_background(now=t0, current="0.2.17", fetch=fetch)  # пока идёт проверка — вторую не запускаем
        self.assertEqual(again["state"], "none")
        gate.set()
        self.join()
        later = update.check_background(now=t0 + 5, current="0.2.17", fetch=fetch)
        self.assertEqual((later["state"], later["version"]), ("available", "1.0.0"))
        self.assertEqual(len(calls), 1)

    def test_throttle_24h_in_background(self):
        calls = []

        def fetch(ch):
            calls.append(ch)
            return self.signed()
        t0 = 1_000_000
        update.check_background(now=t0, current="0.2.17", fetch=fetch)
        self.join()
        self.assertEqual(update.check_background(now=t0 + 23 * HOUR, current="0.2.17", fetch=fetch)["state"], "available")
        self.join()
        self.assertEqual(len(calls), 1)
        update.check_background(now=t0 + 25 * HOUR, current="0.2.17", fetch=fetch)
        self.join()
        self.assertEqual(len(calls), 2)

    def test_disabled_and_crash_do_not_hit_network(self):
        with patch.object(release_key, "PUBLIC_KEY", ""):
            got = update.check_background(fetch=lambda ch: self.fail("сеть при пустом ключе"))
        self.assertEqual(got["state"], "disabled")

        def crash(ch):
            raise RuntimeError("unexpected")
        update.check_background(now=5, fetch=crash)
        self.join()
        self.assertEqual(update.check_background(now=5, fetch=lambda ch: self.fail("повтор сразу после сбоя"))["state"], "none")


class ApiTests(UpdateBase):
    def api(self):
        return webui.Api.__new__(webui.Api)

    def test_update_install_sets_source_and_delegates(self):
        with patch.dict(webui._source, clear=True), \
                patch.object(update, "ready_source", return_value="X:\\upd\\1.0.0\\AIAntivirusService"), \
                patch.object(webui.Api, "service_setup", return_value={"started": True, "ok": True, "lines": []}) as ss:
            got = self.api().update_install()
            self.assertEqual(webui._source["picked"], "X:\\upd\\1.0.0\\AIAntivirusService")
        ss.assert_called_once_with("install")
        self.assertEqual(got, {"started": True, "ok": True, "lines": []})

    def test_update_install_without_bundle(self):
        with patch.dict(webui._source, clear=True), patch.object(update, "ready_source", return_value=""), \
                patch.object(webui.Api, "service_setup") as ss:
            got = self.api().update_install()
            self.assertNotIn("picked", webui._source)
        ss.assert_not_called()
        self.assertFalse(got["started"])

    def test_update_info_shape_and_download_start(self):
        man = self.signed()
        update.check(now=10, current="0.2.17", fetch=lambda ch: man)
        with patch.object(update, "start_download", return_value=True) as sd, \
                patch.object(update, "check", return_value={"state": "available", "version": "1.0.0", "notes": {}, "error": ""}):
            got = self.api().update_download()
            self.assertEqual(got, {"started": True, "error": ""})
            sd.assert_called_once()
            self.assertEqual(sd.call_args[0][0]["version"], "1.0.0")
            info = self.api().update_info()
        self.assertEqual(set(info), {"state", "version", "notes", "error", "current", "ready", "download"})
        self.assertEqual(set(info["download"]), {"stage", "done", "total", "error"})
        self.assertFalse(info["ready"])

    def test_update_download_when_nothing_new(self):
        with patch.object(update, "check", return_value={"state": "none", "version": "", "notes": {}, "error": ""}), \
                patch.object(update, "start_download") as sd:
            self.assertFalse(self.api().update_download()["started"])
        sd.assert_not_called()

    def test_test_modes_never_touch_network(self):
        def boom(*a, **k):
            raise AssertionError("сеть в режиме проверки окна")
        for forced, quiet in (("ru", False), (None, True)):
            api = self.api()
            api._lang_forced, api._quiet = forced, quiet
            with patch.object(cloud, "fetch_manifest", boom), patch.object(update, "check", boom),                     patch.object(update, "check_background", boom), patch.object(update, "start_download", boom):
                info = api.update_info()
                self.assertEqual((info["state"], info["version"], info["ready"]), ("none", "", False))
                self.assertEqual(set(info), {"state", "version", "notes", "error", "current", "ready", "download"})
                self.assertFalse(api.update_download()["started"])

    def test_update_info_uses_background_check(self):
        with patch.object(update, "check_background", return_value=dict(update.NONE, notes={})) as cb,                 patch.object(update, "check", side_effect=AssertionError("синхронная проверка")):
            self.assertEqual(self.api().update_info()["state"], "none")
        cb.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
