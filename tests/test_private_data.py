"""FR-01: папка данных окна своя у каждой учётной записи и закрыта от других; ключ уходит только своему поставщику."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ME, OTHER = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"


class PrivateDataTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        from aiav.core import acl
        self.app, self.acl = aiav, acl

    def data_dir(self, owner, owner_only=False, closes=True, failed=0):
        """owner_only — папка уже закрыта; closes — после lock_dir повторная проверка видит её закрытой."""
        env = {k: v for k, v in os.environ.items() if k != "AIAV_DATA"}
        env["LOCALAPPDATA"] = str(self.root / "local")
        locked = set()

        def check(path, me, top=True):
            return owner_only or (closes and Path(path) in locked)

        def lock_dir(path, me):
            locked.add(Path(path))
            return failed
        with patch.dict(os.environ, env, clear=True), \
                patch.object(self.acl, "current_sid", return_value=ME), \
                patch.object(self.acl, "owner", return_value=owner), \
                patch.object(self.acl, "owner_only", side_effect=check), \
                patch.object(self.acl, "make_private_dir"), \
                patch.object(self.acl, "lock_dir", side_effect=lock_dir) as lock:
            self.app.DATA_ACL["state"] = ""
            return self.app._data_dir(), lock

    @unittest.skipUnless(Path("D:/").exists(), "нужен диск D:")
    def test_foreign_shared_folder_is_not_used(self):
        base, lock = self.data_dir(OTHER)
        self.assertEqual(base, self.root / "local" / "ai-antivirus")
        lock.assert_called_once_with(base, ME)

    @unittest.skipUnless(Path("D:/").exists(), "нужен диск D:")
    def test_own_shared_folder_is_used_and_locked(self):
        base, lock = self.data_dir(ME)
        self.assertEqual(base, Path("D:/ai-antivirus-data"))
        lock.assert_called_once_with(base, ME)
        self.assertEqual(self.app.DATA_ACL["state"], "закрыта сейчас")
        base, lock = self.data_dir(ME, owner_only=True)
        lock.assert_not_called()

    @unittest.skipUnless(Path("D:/").exists(), "нужен диск D:")
    def test_shared_folder_that_stays_open_is_not_used(self):
        # Kimi FR-01: icacls сбросил права не у всех файлов — журнал в общую папку не пишется
        base, lock = self.data_dir(ME, failed=3)
        self.assertEqual(base, self.root / "local" / "ai-antivirus")
        self.assertIn("общая папка", self.app.DATA_ACL["state"])
        self.assertIn("не закрыта", self.app.DATA_ACL["state"])
        # закрытие «прошло», а повторная проверка видит чужого владельца или лишние права
        base, lock = self.data_dir(ME, closes=False)
        self.assertEqual(base, self.root / "local" / "ai-antivirus")
        self.assertIn("после закрытия", self.app.DATA_ACL["state"])

    def test_icacls_error_without_count_is_failure(self):
        run = type("R", (), {"returncode": 5, "stdout": "Отказано в доступе".encode("cp866")})()
        box = self.root / "box2"
        box.mkdir()
        (box / "f.txt").write_text("x", encoding="utf-8")
        with patch("subprocess.run", return_value=run):
            self.assertGreaterEqual(self.acl.lock_dir(box, self.acl.current_sid()), 1)

    def test_foreign_owner_is_not_closed(self):
        # Kimi: владелец может переписать права — папка с чужим владельцем закрытой не считается
        box = self.root / "box3"
        box.mkdir()
        me = self.acl.current_sid()
        self.assertEqual(self.acl.lock_dir(box, me), 0)
        self.assertTrue(self.acl.owner_only(box, me))
        import win32security
        real = self.acl._sd(box)

        class ForeignOwner:  # настоящие права, подменён только владелец
            def __getattr__(self, name):
                return getattr(real, name)

            def GetSecurityDescriptorOwner(self):
                return win32security.ConvertStringSidToSid(OTHER)
        with patch.object(self.acl, "_sd", return_value=ForeignOwner()):
            self.assertFalse(self.acl.owner_only(box, me))
            self.assertTrue(self.acl.owner_only(box, me, top=False))

    def test_lock_dir_leaves_only_owner_system_admins(self):
        box = self.root / "box"
        (box / "sub").mkdir(parents=True)
        (box / "sub" / "f.txt").write_text("x", encoding="utf-8")
        me = self.acl.current_sid()
        self.assertFalse(self.acl.owner_only(box, me))  # во временной папке права наследуются от профиля
        self.assertEqual(self.acl.lock_dir(box, me), 0)
        self.assertTrue(self.acl.owner_only(box, me))
        self.assertTrue(self.acl.owner_only(box / "sub" / "f.txt", me, top=False))
        self.assertFalse(self.acl.owner_only(box, OTHER))  # для другой учётной записи папка чужая

    def test_key_goes_only_to_its_provider(self):
        ok = self.app.key_allowed
        self.assertTrue(ok("GROQ_API_KEY", "https://api.groq.com/openai/v1"))
        self.assertTrue(ok("OPENAI_API_KEY", "https://API.openai.com/v1"))
        for url in ("http://api.groq.com/openai/v1", "https://api.groq.com.evil.invalid/v1",
                    "https://evil.invalid/api.groq.com", "https://api.groq.com:8443/v1",
                    "https://user@evil.invalid/v1", "https://api.openai.com/v1"):
            self.assertFalse(ok("GROQ_API_KEY", url), url)
        self.assertFalse(ok("MY_OWN_KEY", "https://api.groq.com/openai/v1"))

    def test_foreign_address_refused_before_network(self):
        cfg = dict(self.app.AI_DEFAULTS, openai_url="https://evil.invalid/v1")
        with patch.dict(os.environ, {"GROQ_API_KEY": "fake-test-key"}), \
                patch("urllib.request.urlopen") as net:
            with self.assertRaises(OSError):
                self.app._ask_openai("x", cfg)
            net.assert_not_called()

    def test_cloud_without_key_refused_before_network(self):
        # Настройки по умолчанию (адрес Groq) без ключа: выжимка находки не уходит даже ради ответа 401
        cfg = dict(self.app.AI_DEFAULTS)
        env = {k: v for k, v in os.environ.items() if k != cfg["openai_key_env"]}
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen") as net:
            with self.assertRaises(OSError):
                self.app._ask_openai("x", cfg)
            net.assert_not_called()

    def test_local_model_without_key_still_works(self):
        cfg = dict(self.app.AI_DEFAULTS, openai_url="http://127.0.0.1:11434/v1", openai_key_env="")
        with patch("urllib.request.urlopen", side_effect=OSError("локальная модель не запущена")) as net:
            with self.assertRaises(OSError):
                self.app._ask_openai("x", cfg)
            net.assert_called_once()


if __name__ == "__main__":
    unittest.main()
