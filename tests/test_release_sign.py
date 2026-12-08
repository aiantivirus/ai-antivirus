"""Подпись выпусков и запись о выпуске: tools/release_sign.py, core/sigverify.py, core/cloud.py. Сети нет:
сервер подменяется заглушкой, ключ — одноразовый, во временной папке."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aiav.core import cloud, release_key, sigverify
from tools import release_sign as rs

SHA = "a" * 64
GOOD = {"version": "1.0.0", "channel": "stable", "published": "2027-01-15T10:00:00Z", "min_from": "0.2.17",
        "bundle": {"urls": ["https://example.org/b.zip", "https://mirror.example.net/b.zip"], "sha256": SHA, "size": 1000},
        "setup": {"urls": ["https://example.org/s.exe"], "sha256": SHA, "size": 2000},
        "notes": {"ru": "Что нового — тест", "en": "What is new"}}


class Reply:
    def __init__(self, body, url="https://aiantivirus.pages.dev/releases/stable.json"):
        self.body, self.url = body, url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def geturl(self):
        return self.url


class Keys:
    """Одноразовый ключ на весь класс тестов."""
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.key = str(Path(cls.dir.name) / "k.bin")
        cls.pub = rs.generate_key(cls.key)
        cls.other = rs.generate_key(str(Path(cls.dir.name) / "k2.bin"))

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def signed(self, **changes):
        obj = {**json.loads(json.dumps(GOOD)), **changes}
        obj["sig"] = rs.sign_bytes(self.key, sigverify.canonical(obj))
        return obj


class SignTests(Keys, unittest.TestCase):
    def test_round_trip_and_tool(self):
        data = b"hello"
        sig = rs.sign_bytes(self.key, data)
        self.assertEqual(len(sig), 128)
        self.assertTrue(sigverify.verify(self.pub, data, sig))
        self.assertFalse(sigverify.verify(self.pub, b"hellp", sig))
        path = Path(self.dir.name) / "m.json"
        path.write_text(json.dumps(GOOD), encoding="utf-8")
        rs.sign_manifest(path, self.key)
        self.assertTrue(rs.verify_manifest(path, self.pub))
        self.assertFalse(rs.verify_manifest(path, self.other))

    def test_key_file_is_not_plain_and_not_overwritten(self):
        blob = Path(self.key).read_bytes()
        self.assertNotIn(bytes.fromhex(self.pub)[:16], blob)  # DPAPI: открытого вида нет
        with self.assertRaises(FileExistsError):
            rs.generate_key(self.key)

    def test_tampered_and_wrong_key(self):
        obj = self.signed()
        ok = sigverify.canonical(obj)
        self.assertTrue(sigverify.verify(self.pub, ok, obj["sig"]))
        obj["version"] = "9.9.9"
        self.assertFalse(sigverify.verify(self.pub, sigverify.canonical(obj), obj["sig"]))
        self.assertFalse(sigverify.verify(self.other, ok, self.signed()["sig"]))

    def test_malformed_never_raises(self):
        data = b"x"
        sig = rs.sign_bytes(self.key, data)
        for bad_sig in ("", "zz", sig[:-2], sig + "00", "00" * 64, None, 5):
            self.assertFalse(sigverify.verify(self.pub, data, bad_sig), repr(bad_sig))
        for bad_pub in ("", "ab", self.pub[:-2], "00" * 64, None, "zz" * 64):
            self.assertFalse(sigverify.verify(bad_pub, data, sig), repr(bad_pub))
        self.assertFalse(sigverify.verify(self.pub, "строка", sig))

    def test_canonical_is_stable(self):
        a = {"b": 1, "a": {"y": 2, "x": "я"}, "sig": "ignored"}
        b = {"a": {"x": "я", "y": 2}, "b": 1}
        self.assertEqual(sigverify.canonical(a), sigverify.canonical(b))
        self.assertEqual(sigverify.canonical(a), '{"a":{"x":"я","y":2},"b":1}'.encode("utf-8"))


class FetchTests(Keys, unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(release_key, "PUBLIC_KEY", self.pub))

    def fetch(self, body, **kw):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")
        return cloud.fetch_manifest("stable", urlopen=lambda req, timeout: Reply(body, **kw))

    def test_good(self):
        got = self.fetch(self.signed())
        self.assertEqual((got["version"], got["bundle"]["size"]), ("1.0.0", 1000))

    def test_empty_key_disables(self):
        with patch.object(release_key, "PUBLIC_KEY", ""):
            self.assertFalse(cloud.enabled())
            with self.assertRaises(cloud.Disabled) as cm:
                self.fetch(self.signed())
        self.assertIn("отключено", str(cm.exception))

    def test_bad_signature_and_unsigned(self):
        obj = self.signed()
        obj["notes"]["en"] = "tampered"
        with self.assertRaises(cloud.CloudError):
            self.fetch(obj)
        obj = self.signed()
        del obj["sig"]
        with self.assertRaises(cloud.CloudError):
            self.fetch(obj)
        with patch.object(release_key, "PUBLIC_KEY", self.other), self.assertRaises(cloud.CloudError):
            self.fetch(self.signed())

    def test_rejects_non_https_final_url(self):
        with self.assertRaises(cloud.CloudError):
            self.fetch(self.signed(), url="http://aiantivirus.pages.dev/releases/stable.json")

    def test_rejects_oversize_and_non_object(self):
        big = self.signed(notes={"ru": "я" * cloud.MANIFEST_LIMIT})
        with self.assertRaises(cloud.CloudError) as cm:
            self.fetch(big)
        self.assertIn("большая", str(cm.exception))
        for body in (b"[1,2]", b"\"x\"", b"not json", b"\xff\xfe"):
            with self.assertRaises(cloud.CloudError):
                self.fetch(body)

    def test_rejects_bad_fields_even_if_signed(self):
        bad = [{"bundle": {**GOOD["bundle"], "urls": ["http://example.org/b.zip"]}},
               {"bundle": {**GOOD["bundle"], "urls": []}},
               {"bundle": {**GOOD["bundle"], "urls": ["https://ok/x", "ftp://x/y"]}},
               {"bundle": {**GOOD["bundle"], "sha256": "xyz"}},
               {"bundle": {**GOOD["bundle"], "size": "1000"}},
               {"bundle": {**GOOD["bundle"], "size": 0}},
               {"setup": {**GOOD["setup"], "urls": ["file:///c:/x.exe"]}},
               {"version": "../../x"}, {"version": "1.0"}, {"channel": "beta"},
               {"notes": {"ru": 5}}, {"min_from": 7}]
        for change in bad:
            with self.assertRaises(cloud.CloudError, msg=str(change)):
                self.fetch(self.signed(**change))

    def test_network_error_is_cloud_error(self):
        def boom(req, timeout):
            raise OSError("нет сети")
        with self.assertRaises(cloud.CloudError) as cm:
            cloud.fetch_manifest("stable", urlopen=boom)
        self.assertIn("сервер", str(cm.exception))

    def test_unknown_channel(self):
        with self.assertRaises(cloud.CloudError):
            cloud.fetch_manifest("nightly", urlopen=lambda r, timeout: Reply(b"{}"))

    def test_redirect_handler_refuses_http(self):
        h = cloud._HttpsOnly()
        req = cloud.urllib.request.Request("https://a.example/x")
        with self.assertRaises(cloud.urllib.error.URLError):
            h.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")


class VersionTests(unittest.TestCase):
    def test_is_newer(self):
        m = {"version": "1.0.0"}
        self.assertTrue(cloud.is_newer(m, "0.2.17 beta"))
        self.assertFalse(cloud.is_newer(m, "1.0.0"))
        self.assertFalse(cloud.is_newer(m, "1.0.1"))
        self.assertTrue(cloud.is_newer({"version": "0.10.0"}, "0.9.9"))
        self.assertFalse(cloud.is_newer({"version": ""}, "0.1.0"))

    def test_min_from(self):
        m = {"version": "1.0.0", "min_from": "0.2.17"}
        self.assertTrue(cloud.can_update_from(m, "0.2.17 beta"))
        self.assertTrue(cloud.can_update_from(m, "0.3.0"))
        self.assertFalse(cloud.can_update_from(m, "0.2.16"))
        self.assertTrue(cloud.can_update_from({"version": "1.0.0"}, "0.0.1"))


if __name__ == "__main__":
    unittest.main()
