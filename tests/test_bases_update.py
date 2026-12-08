"""FR-09: обновление баз меняет правила и хэши только целиком проверенным поколением. Нет сети, несобираемый набор,
битый или обрезанный архив, полный диск — прежние правила, прежний результат проверки и прежняя дата успеха остаются.
Сеть подменена локальными архивами, собранными в памяти."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import io
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

try:
    import yara  # noqa: F401
except ImportError:
    yara = None

OLD_RULE = b'rule old_mark { strings: $a = "OLDMARK-7f3c" condition: $a }\n'
NEW_RULES = (b'rule new_mark { strings: $a = "NEWMARK-91d2" condition: $a }\n'
             b'rule new_mark2 { strings: $a = "NEWMARK-55e0" condition: $a }\n')
H = ["%064x" % i for i in range(1, 6)]


def zip_of(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buf.getvalue()


@unittest.skipUnless(yara, "нет yara-python")
class BasesUpdateTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(root / "data")}):
            from aiav import compat as aiav
        self.aiav = aiav
        self.root = root
        self.rules_dir, self.hash_dir = root / "bases" / "rules", root / "bases" / "hashes"
        self.rules_dir.mkdir(parents=True)
        self.hash_dir.mkdir()
        for name, value in (("RULES_DIR", self.rules_dir), ("HASH_DIR", self.hash_dir),
                            ("HASH_BIN", self.hash_dir / "known-bad.bin"), ("SETTINGS", root / "settings.json"),
                            ("ABUSE_KEY", root / "no-key.txt"), ("BASES_SHARED", False)):
            self.enterContext(patch.object(aiav, name, value))
        self.enterContext(patch.dict(aiav.BASES, {"loaded": False, "rules": None, "rule_count": 0,
                                                  "yara_error": "", "hashes": b""}))
        self.records = []
        self.enterContext(patch.object(aiav, "log", lambda event, **f: self.records.append((event, f))))
        self.net = {}
        self.enterContext(patch.object(aiav, "_download", self.fake_download))
        # действующее поколение: одно правило, индекс из двух хэшей, дата успеха 1000
        self.core = self.rules_dir / "yara-forge-core.yar"
        self.core.write_bytes(OLD_RULE)
        (self.hash_dir / "malwarebazaar-recent.txt").write_text("\n".join(H[:2]), encoding="utf-8")
        aiav.build_hash_bin()
        aiav.load_bases(force=True)
        aiav.save_settings(bases_updated=1000)
        self.sample = root / "sample.bin"
        self.sample.write_bytes(b"xx OLDMARK-7f3c NEWMARK-91d2 xx")
        self.old_compiled = (self.rules_dir / "compiled.bin").read_bytes()
        self.old_index = aiav.HASH_BIN.read_bytes()

    def fake_download(self, url, limit=200 << 20):
        item = self.net.get("yara" if url == self.aiav.YARA_URL else "recent")
        if item is None or isinstance(item, Exception):
            raise item or OSError("нет сети")
        return item

    def matched(self):
        return sorted(m.rule for m in self.aiav.BASES["rules"].match(str(self.sample)))

    def assert_old_generation(self):
        aiav = self.aiav
        self.assertEqual(self.core.read_bytes(), OLD_RULE)
        self.assertEqual((self.rules_dir / "compiled.bin").read_bytes(), self.old_compiled)
        self.assertEqual(aiav.BASES["rule_count"], 1)
        self.assertEqual(self.matched(), ["old_mark"])
        self.assertEqual(aiav.HASH_BIN.read_bytes(), self.old_index)
        self.assertEqual(aiav.load_settings()["bases_updated"], 1000)
        self.assertGreater(aiav.load_settings()["bases_tried"], 1000)
        self.assertEqual(sorted(p.name for p in self.rules_dir.iterdir()), ["compiled.bin", "yara-forge-core.yar"])

    def test_no_network_keeps_everything(self):
        note = self.aiav.update_bases()
        self.assertIn("работают прежние", note)
        self.assert_old_generation()

    def test_uncompilable_set_keeps_old_rules(self):
        self.net["yara"] = zip_of("core/yara-rules-core.yar", b"rule broken { condition: }\n")
        note = self.aiav.update_bases()
        self.assertIn("Правила YARA не обновлены", note)
        self.assert_old_generation()

    def test_oversized_member_refused(self):
        self.net["yara"] = zip_of("yara-rules-core.yar", NEW_RULES)
        with patch.object(self.aiav, "YARA_MEMBER_LIMIT", 20):
            note = self.aiav.update_bases()
        self.assertIn("больше 100 МБ", note)
        self.assert_old_generation()

    def test_disk_full_keeps_rules_hashes_and_index(self):
        self.aiav.ABUSE_KEY.write_text("test-key", encoding="utf-8")
        self.net["yara"] = zip_of("yara-rules-core.yar", NEW_RULES)
        self.net["recent"] = "\n".join(H).encode()

        def full(*a, **k):
            raise OSError(28, "На диске недостаточно места")
        with patch.object(Path, "write_bytes", full), patch.object(self.aiav, "_write_atomic", full):
            note = self.aiav.update_bases()
        self.assertIn("Хэш-база не пересобрана", note)
        self.assertEqual((self.hash_dir / "malwarebazaar-recent.txt").read_text(encoding="utf-8"), "\n".join(H[:2]))
        self.assert_old_generation()

    def test_success_activates_new_generation(self):
        self.aiav.ABUSE_KEY.write_text("test-key", encoding="utf-8")
        self.net["yara"] = zip_of("core/yara-rules-core.yar", NEW_RULES)
        self.net["recent"] = "\n".join(H).encode()
        before = time.time()
        note = self.aiav.update_bases()
        self.assertIn("Правила YARA обновлены: 2.", note)
        self.assertEqual(self.core.read_bytes(), NEW_RULES)
        self.assertEqual(self.matched(), ["new_mark"])
        self.assertEqual(len(self.aiav.BASES["hashes"]) // 32, 5)
        s = self.aiav.load_settings()
        self.assertGreaterEqual(s["bases_updated"], before)
        self.assertEqual(set(s["bases_ok"]), {"yara", "recent"})
        self.assertEqual(sorted(p.name for p in self.rules_dir.iterdir()), ["compiled.bin", "yara-forge-core.yar"])

    def test_partial_failure_does_not_advance_success_date(self):
        self.aiav.ABUSE_KEY.write_text("test-key", encoding="utf-8")
        self.net["yara"] = zip_of("yara-rules-core.yar", NEW_RULES)  # правила пришли, хэшей нет (нет сети)
        self.aiav.update_bases()
        s = self.aiav.load_settings()
        self.assertEqual(s["bases_updated"], 1000)
        self.assertIn("yara", s["bases_ok"])
        self.assertNotIn("recent", s["bases_ok"])
        self.assertTrue(self.aiav.bases_due(s, now=s["bases_tried"] + 3 * 3600 + 1))

    def run_full(self, archive_bytes):
        self.aiav.ABUSE_KEY.write_text("test-key", encoding="utf-8")
        self.net["recent"] = "\n".join(H).encode()
        target = self.hash_dir / "malwarebazaar-full.txt"
        target.write_text("# прежняя выгрузка\n" + "\n".join(H[:2]), encoding="utf-8")

        def fake_resume(url, dest, budget=1500, secret="", on_progress=None, verify=None):
            Path(dest).write_bytes(archive_bytes)
            return True, len(archive_bytes)
        with patch.object(self.aiav, "download_resume", fake_resume):
            note = self.aiav.update_bases(full=True)
        self.assertFalse((self.hash_dir / "malwarebazaar-full.zip").exists())
        self.assertEqual(list(self.hash_dir.glob("*.tmp")), [])
        return note, target

    def test_corrupt_full_archive_keeps_previous_export(self):
        good = zip_of("full.txt", "\n".join(H).encode())
        note, target = self.run_full(good[: len(good) // 2])  # обрыв: половина архива
        self.assertIn("Полная выгрузка MalwareBazaar не принята", note)
        self.assertTrue(target.read_text(encoding="utf-8").startswith("# прежняя выгрузка"))

    def test_truncated_full_export_refused(self):
        note, target = self.run_full(zip_of("full.txt", "\n".join(H).encode()))  # 5 хэшей — не полная выгрузка
        self.assertIn("всего 5 хэшей", note)
        self.assertTrue(target.read_text(encoding="utf-8").startswith("# прежняя выгрузка"))

    def test_good_full_export_accepted(self):
        with patch.object(self.aiav, "MIN_FULL_HASHES", 3):
            note, target = self.run_full(zip_of("full.txt", "\n".join(H).encode()))
        self.assertIn("скачана: 5 хэшей", note)
        self.assertEqual(target.read_text(encoding="utf-8"), "\n".join(H))

    def test_compiled_cache_failure_still_publishes_checked_rules(self):
        # Kimi О8: замена compiled.bin не удалась после публикации правил — отчёт не врёт «не обновлены»,
        # а работают те самые проверенные новые правила (кэш соберётся из источника заново)
        self.net["yara"] = zip_of("yara-rules-core.yar", NEW_RULES)
        real = os.replace

        def replace(src, dst):
            if Path(dst).name == "compiled.bin":
                raise PermissionError(13, "Отказано в доступе")
            return real(src, dst)
        with patch.object(self.aiav.os, "replace", replace):
            note = self.aiav.update_bases()
        self.assertIn("Правила YARA обновлены: 2.", note)
        self.assertEqual(self.core.read_bytes(), NEW_RULES)
        self.assertEqual(self.matched(), ["new_mark"])
        self.assertEqual(sorted(p.name for p in self.rules_dir.iterdir()), ["compiled.bin", "yara-forge-core.yar"])

    def test_second_update_while_first_runs_is_refused(self):
        # Kimi О9: кнопка во время фонового обновления не пишет в те же временные файлы
        with self.aiav._update_lock:
            note = self.aiav.update_bases()
        self.assertIn("уже идёт", note)
        self.assert_old_generation_untouched()

    def assert_old_generation_untouched(self):
        self.assertEqual(self.core.read_bytes(), OLD_RULE)
        self.assertNotIn("bases_tried", self.aiav.load_settings())

    def test_stage_names_are_unique(self):
        a = self.aiav._stage_path(self.core, ".new")
        b = self.aiav._stage_path(self.core, ".new")
        self.assertNotEqual(a, b)
        self.assertFalse(a.name.endswith(".yar"))  # временный файл не попадает в сборку правил по маске *.yar

    def test_bases_due(self):
        due, now = self.aiav.bases_due, 10_000_000
        self.assertTrue(due({}, now))
        self.assertFalse(due({"bases_updated": now - 3600}, now))
        self.assertFalse(due({"bases_updated": now - 90000, "bases_tried": now - 600}, now))
        self.assertTrue(due({"bases_updated": now - 90000, "bases_tried": now - 4 * 3600}, now))


class FakeResponse:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, io.BytesIO(body), headers

    def read(self, n):
        return self.body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class ResumeVersionTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(root / "data")}):
            from aiav import compat as aiav
        self.aiav, self.dest = aiav, root / "full.zip"
        self.sent = []

    def serve(self, status, body, headers):
        def urlopen(req, timeout=60):
            self.sent.append({k.lower(): v for k, v in req.header_items()})
            return FakeResponse(status, body, headers)
        return patch("urllib.request.urlopen", urlopen)

    def test_changed_export_restarts_from_zero(self):
        part, tag = Path(str(self.dest) + ".part"), Path(str(self.dest) + ".tag")
        part.write_bytes(b"OLD-VERSION-HEAD")
        tag.write_text('"v1"', encoding="ascii")
        with self.serve(200, b"NEW-VERSION-WHOLE", {"ETag": '"v2"'}):
            done, size = self.aiav.download_resume("https://example.invalid/x", self.dest, budget=30)
        self.assertEqual(self.sent[0]["if-range"], '"v1"')
        self.assertEqual(self.sent[0]["range"], "bytes=16-")
        self.assertTrue(done)
        self.assertEqual(self.dest.read_bytes(), b"NEW-VERSION-WHOLE")
        self.assertFalse(tag.exists())

    def test_fresh_download_remembers_version(self):
        with self.serve(200, b"", {"ETag": '"v3"', "Content-Range": "bytes 0-99/100"}):
            done, _ = self.aiav.download_resume("https://example.invalid/x", self.dest, budget=1)
        self.assertFalse(done)
        self.assertEqual(Path(str(self.dest) + ".tag").read_text(encoding="ascii"), '"v3"')
        self.assertNotIn("if-range", self.sent[0])

    def test_first_206_from_zero_remembers_version(self):
        # Kimi О7: на «Range: bytes=0-» сервер обычно отвечает 206 — версия должна запомниться и тогда
        content = bytes(range(100))

        def urlopen(req, timeout=60):  # сервер отдаёт по 4 байта с запрошенного места, всегда кодом 206
            h = {k.lower(): v for k, v in req.header_items()}
            self.sent.append(h)
            s = int(h["range"][6:-1])
            return FakeResponse(206, content[s:s + 4], {"ETag": '"v4"', "Content-Range": f"bytes {s}-99/100"})
        with patch("urllib.request.urlopen", urlopen):
            done, size = self.aiav.download_resume("https://example.invalid/x", self.dest, budget=30)
        self.assertTrue(done)
        self.assertEqual(self.dest.read_bytes(), content)
        self.assertNotIn("if-range", self.sent[0])
        self.assertTrue(all(h.get("if-range") == '"v4"' for h in self.sent[1:]))

    def test_wrong_range_is_not_appended(self):
        part = Path(str(self.dest) + ".part")
        part.write_bytes(b"0123456789")
        with self.serve(206, b"XXXX", {"Content-Range": "bytes 3-99/100"}), \
                patch.object(self.aiav.time, "sleep", lambda s: None):
            done, size = self.aiav.download_resume("https://example.invalid/x", self.dest, budget=0.2)
        self.assertFalse(done)
        self.assertEqual(part.read_bytes(), b"0123456789")


if __name__ == "__main__":
    unittest.main()
