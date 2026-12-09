"""Режим «сам»: уверенная угроза уходит в карантин без человека, всё остальное — нет (aiav.core.respond)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aiav.core import exclusions, quarantine, respond, rules, settings, signature


class RespondTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = self.root / "quarantine"
        store.mkdir()
        self.enterContext(patch.object(quarantine, "QDIR", store))
        self.enterContext(patch.object(settings, "SETTINGS", self.root / "settings.json"))
        self.bad = self.root / "tool.exe"
        self.bad.write_bytes(b"not a real program, only a known fingerprint " * 8)
        sha = hashlib.sha256(self.bad.read_bytes()).hexdigest()
        self.enterContext(patch.dict(rules.BAD_HASHES, {sha: "учебная запись"}))

    def test_mode_is_empty_until_the_person_chooses(self):
        self.assertEqual(respond.mode(), "")
        self.assertEqual(respond.set_mode("auto"), "auto")
        self.assertEqual(respond.mode(), "auto")
        with self.assertRaises(ValueError):
            respond.set_mode("delete")

    def test_known_bad_file_goes_to_quarantine_and_can_be_restored(self):
        done = respond.act(self.bad)
        self.assertEqual(done["basis"], "hash")
        self.assertNotIn("error", done)
        self.assertFalse(self.bad.exists())
        self.assertEqual(Path(quarantine.restore(done["qid"])), self.bad)
        self.assertTrue(self.bad.exists())

    def test_merely_suspicious_file_is_left_to_the_person(self):
        other = self.root / "setup.pdf.exe"   # двойное расширение — подозрение, а не точное основание
        other.write_bytes(b"MZ" + b"\x00" * 600)
        self.assertIsNone(respond.act(other))
        self.assertTrue(other.exists())

    def test_excluded_file_is_not_touched(self):
        self.enterContext(patch.object(exclusions, "is_excluded", return_value=True))
        self.assertEqual(respond.sure(self.bad)[0], "")
        self.assertIsNone(respond.act(self.bad))
        self.assertTrue(self.bad.exists())

    def test_file_with_valid_signature_is_shown_to_the_person(self):
        self.enterContext(patch.object(signature, "signature_info", return_value={"signed": True, "signer": "X"}))
        self.assertIsNone(respond.act(self.bad))
        self.assertTrue(self.bad.exists())

    def test_windows_program_is_not_touched(self):
        from aiav.core import places
        self.enterContext(patch.object(places, "is_windows_program", return_value=True))
        self.assertIsNone(respond.act(self.bad))
        self.assertTrue(self.bad.exists())

    def test_failed_quarantine_is_reported_not_raised(self):
        self.enterContext(patch.object(quarantine, "quarantine", side_effect=OSError("диск занят")))
        done = respond.act(self.bad)
        self.assertIn("диск занят", done["error"])
        self.assertTrue(self.bad.exists())


if __name__ == "__main__":
    unittest.main()
