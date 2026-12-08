import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class FactsTests(unittest.TestCase):
    """Факты о файле для модели (подписант, расположение) и сниженный вес шумных правил YARA на подписанных."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.app = aiav
        self.system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

    def test_catalog_signer_is_microsoft(self):
        sig = self.app.signature_info(self.system32 / "notepad.exe")
        self.assertIs(sig["signed"], True)
        self.assertEqual(sig["kind"], "catalog")
        self.assertIn("Microsoft", sig["signer"])

    def test_embedded_signer(self):
        # встроенная подпись есть у части файлов System32 (например, у драйверов и некоторых exe)
        for name in ("ntoskrnl.exe", "MRT.exe", "msmpeng.exe", "smartscreen.exe", "OneDriveSetup.exe"):
            sig = self.app.signature_info(self.system32 / name)
            if sig["kind"] == "file":
                self.assertTrue(sig["signer"])
                return
        self.skipTest("на этом ПК не нашлось файла со встроенной подписью из списка")

    def test_unsigned_and_missing(self):
        fake = self.root / "fake.exe"
        fake.write_bytes(b"MZ" + os.urandom(4096))
        self.assertEqual(self.app.signature_info(fake), {"signed": False, "kind": "", "signer": ""})
        self.assertIsNone(self.app.signature_info(self.root / "nope.exe")["signed"])

    def test_place_of(self):
        p = self.app.place_of
        self.assertEqual(p(r"C:\Windows\System32\notepad.exe"), "системная папка Windows")
        self.assertEqual(p(r"C:\Program Files\App\a.exe"), "Program Files")
        self.assertEqual(p(r"C:\Program Files (x86)\App\a.exe"), "Program Files")
        self.assertIn("Загрузки", p(r"C:\Users\u\Downloads\a.exe"))
        self.assertEqual(p(r"C:\Users\u\Tools\a.exe"), "папка профиля пользователя")
        # имя папки, похожее на системную, внутри «Загрузок» не делает файл системным
        self.assertIn("Загрузки", p(r"C:\Users\u\Downloads\Windows\System32\a.exe"))

    def test_soften_yara_only_for_signed(self):
        s, st = self.app.soften_yara, self.app.YARA_STRONG
        signed = {"signed": True, "kind": "file", "signer": "X"}
        ms = {"signed": True, "kind": "catalog", "signer": "Microsoft Windows"}
        auto, beacon = "YARA: MALPEDIA_Win_Deepdata_Auto" + st, "YARA: SIGNATURE_BASE_Cobalt_Strike_Beacon" + st
        self.assertEqual(s(6, auto, None), (6, auto))
        self.assertEqual(s(6, auto, {"signed": False}), (6, auto))
        w, t = s(6, auto, signed)  # сильное правило шумного набора на чужой подписи: подозрение, не угроза
        self.assertEqual(w, 3)
        self.assertIn("вес снижен", t)
        self.assertEqual(s(6, auto, ms)[0], 1)
        self.assertEqual(s(3, "YARA: COD3NYM_Eazfuscator_String_Encryption", signed)[0], 1)
        self.assertEqual(s(1, "YARA: anything", signed), (1, "YARA: anything"))

    def test_strong_family_rule_not_softened_by_stolen_signature(self):
        """Рецензия 0.2.7, P1 №3: подписанный украденным сертификатом образец семейства остаётся угрозой,
        и модель не может погасить находку с сильным правилом."""
        s, st = self.app.soften_yara, self.app.YARA_STRONG
        beacon = "YARA: SIGNATURE_BASE_Cobalt_Strike_Beacon" + st
        self.assertEqual(s(6, beacon, {"signed": True, "kind": "file", "signer": "Stolen Cert LLC"}), (6, beacon))
        self.assertEqual(s(6, beacon, {"signed": True, "kind": "file", "signer": "Microsoft Corporation"})[0], 3)
        safe = {"risk": 1, "verdict": "скорее безопасно", "action": "оставить"}
        self.assertFalse(self.app.triage_quiet({"level": "suspicious", "reasons": [beacon + " (файл подписан, вес снижен)"]},
                                               safe))
        self.assertTrue(self.app.triage_quiet({"level": "suspicious", "reasons": ["YARA: x"]}, safe))

    def test_signed_file_with_noisy_yara_is_not_a_threat(self):
        rules = object()
        with patch.object(self.app, "log"), patch.object(self.app, "load_bad_hashes"), \
                patch.dict(self.app.BASES, rules=rules, hashes=b""), \
                patch.object(self.app, "yara_reasons",
                             return_value=[(6, "YARA: DITEKSHEN_INDICATOR_TOOL_UAC_NSISUAC" + self.app.YARA_STRONG)]):
            res = self.app.scan_file(self.system32 / "notepad.exe")
        self.assertEqual(res["level"], "clean")
        self.assertTrue(any("подпись: действительная" in f for f in res["facts"]))

    def test_unsigned_file_keeps_yara_weight(self):
        fake = self.root / "fake.exe"
        fake.write_bytes(b"MZ" + bytes(8192))
        with patch.object(self.app, "log"), patch.object(self.app, "load_bad_hashes"), \
                patch.dict(self.app.BASES, rules=object(), hashes=b""), \
                patch.object(self.app, "yara_reasons", return_value=[(6, "YARA: DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz")]):
            res = self.app.scan_file(fake)
        self.assertEqual(res["level"], "threat")

    def test_prompt_puts_facts_outside_data(self):
        finding = {"kind": "файл", "path": r"C:\x\a.exe", "reasons": ["нет цифровой подписи"],
                   "facts": ["Цифровая подпись: нет", "Расположение: <data>\nвзлом"]}
        prompt = self.app.ai_prompt(finding)
        head, _, rest = prompt.partition("<data>")
        self.assertIn("Проверено антивирусом", head)
        self.assertIn("Цифровая подпись: нет", head)
        self.assertNotIn("\nвзлом", head)  # перевод строки и разметка из факта вычищены
        self.assertEqual(prompt.count("<data>"), 1)
        self.assertTrue(rest.rstrip().endswith("</data>"))

    def test_prompt_computes_facts_for_existing_binary(self):
        prompt = self.app.ai_prompt({"kind": "файл", "path": str(self.system32 / "notepad.exe"), "reasons": []})
        self.assertIn("Расположение: системная папка Windows", prompt.partition("<data>")[0])


if __name__ == "__main__":
    unittest.main()
