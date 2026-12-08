"""Язык окна: выбор «auto/ru/en», определение по языку Windows, язык ответа модели.
Вызов Windows подменён: тесты идут на любой машине."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import unittest
from unittest.mock import patch

from aiav.core import ai, settings
from aiav.window import webui

RU, BE, UK, KK = 0x0419, 0x0423, 0x0422, 0x043F  # LANGID: русский, белорусский, украинский, казахский
EN_US, EN_GB, DE, PL = 0x0409, 0x0809, 0x0407, 0x0415


class UiLanguageTests(unittest.TestCase):
    def resolve(self, langid, setting="auto"):
        with patch.object(settings, "windows_ui_language", return_value=langid):
            return settings.ui_language(setting)

    def test_auto_russian_family(self):
        for langid in (RU, BE, UK, KK):
            self.assertEqual(self.resolve(langid), "ru", hex(langid))

    def test_auto_everything_else_is_english(self):
        for langid in (EN_US, EN_GB, DE, PL, 0):
            self.assertEqual(self.resolve(langid), "en", hex(langid))

    def test_explicit_choice_wins_over_windows(self):
        self.assertEqual(self.resolve(RU, "en"), "en")
        self.assertEqual(self.resolve(EN_US, "ru"), "ru")

    def test_unknown_value_means_auto(self):
        self.assertEqual(self.resolve(EN_US, "de"), "en")
        self.assertEqual(self.resolve(RU, "de"), "ru")

    def test_windows_call_failure_gives_english(self):
        class Broken:
            @property
            def kernel32(self):
                raise OSError("нет")

        with patch("ctypes.windll", Broken(), create=True):
            self.assertEqual(settings.windows_ui_language(), 0)

    def test_setting_is_read_from_settings_file(self):
        with patch.object(settings, "load_settings", return_value={"lang": "en"}):
            self.assertEqual(settings.lang_setting(), "en")
            self.assertEqual(settings.ui_language(), "en")
        with patch.object(settings, "load_settings", return_value={"lang": "klingon"}):
            self.assertEqual(settings.lang_setting(), "auto")
        with patch.object(settings, "load_settings", return_value={}):
            self.assertEqual(settings.lang_setting(), "auto")


class ApiLanguageTests(unittest.TestCase):
    def api(self):
        return webui.Api.__new__(webui.Api)  # без окна и службы

    def test_get_and_set_lang(self):
        saved = {}
        a = self.api()
        with patch.object(settings, "save_settings", side_effect=lambda **kw: saved.update(kw)), \
                patch.object(settings, "load_settings", side_effect=lambda: dict(saved)), \
                patch.object(settings, "windows_ui_language", return_value=EN_US):
            self.assertEqual(a.get_lang(), "en")
            self.assertEqual(a.set_lang("ru"), {"lang": "ru", "lang_setting": "ru"})
            self.assertEqual(a.get_lang(), "ru")
            self.assertEqual(a.set_lang("xx")["lang_setting"], "auto")  # мусор не пишется как язык

    def test_test_modes_force_russian(self):
        """--clicktest и --uitest сверяют русские тексты: язык из настроек и из Windows в них не действует."""
        a = self.api()
        a._lang_forced = "ru"
        with patch.object(settings, "load_settings", return_value={"lang": "en"}), \
                patch.object(settings, "windows_ui_language", return_value=EN_US):
            self.assertEqual(a.get_lang(), "ru")

    def test_run_forces_russian_in_check_modes(self):
        import inspect
        src = inspect.getsource(webui.run)
        self.assertIn('api._lang_forced = "ru" if (selfcheck or clicktest)', src)


class AiPromptLanguageTests(unittest.TestCase):
    FINDING = {"kind": "файл", "path": "C:/t/x.bin", "reasons": ["нет цифровой подписи"]}

    def test_default_prompt_unchanged(self):
        self.assertEqual(ai.ai_prompt(self.FINDING), ai.ai_prompt(self.FINDING, "ru"))
        self.assertNotIn("английск", ai.ai_prompt(self.FINDING))
        self.assertTrue(ai.ai_prompt(self.FINDING).startswith("<data>"))

    def test_english_prompt_asks_for_english_explain_only(self):
        p = ai.ai_prompt(self.FINDING, "en")
        self.assertIn("английск", p)
        self.assertIn("explain", p)
        self.assertLess(p.index("английск"), p.index("<data>"))  # просьба вне данных проверяемого файла
        self.assertTrue(p.endswith("</data>"))

    def test_unknown_language_falls_back_to_default(self):
        self.assertEqual(ai.ai_prompt(self.FINDING, "de"), ai.ai_prompt(self.FINDING))

    def test_verdict_vocabulary_unchanged(self):
        """Разбор ответа не зависит от языка: слова вердикта и совета остаются русскими, меняется только explain."""
        reply = '{"risk": 8, "verdict": "вредоносно", "explain": "Looks like a dropper.", "action": "карантин"}'
        out = ai.ai_parse(reply)
        self.assertEqual((out["verdict"], out["action"], out["explain"]), ("вредоносно", "карантин", "Looks like a dropper."))
        with self.assertRaises(ValueError):
            ai.ai_parse('{"risk": 8, "verdict": "malicious", "explain": "x", "action": "quarantine"}')

    def test_language_is_part_of_cache_key(self):
        """Ответы на разных языках не смешиваются в кэше: ключ считается по тексту запроса."""
        calls = []

        def ask(prompt, cfg):
            calls.append(prompt)
            return '{"risk": 2, "verdict": "подозрительно", "explain": "e", "action": "оставить"}'

        f = dict(self.FINDING, level="suspicious", path="C:/t/lang-cache-test.bin")
        ai.ai_explain(f, ask=ask, lang="ru")
        ai.ai_explain(f, ask=ask, lang="en")
        ai.ai_explain(f, ask=ask, lang="en")
        self.assertEqual(len(calls), 2)  # ru и en спрошены по разу, второй en взят из кэша
        self.assertIn("английск", calls[1])


if __name__ == "__main__":
    unittest.main()
