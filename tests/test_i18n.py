"""Английский интерфейс: словари, ключи страницы, отсутствие забытых русских строк в app.js, загрузка страницы на
обоих языках (Node, tests/i18n_check.js). Окно здесь не запускается."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import json
from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess
import unittest

NODE = shutil.which("node")
ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "aiav" / "window" / "ui"
CYRILLIC = re.compile("[А-Яа-яЁё]")
PLACEHOLDER = re.compile(r"\{(\w+)\}")

# Ключи, которые app.js собирает из частей (t("level." + k) и т. п.). Остальные проверяются по тексту кода.
DYNAMIC_KEYS = (
    [f"level.{x}" for x in ("threat", "suspicious", "clean")]
    + [f"status.{x}" for x in ("new", "changed", "removed", "same")]
    + [f"svc.state.{x}" for x in ("missing", "running", "stopped", "start_pending", "stop_pending")]
)

# Русские строки в app.js, которые должны там остаться, с причиной. Сейчас таких нет: слова, которыми обмениваются
# страница и ядро, лежат в WIRE (i18n.js).
CYRILLIC_WHITELIST = {}


def dictionaries():
    """Словари и слова ядра из настоящего i18n.js, как их видит страница (Node)."""
    code = ("const vm=require('vm'),fs=require('fs');const c=vm.createContext({});"
            "vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),c);"
            "console.log(JSON.stringify({ru:vm.runInContext('I18N.ru',c),en:vm.runInContext('I18N.en',c),"
            "wire:vm.runInContext('Object.fromEntries(Object.entries(WIRE).filter(([k,v])=>typeof v===\"object\"&&!(v instanceof RegExp)))',c)}))")
    r = subprocess.run([NODE, "-e", code, str(UI / "i18n.js")], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def strip_comments(src):
    """Код без комментариев: строки и регулярные выражения остаются (в них кириллицы быть не должно)."""
    out, i, n, quote = [], 0, len(src), None
    while i < n:
        c = src[i]
        if quote:
            out.append(c)
            if c == "\\":
                out.append(src[i + 1])
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
            out.append(c)
        elif src.startswith("//", i):
            while i < n and src[i] != "\n":
                i += 1
            continue
        elif src.startswith("/*", i):
            j = src.index("*/", i + 2)
            out.append("\n" * src.count("\n", i, j))
            i = j + 2
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


class PageHtml(HTMLParser):
    """Элементы index.html с data-i18n*: (тег, id, атрибут, ключ, русский текст внутри)."""

    def __init__(self):
        super().__init__()
        self.found, self.stack = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        entry = {"tag": tag, "id": a.get("id"), "text": "", "keys": {k: v for k, v in a.items() if k.startswith("data-i18n")},
                 "attrs": a}
        self.found.append(entry)
        self.stack.append(entry)

    def handle_endtag(self, tag):
        while self.stack:
            if self.stack.pop()["tag"] == tag:
                break

    def handle_data(self, data):
        if self.stack:
            self.stack[-1]["text"] += data


def html_entries():
    p = PageHtml()
    p.feed((UI / "index.html").read_text(encoding="utf-8"))
    return [e for e in p.found if e["keys"]]


@unittest.skipUnless(NODE, "нет Node.js")
class DictionaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = dictionaries()

    def test_same_key_set(self):
        ru, en = set(self.d["ru"]), set(self.d["en"])
        self.assertEqual(sorted(ru - en), [], "нет в английском словаре")
        self.assertEqual(sorted(en - ru), [], "нет в русском словаре")

    def test_no_empty_values_and_english_is_not_russian(self):
        for lang in ("ru", "en"):
            for k, v in self.d[lang].items():
                self.assertTrue(v.strip(), f"{lang}:{k} пусто")
        for k, v in self.d["en"].items():
            self.assertIsNone(CYRILLIC.search(v), f"кириллица в английском значении {k}: {v}")

    def test_same_placeholders(self):
        for k in self.d["ru"]:
            self.assertEqual(set(PLACEHOLDER.findall(self.d["ru"][k])), set(PLACEHOLDER.findall(self.d["en"][k])),
                             f"разные {{имена}} в {k}")

    def test_plural_keys_have_right_number_of_forms(self):
        for k in self.d["ru"]:
            if k.startswith("n."):
                self.assertEqual(len(self.d["ru"][k].split("|")), 3, f"ru:{k} — нужно 3 формы")
                self.assertEqual(len(self.d["en"][k].split("|")), 2, f"en:{k} — нужно 2 формы")
            else:
                self.assertNotIn("|", self.d["ru"][k] + self.d["en"][k], f"«|» в {k}: формы только у ключей n.*")

    def test_wire_words_have_display_keys(self):
        for group, words in self.d["wire"].items():
            for name in words:
                self.assertIn(f"{group}.{name}", self.d["ru"], f"нет ключа {group}.{name}")
        # по-русски слово показывается как есть: словарь не должен менять слова, которые разбирает ядро
        for group, words in self.d["wire"].items():
            for name, word in words.items():
                self.assertEqual(self.d["ru"][f"{group}.{name}"], word)

    def test_ai_parse_accepts_exactly_the_wire_words(self):
        from aiav.core import ai
        self.assertEqual(set(self.d["wire"]["verdict"].values()), set(ai.AI_VERDICTS))
        self.assertEqual(set(self.d["wire"]["action"].values()), set(ai.AI_ACTIONS))


@unittest.skipUnless(NODE, "нет Node.js")
class KeyUsageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = dictionaries()
        cls.keys = set(cls.d["ru"])
        cls.js = (UI / "app.js").read_text(encoding="utf-8")
        cls.code = strip_comments(cls.js)

    def used_in_js(self):
        used = set(re.findall(r"""\btn?\(\s*"([^"]+)"\s*[,)]""", self.code))
        # ключи, лежащие в таблицах кода (BOOT_TEXT): строки вида группа.имя, где группа — начало ключей словаря
        groups = {k.split(".")[0] for k in self.keys}
        for lit in re.findall(r'"([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)"', self.code):
            if lit.split(".")[0] in groups and lit not in ("index.html",):
                used.add(lit)
        return used

    def test_every_js_key_exists(self):
        missing = sorted(self.used_in_js() - self.keys)
        self.assertEqual(missing, [], "ключи из app.js, которых нет в словарях")

    def test_every_html_key_exists(self):
        for e in html_entries():
            for attr, key in e["keys"].items():
                self.assertIn(key, self.keys, f"{attr}={key} в index.html")

    def test_no_dead_keys(self):
        used = self.used_in_js() | set(DYNAMIC_KEYS) | {k for e in html_entries() for k in e["keys"].values()}
        for group, words in self.d["wire"].items():
            used |= {f"{group}.{name}" for name in words}
        self.assertEqual(sorted(self.keys - used), [], "ключи, которых никто не использует")

    def test_dynamic_keys_exist(self):
        self.assertEqual(sorted(set(DYNAMIC_KEYS) - self.keys), [])
        for pattern in ("level.", "status.", "svc.state."):  # сборка ключа из частей не должна выйти за список выше
            for lit in re.findall(r'\bt\(\s*"(%s)"\s*\+' % re.escape(pattern), self.code):
                self.assertTrue(any(k.startswith(lit) for k in DYNAMIC_KEYS), lit)

    def test_app_js_has_no_russian_outside_comments(self):
        for no, line in enumerate(self.code.splitlines(), 1):
            if CYRILLIC.search(line) and line.strip() not in CYRILLIC_WHITELIST:
                self.fail(f"app.js:{no}: русский текст вне комментария (вынести в i18n.js): {line.strip()[:120]}")

    def test_html_fallback_text_matches_russian_dictionary(self):
        """Русский запасной текст разметки совпадает со словарём: страница читается и без скрипта."""
        for e in html_entries():
            key = e["keys"].get("data-i18n")
            if key:
                self.assertEqual(e["text"].strip(), self.d["ru"][key], f"{e['tag']}#{e['id']} {key}")
            aria = e["keys"].get("data-i18n-aria-label")
            if aria:
                self.assertEqual(e["attrs"].get("aria-label"), self.d["ru"][aria], aria)

    def test_html_loads_dictionary_before_app(self):
        html = (UI / "index.html").read_text(encoding="utf-8")
        self.assertLess(html.index('src="i18n.js"'), html.index('src="app.js"'))

    def test_every_id_used_by_app_exists_in_html(self):
        html = (UI / "index.html").read_text(encoding="utf-8")
        ids = set(re.findall(r'\bid="([^"]+)"', html))
        used = set(re.findall(r'\$\(\s*"([\w-]+)"\s*\)', self.code))
        self.assertEqual(sorted(used - ids), [], "в app.js есть $(id), которого нет в index.html")


class StripCommentsTests(unittest.TestCase):
    def test_comments_removed_strings_kept(self):
        src = 'a("Привет"); // Комментарий\n/* Блок\nещё */ b(\'http://x\'); c(`Шаблон`);\n'
        out = strip_comments(src)
        self.assertIn("Привет", out)
        self.assertIn("Шаблон", out)
        self.assertIn("http://x", out)
        self.assertNotIn("Комментарий", out)
        self.assertNotIn("Блок", out)
        self.assertEqual(out.count("\n"), src.count("\n"))


@unittest.skipUnless(NODE, "нет Node.js")
class PageLanguageTests(unittest.TestCase):
    def test_engine_and_boot_in_both_languages(self):
        script = Path(__file__).with_name("i18n_check.js")
        r = subprocess.run([NODE, str(script)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("i18n_check: 16 из 16", r.stdout)

    def test_mock_exposes_language_methods(self):
        mock = (UI / "mock.js").read_text(encoding="utf-8")
        for name in ("get_lang", "set_lang", "update_info", "update_download", "update_install"):
            self.assertRegex(mock, rf"\b{name}\s*:", f"в mock.js нет {name}")

    def test_api_has_methods_the_page_calls(self):
        from aiav.window import webui
        for name in ("get_lang", "set_lang", "update_info", "update_download", "update_install"):
            self.assertTrue(callable(getattr(webui.Api, name, None)), name)


if __name__ == "__main__":
    unittest.main()
