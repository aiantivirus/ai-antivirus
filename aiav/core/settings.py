"""Настройки программы (settings.json)."""

from aiav.core import journal, paths
from aiav.core import jsonstore


# ---------------------------------------------------------------- слежение за папками

SETTINGS = paths.DATA / "settings.json"


def load_settings():
    return jsonstore.read(SETTINGS)


# ---------------------------------------------------------------- язык окна

LANGS = ("ru", "en")
LANG_SETTINGS = ("auto",) + LANGS
# Основные языки (младшие 10 бит идентификатора языка Windows): русский, белорусский, украинский, казахский.
RU_PRIMARY_IDS = (0x19, 0x23, 0x22, 0x3F)


def windows_ui_language():
    """Идентификатор языка интерфейса Windows (LANGID) или 0, если узнать не удалось."""
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
    except (AttributeError, OSError, ValueError):
        return 0


def lang_setting():
    """Что выбрал человек: "auto", "ru" или "en". Всё остальное в файле настроек считается «auto»."""
    value = load_settings().get("lang")
    return value if value in LANG_SETTINGS else "auto"


def ui_language(setting=None):
    """Язык окна: "ru" или "en". "auto" — русский, если интерфейс Windows русский, белорусский, украинский или
    казахский, иначе английский."""
    value = lang_setting() if setting is None else setting
    if value in LANGS:
        return value
    return "ru" if (windows_ui_language() & 0x3FF) in RU_PRIMARY_IDS else "en"


def save_settings(**changes):
    """Меняет только переданные поля. Под замком (потоки службы и окна, повышенный процесс) и атомарно: гонка не теряет
    чужое поле, выключение питания не обнуляет файл (раньше терялись db_id, watch, ai_triage — 0.2.11)."""
    s, aside = jsonstore.update(SETTINGS, lambda d: d.update(changes))
    if aside:
        journal.log("error", where="settings", error=f"испорченный файл настроек отложен в {aside.name}")
    return s
