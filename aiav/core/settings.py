"""Настройки программы (settings.json)."""

from aiav.core import journal, paths
from aiav.core import jsonstore


# ---------------------------------------------------------------- слежение за папками

SETTINGS = paths.DATA / "settings.json"


def load_settings():
    return jsonstore.read(SETTINGS)


def save_settings(**changes):
    """Меняет только переданные поля. Под замком (потоки службы и окна, повышенный процесс) и атомарно: гонка не теряет
    чужое поле, выключение питания не обнуляет файл (раньше терялись db_id, watch, ai_triage — 0.2.11)."""
    s, aside = jsonstore.update(SETTINGS, lambda d: d.update(changes))
    if aside:
        journal.log("error", where="settings", error=f"испорченный файл настроек отложен в {aside.name}")
    return s
