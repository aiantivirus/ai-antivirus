"""Исключения: пути и хэши, которым человек доверяет."""
import os
import re
import sys

from aiav.core import journal, paths, places
from aiav.core import jsonstore


EXCLUSIONS = paths.DATA / "exclusions.json"
_excl = {"data": None}


def _excl_shape(data):
    data.setdefault("paths", [])
    data.setdefault("hashes", [])
    return data


def exclusions():
    if _excl["data"] is None:
        _excl["data"] = _excl_shape(jsonstore.read(EXCLUSIONS))
    return _excl["data"]


def is_excluded(path, sha=""):
    e = exclusions()
    if sha and sha in e["hashes"]:
        return True
    low = os.path.normpath(str(path)).lower()
    own = getattr(sys, "_MEIPASS", "")
    if own and low.startswith(own.lower()):  # собственные распакованные файлы программы
        return True
    if getattr(sys, "frozen", False) and low == sys.executable.lower():  # сама запущенная программа
        return True
    return any(low == p or low.startswith(p.rstrip("\\") + "\\") for p in e["paths"])


# Распаковка программ PyInstaller (и самого окна) при каждом запуске: «<TEMP>\_MEI<число>\» с модулями .pyd и .dll.
# Слежение пропускает только их; программы и скрипты в такой папке и любые «_mei» в других местах проверяются
# (рецензия 0.2.7, P1 №6: раньше пропускался любой путь с «\_mei»).
_MEI_RX = re.compile(r"\\(temp|tmp)\\_mei\d+\\", re.I)
_MEI_HOME_RX = re.compile(r"^[a-z]:\\users\\[^\\]+\\appdata\\local\\temp\\_mei\d+\\", re.I)


def mei_noise(low, ext=None):
    """Рецензия 0.2.9, P2-9: «_MEI<n>» пропускается только прямо в настоящей временной папке — профиля, Windows или
    перенесённой TEMP, — а не в любой папке с именем temp («Загрузки\\tmp\\_MEI1\\version.dll» из архива проверяется)."""
    ext = ext if ext is not None else os.path.splitext(low)[1]
    m = _MEI_RX.search(low) if ext in (".pyd", ".dll") else None
    if not m:
        return False
    if _MEI_HOME_RX.match(low):
        return True
    parent = low[:m.start()] + "\\" + m.group(1).lower() + "\\"
    return parent == places.windows_dirs()["win"] + "\\temp\\" or parent in places.moved_hot_dirs()


def change_exclusion(add, path=None, sha=None):
    """Список исключений меняет только человек из окна программы. Изменение — под замком и поверх свежего
    содержимого файла (его могли поменять другой поток или процесс), запись атомарная (0.2.11)."""
    key, value = ("hashes", sha.lower()) if sha else ("paths", os.path.normpath(str(path)).lower())

    def change(e):
        _excl_shape(e)
        if add and value not in e[key]:
            e[key].append(value)
        elif not add and value in e[key]:
            e[key].remove(value)

    data, aside = jsonstore.update(EXCLUSIONS, change)
    _excl["data"] = data
    if aside:
        journal.log("error", where="exclusions", error=f"испорченный файл исключений отложен в {aside.name}")
    journal.log("exclusion", add=add, kind=key, value=value)
