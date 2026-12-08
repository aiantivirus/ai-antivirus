"""Старое единое пространство имён aiav.py — только для тестов, написанных до разреза на модули (07.12.2026).

Тесты пишут «from aiav import compat as aiav» и дальше работают как раньше: aiav.scan_file(...),
patch.object(aiav, "QDIR", ...). Чтение, подмена и удаление имени уходят в модуль, где оно теперь определено,
поэтому подмену видит весь код. Код продукта и новые тесты этот модуль не используют — они обращаются к
модулям напрямую (aiav.core.scan.scan_file); за этим следит tests/test_layout.py.
"""
import ctypes  # noqa: F401 — имена, которые были импортированы в aiav.py: тесты берут их как aiav.time, aiav.subprocess
import hashlib  # noqa: F401
import importlib
import json  # noqa: F401
import math  # noqa: F401
import os  # noqa: F401
import queue  # noqa: F401
import re  # noqa: F401
import shutil  # noqa: F401
import subprocess  # noqa: F401
import sys
import threading  # noqa: F401
import time  # noqa: F401
import types
import uuid  # noqa: F401
import winreg  # noqa: F401
from ctypes import wintypes  # noqa: F401
from pathlib import Path  # noqa: F401

from aiav.core import autorun_admin, jsonstore, logging_admin  # noqa: F401
from aiav.core.labmarks import is_lab  # noqa: F401
from aiav.version import VERSION  # noqa: F401

MODULES = [importlib.import_module(name) for name in (
    "aiav.core.paths", "aiav.core.journal", "aiav.core.rules", "aiav.core.places", "aiav.core.signature",
    "aiav.core.scan", "aiav.core.lnk", "aiav.core.exclusions", "aiav.core.bases", "aiav.core.autoruns",
    "aiav.core.owners", "aiav.core.quarantine", "aiav.core.processes", "aiav.core.autorun_fix",
    "aiav.core.winevents", "aiav.core.incidents", "aiav.core.settings", "aiav.core.watcher", "aiav.core.ai",
    "aiav.window.startup", "aiav.checks.selftest",
)]
_OWN = set(globals())  # импорты этого файла: в модулях они не «определены», а тоже импортированы
OWNER = {}
for _mod in MODULES:
    for _name, _value in vars(_mod).items():
        if not _name.startswith("__") and _name not in _OWN and not isinstance(_value, types.ModuleType):
            OWNER.setdefault(_name, _mod)


class _Compat(types.ModuleType):
    def __getattr__(self, name):
        if name in OWNER:
            return getattr(OWNER[name], name)
        raise AttributeError(f"в aiav.py не было имени {name!r}")

    def __setattr__(self, name, value):
        setattr(OWNER[name], name, value) if name in OWNER else super().__setattr__(name, value)

    def __delattr__(self, name):
        delattr(OWNER[name], name) if name in OWNER else super().__delattr__(name)


sys.modules[__name__].__class__ = _Compat
