# -*- coding: utf-8 -*-
"""Учебные объекты собственных проверок программы (FR-20).

Проверка (selftest, clicktest, svc_check) до создания учебных файлов и записей получает метку своего запуска
`new_mark()` — строго `aiav-lab-<16 шестнадцатеричных знаков>` — и записывает её сюда. Учебные объекты называются
с этой меткой в начале имени. Окно не тревожит человека только объектами, у которых метка стоит в начале одного из
элементов пути («…\\aiav-lab-…\\eicar.com», «…\\Run\\aiav-lab-…-ar»). Подстрока в середине имени, произвольная
строка вроде «c:\\users\\» и метка другого вида не действуют (рецензия 0.2.7, P1 №5).

Файл лежит в профиле этой учётной записи (LOCALAPPDATA), его читают все окна пользователя независимо от AIAV_DATA.
Другие учётные записи туда писать не могут. Вредонос под той же учётной записью может дописать метку, но спрячет
от окна только файлы, которые сам назвал с этой меткой; журнал службы их всё равно хранит.
"""
import json
import os
import re
import secrets
import time
from pathlib import Path

FILE = Path(os.environ.get("LOCALAPPDATA", ".")) / "ai-antivirus" / "lab-marks.json"
TTL = 15 * 86400  # дольше окна инцидентов (14 дней): учебная находка не всплывёт позже
MARK_RX = re.compile(r"aiav-lab-[0-9a-f]{16}")
SHOW = ()  # метки, которые текущий процесс хочет видеть сам (clicktest проверяет свои учебные файлы)
_cache = {"mtime": None, "marks": {}}


def new_mark():
    return "aiav-lab-" + secrets.token_hex(8)


def _load():
    try:
        st = FILE.stat()
    except OSError:
        return {}
    stamp = (st.st_mtime_ns, st.st_size, st.st_ino)  # mark() пишет новый файл: одного времени изменения мало
    if _cache["mtime"] != stamp:
        try:
            data = json.loads(FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        marks = {}
        limit = time.time() + TTL + 60  # рецензия 0.2.9, P2-4: срок дальше TTL не настоящий — метку не берём
        if isinstance(data, dict):
            marks = {str(k).lower(): float(v) for k, v in data.items()
                     if isinstance(v, (int, float)) and v <= limit and MARK_RX.fullmatch(str(k).lower())}
        _cache.update(mtime=stamp, marks=marks)
    return dict(_cache["marks"])


def mark(*names):
    """Записывает метки учебного запуска. Метка не из new_mark() отвергается: она скрыла бы настоящие находки."""
    names = [str(n).lower() for n in names]
    bad = [n for n in names if not MARK_RX.fullmatch(n)]
    if bad:
        raise ValueError("учебная метка не вида aiav-lab-<16 hex>: " + ", ".join(bad))
    now = time.time()
    cur = {k: v for k, v in _load().items() if v > now}
    cur.update({n: now + TTL for n in names})
    FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = FILE.with_name(f"{FILE.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(cur, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, FILE)


def marks_in(path):
    """Метки вида aiav-lab-…, стоящие в начале элементов пути."""
    out = set()
    for part in re.split(r"[\\/]+", str(path).lower()):
        m = MARK_RX.match(part)
        if m and (len(part) == m.end() or part[m.end()] in "-._"):
            out.add(m.group(0))
    return out


def is_lab(path):
    found = marks_in(path)
    if not found:
        return False
    now, show = time.time(), {s.lower() for s in SHOW}
    return any(t > now and m in found and m not in show for m, t in _load().items())
