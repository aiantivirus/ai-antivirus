# -*- coding: utf-8 -*-
"""Небольшие JSON-файлы настроек (settings.json, exclusions.json): атомарная запись и замок на чтение-изменение-запись.

Пишут их несколько потоков одного процесса (канал службы, слежение, окно) и несколько процессов (окно и его
повышенный процесс, установщик службы). Раньше запись шла прямо в файл: гонка теряла чужое изменение, а выключение
питания посреди записи оставляло пустой или обрезанный файл, который читался как {} — служба заводила новый db_id,
пропадали исключения и выбор слежения.

Теперь: запись — во временный файл рядом, flush + fsync, затем os.replace (файл всегда целый — старый или новый);
изменение — под замком (поток + файл «<имя>.lock», msvcrt.locking), с чтением свежего содержимого под замком;
испорченный файл не затирается молча, а откладывается в «<имя>.bad-<время>».

Только стандартная библиотека: модуль входит и в окно, и в службу, и в установщик.
"""
import contextlib
import json
import msvcrt
import os
import threading
import time
from pathlib import Path

LOCK_TIMEOUT = 10.0  # секунд: дольше файл никто не держит — чтение и запись занимают миллисекунды
_thread_lock = threading.RLock()


@contextlib.contextmanager
def locked(path, timeout=LOCK_TIMEOUT):
    """Замок на файл path для потоков этого процесса и для других процессов. Замок держит файл «<имя>.lock»:
    Windows снимает его сама, если процесс завершился, — «зависшего» замка не бывает."""
    path = Path(path)
    with _thread_lock:
        fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            end = time.monotonic() + timeout
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= end:
                        raise TimeoutError(f"файл {path.name} занят другим процессом дольше {timeout:.0f} с")
                    time.sleep(0.02)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)


def read(path):
    """Содержимое файла-словаря. Нет файла, он испорчен или не словарь — {} (файл при этом не трогается)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write(path, data, indent=1):
    """Атомарная запись: временный файл в той же папке (те же права по наследованию), fsync, os.replace.
    Читатель видит либо прежний файл целиком, либо новый — обрезанного не бывает и при выключении питания."""
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=indent)
            f.flush()
            os.fsync(f.fileno())
        for i in range(50):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:  # файл открыт читателем другого процесса: Windows не даёт заменить его в этот миг
                if i == 49:
                    raise
                time.sleep(0.02)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _load_for_update(path):
    """Чтение под замком. Испорченный файл откладывается в «<имя>.bad-<время>» и начинается пустой словарь:
    содержимое остаётся на диске для разбора, а не затирается следующей записью."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}, None
    try:
        # не UTF-8 (сбой диска, правка руками в cp1251) — UnicodeDecodeError, это тоже ValueError: файл откладывается
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict):
            return data, None
    except ValueError:
        pass
    aside = path.with_name(f"{path.name}.bad-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}")
    os.replace(path, aside)
    return {}, aside


def update(path, change, indent=1):
    """Чтение-изменение-запись под замком: change(data) меняет словарь на месте. Возвращает (новые данные,
    путь отложенного испорченного файла или None)."""
    with locked(path):
        data, aside = _load_for_update(path)
        change(data)
        write(path, data, indent=indent)
    return data, aside
