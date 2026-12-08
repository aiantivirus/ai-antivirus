# -*- coding: utf-8 -*-
"""FR-03: записи автозагрузки, для которых нужны права администратора (реестр всего компьютера и задачи
Планировщика, которые обычный пользователь не меняет), убирает и возвращает только программа службы из
Program Files после подтверждения Windows (`--control autorun-off …` и `--control autorun-on <номер>`).

Копию убранного она сама читает из реестра или Планировщика и хранит квитанцию в папке данных службы, куда
пишут только система и администраторы. При возврате данные берутся только из квитанции, а не из списка окна:
подменённый список не может заставить вернуть другую запись. Чужая, изменённая, конфликтующая или
повреждённая квитанция отклоняется до обращения к реестру и Планировщику. Модуль не загружает ядро aiav.
"""
import ctypes
import hashlib
import json
import os
import re
import subprocess
import time
import winreg
from pathlib import Path

RID_RX = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")
SUBS = ("Run", "RunOnce")
TYPES = {winreg.REG_SZ: "REG_SZ", winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ"}
GUARD_WORDS = ("\\windows defender\\", "securityhealth", "msascuil", "msmpeng")
FOLDER = "autoruns"
RESULT = "last-result.json"


def system32():
    """Путь к System32 спрашиваем у Windows, а не у переменных окружения."""
    buf = ctypes.create_unicode_buffer(512)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(buf, 512):
        raise OSError("Windows не сообщила путь к системной папке")
    return buf.value


def reg_ident(view, sub, name):
    return f"reg|{'hklm32' if view == 32 else 'hklm'}|{sub}|{name}".lower()


def task_ident(tn):
    return ("task|" + tn).lower()


def check_reg(view, sub, name):
    if view not in (32, 64) or sub not in SUBS:
        raise OSError("непонятный раздел реестра")
    if not isinstance(name, str) or not 0 < len(name) <= 260 or "\x00" in name:
        raise OSError("непонятное имя записи")


def check_task(tn):
    if not isinstance(tn, str) or not tn.startswith("\\") or len(tn) < 2 or len(tn) > 400 or '"' in tn or "\x00" in tn:
        raise OSError("непонятное название задачи")
    if tn.lower().startswith("\\microsoft\\windows\\"):
        raise OSError("это задача самой Windows: такие записи программа не трогает")


def guard(text):
    low = str(text).lower()
    if any(w in low for w in GUARD_WORDS):
        raise OSError("это часть Защитника Windows: программа его не отключает")


def _key(view, sub, access):
    flag = winreg.KEY_WOW64_32KEY if view == 32 else winreg.KEY_WOW64_64KEY
    return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\" + sub, 0,
                          access | flag)


def reg_read(view, sub, name):
    """(данные, тип) или None, если записи нет."""
    try:
        with _key(view, sub, winreg.KEY_READ) as k:
            return winreg.QueryValueEx(k, name)
    except FileNotFoundError:
        return None


def _schtasks(*args):
    r = subprocess.run([os.path.join(system32(), "schtasks.exe"), *args], capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=60, creationflags=0x08000000)
    return r.returncode, r.stdout.replace(b"\x00", b"")


def task_state(tn, run=None):
    """(включена ли, SHA-256 раздела действий и учётной записи) или None, если задачи нет или она не читается.
    По отпечатку возврат узнаёт, что задачу подменили, пока она была выключена."""
    code, out = (run or _schtasks)("/query", "/tn", tn, "/xml")
    if code:
        return None
    settings = re.search(rb"<Settings>.*?</Settings>", out, re.S)
    on = not (settings and re.search(rb"<Enabled>\s*false\s*</Enabled>", settings.group(0), re.I))
    parts = [m.group(0) for m in re.finditer(rb"<(Actions|Principals)\b.*?</\1>", out, re.S)]
    return on, hashlib.sha256(b"\n".join(parts)).hexdigest()


def receipts(root):
    folder = Path(root) / FOLDER
    folder.mkdir(exist_ok=True)  # права наследуются от папки данных службы: пользователям только чтение
    return folder


def _save(path, data):
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _new_id(ident):
    return time.strftime("%Y%m%d-%H%M%S") + "-" + hashlib.sha256(ident.encode()).hexdigest()[:8]


def validate(rec, rid=None):
    """Строгая схема квитанции. Непонятная или изменённая — OSError до любого обращения к системе."""
    if not isinstance(rec, dict) or not isinstance(rec.get("id"), str) or not RID_RX.fullmatch(rec["id"]):
        raise OSError("квитанция повреждена")
    if rid is not None and rec["id"] != rid:
        raise OSError("квитанция не совпадает с запрошенной")
    kind = rec.get("kind")
    if kind == "reg":
        check_reg(rec.get("view"), rec.get("sub"), rec.get("name"))
        if rec.get("type") not in TYPES or not isinstance(rec.get("data"), str):
            raise OSError("квитанция повреждена: необычный тип записи")
        guard(rec["data"])
        if rec.get("ident") != reg_ident(rec["view"], rec["sub"], rec["name"]):
            raise OSError("квитанция изменена")
    elif kind == "task":
        check_task(rec.get("tn"))
        if not isinstance(rec.get("actions"), str) or not re.fullmatch(r"[0-9a-f]{64}", rec["actions"]):
            raise OSError("квитанция повреждена")
        if rec.get("ident") != task_ident(rec["tn"]):
            raise OSError("квитанция изменена")
    else:
        raise OSError("неизвестный вид записи: программа её не возвращает")
    if rec["id"][16:] != hashlib.sha256(rec["ident"].encode()).hexdigest()[:8]:
        raise OSError("квитанция изменена")
    return rec


def load(root, rid):
    if not isinstance(rid, str) or not RID_RX.fullmatch(rid):
        raise OSError("непонятный номер квитанции")
    try:
        rec = json.loads((Path(root) / FOLDER / (rid + ".json")).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise OSError("квитанции этой записи нет в папке службы")
    except (OSError, ValueError):
        raise OSError("квитанция не читается")
    return validate(rec, rid)


def off_reg(root, view, sub, name):
    check_reg(view, sub, name)
    got = reg_read(view, sub, name)
    if got is None:
        raise OSError("такой записи уже нет, обновите список")
    if got[1] not in TYPES or not isinstance(got[0], str):
        raise OSError("запись необычного типа: программа её не трогает")
    guard(got[0])
    ident = reg_ident(view, sub, name)
    rec = {"id": _new_id(ident), "kind": "reg", "view": view, "sub": sub, "name": name, "data": got[0],
           "type": got[1], "ident": ident, "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    path = receipts(root) / (rec["id"] + ".json")
    _save(path, rec)  # квитанция пишется до удаления
    try:
        with _key(view, sub, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        if reg_read(view, sub, name) is not None:
            raise OSError("запись осталась на месте")
    except OSError:
        if reg_read(view, sub, name) is not None:
            path.unlink(missing_ok=True)
        raise
    return rec


def off_task(root, tn, run=None):
    check_task(tn)
    run = run or _schtasks
    state = task_state(tn, run)
    if state is None:
        raise OSError("задачи уже нет или Windows не даёт её прочитать")
    if not state[0]:
        raise OSError("задача уже выключена")
    rec = {"id": _new_id(task_ident(tn)), "kind": "task", "tn": tn, "actions": state[1], "ident": task_ident(tn),
           "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    path = receipts(root) / (rec["id"] + ".json")
    _save(path, rec)
    run("/change", "/tn", tn, "/disable")
    after = task_state(tn, run)  # решает фактическое состояние, а не код schtasks (Kimi FR-03)
    if not after or after[0]:
        if after and after[0]:
            path.unlink(missing_ok=True)
        raise OSError("задача не выключилась")
    return rec


def on(root, rid, run=None):
    rec = load(root, rid)
    if rec["kind"] == "reg":
        view, sub, name = rec["view"], rec["sub"], rec["name"]
        got = reg_read(view, sub, name)
        if got is not None and (got[0], got[1]) != (rec["data"], rec["type"]):
            raise OSError("в автозагрузке уже есть другая запись с таким именем: возврат отменён")
        if got is None:
            with _key(view, sub, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, name, 0, rec["type"], rec["data"])
            if reg_read(view, sub, name) != (rec["data"], rec["type"]):
                raise OSError("запись не вернулась в прежнем виде, квитанция сохранена")
    else:
        run = run or _schtasks
        state = task_state(rec["tn"], run)
        if state is None:
            raise OSError("задачи больше нет или Windows не даёт её прочитать")
        if state[1] != rec["actions"]:
            raise OSError("задачу изменили после того, как её выключили: возврат отменён")
        if not state[0]:
            run("/change", "/tn", rec["tn"], "/enable")
            after = task_state(rec["tn"], run)
            if not after or not after[0]:
                raise OSError("задача не включилась")
    (Path(root) / FOLDER / (rid + ".json")).unlink(missing_ok=True)
    return rec


def control(root, args):
    """Разбор команды --control для автозагрузки. Возвращает квитанцию."""
    if len(args) == 5 and args[:2] == ["autorun-off", "reg"] and args[2] in ("32", "64"):
        return off_reg(root, int(args[2]), args[3], args[4])
    if len(args) == 3 and args[:2] == ["autorun-off", "task"]:
        return off_task(root, args[2])
    if len(args) == 2 and args[0] == "autorun-on":
        return on(root, args[1])
    raise OSError("неизвестное действие")


TOKEN_RX = re.compile(r"[0-9a-f]{16}")


def result_path(folder, started):
    """Итог каждой операции — в своём файле по метке: одновременные действия не затирают итог друг друга."""
    if not isinstance(started, str) or not TOKEN_RX.fullmatch(started):
        raise OSError("непонятная метка операции")
    return Path(folder) / f"result-{started}.json"


def prune_results(folder, keep=3600):
    """Старые итоги (окно читает свой сразу после выхода процесса) убираются, чтобы папка не росла."""
    for f in Path(folder).glob("result-*.json"):
        try:
            if time.time() - f.stat().st_mtime > keep:
                f.unlink()
        except OSError:
            pass


def write_result(root, started, rec=None, error=""):
    """Итог для окна: оно ждёт процесс и читает этот файл (пользователям — только чтение)."""
    folder = receipts(root)
    _save(result_path(folder, started), {"started": started, "ok": not error, "id": (rec or {}).get("id", ""),
                                         "rec": rec or {}, "error": error})
    prune_results(folder)


def read_result(root, started):
    try:
        res = json.loads(result_path(Path(root) / FOLDER, started).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return res if isinstance(res, dict) and res.get("started") == started else None
