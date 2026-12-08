# -*- coding: utf-8 -*-
"""FR-04: полная запись событий Windows — одна строго определённая операция установленной службы.

Окно не собирает командную строку для cmd.exe и не берёт имя учётной записи из переменных окружения. Оно
передаёт службе из Program Files (`--control enable-logging <SID> <метка>`, с подтверждением Windows) только
SID своей учётной записи, прочитанный из маркера процесса. Служба проверяет SID по шаблону и у Windows
(обычная учётная запись, не группа и не системная), затем делает ровно четыре шага: два значения DWORD в
реестре, auditpol.exe из System32 с постоянными аргументами без оболочки и добавление SID в группу
«Читатели журнала событий» (S-1-5-32-573) через NetLocalGroupAddMembers. Итог каждого шага — в файл
папки данных службы, который окно читает по своей метке.
"""
import ctypes
import json
import os
import re
import subprocess
import time
import winreg
from ctypes import wintypes
from pathlib import Path

SBL_KEY = r"Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
AUDIT_KEY = r"Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
AUDIT_PROCESS_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"  # подкатегория «Создание процесса»
READERS_SID = "S-1-5-32-573"  # встроенная группа «Читатели журнала событий»
SID_RX = re.compile(r"S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}")  # учётная запись компьютера или домена
FOLDER = "admin"
RESULT = "logging-result.json"
TOKEN_RX = re.compile(r"[0-9a-f]{16}")
SID_TYPE_USER = 1
ERROR_MEMBER_IN_ALIAS = 1378


def system32():
    buf = ctypes.create_unicode_buffer(512)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(buf, 512):
        raise OSError("Windows не сообщила путь к системной папке")
    return buf.value


# ---------------------------------------------------------------- SID: свой и проверка чужого

class _SidAndAttr(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


def _sid_to_str(psid):
    out = wintypes.LPWSTR()
    if not ctypes.windll.advapi32.ConvertSidToStringSidW(ctypes.c_void_p(psid), ctypes.byref(out)):
        raise OSError("SID не прочитан")
    try:
        return out.value
    finally:
        ctypes.windll.kernel32.LocalFree(out)


def current_sid():
    """SID учётной записи, от имени которой работает окно, — из маркера процесса, не из окружения."""
    adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.windll.kernel32
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        raise OSError("маркер процесса не открыт")
    try:
        size = wintypes.DWORD(0)
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        buf = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
            raise OSError("учётная запись процесса не прочитана")
        return _sid_to_str(ctypes.cast(buf, ctypes.POINTER(_SidAndAttr)).contents.Sid)
    finally:
        k32.CloseHandle(token)


def _lookup(sid):
    """(ДОМЕН\\имя, тип) по строке SID или OSError."""
    psid = ctypes.c_void_p()
    if not ctypes.windll.advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise OSError("непонятный SID")
    try:
        name, dom = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        n, d, use = wintypes.DWORD(256), wintypes.DWORD(256), ctypes.c_int(0)
        if not ctypes.windll.advapi32.LookupAccountSidW(None, psid, name, ctypes.byref(n), dom, ctypes.byref(d),
                                                        ctypes.byref(use)):
            raise OSError("Windows не знает такую учётную запись")
        return (dom.value + "\\" + name.value if dom.value else name.value), use.value
    finally:
        ctypes.windll.kernel32.LocalFree(psid)


def check_sid(sid, lookup=None):
    """Только обычная учётная запись (S-1-5-21-…, тип «пользователь»). Возвращает её имя для журнала."""
    if not isinstance(sid, str) or not SID_RX.fullmatch(sid):
        raise OSError("ожидался SID обычной учётной записи")
    name, kind = (lookup or _lookup)(sid)
    if kind != SID_TYPE_USER:
        raise OSError("SID указывает не на учётную запись пользователя")
    return name


# ---------------------------------------------------------------- сама операция

def plan(sid):
    """Шаги операции без исполнения — по ним тесты проверяют, что именно будет сделано."""
    return [
        ("reg", SBL_KEY, "EnableScriptBlockLogging"),
        ("reg", AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled"),
        ("run", [os.path.join(system32(), "auditpol.exe"), "/set", f"/subcategory:{AUDIT_PROCESS_GUID}",
                 "/success:enable"]),
        ("group", READERS_SID, sid),
    ]


def _set_dword(key, name):
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)


def _run(argv):
    try:
        r = subprocess.run(argv, capture_output=True, shell=False, timeout=60, creationflags=0x08000000)
    except subprocess.TimeoutExpired:  # зависший auditpol — отказ этого шага, а не всей операции (Kimi FR-04)
        raise OSError("auditpol не ответил за минуту")
    if r.returncode:
        raise OSError(f"auditpol завершился с кодом {r.returncode}")


class _MembersInfo0(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p)]


def _add_member(group_sid, sid):
    group, kind = _lookup(group_sid)
    group = group.split("\\")[-1]  # NetLocalGroupAddMembers ждёт имя группы без «BUILTIN\»
    psid = ctypes.c_void_p()
    if not ctypes.windll.advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise OSError("непонятный SID")
    try:
        info = _MembersInfo0(psid.value)
        code = ctypes.windll.netapi32.NetLocalGroupAddMembers(None, group, 0, ctypes.byref(info), 1)
    finally:
        ctypes.windll.kernel32.LocalFree(psid)
    if code not in (0, ERROR_MEMBER_IN_ALIAS):
        raise OSError(f"учётная запись не добавлена в группу (код {code})")


OPS = {"reg": _set_dword, "run": _run, "group": _add_member}


def enable(sid, ops=None, lookup=None):
    """Выполняет шаги по порядку, каждый отдельно: отказ одного не отменяет остальные и виден в итоге."""
    account = check_sid(sid, lookup)
    ops = ops or OPS
    steps = []
    for step in plan(sid):
        kind, *rest = step
        try:
            if kind == "run":
                ops[kind](rest[0])
            else:
                ops[kind](*rest)
            steps.append({"step": kind, "what": rest[-1] if kind != "run" else "auditpol", "ok": True})
        except Exception as e:  # любой сбой шага виден в итоге, остальные шаги выполняются
            steps.append({"step": kind, "what": rest[-1] if kind != "run" else "auditpol", "ok": False,
                          "error": str(e)[:200]})
    return {"account": account, "steps": steps}


def control(args, ops=None, lookup=None):
    if len(args) == 2 and args[0] == "enable-logging":
        return enable(args[1], ops, lookup)
    raise OSError("неизвестное действие")


# ---------------------------------------------------------------- итог для окна

def _folder(root):
    folder = Path(root) / FOLDER
    folder.mkdir(exist_ok=True)  # права наследуются от папки данных службы: пользователям только чтение
    return folder


def write_result(root, started, rec=None, error=""):
    rec = rec or {}
    ok = not error and bool(rec.get("steps")) and all(s.get("ok") for s in rec["steps"])
    folder = _folder(root)
    path = _result_path(folder, started)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"started": started, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "ok": ok,
                               "rec": rec, "error": error}, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    for f in folder.glob("result-*.json"):  # старые итоги убираются, чтобы папка не росла
        try:
            if time.time() - f.stat().st_mtime > 3600:
                f.unlink()
        except OSError:
            pass


def _result_path(folder, started):
    """Итог каждой операции — в своём файле по метке: одновременные операции не затирают итог друг друга."""
    if not isinstance(started, str) or not TOKEN_RX.fullmatch(started):
        raise OSError("непонятная метка операции")
    return Path(folder) / f"result-{started}.json"


def read_result(root, started):
    try:
        res = json.loads(_result_path(Path(root) / FOLDER, started).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(res, dict) or res.get("started") != started or not isinstance(res.get("rec"), dict):
        return None
    return res
