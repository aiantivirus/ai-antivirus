# -*- coding: utf-8 -*-
"""Клиент службы AI Antivirus: общие имена и обращение к службе по именованному каналу.

Только ctypes и стандартная библиотека: этот модуль входит и в окно, и в службу.
"""
import ctypes
import json
import os
import threading
import time
import winreg
from ctypes import wintypes

SERVICE = "AIAntivirus"
DISPLAY = "AI Antivirus"
PIPE = r"\\.\pipe\AIAntivirusService"
REG_KEY = r"SOFTWARE\AI Antivirus"
EXE_NAME = "AIAntivirusService.exe"
WINDOW_DIR = "AI Antivirus Window"  # окно, которое ставит установщик службы: рядом с её папкой в Program Files (0.2.11)
MAX_REQUEST = 1 << 16

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE]
_k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                          ctypes.c_void_p]
_k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                           ctypes.c_void_p]
_k32.SetNamedPipeHandleState.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                         ctypes.c_void_p]
_k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
_k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_INVALID = wintypes.HANDLE(-1).value


TEST_ARGS = ("--selftest", "--clicktest", "--uitest")


def debug_env(name):
    """Отладочная переменная AIAV_*. В собранном окне (AIAntivirus.exe) она действует только в режимах проверки:
    иначе программа той же учётной записи подставила бы поддельную «службу» или свою папку данных, и окно выключило бы
    своё слежение под зелёным статусом (рецензия 0.2.7, P2 №8). Служба свои переменные проверяет сама (svc_main)."""
    import sys
    if getattr(sys, "frozen", False) and os.path.basename(sys.executable).lower() == "aiantivirus.exe" \
            and not any(a in sys.argv for a in TEST_ARGS):
        return ""
    return os.environ.get(name, "")


def test_pipe():
    """Имя канала отладочной службы. Задаётся только при проверках; тогда сверка с диспетчером служб пропускается."""
    return debug_env("AIAV_PIPE")


def reg_value(name):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return str(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return ""


def window_dir():
    """Папка окна, поставленного установщиком службы (Program Files\\AI Antivirus Window). "" — службы нет.
    Отдельно от папки службы: обновление службы переименовывает её папку целиком, а работающее окно не дало бы."""
    folder = reg_value("InstallDir").rstrip("\\/")
    return os.path.join(os.path.dirname(folder), WINDOW_DIR) if folder else ""


def data_dir():
    """Папка данных службы. Её записывает установщик в раздел реестра, доступный на запись только администратору."""
    return os.environ.get("AIAV_SERVICE_DIR", "") if test_pipe() else reg_value("DataDir")


def state():
    """(состояние, номер процесса): missing — службы нет, running — работает, иначе как сообщает Windows."""
    if debug_env("AIAV_NO_SERVICE"):  # проверки окна без службы
        return "missing", 0
    if test_pipe():
        return "running", 0
    try:
        import psutil
        svc = psutil.win_service_get(SERVICE)
        return svc.status(), svc.pid() or 0
    except Exception:
        return "missing", 0


def _open(name):
    end = time.time() + 8
    while time.time() < end:
        # чтение и запись без права создавать экземпляры канала; служба не сможет действовать от имени окна
        h = _k32.CreateFileW(name, 0x80000000 | 0x0002 | 0x0100, 0, None, 3, 0x00100000 | 0x00010000, None)
        if h not in (None, _INVALID):
            return h
        err = ctypes.get_last_error()
        if err != 231:  # все экземпляры заняты — подождать свободный
            raise OSError(f"канал службы не открылся (код {err})")
        _k32.WaitNamedPipeW(name, 2000)
    raise OSError("служба занята")


def _exchange(h, payload):
    mode = wintypes.DWORD(2)  # чтение сообщениями
    if not _k32.SetNamedPipeHandleState(h, ctypes.byref(mode), None, None):
        raise OSError(f"канал службы не настроился (код {ctypes.get_last_error()})")
    done = wintypes.DWORD(0)
    if not _k32.WriteFile(h, payload, len(payload), ctypes.byref(done), None):
        raise OSError(f"запрос службе не отправлен (код {ctypes.get_last_error()})")
    buf = ctypes.create_string_buffer(1 << 16)
    out = b""
    while True:
        ok = _k32.ReadFile(h, buf, len(buf), ctypes.byref(done), None)
        out += buf.raw[:done.value]
        if ok:
            return out
        err = ctypes.get_last_error()
        if err != 234:  # 234 — у сообщения есть продолжение
            raise OSError(f"ответ службы не прочитан (код {err})")
        if len(out) > 8 << 20:
            raise OSError("ответ службы слишком большой")


def call(cmd, timeout=10, **args):
    """Один запрос — один ответ. Перед запросом проверяет, что на том конце именно служба, а не чужая программа."""
    payload = json.dumps(dict(args, cmd=cmd), ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_REQUEST:
        raise OSError("запрос слишком большой")
    name = test_pipe() or PIPE
    h = _open(name)
    box = {}
    try:
        if not test_pipe():
            pid = wintypes.ULONG(0)
            st, svc_pid = state()
            if not _k32.GetNamedPipeServerProcessId(h, ctypes.byref(pid)) or st != "running" or pid.value != svc_pid:
                raise OSError("на канале службы отвечает не служба")

        def work():
            try:
                box["data"] = _exchange(h, payload)
            except Exception as e:  # любое исключение потока доходит до вызывающего как ошибка связи
                box["error"] = e if isinstance(e, OSError) else OSError(f"связь со службой прервалась: {e}")

        t = threading.Thread(target=work, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            _k32.CancelIoEx(h, None)
            t.join(3)
            raise OSError("служба не ответила вовремя")
        if "error" in box:
            raise box["error"]
    finally:
        _k32.CloseHandle(h)
    try:
        reply = json.loads(box["data"].decode("utf-8"))
    except ValueError:
        raise OSError("служба ответила непонятно")
    if not isinstance(reply, dict):
        raise OSError("служба ответила непонятно")
    if reply.get("error"):
        raise OSError("служба: " + str(reply["error"])[:300])
    return reply
