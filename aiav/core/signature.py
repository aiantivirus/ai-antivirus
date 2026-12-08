"""Цифровая подпись (WinVerifyTrust, каталог Windows) и узнавание собственных сборок."""
import ctypes
import hashlib
import json
import os
import re
import sys
from ctypes import wintypes
from pathlib import Path

from aiav.core import places


class _GUID(ctypes.Structure):
    _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]


class _FILEINFO(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("path", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                ("subject", ctypes.c_void_p)]


class _TRUSTDATA(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p),
                ("ui", wintypes.DWORD), ("revocation", wintypes.DWORD), ("choice", wintypes.DWORD),
                ("file", ctypes.c_void_p), ("state", wintypes.DWORD), ("hState", wintypes.HANDLE),
                ("url", wintypes.LPCWSTR), ("prov", wintypes.DWORD), ("uictx", wintypes.DWORD),
                ("sigsettings", ctypes.c_void_p)]


class _CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("path", wintypes.WCHAR * 260)]


class _CATINFO_TRUST(ctypes.Structure):  # WINTRUST_CATALOG_INFO
    _fields_ = [("cb", wintypes.DWORD), ("version", wintypes.DWORD), ("catalog", wintypes.LPCWSTR),
                ("tag", wintypes.LPCWSTR), ("member", wintypes.LPCWSTR), ("hMember", wintypes.HANDLE),
                ("hash", ctypes.c_void_p), ("cbHash", wintypes.DWORD), ("context", ctypes.c_void_p),
                ("hCatAdmin", wintypes.HANDLE)]


class _PROV_SGNR(ctypes.Structure):  # начало CRYPT_PROVIDER_SGNR: нужна только цепочка сертификатов
    _fields_ = [("cb", wintypes.DWORD), ("asof", wintypes.FILETIME), ("cChain", wintypes.DWORD),
                ("chain", ctypes.c_void_p)]


class _PROV_CERT(ctypes.Structure):  # начало CRYPT_PROVIDER_CERT
    _fields_ = [("cb", wintypes.DWORD), ("cert", ctypes.c_void_p)]


_V2_GUID = (0x00AAC56B, 0xCD44, 0x11D0, (0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))  # GENERIC_VERIFY_V2
_DRIVER_GUID = (0xF750E6C3, 0x38EE, 0x11D1, (0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))  # DRIVER_ACTION_VERIFY
_wt = None


def _wintrust():
    """wintrust.dll со своими прототипами: чужие ctypes.windll.wintrust не трогаем."""
    global _wt
    if _wt is None:
        wt = ctypes.WinDLL("wintrust", use_last_error=True)
        H, P, D = wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD
        wt.WinVerifyTrust.argtypes, wt.WinVerifyTrust.restype = [H, P, P], ctypes.c_long
        wt.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(H), P, wintypes.LPCWSTR, P, D]
        wt.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
        wt.CryptCATAdminCalcHashFromFileHandle2.argtypes = [H, H, ctypes.POINTER(D), P, D]
        wt.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
        wt.CryptCATAdminEnumCatalogFromHash.argtypes = [H, P, D, D, ctypes.POINTER(H)]
        wt.CryptCATAdminEnumCatalogFromHash.restype = H
        wt.CryptCATCatalogInfoFromContext.argtypes = [H, ctypes.POINTER(_CATALOG_INFO), D]
        wt.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
        wt.CryptCATAdminReleaseCatalogContext.argtypes = [H, H, D]
        wt.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
        wt.CryptCATAdminReleaseContext.argtypes = [H, D]
        wt.CryptCATAdminReleaseContext.restype = wintypes.BOOL
        wt.WTHelperProvDataFromStateData.argtypes, wt.WTHelperProvDataFromStateData.restype = [H], P
        wt.WTHelperGetProvSignerFromChain.argtypes = [P, D, wintypes.BOOL, D]
        wt.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(_PROV_SGNR)
        _wt = wt
    return _wt


def _guid(g):
    return _GUID(g[0], g[1], g[2], (ctypes.c_ubyte * 8)(*g[3]))


def _verify_trust(choice, info, signer=None):
    """WinVerifyTrust без окон, без проверки отзыва и без сети (только кэш URL). True — подпись действительна.
    signer — список: при действительной подписи в него кладётся имя подписанта (CN первого сертификата цепочки)."""
    wt = _wintrust()
    want = signer is not None
    data = _TRUSTDATA(ctypes.sizeof(_TRUSTDATA), None, None, 2, 0, choice, ctypes.addressof(info),
                      1 if want else 0, None, None, 0x1000, 0, None)  # 1 = WTD_STATEACTION_VERIFY
    guid = _guid(_V2_GUID)
    ok = wt.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data)) == 0
    if want:
        try:
            if ok:
                signer.append(_signer_name(wt, data.hState))
        finally:
            data.state = 2  # WTD_STATEACTION_CLOSE: освободить состояние проверки
            wt.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    return ok


def _signer_name(wt, state):
    """Имя подписанта из состояния WinVerifyTrust; пустая строка, если его не достать."""
    try:
        prov = wt.WTHelperProvDataFromStateData(state)
        if not prov:
            return ""
        sgnr = wt.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
        if not sgnr or not sgnr.contents.cChain or not sgnr.contents.chain:
            return ""
        cert = _PROV_CERT.from_address(sgnr.contents.chain).cert
        c32 = ctypes.WinDLL("crypt32", use_last_error=True)
        c32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                           wintypes.LPWSTR, wintypes.DWORD]
        c32.CertGetNameStringW.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(256)
        c32.CertGetNameStringW(cert, 4, 0, None, buf, 256)  # CERT_NAME_SIMPLE_DISPLAY_TYPE
        return buf.value
    except (OSError, ValueError, AttributeError):
        return ""


def _catalog_signed(path, signer=None):
    """True, если хэш файла есть в подписанном каталоге Windows (так подписана почти вся System32),
    False — ни в одном действительном каталоге его нет."""
    wt = _wintrust()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    h_file = k32.CreateFileW(str(path), 0x80000000, 0x7, None, 3, 0x80, None)  # GENERIC_READ, общий доступ, OPEN_EXISTING
    if h_file in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "файл не открылся")
    try:
        driver = _guid(_DRIVER_GUID)
        for alg in ("SHA256", None):  # новые каталоги — SHA-256, старые — SHA-1
            admin = wintypes.HANDLE()
            if not wt.CryptCATAdminAcquireContext2(ctypes.byref(admin), ctypes.byref(driver), alg, None, 0):
                continue
            try:
                size = wintypes.DWORD(0)
                wt.CryptCATAdminCalcHashFromFileHandle2(admin, h_file, ctypes.byref(size), None, 0)
                if not size.value:
                    continue
                buf = (ctypes.c_ubyte * size.value)()
                if not wt.CryptCATAdminCalcHashFromFileHandle2(admin, h_file, ctypes.byref(size), buf, 0):
                    continue
                tag = bytes(buf[:size.value]).hex().upper()
                cat = wintypes.HANDLE()
                while True:
                    # с адресом прежнего каталога функция сама его освобождает и ищет следующий
                    cat.value = wt.CryptCATAdminEnumCatalogFromHash(admin, buf, size.value, 0, ctypes.byref(cat))
                    if not cat.value:
                        break
                    ci = _CATALOG_INFO(ctypes.sizeof(_CATALOG_INFO))
                    if not wt.CryptCATCatalogInfoFromContext(cat, ctypes.byref(ci), 0):
                        continue
                    info = _CATINFO_TRUST(ctypes.sizeof(_CATINFO_TRUST), 0, ci.path, tag, str(path), h_file,
                                          ctypes.addressof(buf), size.value, None, admin)
                    if _verify_trust(2, info, signer):  # WTD_CHOICE_CATALOG
                        wt.CryptCATAdminReleaseCatalogContext(admin, cat, 0)
                        return True
            finally:
                wt.CryptCATAdminReleaseContext(admin, 0)
        return False
    finally:
        k32.CloseHandle(h_file)


def signature_info(path):
    """Подпись файла без обращения в сеть: {"signed": True | False | None, "kind": "file" | "catalog" | "",
    "signer": имя подписанта}. None — проверить не удалось (файла нет, не открылся)."""
    out = {"signed": None, "kind": "", "signer": ""}
    signer = []
    try:
        info = _FILEINFO(ctypes.sizeof(_FILEINFO), str(path), None, None)
        if _verify_trust(1, info, signer):  # WTD_CHOICE_FILE
            return dict(out, signed=True, kind="file", signer=(signer or [""])[0])
    except Exception:
        return out
    try:
        if _catalog_signed(path, signer):
            return dict(out, signed=True, kind="catalog", signer=(signer or [""])[0])
        return dict(out, signed=False)
    except Exception:
        return out


def is_signed(path):
    """True, если у файла действительная подпись Authenticode: встроенная или по каталогу Windows.
    False — подписи нет, None — проверить не удалось. Без обращения в сеть."""
    return signature_info(path)["signed"]


_own = {"key": None, "hashes": frozenset()}


def own_build_hashes():
    """Отпечатки SHA-256 собственных сборок AI Antivirus из доверенных мест: запущенный исполняемый файл и манифест
    установленной службы в Program Files (менять папку может только администратор). Манифест из папки dist сюда
    не берётся: её копии могут лежать где угодно. Пересчитывается, когда меняется манифест или сам исполняемый файл."""
    man = Path(places.windows_dirs()["pf"]) / "AI Antivirus" / "bundle-manifest.json"  # из HKLM, не из окружения окна
    try:
        st = man.stat()
        man_key = (st.st_mtime_ns, st.st_size)
    except OSError:
        man_key = None
    exe_key = None
    if getattr(sys, "frozen", False):
        try:
            st = os.stat(sys.executable)
            exe_key = (st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    key = (man_key, exe_key)  # без манифеста кэш тоже действует: пока не менялись ни манифест, ни сам exe
    if key == _own["key"]:
        return _own["hashes"]
    out = set()
    if getattr(sys, "frozen", False):
        try:
            out.add(_sha_file(sys.executable))
        except OSError:
            pass
    if man_key is not None:
        try:
            data = json.loads(man.read_text(encoding="utf-8"))
            vals = [data.get("window")] + list((data.get("service") or {}).values())
            out |= {v.lower() for v in vals if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{64}", v)}
        except (OSError, ValueError, AttributeError):
            pass
    _own.update(key=key, hashes=frozenset(out))
    return _own["hashes"]


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def own_build(sha256):
    return bool(sha256) and sha256.lower() in own_build_hashes()


# ---------------------------------------------------------------- процессы и сеть

_sig_cache = {}


def signed_cached(path):
    try:
        key = (path.lower(), os.path.getmtime(path))
    except OSError:
        return None
    if key not in _sig_cache:
        ok = is_signed(path)
        if ok is False:  # собственная сборка без подписи: узнаём по отпечатку из манифеста установки
            try:
                ok = True if own_build(_sha_file(path)) else False
            except OSError:
                pass
        _sig_cache[key] = ok
    return _sig_cache[key]
