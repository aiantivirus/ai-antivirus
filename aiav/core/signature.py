"""Цифровая подпись (WinVerifyTrust, каталог Windows) и узнавание собственных сборок."""
import base64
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


# ---------------------------------------------------------------- пакеты MSIX в WindowsApps
# Файлы приложений из Магазина (GetHelp, Clipchamp) подписаны не каждый сам и не каталогом Windows, а пакетом:
# AppxSignature.p7x подписывает хэш карты блоков AppxBlockMap.xml («AXBM»), а карта хранит SHA-256 каждого блока
# по 64 КБ каждого файла. Файл считается подписанным, если подпись пакета действительна и цепочка доверена
# (без сети и без отзыва, как и WinVerifyTrust выше), хэш карты совпал с подписанным и блоки файла — с картой.

class _VERIFY_PARA(ctypes.Structure):  # CRYPT_VERIFY_MESSAGE_PARA
    _fields_ = [("cb", wintypes.DWORD), ("encoding", wintypes.DWORD), ("prov", ctypes.c_void_p),
                ("getcert", ctypes.c_void_p), ("arg", ctypes.c_void_p)]


class _CERT_CONTEXT(ctypes.Structure):
    _fields_ = [("encoding", wintypes.DWORD), ("pb", ctypes.c_void_p), ("cb", wintypes.DWORD),
                ("info", ctypes.c_void_p), ("store", ctypes.c_void_p)]


class _USAGE_MATCH(ctypes.Structure):  # CERT_USAGE_MATCH: выравнивается по указателю внутри CERT_CHAIN_PARA
    _fields_ = [("type", wintypes.DWORD), ("count", wintypes.DWORD), ("usage", ctypes.c_void_p)]


class _CHAIN_PARA(ctypes.Structure):  # CERT_CHAIN_PARA
    _fields_ = [("cb", wintypes.DWORD), ("match", _USAGE_MATCH)]


class _POLICY_PARA(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("flags", wintypes.DWORD), ("extra", ctypes.c_void_p)]


class _POLICY_STATUS(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("error", wintypes.DWORD), ("chain", wintypes.LONG),
                ("element", wintypes.LONG), ("extra", ctypes.c_void_p)]


BLOCK = 1 << 16
_FILE_RX = re.compile(rb'<File Name="([^"]+)"[^>]*?Size="(\d+)"[^>]*?(?:/>|>(.*?)</File>)', re.S)
_BLOCK_RX = re.compile(rb'<Block Hash="([^"]+)"')
_pkg_cache = {}


def package_root(path):
    """Папка пакета внутри настоящей WindowsApps (Program Files из HKLM) и путь файла относительно неё, иначе None."""
    low = os.path.normpath(str(path))
    for pf in places.windows_dirs()["progs"]:
        base = pf + "\\windowsapps\\"
        if low.lower().startswith(base):
            rest = low[len(base):].split("\\", 1)
            if len(rest) == 2 and rest[0] and rest[1]:
                return low[:len(base)] + rest[0], rest[1]
    return None


def _crypt32():
    c32 = ctypes.WinDLL("crypt32", use_last_error=True)
    P, D = ctypes.c_void_p, wintypes.DWORD
    c32.CryptVerifyMessageSignature.argtypes = [ctypes.POINTER(_VERIFY_PARA), D, ctypes.c_char_p, D, P,
                                                ctypes.POINTER(D), ctypes.POINTER(P)]
    c32.CryptVerifyMessageSignature.restype = wintypes.BOOL
    c32.CertGetCertificateChain.argtypes = [P, P, P, P, ctypes.POINTER(_CHAIN_PARA), D, P, ctypes.POINTER(P)]
    c32.CertGetCertificateChain.restype = wintypes.BOOL
    c32.CertVerifyCertificateChainPolicy.argtypes = [P, P, ctypes.POINTER(_POLICY_PARA), ctypes.POINTER(_POLICY_STATUS)]
    c32.CertVerifyCertificateChainPolicy.restype = wintypes.BOOL
    c32.CertGetEnhancedKeyUsage.argtypes = [P, D, P, ctypes.POINTER(D)]
    c32.CertGetEnhancedKeyUsage.restype = wintypes.BOOL
    c32.CertFreeCertificateChain.argtypes = [P]
    c32.CertFreeCertificateContext.argtypes = [P]
    c32.CertGetNameStringW.argtypes = [P, D, D, P, wintypes.LPWSTR, D]
    c32.CertGetNameStringW.restype = D
    return c32


CODE_SIGNING_EKU = {b"1.3.6.1.5.5.7.3.3", b"1.3.6.1.4.1.311.76.3.1"}  # подпись кода; подпись Магазина Windows


def _code_signing(c32, cert):
    """У сертификата подписанта в расширении назначений есть подпись кода или Магазина Windows."""
    size = wintypes.DWORD(0)
    if not c32.CertGetEnhancedKeyUsage(cert, 2, None, ctypes.byref(size)) or not size.value:  # только расширение
        return False
    buf = (ctypes.c_ubyte * size.value)()
    if not c32.CertGetEnhancedKeyUsage(cert, 2, buf, ctypes.byref(size)):
        return False
    # CERT_ENHKEY_USAGE: DWORD cUsageIdentifier, затем (после выравнивания) LPSTR *rgpszUsageIdentifier
    count = ctypes.c_uint32.from_buffer(buf, 0).value
    rg = ctypes.c_void_p.from_buffer(buf, 8).value
    if not rg:
        return False
    oids = ctypes.cast(rg, ctypes.POINTER(ctypes.c_char_p))
    return any(oids[i] in CODE_SIGNING_EKU for i in range(count))


def _verify_p7x(blob):
    """(подписанное содержимое, имя подписанта) для действительной подписи с доверенной цепочкой подписи кода."""
    if blob[:4] != b"PKCX":
        return None
    msg = blob[4:]
    c32 = _crypt32()
    para = _VERIFY_PARA(ctypes.sizeof(_VERIFY_PARA), 0x10001, None, None, None)  # PKCS_7 | X509_ASN
    size, cert = wintypes.DWORD(0), ctypes.c_void_p()
    if not c32.CryptVerifyMessageSignature(ctypes.byref(para), 0, msg, len(msg), None, ctypes.byref(size), None):
        return None
    out = (ctypes.c_ubyte * max(size.value, 1))()
    if not c32.CryptVerifyMessageSignature(ctypes.byref(para), 0, msg, len(msg), out, ctypes.byref(size),
                                           ctypes.byref(cert)) or not cert.value:
        return None
    chain = ctypes.c_void_p()
    try:
        store = _CERT_CONTEXT.from_address(cert.value).store
        # срок сертификата не проверяется: подпись старого пакета остаётся действительной, как у WinVerifyTrust с меткой
        # времени (отзыв не проверяется и здесь, и там — без сети). Назначение «подпись кода» сверяется у самого
        # сертификата: цепочка Магазина с запрошенным назначением не строится даже для настоящих пакетов
        if not _code_signing(c32, cert):
            return None
        cpara = _CHAIN_PARA(ctypes.sizeof(_CHAIN_PARA), _USAGE_MATCH(0, 0, None))
        if not c32.CertGetCertificateChain(None, cert, None, store, ctypes.byref(cpara), 0, None, ctypes.byref(chain)):
            return None
        status = _POLICY_STATUS(ctypes.sizeof(_POLICY_STATUS), 0, 0, 0, None)
        ppara = _POLICY_PARA(ctypes.sizeof(_POLICY_PARA), 0x7, None)  # IGNORE_ALL_NOT_TIME_VALID_FLAGS
        if not c32.CertVerifyCertificateChainPolicy(ctypes.c_void_p(1), chain, ctypes.byref(ppara),  # BASE
                                                    ctypes.byref(status)) or status.error:
            return None
        buf = ctypes.create_unicode_buffer(256)
        c32.CertGetNameStringW(cert, 4, 0, None, buf, 256)  # CERT_NAME_SIMPLE_DISPLAY_TYPE
        return bytes(out[:size.value]), buf.value
    finally:
        if chain.value:
            c32.CertFreeCertificateChain(chain)
        c32.CertFreeCertificateContext(cert)


def blockmap_files(xml):
    """{имя файла в нижнем регистре: (размер, [SHA-256 блоков])} из AppxBlockMap.xml."""
    out = {}
    for name, size, body in _FILE_RX.findall(xml):
        hashes = [base64.b64decode(h) for h in _BLOCK_RX.findall(body or b"")]
        out[name.decode("utf-8", "replace").replace("/", "\\").lower()] = (int(size), hashes)
    return out


def _package(root):
    """Проверенная карта блоков пакета и подписант, или None. Кэш — по времени и размеру двух файлов подписи."""
    bm_path, sig_path = os.path.join(root, "AppxBlockMap.xml"), os.path.join(root, "AppxSignature.p7x")
    try:
        key = tuple((st.st_mtime_ns, st.st_size) for st in (os.stat(bm_path), os.stat(sig_path)))
    except OSError:
        return None
    hit = _pkg_cache.get(root.lower())
    if hit and hit[0] == key:
        return hit[1]
    value = None
    try:
        with open(bm_path, "rb") as f:
            xml = f.read()
        with open(sig_path, "rb") as f:
            blob = f.read(1 << 20)
        signed = _verify_p7x(blob)
        if signed:
            content, who = signed
            i = content.find(b"AXBM")
            if i >= 0 and content[i + 4:i + 36] == hashlib.sha256(xml).digest():
                value = (blockmap_files(xml), who)
    except (OSError, ValueError):
        value = None
    if len(_pkg_cache) > 16:
        _pkg_cache.clear()
    _pkg_cache[root.lower()] = (key, value)
    return value


def file_matches_blocks(path, size, hashes):
    """Файл совпадает с картой: тот же размер и SHA-256 каждого блока по 64 КБ."""
    try:
        if os.path.getsize(path) != size or len(hashes) != (size + BLOCK - 1) // BLOCK:
            return False
        with open(path, "rb") as f:
            return all(hashlib.sha256(f.read(BLOCK)).digest() == h for h in hashes)
    except OSError:
        return False


def package_signed(path):
    """Имя подписанта пакета, если файл — неизменённая часть подписанного пакета в WindowsApps, иначе None."""
    where = package_root(path)
    if not where:
        return None
    pkg = _package(where[0])
    if not pkg:
        return None
    entry = pkg[0].get(where[1].lower())
    if entry and file_matches_blocks(path, *entry):
        return pkg[1]
    return None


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
        who = package_signed(path)
        if who is not None:
            return dict(out, signed=True, kind="package", signer=who)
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
