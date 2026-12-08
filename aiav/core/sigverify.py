# -*- coding: utf-8 -*-
"""Проверка подписи выпуска: ECDSA P-256 + SHA-256 через Windows CNG (bcrypt.dll), без сторонних пакетов.

Подписывается «каноническая» запись выпуска: JSON-объект без поля sig, ключи по алфавиту, без пробелов, UTF-8.
Подпись — 64 байта r||s в шестнадцатеричной записи. Открытый ключ — X||Y, 64 байта (128 символов hex).
Любая ошибка при проверке — False, исключений наружу не уходит: «не удалось проверить» равно «не подписано»."""
import ctypes
import hashlib
import json
from ctypes import wintypes

ECS1 = 0x31534345  # BCRYPT_ECDSA_PUBLIC_P256_MAGIC
ECS2 = 0x32534345  # BCRYPT_ECDSA_PRIVATE_P256_MAGIC
KEY_BYTES = 32
PUBLIC_HEX_LEN = 2 * 2 * KEY_BYTES


def canonical(obj):
    """Байты, которые подписываются: объект без поля sig, sort_keys, компактно, UTF-8."""
    body = {k: v for k, v in obj.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _bcrypt():
    dll = ctypes.WinDLL("bcrypt")
    vp, u32, pu32 = ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)
    dll.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(vp), wintypes.LPCWSTR, wintypes.LPCWSTR, u32]
    dll.BCryptCloseAlgorithmProvider.argtypes = [vp, u32]
    dll.BCryptImportKeyPair.argtypes = [vp, vp, wintypes.LPCWSTR, ctypes.POINTER(vp), ctypes.c_char_p, u32, u32]
    dll.BCryptVerifySignature.argtypes = [vp, vp, ctypes.c_char_p, u32, ctypes.c_char_p, u32, u32]
    dll.BCryptSignHash.argtypes = [vp, vp, ctypes.c_char_p, u32, ctypes.c_char_p, u32, pu32, u32]
    dll.BCryptGenerateKeyPair.argtypes = [vp, ctypes.POINTER(vp), u32, u32]
    dll.BCryptFinalizeKeyPair.argtypes = [vp, u32]
    dll.BCryptExportKey.argtypes = [vp, vp, wintypes.LPCWSTR, ctypes.c_char_p, u32, pu32, u32]
    dll.BCryptDestroyKey.argtypes = [vp]
    for name in ("BCryptOpenAlgorithmProvider", "BCryptCloseAlgorithmProvider", "BCryptImportKeyPair",
                 "BCryptVerifySignature", "BCryptSignHash", "BCryptGenerateKeyPair", "BCryptFinalizeKeyPair",
                 "BCryptExportKey", "BCryptDestroyKey"):
        getattr(dll, name).restype = ctypes.c_long
    return dll


class Provider:
    """Открытый поставщик ECDSA_P256; закрывается в with."""

    def __enter__(self):
        self.dll = _bcrypt()
        self.handle = ctypes.c_void_p()
        status = self.dll.BCryptOpenAlgorithmProvider(ctypes.byref(self.handle), "ECDSA_P256", None, 0)
        if status:
            raise OSError(f"CNG: поставщик ECDSA_P256 не открылся (0x{status & 0xFFFFFFFF:08X})")
        return self

    def __exit__(self, *exc):
        self.dll.BCryptCloseAlgorithmProvider(self.handle, 0)

    def import_key(self, blob, kind):
        key = ctypes.c_void_p()
        status = self.dll.BCryptImportKeyPair(self.handle, None, kind, ctypes.byref(key), blob, len(blob), 0)
        if status:
            raise OSError(f"CNG: ключ не импортирован (0x{status & 0xFFFFFFFF:08X})")
        return key


def public_blob(public_xy):
    """BCRYPT_ECCPUBLIC_BLOB: magic ECS1, длина ключа, X, Y."""
    return ECS1.to_bytes(4, "little") + KEY_BYTES.to_bytes(4, "little") + public_xy


def verify(public_xy_hex, data_bytes, sig_hex):
    """True только если sig_hex — верная подпись data_bytes ключом public_xy_hex. Любая ошибка — False."""
    try:
        pub, sig = bytes.fromhex(str(public_xy_hex)), bytes.fromhex(str(sig_hex))
        if len(pub) != 2 * KEY_BYTES or len(sig) != 2 * KEY_BYTES or not isinstance(data_bytes, (bytes, bytearray)):
            return False
        digest = hashlib.sha256(bytes(data_bytes)).digest()
        with Provider() as p:
            key = p.import_key(public_blob(pub), "ECCPUBLICBLOB")
            try:
                return p.dll.BCryptVerifySignature(key, None, digest, len(digest), sig, len(sig), 0) == 0
            finally:
                p.dll.BCryptDestroyKey(key)
    except Exception:
        return False
