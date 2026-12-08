# -*- coding: utf-8 -*-
"""Подпись выпусков (запускает сопровождающий из исходников; в сборку не входит).

  python tools\\release_sign.py keygen <файл закрытого ключа>      один раз: ключ ECDSA P-256; на экран — только открытая часть
  python tools\\release_sign.py sign <manifest.json> --key <файл>   записывает в манифест поле sig
  python tools\\release_sign.py verify <manifest.json> [--pub <hex>]  проверка (по умолчанию ключом из aiav/core/release_key.py)

Закрытый ключ хранится в файле, зашифрованном DPAPI для текущей учётной записи Windows: прочитать его сможет только
она на этом компьютере. Ни ключ, ни его части не печатаются и не пишутся в журнал. Резервная копия — отдельным
решением сопровождающего (DPAPI-файл на другой машине не откроется)."""
import argparse
import ctypes
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # корень репозитория: пакет aiav
from aiav.core import release_key, sigverify  # noqa: E402

PRIVATE_LEN = 8 + 3 * sigverify.KEY_BYTES  # magic, cbKey, X, Y, d


def _protect(data):
    import win32crypt
    return win32crypt.CryptProtectData(data, "aiav release key", None, None, None, 0)


def _unprotect(blob):
    import win32crypt
    return win32crypt.CryptUnprotectData(blob, None, None, None, 0)[1]


def generate_key(key_file):
    """Создаёт ключ, пишет закрытую часть (DPAPI) в key_file, возвращает открытую X||Y в hex. Существующий файл не затирает."""
    key_file = Path(key_file)
    if key_file.exists():
        raise FileExistsError(f"{key_file} уже есть — существующий ключ не перезаписывается")
    with sigverify.Provider() as p:
        key = ctypes.c_void_p()
        status = p.dll.BCryptGenerateKeyPair(p.handle, ctypes.byref(key), 256, 0)
        if status:
            raise OSError(f"CNG: ключ не создан (0x{status & 0xFFFFFFFF:08X})")
        try:
            if p.dll.BCryptFinalizeKeyPair(key, 0):
                raise OSError("CNG: ключ не завершён")
            blob = _export(p, key, "ECCPRIVATEBLOB")
        finally:
            p.dll.BCryptDestroyKey(key)
    if len(blob) != PRIVATE_LEN or int.from_bytes(blob[:4], "little") != sigverify.ECS2:
        raise OSError("CNG вернул ключ неожиданного вида")
    key_file.write_bytes(_protect(blob))
    return blob[8:8 + 2 * sigverify.KEY_BYTES].hex()


def _export(p, key, kind):
    size = ctypes.c_ulong()
    if p.dll.BCryptExportKey(key, None, kind, None, 0, ctypes.byref(size), 0):
        raise OSError("CNG: размер ключа не получен")
    buf = ctypes.create_string_buffer(size.value)
    if p.dll.BCryptExportKey(key, None, kind, buf, size.value, ctypes.byref(size), 0):
        raise OSError("CNG: ключ не выгружен")
    return buf.raw[:size.value]


def _load_private(key_file):
    blob = _unprotect(Path(key_file).read_bytes())
    if len(blob) != PRIVATE_LEN or int.from_bytes(blob[:4], "little") != sigverify.ECS2:
        raise ValueError("файл не похож на закрытый ключ выпусков")
    return blob


def public_of(key_file):
    return _load_private(key_file)[8:8 + 2 * sigverify.KEY_BYTES].hex()


def sign_bytes(key_file, data):
    """Подпись data закрытым ключом из key_file: hex от r||s (64 байта)."""
    import hashlib
    digest = hashlib.sha256(data).digest()
    with sigverify.Provider() as p:
        key = p.import_key(_load_private(key_file), "ECCPRIVATEBLOB")
        try:
            size = ctypes.c_ulong()
            if p.dll.BCryptSignHash(key, None, digest, len(digest), None, 0, ctypes.byref(size), 0):
                raise OSError("CNG: размер подписи не получен")
            buf = ctypes.create_string_buffer(size.value)
            if p.dll.BCryptSignHash(key, None, digest, len(digest), buf, size.value, ctypes.byref(size), 0):
                raise OSError("CNG: подпись не создана")
            return buf.raw[:size.value].hex()
        finally:
            p.dll.BCryptDestroyKey(key)


def sign_manifest(manifest_path, key_file):
    """Читает манифест, пишет в него sig (старый sig заменяется). Возвращает подпись."""
    path = Path(manifest_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("манифест — не JSON-объект")
    obj.pop("sig", None)
    obj["sig"] = sign_bytes(key_file, sigverify.canonical(obj))
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf-8")
    return obj["sig"]


def verify_manifest(manifest_path, public_hex=None):
    obj = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        return False
    return sigverify.verify(public_hex or release_key.PUBLIC_KEY, sigverify.canonical(obj), obj.get("sig", ""))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("key_file")
    s = sub.add_parser("sign")
    s.add_argument("manifest")
    s.add_argument("--key", required=True)
    v = sub.add_parser("verify")
    v.add_argument("manifest")
    v.add_argument("--pub")
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        print(generate_key(a.key_file))
        return 0
    if a.cmd == "sign":
        sign_manifest(a.manifest, a.key)
        print("подписано:", a.manifest)
        return 0
    ok = verify_manifest(a.manifest, a.pub)
    print("подпись верна" if ok else "подпись НЕ верна (или ключа нет)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
