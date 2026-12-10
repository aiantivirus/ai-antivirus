"""Static ML scoring of Windows PE files (prototype).

score_file(path) -> float | None
    Probability-like score in [0, 1] that the file is malicious; None when the file is not a
    PE file or cannot be parsed.

Features: a re-implementation of the EMBER2024 "thrember" feature version 3 (2568 values),
https://github.com/FutureComputing4AI/EMBER2024 (Apache-2.0). Differences from the original
code: sklearn's FeatureHasher is replaced with an equivalent pure-Python MurmurHash3, the
`signify` Authenticode parser is replaced with a small DER reader that computes the same eight
values, and byte/entropy/string statistics are computed with numpy instead of Python loops.
The numbers are the same as thrember's to float32 precision (checked by tools/check_parity.py).

Dependencies: Python stdlib, numpy, pefile==2024.8.26 (the version the dataset was built with;
pefile warnings are features). Prediction uses the pure-numpy tree tables in pe_model.npz;
lightgbm is optional and only used when PE_MODEL_USE_LIGHTGBM=1 and a .txt model is present.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import math
import os
import re
import struct
from functools import lru_cache

import numpy as np
import pefile

FEATURE_DIM = 2568
MAX_FILE_SIZE = 256 * 1024 * 1024  # larger files are not scored (None)
_HERE = os.path.dirname(os.path.abspath(__file__))
_MODEL_NPZ = os.path.join(_HERE, "pe_model.npz")

# --------------------------------------------------------------------------------------------
# FeatureHasher replacement (sklearn.feature_extraction.FeatureHasher semantics, MurmurHash3_32
# with seed 0, signed). Results are identical to sklearn for the inputs used here.
# --------------------------------------------------------------------------------------------
_M = 0xFFFFFFFF


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _M
    n = len(data)
    nblocks = n // 4
    if nblocks:
        for k in struct.unpack_from("<%dI" % nblocks, data):
            k = (k * c1) & _M
            k = ((k << 15) | (k >> 17)) & _M
            k = (k * c2) & _M
            h ^= k
            h = ((h << 13) | (h >> 19)) & _M
            h = (h * 5 + 0xE6546B64) & _M
    tail = data[nblocks * 4:]
    k = 0
    t = len(tail)
    if t >= 3:
        k ^= tail[2] << 16
    if t >= 2:
        k ^= tail[1] << 8
    if t >= 1:
        k ^= tail[0]
        k = (k * c1) & _M
        k = ((k << 15) | (k >> 17)) & _M
        k = (k * c2) & _M
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _M
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _M
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


_hash_impl = murmurhash3_32  # the training vectorizer may swap in sklearn's C version


@lru_cache(maxsize=200000)
def _slot(name: str, n: int):
    h = _hash_impl(name.encode("utf-8"), 0)
    if h == -2147483648:
        idx = (2147483647 - (n - 1)) % n
    else:
        idx = abs(h) % n
    return idx, (1.0 if h >= 0 else -1.0)


def _hash_strings(items, n: int, alternate_sign: bool = True) -> np.ndarray:
    out = np.zeros(n, dtype=np.float64)
    for s in items:
        idx, sign = _slot(s, n)
        out[idx] += sign if alternate_sign else 1.0
    return out


def _hash_pairs(items, n: int, alternate_sign: bool = True) -> np.ndarray:
    out = np.zeros(n, dtype=np.float64)
    for name, value in items:
        if isinstance(value, str):
            name, value = "%s=%s" % (name, value), 1
        if value == 0:
            continue
        idx, sign = _slot(name, n)
        out[idx] += value * sign if alternate_sign else value
    return out


# --------------------------------------------------------------------------------------------
# Raw features (dict layout identical to the EMBER2024 jsonl records)
# --------------------------------------------------------------------------------------------
def _entropy_bytes(data) -> float:
    n = len(data)
    if not n:
        return 0.0
    c = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = c[c > 0] / float(n)
    return float(-(p * np.log2(p)).sum())


_ALLSTRINGS = re.compile(b"[\x20-\x7f]{5,}")
_REGEXES = {
    "url": re.compile("\\b(?:http|https|ftp):\\/\\/[a-zA-Z0-9-._~:?#[\\]@!$&'()*+,;=]+"),
    "ipv4_addr": re.compile("\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b"),
    "ipv6_addr": re.compile("\\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\\b|\\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\\b|\\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\\b"),
    "mac_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
    "email_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
    "btc_wallet": re.compile("[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    "file_path": re.compile("\\bC:/"),
    "dos_msg": re.compile("!This program "),
    "registry_key": re.compile("\\b(?:KHEY_|KHLM|HKCU)"),
    "/dev/": re.compile("/dev/"),
    "/proc/": re.compile("/proc/"),
    "/bin/": re.compile("/bin/"),
    "/usr/": re.compile("/usr/"),
    "/tmp/": re.compile("/tmp/"),
    "/URI": re.compile("/URI"),
    "/FlateDecode": re.compile("/FlateDecode"),
    "/EmbeddedFile": re.compile("/EmbeddedFile"),
    "html": re.compile("html", re.IGNORECASE),
    "javascript": re.compile("javascript", re.IGNORECASE),
    "<script": re.compile("<script", re.IGNORECASE),
    ".click(": re.compile(".click", re.IGNORECASE),
    "onlick": re.compile("onclick", re.IGNORECASE),
    "powershell": re.compile("powershell", re.IGNORECASE),
    "Invoke-Expression": re.compile("Invoke-Expression"),
    "Invoke-Command": re.compile("Invoke-Command"),
    "Start-process": re.compile("Start-process"),
    "get": re.compile("GET /", re.IGNORECASE),
    "post": re.compile("POST /", re.IGNORECASE),
    "http": re.compile("HTTP/", re.IGNORECASE),
    "http://": re.compile("http://", re.IGNORECASE),
    "https://": re.compile("https://", re.IGNORECASE),
    "ftp": re.compile("ftp:", re.IGNORECASE),
    "useragent": re.compile("User-Agent", re.IGNORECASE),
    "cookie": re.compile("cookie", re.IGNORECASE),
    "internet": re.compile("internet", re.IGNORECASE),
    "download": re.compile("download", re.IGNORECASE),
    "connect": re.compile("connect", re.IGNORECASE),
    "base64": re.compile("base64", re.IGNORECASE),
    "base64string": re.compile("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    "crypt": re.compile("crypt"),
    "encode": re.compile("encode", re.IGNORECASE),
    "decode": re.compile("decode", re.IGNORECASE),
    "cache": re.compile("cache", re.IGNORECASE),
    "certificate": re.compile("certificate", re.IGNORECASE),
    "clipboard": re.compile("clipboard", re.IGNORECASE),
    "command": re.compile("command", re.IGNORECASE),
    "create": re.compile("create", re.IGNORECASE),
    "debug": re.compile("debug", re.IGNORECASE),
    "delete": re.compile("delete", re.IGNORECASE),
    "desktop": re.compile("desktop", re.IGNORECASE),
    "directory": re.compile("directory", re.IGNORECASE),
    "disk": re.compile("disk", re.IGNORECASE),
    "environment": re.compile("environment", re.IGNORECASE),
    "enum": re.compile("enum", re.IGNORECASE),
    "exit": re.compile("exit", re.IGNORECASE),
    "file": re.compile("file", re.IGNORECASE),
    "hostname": re.compile("hostname", re.IGNORECASE),
    "install": re.compile("install", re.IGNORECASE),
    "hidden": re.compile("hidden", re.IGNORECASE),
    "keyboard": re.compile("keyboard", re.IGNORECASE),
    "memory": re.compile("memory", re.IGNORECASE),
    "module": re.compile("module", re.IGNORECASE),
    "mutex": re.compile("mutex", re.IGNORECASE),
    "password": re.compile("password", re.IGNORECASE),
    "privilege": re.compile("privilege", re.IGNORECASE),
    "process": re.compile("process", re.IGNORECASE),
    "remote": re.compile("remote", re.IGNORECASE),
    "resource": re.compile("resource", re.IGNORECASE),
    "security": re.compile("security", re.IGNORECASE),
    "service": re.compile("service", re.IGNORECASE),
    "shell": re.compile("shell", re.IGNORECASE),
    "snapshot": re.compile("snapshot", re.IGNORECASE),
    "system": re.compile("system", re.IGNORECASE),
    "thread": re.compile("thread", re.IGNORECASE),
    "token": re.compile("token", re.IGNORECASE),
    "wallet": re.compile("wallet", re.IGNORECASE),
    "window": re.compile("window", re.IGNORECASE),
}
_REGEX_IDX = {k: i for i, k in enumerate(sorted(_REGEXES))}


def _raw_general(bytez, pe):
    return {
        "size": len(bytez),
        "entropy": _entropy_bytes(bytez),
        "is_pe": 0 if pe is None else 1,
        "start_bytes": [bytez[i] if len(bytez) > i else 0 for i in range(4)],
    }


def _raw_histogram(arr):
    return np.bincount(arr, minlength=256)


def _block_entropy_bins(counts: np.ndarray, window: int) -> np.ndarray:
    p = counts.astype(np.float32) / np.float32(window)
    with np.errstate(divide="ignore", invalid="ignore"):
        t = np.where(counts > 0, -p * np.log2(p), np.float32(0))
    H = t.sum(axis=1, dtype=np.float32) * np.float32(2)
    hb = (H * np.float32(2)).astype(np.int64)
    hb[hb >= 16] = 15
    return hb


def _raw_byteentropy(arr, step=1024, window=2048):
    out = np.zeros((16, 16), dtype=np.int64)
    n = arr.shape[0]
    nib = arr >> 4
    if n < window:
        c = np.bincount(nib, minlength=16)[None, :]
        hb = _block_entropy_bins(c, window)
        out[hb[0]] += c[0]
        return out.ravel()
    nblocks = (n - window) // step + 1
    nchunks = nblocks + 1  # block k = chunk k + chunk k+1 (window == 2 * step)
    counts = np.empty((nchunks, 16), dtype=np.int64)
    rows = 1 << 14  # process in slices to bound memory
    for r0 in range(0, nchunks, rows):
        r1 = min(nchunks, r0 + rows)
        part = nib[r0 * step:r1 * step].reshape(r1 - r0, step).astype(np.int64)
        part += (np.arange(r1 - r0, dtype=np.int64) * 16)[:, None]
        counts[r0:r1] = np.bincount(part.ravel(), minlength=(r1 - r0) * 16).reshape(r1 - r0, 16)
    blocks = counts[:-1] + counts[1:]
    hb = _block_entropy_bins(blocks, window)
    np.add.at(out, hb, blocks)
    return out.ravel()


def _raw_strings(bytez):
    allstrings = _ALLSTRINGS.findall(bytez)
    if allstrings:
        joined = b"".join(allstrings)
        avlength = len(joined) / len(allstrings)
        c = np.bincount(np.frombuffer(joined, dtype=np.uint8) - 0x20, minlength=96)
        csum = int(c.sum())
        p = c.astype(np.float32) / np.float32(csum)
        wh = np.where(c)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])))
    else:
        avlength, c, H, csum = 0, np.zeros(96, dtype=np.int64), 0.0, 0
    string_counts = {}
    if allstrings:
        text = b"\n".join(allstrings).decode("latin-1")
        starts = np.cumsum([0] + [len(s) + 1 for s in allstrings[:-1]])
        for k, r in _REGEXES.items():
            pos = [m.start() for m in r.finditer(text)]
            if pos:
                lines = np.unique(np.searchsorted(starts, pos, side="right"))
                string_counts[k] = int(lines.shape[0])
    return {
        "numstrings": len(allstrings),
        "avlength": avlength,
        "printabledist": c.tolist(),
        "printables": csum,
        "entropy": H,
        "string_counts": string_counts,
    }


_SECTION_PROPS = [sc for sc, _ in pefile.section_characteristics]


def _raw_section(bytez, pe):
    if pe is None:
        return {}
    entry_section = ""
    aoep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for section in pe.sections:
        if section.contains_rva(aoep):
            entry_section = section.Name.strip(b"\x00").decode(errors="ignore").lower()
    i = 0
    while entry_section == "" and i < len(pe.sections):
        if pe.sections[i].Characteristics & 0x20000000 > 0:
            entry_section = pe.sections[i].Name.strip(b"\x00").decode(errors="ignore").lower()
        i += 1
    raw = {"entry": entry_section, "sections": []}
    for s in pe.sections:
        raw["sections"].append({
            "name": s.Name.strip(b"\x00").decode(errors="ignore").lower(),
            "size": s.SizeOfRawData,
            "entropy": _entropy_bytes(s.get_data()),
            "vsize": s.Misc_VirtualSize,
            "size_ratio": s.SizeOfRawData / len(bytez),
            "vsize_ratio": s.SizeOfRawData / max(s.Misc_VirtualSize, 1),
            "props": [sc[10:] for sc in _SECTION_PROPS if s.__dict__[sc]],
        })
    raw["overlay"] = {"size": 0, "size_ratio": 0, "entropy": 0}
    overlay = pe.get_overlay()
    if overlay is not None:
        raw["overlay"] = {"size": len(overlay), "size_ratio": len(overlay) / len(bytez),
                          "entropy": _entropy_bytes(overlay)}
    return raw


def _dec(b: bytes) -> str:
    try:
        return b.decode()
    except UnicodeDecodeError:
        return b.decode(errors="ignore")


def _raw_imports(pe):
    imports = {}
    if pe is None or "DIRECTORY_ENTRY_IMPORT" not in pe.__dict__:
        return imports
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = _dec(entry.dll)
        imports[dll] = []
        for lib in entry.imports:
            if lib.name is not None and len(lib.name):
                imports[dll].append(_dec(lib.name)[:10000])
            elif lib.ordinal is not None:
                imports[dll].append(f"{dll}:ordinal{lib.ordinal}")
    return imports


def _raw_exports(pe):
    if pe is None:
        return []
    out = []
    if "DIRECTORY_ENTRY_EXPORT" in pe.__dict__:
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name is not None and len(exp.name):
                out.append(_dec(exp.name)[:10000])
            elif exp.ordinal is not None:
                out.append(f"ordinal{exp.ordinal}")
    return out


_MACHINE_TYPES = [
    "IMAGE_FILE_MACHINE_UNKNOWN", "IMAGE_FILE_MACHINE_I386", "IMAGE_FILE_MACHINE_R3000",
    "IMAGE_FILE_MACHINE_R4000", "IMAGE_FILE_MACHINE_R10000", "IMAGE_FILE_MACHINE_WCEMIPSV2",
    "IMAGE_FILE_MACHINE_ALPHA", "IMAGE_FILE_MACHINE_SH3", "IMAGE_FILE_MACHINE_SH3DSP",
    "IMAGE_FILE_MACHINE_SH3E", "IMAGE_FILE_MACHINE_SH4", "IMAGE_FILE_MACHINE_SH5",
    "IMAGE_FILE_MACHINE_ARM", "IMAGE_FILE_MACHINE_THUMB", "IMAGE_FILE_MACHINE_ARMNT",
    "IMAGE_FILE_MACHINE_AM33", "IMAGE_FILE_MACHINE_POWERPC", "IMAGE_FILE_MACHINE_POWERPCFP",
    "IMAGE_FILE_MACHINE_IA64", "IMAGE_FILE_MACHINE_MIPS16", "IMAGE_FILE_MACHINE_ALPHA64",
    "IMAGE_FILE_MACHINE_AXP64", "IMAGE_FILE_MACHINE_MIPSFPU", "IMAGE_FILE_MACHINE_MIPSFPU16",
    "IMAGE_FILE_MACHINE_TRICORE", "IMAGE_FILE_MACHINE_CEF", "IMAGE_FILE_MACHINE_EBC",
    "IMAGE_FILE_MACHINE_RISCV32", "IMAGE_FILE_MACHINE_RISCV64", "IMAGE_FILE_MACHINE_RISCV128",
    "IMAGE_FILE_MACHINE_LOONGARCH32", "IMAGE_FILE_MACHINE_LOONGARCH64", "IMAGE_FILE_MACHINE_AMD64",
    "IMAGE_FILE_MACHINE_M32R", "IMAGE_FILE_MACHINE_ARM64", "IMAGE_FILE_MACHINE_CEE",
]
_MACHINE_IDX = {m: i for i, m in enumerate(_MACHINE_TYPES)}
_SUBSYSTEMS = [
    "IMAGE_SUBSYSTEM_UNKNOWN", "IMAGE_SUBSYSTEM_NATIVE", "IMAGE_SUBSYSTEM_WINDOWS_GUI",
    "IMAGE_SUBSYSTEM_WINDOWS_CUI", "IMAGE_SUBSYSTEM_OS2_CUI", "IMAGE_SUBSYSTEM_POSIX_CUI",
    "IMAGE_SUBSYSTEM_NATIVE_WINDOWS", "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
    "IMAGE_SUBSYSTEM_EFI_APPLICATION", "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER",
    "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER", "IMAGE_SUBSYSTEM_EFI_ROM", "IMAGE_SUBSYSTEM_XBOX",
    "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION",
]
_SUBSYSTEM_IDX = {s: i for i, s in enumerate(_SUBSYSTEMS)}
_IMAGE_CHARS = [
    "RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED",
    "AGGRESIVE_WS_TRIM", "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO",
    "32BIT_MACHINE", "DEBUG_STRIPPED", "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM",
    "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI",
]
_DLL_CHARS = [
    "HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION", "NO_SEH",
    "NO_BIND", "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE",
]
_DOS_MEMBERS = [
    "e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp",
    "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew",
]
_OPT_FIELDS = [
    ("major_image_version", "MajorImageVersion"), ("minor_image_version", "MinorImageVersion"),
    ("major_linker_version", "MajorLinkerVersion"), ("minor_linker_version", "MinorLinkerVersion"),
    ("major_operating_system_version", "MajorOperatingSystemVersion"),
    ("minor_operating_system_version", "MinorOperatingSystemVersion"),
    ("major_subsystem_version", "MajorSubsystemVersion"),
    ("minor_subsystem_version", "MinorSubsystemVersion"), ("sizeof_code", "SizeOfCode"),
    ("sizeof_headers", "SizeOfHeaders"), ("sizeof_image", "SizeOfImage"),
    ("sizeof_initialized_data", "SizeOfInitializedData"),
    ("sizeof_uninitialized_data", "SizeOfUninitializedData"),
    ("sizeof_stack_reserve", "SizeOfStackReserve"), ("sizeof_stack_commit", "SizeOfStackCommit"),
    ("sizeof_heap_reserve", "SizeOfHeapReserve"), ("sizeof_heap_commit", "SizeOfHeapCommit"),
    ("address_of_entrypoint", "AddressOfEntryPoint"), ("base_of_code", "BaseOfCode"),
    ("image_base", "ImageBase"), ("section_alignment", "SectionAlignment"),
    ("checksum", "CheckSum"), ("number_of_rvas_and_sizes", "NumberOfRvaAndSizes"),
]


def _raw_header(pe):
    if pe is None:
        return {}
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    raw = {
        "coff": {
            "timestamp": fh.TimeDateStamp,
            "machine": pefile.MACHINE_TYPE.get(fh.Machine, "IMAGE_FILE_MACHINE_UNKNOWN"),
            "number_of_sections": fh.NumberOfSections,
            "number_of_symbols": fh.NumberOfSymbols,
            "sizeof_optional_header": fh.SizeOfOptionalHeader,
            "pointer_to_symbol_table": fh.PointerToSymbolTable,
            "characteristics": [k[11:] for k, v in fh.__dict__.items() if k.startswith("IMAGE_FILE_") and v],
        },
        "optional": {"magic": oh.Magic,
                     "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN")},
        "dos": {m: 0 for m in _DOS_MEMBERS},
    }
    for key, attr in _OPT_FIELDS:
        raw["optional"][key] = getattr(oh, attr)
    raw["optional"]["dll_characteristics"] = [
        k[25:] for k, v in oh.__dict__.items() if k.startswith("IMAGE_DLLCHARACTERISTICS_") and v]
    dos = pe.DOS_HEADER.dump_dict()
    for m in _DOS_MEMBERS:
        if dos[m].get("Value") is not None:
            raw["dos"][m] = dos[m]["Value"]
    return raw


_DD_ORDER = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
             "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT",
             "COM_DESCRIPTOR", "RESERVED"]


def _raw_datadirectories(pe):
    if pe is None:
        return []
    out = [{"has_relocs": int(pe.has_relocs()), "has_dynamic_relocs": int(pe.has_dynamic_relocs())}]
    for d in pe.OPTIONAL_HEADER.DATA_DIRECTORY:
        out.append({"name": str(d.name).replace("IMAGE_DIRECTORY_ENTRY_", ""), "size": d.Size,
                    "virtual_address": d.VirtualAddress})
    return out


def _raw_rich(pe):
    if pe is not None and pe.RICH_HEADER is not None:
        return pe.RICH_HEADER.values
    return []


# --- Authenticode (replacement for signify 0.7.x as used by thrember) -----------------------
class _DerError(ValueError):
    pass


def _tlv(buf: bytes, pos: int, end: int):
    """Return (tag_byte, content_start, content_end, next_pos). Supports indefinite length."""
    if pos + 2 > end:
        raise _DerError("truncated")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise _DerError("high tag number")
    ln = buf[pos + 1]
    p = pos + 2
    if ln < 0x80:
        cend = p + ln
    elif ln == 0x80:
        if not tag & 0x20:
            raise _DerError("indefinite primitive")
        q = p
        while True:
            if q + 2 > end:
                raise _DerError("unterminated")
            if buf[q] == 0 and buf[q + 1] == 0:
                return tag, p, q, q + 2
            q = _tlv(buf, q, end)[3]
    else:
        nb = ln & 0x7F
        if nb > 4 or p + nb > end:
            raise _DerError("bad length")
        cend = p + nb + int.from_bytes(buf[p:p + nb], "big")
        p += nb
    if cend > end:
        raise _DerError("overrun")
    return tag, p, cend, cend


def _children(buf, start, end):
    out = []
    p = start
    while p < end:
        if buf[p] == 0 and p + 1 < end and buf[p + 1] == 0:
            break
        t = _tlv(buf, p, end)
        out.append(t)
        p = t[3]
    return out


def _oid(buf, s, e) -> str:
    b = buf[s:e]
    if not b:
        raise _DerError("empty oid")
    parts, v = [], 0
    for x in b:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    first = parts[0]
    head = [0, first] if first < 40 else ([1, first - 40] if first < 80 else [2, first - 80])
    return ".".join(str(x) for x in head + parts[1:])


def _time(buf, tag, s, e) -> float:
    txt = buf[s:e].decode("ascii")
    if tag == 0x17:  # UTCTime YYMMDDHHMM[SS]Z
        yy = int(txt[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        rest = txt[2:]
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMM[SS[.f]]Z
        year = int(txt[0:4])
        rest = txt[4:]
    else:
        raise _DerError("not a time")
    frac = 0.0
    if "." in rest:
        rest, f = rest.split(".", 1)
        f = re.match(r"\d*", f).group(0)
        frac = float("0." + f) if f else 0.0
    rest = rest.rstrip("Z")
    mo, d, h, mi = int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8])
    sec = int(rest[8:10]) if len(rest) >= 10 else 0
    t = _dt.datetime(year, mo, d, h, mi, sec, tzinfo=_dt.timezone.utc)
    return t.timestamp() + frac


_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_SPC_INDIRECT = "1.3.6.1.4.1.311.2.1.4"
_OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
_OID_OPUS = "1.3.6.1.4.1.311.2.1.12"
_OID_NESTED = "1.3.6.1.4.1.311.2.4.1"
_OID_COUNTERSIG = "1.2.840.113549.1.9.6"
_OID_RFC3161 = "1.3.6.1.4.1.311.3.3.1"
_OID_SIGNING_TIME = "1.2.840.113549.1.9.5"


def _attributes(buf, s, e):
    attrs = {}
    for t, cs, ce, _ in _children(buf, s, e):
        kids = _children(buf, cs, ce)
        if len(kids) != 2 or kids[0][0] != 0x06:
            raise _DerError("bad attribute")
        attrs.setdefault(_oid(buf, kids[0][1], kids[0][2]), []).extend(
            _children(buf, kids[1][1], kids[1][2]))
    return attrs


def _signer_signing_time(buf, si):
    """signingTime authenticated attribute of a (counter)SignerInfo, or None."""
    kids = _children(buf, si[1], si[2])
    for t in kids:
        if t[0] == 0xA0:
            attrs = _attributes(buf, t[1], t[2])
            v = attrs.get(_OID_SIGNING_TIME)
            if v:
                if len(v) != 1:
                    raise _DerError("multiple signing times")
                return _time(buf, v[0][0], v[0][1], v[0][2])
    return None


def _content_info_signed_data(buf, s, e):
    """ContentInfo -> (SignedData content start, end)."""
    kids = _children(buf, s, e)
    if len(kids) < 2 or kids[0][0] != 0x06 or _oid(buf, kids[0][1], kids[0][2]) != _OID_SIGNED_DATA:
        raise _DerError("not signed data")
    if kids[1][0] != 0xA0:
        raise _DerError("no content")
    sd = _children(buf, kids[1][1], kids[1][2])
    if not sd or sd[0][0] != 0x30:
        raise _DerError("bad signed data")
    return sd[0][1], sd[0][2]


def _parse_signed_data(buf, s, e, expected_content, out):
    """Parse a SignedData. Appends Authenticode records (pre-order incl. nested) to `out`
    when expected_content is SpcIndirectDataContent; returns signing time for TST."""
    kids = _children(buf, s, e)
    if len(kids) < 4 or kids[0][0] != 0x02 or kids[1][0] != 0x31:
        raise _DerError("bad signed data layout")
    if len(_children(buf, kids[1][1], kids[1][2])) != 1:
        raise _DerError("digestAlgorithms must contain exactly 1 algorithm")
    eci = _children(buf, kids[2][1], kids[2][2])
    if not eci or eci[0][0] != 0x06 or _oid(buf, eci[0][1], eci[0][2]) != expected_content:
        raise _DerError("unexpected content type")
    certs, crls, signer_infos = [], False, None
    for t in kids[3:]:
        if t[0] == 0xA0:
            certs = [c for c in _children(buf, t[1], t[2]) if c[0] == 0x30]
        elif t[0] == 0xA1:
            crls = True
        elif t[0] == 0x31:
            signer_infos = _children(buf, t[1], t[2])
    if signer_infos is None or len(signer_infos) != 1:
        raise _DerError("SignedData.signerInfos must contain exactly 1 signer")
    si = signer_infos[0]
    si_kids = _children(buf, si[1], si[2])
    if len(si_kids) < 5 or si_kids[1][0] != 0x30:
        raise _DerError("unsupported signer identifier")
    signed_attrs, unsigned_attrs = {}, {}
    for t in si_kids:
        if t[0] == 0xA0:
            signed_attrs = _attributes(buf, t[1], t[2])
        elif t[0] == 0xA1:
            unsigned_attrs = _attributes(buf, t[1], t[2])

    if expected_content == _OID_TST_INFO:
        content = eci[1] if len(eci) > 1 else None
        if content is None or content[0] != 0xA0:
            raise _DerError("no tst content")
        octs = _children(buf, content[1], content[2])
        if not octs:
            raise _DerError("no tst octets")
        tst = _children(buf, octs[0][1], octs[0][2])
        if not tst or tst[0][0] != 0x30:
            raise _DerError("bad tst")
        f = _children(buf, tst[0][1], tst[0][2])
        if len(f) < 5:
            raise _DerError("bad tst fields")
        return _time(buf, f[4][0], f[4][1], f[4][2])

    if crls:
        raise _DerError("SignedData.crls is present")

    # certificates: issuer / subject of each (tbsCertificate)
    cert_names = []
    for c in certs:
        ck = _children(buf, c[1], c[2])
        tbs = _children(buf, ck[0][1], ck[0][2])
        i = 1 if tbs and tbs[0][0] == 0xA0 else 0
        issuer, subject = tbs[i + 2], tbs[i + 4]
        cert_names.append((buf[issuer[1]:issuer[2]], buf[subject[1]:subject[2]]))

    program_name_none = True
    opus = signed_attrs.get(_OID_OPUS)
    if opus:
        if len(opus) != 1:
            raise _DerError("Only one SpcSpOpusInfo expected")
        for t in _children(buf, opus[0][1], opus[0][2]):
            if t[0] == 0xA0:
                program_name_none = False

    if _OID_COUNTERSIG in unsigned_attrs and _OID_RFC3161 in unsigned_attrs:
        raise _DerError("Countersignature and RFC-3161 timestamp present")
    countersigner_time = None
    has_countersigner = False
    if _OID_COUNTERSIG in unsigned_attrs:
        v = unsigned_attrs[_OID_COUNTERSIG]
        if len(v) != 1:
            raise _DerError("Only one CountersignInfo expected")
        has_countersigner = True
        countersigner_time = _signer_signing_time(buf, v[0])
    elif _OID_RFC3161 in unsigned_attrs:
        v = unsigned_attrs[_OID_RFC3161]
        if len(v) != 1:
            raise _DerError("Only one RFC-3161 timestamp expected")
        cs, ce = _content_info_signed_data(buf, v[0][1], v[0][2])
        has_countersigner = True
        countersigner_time = _parse_signed_data(buf, cs, ce, _OID_TST_INFO, None)

    record = {"certs": cert_names, "program_name_none": program_name_none,
              "has_countersigner": has_countersigner, "signing_time": countersigner_time}
    nested = []
    for v in unsigned_attrs.get(_OID_NESTED, []):
        cs, ce = _content_info_signed_data(buf, v[1], v[2])
        sub = []
        _parse_signed_data(buf, cs, ce, _OID_SPC_INDIRECT, sub)
        nested.extend(sub)
    out.append(record)
    out.extend(nested)
    return None


def _raw_authenticode(bytez, pe):
    if pe is None:
        return {}
    raw = {"num_certs": 0, "self_signed": 0, "empty_program_name": 0, "no_countersigner": 0,
           "parse_error": 0, "chain_max_depth": 0, "latest_signing_time": 0, "signing_time_diff": 0}
    try:
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dd) < 5 or pe.OPTIONAL_HEADER.NumberOfRvaAndSizes < 5:
            return raw
        address, size = dd[4].VirtualAddress, dd[4].Size
        hdr_end = pe.DOS_HEADER.e_lfanew + 4 + 20 + pe.FILE_HEADER.SizeOfOptionalHeader
        if not size or address < hdr_end or address + size > len(bytez):
            return raw
        pos, end = address, address + size
        while pos < end:
            if pos + 8 > len(bytez):
                break
            length, revision, ctype = struct.unpack_from("<IHH", bytez, pos)
            if length <= 8 or pos + length > end or revision != 0x200:
                break
            if ctype == 2:
                blob = bytez[pos + 8:pos + length]
                top = _tlv(blob, 0, len(blob))
                if top[0] != 0x30:
                    raise _DerError("not a sequence")
                cs, ce = _content_info_signed_data(blob, top[1], top[2])
                records = []
                _parse_signed_data(blob, cs, ce, _OID_SPC_INDIRECT, records)
                for r in records:
                    raw["num_certs"] += 1
                    if r["program_name_none"]:
                        raw["empty_program_name"] = 1
                    if r["has_countersigner"]:
                        st = r["signing_time"] or 0.0
                        if st >= raw["latest_signing_time"]:
                            raw["latest_signing_time"] = st
                        raw["signing_time_diff"] = st - pe.FILE_HEADER.TimeDateStamp
                    else:
                        raw["no_countersigner"] = 1
                    certs = r["certs"]
                    if len(certs) > raw["chain_max_depth"]:
                        raw["chain_max_depth"] = len(certs)
                    for issuer, subject in certs[:-1]:
                        if issuer == subject:
                            raw["self_signed"] = 1
            pos += length + (8 - length % 8) % 8
    except (ValueError, IndexError, KeyError, UnicodeDecodeError, OverflowError, struct.error):
        raw["parse_error"] = 1
    return raw


_WARNINGS = """AddressOfEntryPoint lies outside the sections' boundaries...
Bad RVA in relocation data...
Byte 0x...
Corrupt header...
Damaged Import Table information...
Don't know how to parse LOAD_CONFIG information for non-PE32...
Error, too many imported symbols...
Error parsing a resource directory data entry...
Error parsing export directory at RVA...
Error parsing resource of type RT_STRING at...
Error parsing StringFileInfo/VarFileInfo struct...
Error parsing the Delay import directory...
Error parsing the Delay import directory at RVA...
Error parsing the import directory at RVA...
Error parsing the import directory. Invalid Import data at RVA...
Error parsing the import table. Entries go beyond bounds...
Error parsing the import table. AddressOfData overlaps with THUNK_DATA for THUNK at RVA...
Error parsing the import table. Invalid data at RVA...
Error parsing the resources directory. Excessively nested table depth...
Error parsing the resources directory. The directory contains...
Error parsing the resources directory. The file contains at least...
Error parsing the resources directory. Entry...
Error parsing the resources directory, attempting to read entry name. Entry names overlap...
Error parsing the resources directory, attempting to read entry name. Can't read unicode string at offset...
Error parsing the version information, attempting to read OffsetToData with RVA...
Error parsing the version information, attempting to read VS_VERSION_INFO string...
Error parsing the version information, attempting to read VarFileInfo Var string...
Error parsing the version information, attempting to read StringFileInfo string...
Error parsing the version information, attempting to read StringTable string...
Error parsing the version information, attempting to read StringTable Key string...
Error parsing the version information, to read StringTable Value string...
Excessive number of imports...
Export directory contains more than 10 repeated entries...
Failed parsing FunctionEntry of UNWIND_INFO at...
Failed rendering pascal string, attempting to read from RVA 0x...
Failed rendering unicode string, attempting to read from RVA 0x...
Failed to process directory...
FunctionEntry of UNWIND_INFO at...
If SectionAlignment...
If FileAlignment > 0x200 it should be a power of 2. Value...
Imported symbols contain entries typical of packed executables...
Invalid bdd dynamic relocation...
Invalid bdd info...
Invalid debug information...
Invalid function override header...
Invalid function override info...
Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information...
Invalid LOAD_CONFIG information...
Invalid relocation information. Can't read...
Invalid relocation information. SizeOfBlock too large...
Invalid relocation information. VirtualAddress outside...
Invalid resources directory. Can't read...
Invalid resources directory. Can't parse directory data at RVA...
Invalid TLS information. Can't read...
Invalid type 0x...
Invalid VS_VERSION_INFO block...
No parsing available for IMAGE_DYNAMIC_RELOCATION_TABLE...
Overlapping offsets in relocation data...
Possibly corrupt file. AddressOfEntryPoint lies outside the file...
Relocating image but PE does not have (or pefile cannot parse) a DIRECTORY_ENTRY_BASERELOC...
Resource size...
Rich Header is malformed...
Rich Header is not in Microsoft format, possibly malformed...
RVA AddressOfFunctions in the export directory points to an invalid...
RVA AddressOfNames in the export directory points to an invalid...
RVA of IMAGE_BOUND_IMPORT_DESCRIPTOR points...
SizeOfHeaders is smaller than AddressOfEntryPoint...
Suspicious flags set for section...
Suspicious NumberOfRvaAndSizes in the Optional Header...
Suspicious value found parsing section...
The Bound Imports directory exists but can't be parsed...
Too many warnings parsing section. Aborting...
Too many errors parsing the Delay import directory...
Too many errors parsing the import directory...
Too many sections...
Unknown UNWIND_CODE at...
Unsupported version of UNWIND_INFO...
...Contents are null-bytes.
...No data in the file (is this corkami's virtsectblXP?).
...PointerToRawData points beyond the end of the file.
...PointerToRawData should normally be a multiple of FileAlignment, this might imply the file is trying to confuse tools which parse this incorrectly.
...SizeOfRawData is larger than file.
...VirtualSize is extremely large > 256MiB
...VirtualAddress is beyond 0x10000000
...symbol entries. Assuming corrupt.
...ordinal entries. Assuming corrupt.
...Assuming corrupt.""".split("\n")
_WARNING_IDS = {w: i for i, w in enumerate(_WARNINGS)}
_WARN_SUFFIXES = [w[3:] for w in _WARNINGS if w.startswith("...")]
_WARN_PREFIXES = [w[:-3] for w in _WARNINGS if not w.startswith("...")]


def _raw_warnings(pe):
    if pe is None:
        return []
    norm = set()
    for w in set(pe.get_warnings()):
        hit = False
        for suf in _WARN_SUFFIXES:
            if w.endswith(suf):
                norm.add("..." + suf)
                hit = True
                break
        if hit:
            continue
        for pre in _WARN_PREFIXES:
            if w.startswith(pre):
                norm.add(pre + "...")
                break
    return sorted(norm)


def raw_features(bytez: bytes, pe) -> dict:
    arr = np.frombuffer(bytez, dtype=np.uint8)
    return {
        "general": _raw_general(bytez, pe),
        "histogram": _raw_histogram(arr),
        "byteentropy": _raw_byteentropy(arr),
        "strings": _raw_strings(bytez),
        "header": _raw_header(pe),
        "section": _raw_section(bytez, pe),
        "imports": _raw_imports(pe),
        "exports": _raw_exports(pe),
        "datadirectories": _raw_datadirectories(pe),
        "richheader": _raw_rich(pe),
        "authenticode": _raw_authenticode(bytez, pe),
        "pefilewarnings": _raw_warnings(pe),
    }


# --------------------------------------------------------------------------------------------
# Vectorization (thrember process_raw_features)
# --------------------------------------------------------------------------------------------
def _v_general(r):
    return [r["size"], r["entropy"], r["is_pe"], *r["start_bytes"]]


def _v_norm(counts):
    c = np.asarray(counts, dtype=np.float32)
    return c / c.sum()


def _v_strings(r):
    div = float(r["printables"]) if r["printables"] > 0 else 1.0
    sc = np.zeros(len(_REGEX_IDX), dtype=np.float32)
    for k, v in r["string_counts"].items():
        sc[_REGEX_IDX[k]] = v
    return np.hstack([r["numstrings"], r["avlength"], r["printables"],
                      np.asarray(r["printabledist"]) / div, r["entropy"], sc]).astype(np.float32)


def _v_header(r):
    if not r:
        return np.zeros(74, dtype=np.float32)
    c, o, d = r["coff"], r["optional"], r["dos"]
    return np.hstack([
        c["timestamp"], c["number_of_sections"], c["number_of_symbols"],
        c["sizeof_optional_header"], c["pointer_to_symbol_table"],
        _MACHINE_IDX.get(c["machine"], 0), _SUBSYSTEM_IDX.get(o["subsystem"], 0),
        [o[k] for k, _ in _OPT_FIELDS],
        [ch in c["characteristics"] for ch in _IMAGE_CHARS],
        [ch in o["dll_characteristics"] for ch in _DLL_CHARS],
        [d[m] for m in _DOS_MEMBERS],
    ]).astype(np.float32)


def _v_section(r):
    if not r:
        return np.zeros(224, dtype=np.float32)
    secs = r["sections"]
    ent = [s["entropy"] for s in secs] + [r["overlay"]["entropy"]] + [0]
    sr = [s["size_ratio"] for s in secs] + [r["overlay"]["size_ratio"]] + [0]
    vr = [s["vsize_ratio"] for s in secs] + [0]
    general = [
        len(secs), sum(1 for s in secs if s["size"] == 0), sum(1 for s in secs if s["name"] == ""),
        sum(1 for s in secs if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]),
        sum(1 for s in secs if "MEM_WRITE" in s["props"]),
        max(ent), min(ent), max(sr), min(sr), max(vr), min(vr),
    ]
    return np.hstack([
        general,
        _hash_pairs([(s["name"], s["size"]) for s in secs], 50),
        _hash_pairs([(s["name"], s["vsize"]) for s in secs], 50),
        _hash_pairs([(s["name"], s["entropy"]) for s in secs], 50),
        _hash_strings([f"{s['name']}:{p}" for s in secs for p in s["props"]], 50),
        _hash_strings([r["entry"]], 10),
        r["overlay"]["size"], r["overlay"]["size_ratio"], r["overlay"]["entropy"],
    ]).astype(np.float32)


def _v_imports(r):
    if not r:
        return np.zeros(1282, dtype=np.float32)
    libs = list(set(l.lower() for l in r.keys()))
    imps = [lib.lower() + ":" + e for lib, el in r.items() for e in el]
    return np.hstack([[len(imps), len(libs)], _hash_strings(libs, 256, False),
                      _hash_strings(imps, 1024, False)]).astype(np.float32)


def _v_exports(r):
    if not r:
        return np.zeros(129, dtype=np.float32)
    return np.hstack([[128.0], _hash_strings(r, 128).astype(np.float32)]).astype(np.float32)


def _v_datadirs(r):
    f = np.zeros(34, dtype=np.float32)
    if not r:
        return f
    for i in range(1, len(r) - 1):
        idx = _DD_ORDER.index(r[i]["name"])
        f[2 * idx] = r[i]["size"]
        f[2 * idx + 1] = r[i]["virtual_address"]
    f[-2] = r[0]["has_relocs"]
    f[-1] = r[0]["has_dynamic_relocs"]
    return f


def _v_rich(r):
    if not r:
        return np.zeros(33, dtype=np.float32)
    pairs = [(str(r[i]), r[i + 1]) for i in range(0, len(r) - 1, 2)]
    return np.hstack([int(len(r) / 2), _hash_pairs(pairs, 32)]).astype(np.float32)


_AUTH_KEYS = ["num_certs", "self_signed", "empty_program_name", "no_countersigner", "parse_error",
              "chain_max_depth", "latest_signing_time", "signing_time_diff"]


def _v_auth(r):
    if not r:
        return np.zeros(8, dtype=np.float32)
    return np.array([r[k] for k in _AUTH_KEYS], dtype=np.float32)


def _v_warnings(r):
    ids = np.zeros(88, dtype=np.float32)
    if not r:
        return ids
    for w in r:
        ids[_WARNING_IDS[w]] = 1.0
    ids[87] = len(r)
    return ids


def vectorize(raw: dict) -> np.ndarray:
    parts = [
        np.asarray(_v_general(raw["general"]), dtype=np.float32),
        _v_norm(raw["histogram"]),
        _v_norm(raw["byteentropy"]),
        _v_strings(raw["strings"]),
        _v_header(raw["header"]),
        _v_section(raw["section"]),
        _v_imports(raw["imports"]),
        _v_exports(raw["exports"]),
        _v_datadirs(raw["datadirectories"]),
        _v_rich(raw["richheader"]),
        _v_auth(raw["authenticode"]),
        _v_warnings(raw["pefilewarnings"]),
    ]
    v = np.hstack(parts).astype(np.float32)
    assert v.shape[0] == FEATURE_DIM, v.shape
    return v


# --------------------------------------------------------------------------------------------
# Prediction
# --------------------------------------------------------------------------------------------
class NumpyForest:
    """Pure-numpy evaluator for a LightGBM binary GBDT exported by export_model.py.
    Numerical splits only ("<=" with missing_type None), which is how our model is trained."""

    def __init__(self, path: str):
        z = np.load(path, allow_pickle=False)
        self.feature = z["feature"].astype(np.int64)  # (T, N) split feature, -1 = padding
        self.threshold = z["threshold"]    # (T, N) float32 (rounded down: x <= thr is exact for float32 x)
        self.left = z["left"].astype(np.int64)   # (T, N) child: < N internal node, >= N leaf (N + leaf)
        self.right = z["right"].astype(np.int64)
        self.leaf_value = z["leaf_value"]  # (T, L) float64
        self.root = z["root"].astype(np.int64)
        self.depth = int(z["depth"])
        self.n_nodes = self.feature.shape[1]
        self.num_feature = int(z["meta_num_feature"])
        self._rows = np.arange(self.feature.shape[0])

    def raw_scores(self, X: np.ndarray) -> np.ndarray:
        """X: (n, F) float32 -> raw margins (n,)."""
        X = np.asarray(X, dtype=np.float32)
        if X.ndim == 1:
            X = X[None, :]
        n = X.shape[0]
        rows = self._rows[None, :]
        node = np.broadcast_to(self.root, (n, self.root.shape[0])).copy()
        sample = np.arange(n)[:, None]
        for _ in range(self.depth):
            active = node < self.n_nodes
            if not active.any():
                break
            idx = np.where(active, node, 0)
            f = self.feature[rows, idx]
            go_left = X[sample, np.maximum(f, 0)] <= self.threshold[rows, idx]
            nxt = np.where(go_left, self.left[rows, idx], self.right[rows, idx])
            node = np.where(active, nxt, node)
        return self.leaf_value[rows, node - self.n_nodes].sum(axis=1)

    def predict_many(self, X: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-self.raw_scores(X)))

    def predict(self, x: np.ndarray) -> float:
        return float(self.predict_many(x)[0])


_model = None


def _get_model():
    global _model
    if _model is None:
        if os.environ.get("PE_MODEL_USE_LIGHTGBM") == "1":
            import lightgbm  # optional
            booster = lightgbm.Booster(model_file=os.path.join(_HERE, "pe_model.txt"))
            _model = lambda v: float(booster.predict(v.reshape(1, -1))[0])  # noqa: E731
        else:
            forest = NumpyForest(_MODEL_NPZ)
            _model = forest.predict
    return _model


EXCEPTION_DIR_MAX = 32 * 1024 * 1024
_DIRS_NO_EXCEPTION = [i for i in range(16) if i != pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]


def _parse_pe(bytez: bytes):
    """pefile full parse, as in thrember. For files above EXCEPTION_DIR_MAX the x64 exception
    (UNWIND_INFO) directory is skipped: on big x64 binaries it is >70 % of the time and only feeds
    pefile-warning features (UNWIND_INFO), so those can differ from thrember on such files."""
    if len(bytez) <= EXCEPTION_DIR_MAX:
        return pefile.PE(data=bytez)
    pe = pefile.PE(data=bytez, fast_load=True)
    pe.parse_data_directories(directories=list(_DIRS_NO_EXCEPTION))
    pe.RICH_HEADER = None
    rich = pe.parse_rich_header()
    if rich:
        class RichHeader:
            pass
        pe.RICH_HEADER = RichHeader()
        pe.RICH_HEADER.checksum = rich.get("checksum", None)
        pe.RICH_HEADER.values = rich.get("values", None)
        pe.RICH_HEADER.key = rich.get("key", None)
        pe.RICH_HEADER.raw_data = rich.get("raw_data", None)
    return pe


def features_from_bytes(bytez: bytes):
    """Feature vector (float32, 2568) or None when the data is not a parsable PE file."""
    if len(bytez) < 64 or bytez[:2] != b"MZ":
        return None
    try:
        pe = _parse_pe(bytez)
    except Exception:  # PEFormatError, AttributeError and anything odd in malformed files
        return None
    try:
        return vectorize(raw_features(bytez, pe))
    except Exception:
        return None
    finally:
        pe.close()


def score_bytes(bytez: bytes):
    v = features_from_bytes(bytez)
    if v is None:
        return None
    return _get_model()(v)


def score_file(path) -> float | None:
    """Malicious score in [0, 1]; None if not a PE file, unreadable, or too large."""
    try:
        st = os.stat(path)
        if st.st_size < 64 or st.st_size > MAX_FILE_SIZE:
            return None
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return None
            f.seek(0)
            bytez = f.read()
    except OSError:
        return None
    return score_bytes(bytez)


if __name__ == "__main__":
    import sys
    for p in sys.argv[1:]:
        print(p, score_file(p))
