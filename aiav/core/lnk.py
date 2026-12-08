"""Разбор ярлыков .lnk: куда ведёт, чем запускается, приманки под документ."""
import os
import re
from pathlib import Path

from aiav.core import rules


_LNK_RUN_RX = re.compile(r"\.(?:exe|com|scr|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|cpl|msi|msp|msc|dll|jar|"
                         r"chm|xll|docm|dotm|xlsm|xltm|xlam|pptm|ppam|url|appref-ms|settingcontent-ms|application|"
                         r"iso|img|vhd|vhdx|lnk|reg|inf|scf|sct|library-ms|search-ms)\b|powershell|"
                         r"mshta|rundll32|regsvr32|wscript|cscript|%comspec%|\bcmd\b", re.I)
_LNK_RES_RX = re.compile(r"[\w%\\.]*\.dll,-\d+", re.I)  # «shell32.dll,-21798»: подпись папки в ярлыке, не запуск
RECENT_PART = "\\microsoft\\windows\\recent\\"


def _lnk_parse(raw):
    """Разбор ярлыка по MS-SHLLINK: цели (LinkInfo, относительный путь, блок переменных окружения), строки последнего
    элемента IDList и аргументы. None — структура битая или выходит за файл."""
    import struct
    if len(raw) < 0x4C or raw[:4] != b"L\x00\x00\x00":
        return None
    flags = struct.unpack_from("<I", raw, 0x14)[0]
    pos, out = 0x4C, {"targets": [], "item": [], "args": ""}

    def cstr(off, wide):
        if wide:
            end = off
            while end + 1 < len(raw) and raw[end:end + 2] != b"\x00\x00":
                end += 2
            return raw[off:end].decode("utf-16-le", "ignore")
        end = raw.find(b"\x00", off)
        return raw[off:end if end >= 0 else len(raw)].decode("cp1251", "ignore")

    try:
        if flags & 0x1:  # HasLinkTargetIDList
            size = struct.unpack_from("<H", raw, pos)[0]
            end, i, last = pos + 2 + size, pos + 2, b""
            while i + 2 <= end:
                n = struct.unpack_from("<H", raw, i)[0]
                if n == 0:
                    break
                if n < 2 or i + n > end:
                    return None
                last, i = raw[i + 2:i + n], i + n
            for enc, shift in (("utf-16-le", 0), ("utf-16-le", 1), ("cp1251", 0)):
                out["item"] += [s for s in last[shift:].decode(enc, "ignore").split("\x00") if s.strip()]
            pos = end
        if flags & 0x2:  # HasLinkInfo
            size, hsize, lflags, _vol, lbp, _net, suf = struct.unpack_from("<7I", raw, pos)
            if size < hsize or pos + size > len(raw):
                return None
            base, tail = cstr(pos + lbp, False) if lflags & 1 and lbp else "", cstr(pos + suf, False) if suf else ""
            if hsize >= 0x24:
                lbpu, sufu = struct.unpack_from("<2I", raw, pos + 0x1C)
                base = cstr(pos + lbpu, True) if lflags & 1 and lbpu else base
                tail = cstr(pos + sufu, True) if sufu else tail
            if base or tail:
                out["targets"].append(base + tail)
            pos += size
        wide = bool(flags & 0x80)
        for bit, key in ((0x4, ""), (0x8, "rel"), (0x10, ""), (0x20, "args"), (0x40, "")):
            if flags & bit:
                n = struct.unpack_from("<H", raw, pos)[0]
                pos += 2
                s = raw[pos:pos + n * (2 if wide else 1)].decode("utf-16-le" if wide else "cp1251", "ignore")
                pos += n * (2 if wide else 1)
                if key == "rel":
                    out["targets"].append(s)
                elif key == "args":
                    out["args"] = s
        while pos + 8 <= len(raw):  # ExtraData
            bsize, sig = struct.unpack_from("<2I", raw, pos)
            if bsize < 8 or pos + bsize > len(raw):
                break
            if sig == 0xA0000001 and bsize >= 0x314:  # EnvironmentVariableDataBlock
                for t in (cstr(pos + 8 + 260, True), cstr(pos + 8, False)):
                    if t:
                        out["targets"].append(t)
            pos += bsize
    except struct.error:
        return None
    return out


def lnk_to_document(path):
    """Ярлык «фото.jpg.lnk», который Windows сама кладёт в «Недавние»: внутри — путь к тому самому документу и ни одной
    программы. Такой ярлык не маскировка. Рецензия 0.2.7, P1 №2: послабление действует только в папке Recent, ярлык
    меньше 64 КБ и разбирается по структуре — каждая цель (LinkInfo, относительный путь, блок переменных окружения,
    последний элемент IDList) оканчивается ровно на имя документа, аргументов нет, программ и команд внутри нет."""
    p = Path(path)
    if p.suffix.lower() != ".lnk":
        return False
    try:
        size = p.stat().st_size
        if size >= 1 << 16:
            return False
        with open(p, "rb") as f:
            raw = f.read(1 << 16)
    except OSError:
        return False
    if not raw:  # пустой файл ничего не запускает: «Недавние» оставляют такие после сбоя
        return True
    if RECENT_PART not in os.path.normpath(str(p)).lower():
        return False
    info = _lnk_parse(raw)
    if info is None or info["args"].strip():
        return False
    doc = p.stem.lower()  # «фото.jpg»
    if "." + doc.rsplit(".", 1)[-1] not in rules.DECOY_EXT:
        return False
    names = [re.split(r"[\\/]", t.strip().lower())[-1] for t in info["targets"]]
    if not names or any(n != doc for n in names):
        return False
    item = "\x00".join(info["item"]).lower()  # строки последнего элемента IDList: короткое и длинное имя файла
    if item and (doc not in item or re.search(re.escape(doc) + r"\.\w", item)):
        return False
    texts = [_LNK_RES_RX.sub("", t.lower()) for t in (raw.decode("utf-16-le", "ignore"), raw.decode("cp1251", "ignore"),
                                                       raw[1:].decode("utf-16-le", "ignore"))]
    return not any(_LNK_RUN_RX.search(t) for t in texts)
