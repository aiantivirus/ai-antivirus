"""Содержимое zip-архива без распаковки на диск: файлы читаются в память и оцениваются теми же правилами.

Вредоносные вложения обычно приходят архивом: внутри программа, скрипт или ярлык. На диск ничего не пишется —
иначе сама проверка раскладывала бы вредоносные файлы по временной папке.
"""
import hashlib
import struct
import zipfile
from pathlib import PurePosixPath

from aiav.core import bases, ml, rules, scripts

MAX_ARCHIVE = 64 * (1 << 20)   # архив крупнее не разбирается: его оценивают хэш и правила YARA по файлу целиком
MAX_MEMBER = 32 * (1 << 20)
MAX_TOTAL = 128 * (1 << 20)
MAX_MEMBERS = 200
EXT = {".zip"}


def _has_signature(data):
    """Есть ли в программе встроенная подпись (каталог Security не пуст). Подлинность в памяти не проверить,
    поэтому подписанной программе из архива модель даёт не больше «подозрительно»."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        off = pe + 24 + (144 if magic == 0x20B else 128)
        return struct.unpack_from("<I", data, off + 4)[0] > 0
    except struct.error:
        return False


def member_reasons(name, data):
    """[(вес, причина)] и точное основание ("hash" | "eicar" | "") для одного файла из архива."""
    out, certain = [], ""
    ext = PurePosixPath(name.replace("\\", "/")).suffix.lower()
    sha = hashlib.sha256(data).hexdigest()
    if sha in rules.BAD_HASHES or (bases.BASES["hashes"] and bases.hash_in(bases.BASES["hashes"], sha)):
        out.append((10, "известный вредоносный файл"))
        certain = "hash"
    elif rules.EICAR_MARK in data[:4096]:
        out.append((10, "сигнатура тестового файла EICAR"))
        certain = "eicar"
    parts = name.lower().rsplit(".", 2)
    if len(parts) == 3 and "." + parts[1] in rules.DECOY_EXT and ext in rules.RUN_EXT:
        out.append((4, "двойное расширение: программа выдаёт себя за документ"))
    if bases.BASES["rules"] is not None:
        out.extend(bases.yara_data_reasons(bases.BASES["rules"], data))
    if ext in rules.SCRIPT_EXT and ext != ".lnk":
        text = data[:1 << 20].replace(b"\x00", b"").decode("latin-1", "ignore")
        out.extend(rules.text_rules(text))
        out.extend(scripts.script_rules(ext, text, len(data)))
    elif data[:2] == b"MZ":
        value = ml.pe_score_bytes(data)
        if value is not None:
            signed = _has_signature(data)
            if value >= ml.THREAT and not signed:
                out.append((6, f"статическая модель: строение файла как у вредоносных программ (оценка {value:.2f})"))
            elif value >= ml.SUSPICIOUS:
                out.append((3, f"статическая модель: файл похож на вредоносную программу (оценка {value:.2f})"))
    return out, certain


def zip_reasons(path, size):
    """[(вес, причина)] по содержимому архива и точное основание. Берётся самый тяжёлый файл внутри: архив
    опасен настолько, насколько опасно худшее в нём."""
    if size > MAX_ARCHIVE:
        return [], ""
    best, best_certain, encrypted = [], "", False
    try:
        with zipfile.ZipFile(path) as z:
            total = 0
            for info in z.infolist()[:MAX_MEMBERS]:
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    encrypted = True
                    continue
                if info.file_size > MAX_MEMBER or total + info.file_size > MAX_TOTAL:
                    continue
                try:
                    data = z.read(info)
                except Exception:   # повреждённая запись, неподдерживаемое сжатие
                    continue
                total += len(data)
                found, certain = member_reasons(info.filename, data)
                if sum(w for w, _ in found) > sum(w for w, _ in best):
                    short = info.filename.replace("\\", "/").rsplit("/", 1)[-1][:60]
                    best = [(w, f"в архиве «{short}»: {t}") for w, t in found]
                    best_certain = certain
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return [], ""
    if not best and encrypted:
        return [(1, "архив закрыт паролем: содержимое не проверить")], ""
    return best, best_certain
