"""Сканер: проверка файла и папок, факты о файле для модели, смягчение шумных правил YARA."""
import hashlib
import math
import os
import re
import struct
import time
import winreg
from pathlib import Path

from aiav.core import archive, autoruns, bases, exclusions, journal, lnk, ml, paths, places, rules, scripts, signature


# Наборы YARA, которые описывают приёмы (упаковщик, обфускатор, строки утилиты), а не конкретный вредонос:
# на подписанных программах они дают почти одни ложные тревоги (choco.exe, Octo Browser, установщики MSI).
NOISY_YARA_RX = re.compile(r"(_auto$|indicator|_tool_|fuscat|packer|packed|_pua_|_susp|generic)", re.I)
# Правила-признаки, которые узнают безвредную деталь обычных программ, а не инструмент нападения. Список — только по
# замерам на настоящих машинах: остальные «…_TOOL_…» (Mimikatz, Sliver, Chisel, Rubeus, EternalBlue) на файле без
# подписи остаются угрозой.
BENIGN_TOOL_YARA = ("INDICATOR_TOOL_UAC_NSISUAC",)  # плагин UAC установщиков NSIS: ns*.tmp\UAC.dll


def _clean_fact(text):
    """Факт из подписи или пути не должен ломать разметку запроса: без переводов строк и угловых скобок."""
    return re.sub(r"[\r\n<>]+", " ", str(text)).strip()[:120]


def file_facts(path, sig=None, size=None):
    """Проверенные антивирусом факты о файле (не текст файла): подпись и подписант, расположение, размер."""
    if sig is None:
        sig = signature.signature_info(path)
    if sig["signed"]:
        how = {"file": "встроенная", "package": "подписью пакета приложения"}.get(sig["kind"], "по каталогу Windows")
        who = f", подписант «{_clean_fact(sig['signer'])}»" if sig["signer"] else ""
        facts = [f"Цифровая подпись: действительная, {how}{who}"]
    elif sig["signed"] is False:
        facts = ["Цифровая подпись: нет"]
    else:
        facts = ["Цифровая подпись: проверить не удалось"]
    facts.append("Расположение: " + places.place_of(path))
    if size is None:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = None
    if size is not None:
        facts.append(f"Размер: {max(1, size // 1024)} КБ")
    return facts


YARA_STRONG = " (сильное правило)"


def microsoft_signed(sig):
    return bool(sig and sig.get("signed") and (sig.get("kind") == "catalog"
                                               or str(sig.get("signer", "")).lower().startswith("microsoft ")))


def soften_yara(weight, text, sig):
    """Срабатывание YARA на файле с действительной подписью. Подпись проверяется без отзыва, поэтому украденный и
    отозванный сертификат тоже «действительный» (рецензия 0.2.7, P1 №3):
    - сильное правило (score ≥ 75) конкретного семейства остаётся полным, если подписант не Microsoft и не каталог
      Windows; сильное правило из шумного набора (приём, упаковщик) — не больше 3: подозрение, а не угроза;
    - слабые правила: шумные весят 1, остальные не больше 3. Хэш-база этого не касается."""
    rule = text.split("YARA: ", 1)[-1]
    if not sig or not sig.get("signed"):
        # Плагин UAC установщиков NSIS получал по правилу-признаку «угрозу» (журналы службы, 12.2026). Без подписи такое
        # совпадение — подозрение; метка сильного правила снимается, чтобы находку могла разобрать модель.
        if weight > 3 and any(name in rule.upper() for name in BENIGN_TOOL_YARA):
            return 3, text.replace(YARA_STRONG, "") + " (правило узнаёт деталь установщика, а не вредоносное семейство)"
        return weight, text
    noisy, strong, ms = bool(NOISY_YARA_RX.search(rule.replace(YARA_STRONG, ""))), YARA_STRONG in text, microsoft_signed(sig)
    if strong and not noisy and not ms:
        return weight, text
    cap = 1 if noisy and (ms or not strong) else 3
    if weight <= cap:
        return weight, text
    return cap, text + " (файл подписан, вес снижен)"


def entropy(buf):
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def pe_image_end(head):
    """Где кончается образ PE (заголовки и секции) по таблице секций; None — заголовок не разобрать. Дальше лежат
    приложенные данные: у установщика это архив с программой, и по ним «упакованность» самого файла не судится."""
    try:
        lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if head[lfanew:lfanew + 4] != b"PE\0\0":
            return None
        count, = struct.unpack_from("<H", head, lfanew + 6)
        opt, = struct.unpack_from("<H", head, lfanew + 20)
        table = lfanew + 24 + opt
        end = table + 40 * count
        for i in range(count):
            raw_size, raw_ptr = struct.unpack_from("<II", head, table + 40 * i + 16)
            if raw_size:
                end = max(end, raw_ptr + raw_size)
        return end
    except struct.error:
        return None


def is_finding(r):
    """Находка — только подозрительное или угроза; ошибка чтения находкой не является, но и «чисто» не значит."""
    return r.get("level") in ("suspicious", "threat")


def scan_file(path, stop=None):
    """Возвращает словарь с оценкой: level = clean | suspicious | threat | error (файл не удалось прочитать)."""
    path = Path(path)
    res = {"path": str(path), "sha256": "", "score": 0, "level": "clean", "reasons": []}

    def add(weight, text):
        res["score"] += weight
        res["reasons"].append(text)

    ext = path.suffix.lower()
    parts = path.name.lower().rsplit(".", 2)
    if len(parts) == 3 and "." + parts[1] in rules.DECOY_EXT and ext in rules.RUN_EXT and not lnk.lnk_to_document(path):
        add(4, "двойное расширение: программа выдаёт себя за документ")
    if ext not in rules.SCAN_EXT:
        return _finish(res)
    try:
        size = path.stat().st_size
        h = hashlib.sha256()
        head = b""
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                if not head:
                    head = chunk
                h.update(chunk)
                if stop is not None and stop.is_set():
                    res.update(level="error", error="проверка остановлена", stopped=True)
                    return res
        res["sha256"] = h.hexdigest()
    except OSError as e:
        res.update(level="error", error=str(e))
        return res

    # certain — точное основание, а не оценка: по нему режим «сам» (aiav.core.respond) действует без человека
    if res["sha256"] in rules.BAD_HASHES:
        add(10, "известный вредоносный файл: " + rules.BAD_HASHES[res["sha256"]])
        res["certain"] = "hash"
    elif rules.EICAR_MARK in head[:4096]:
        add(10, "сигнатура тестового файла EICAR")
        res["certain"] = "eicar"
    elif bases.BASES["hashes"] and bases.hash_in(bases.BASES["hashes"], res["sha256"]):
        add(10, "известный вредоносный файл (хэш-база)")
        res["certain"] = "hash"
    sig = None
    if ext not in rules.SCRIPT_EXT and (head[:2] == b"MZ" or ext == ".msi"):
        sig = signature.signature_info(path)
        res["facts"] = file_facts(path, sig, size)
    if bases.BASES["rules"] is not None and size <= 64 * (1 << 20):
        for w, t in bases.yara_reasons(bases.BASES["rules"], path):
            add(*soften_yara(w, t, sig))

    if ext in rules.SCRIPT_EXT:
        text = head.replace(b"\x00", b"").decode("latin-1", "ignore")
        for w, t in rules.text_rules(text):
            add(w, t)
        found = scripts.script_rules(ext, text, size)
        # скрипты самой Windows подписаны по каталогу и тоже запускают PowerShell: подпись проверяется, только
        # когда эвристика сработала, поэтому обычная проверка на неё время не тратит
        if found and signature.signature_info(path)["signed"] is not True:
            for w, t in found:
                add(w, t)
    elif ext in archive.EXT:
        found, certain = archive.zip_reasons(path, size)
        for w, t in found:
            add(w, t)
        if certain and "certain" not in res:
            res["certain"] = certain
    elif head[:2] == b"MZ":
        installed = False
        if sig["signed"] is False and signature.own_build(res["sha256"]):
            res["facts"] = res.get("facts", []) + ["Собственная сборка AI Antivirus (отпечаток из манифеста установки)"]
        elif sig["signed"] is False and places.is_ngen(path):
            res["facts"] = res.get("facts", []) + ["Предкомпилированная сборка .NET (NGen): Windows создаёт их без подписи"]
        elif sig["signed"] is False and places.installed_program(path):
            # многие открытые программы (Git for Windows, MSYS2) не подписывают свои файлы; в Program Files их
            # кладёт установщик с правами администратора, поэтому слабые признаки здесь находки не дают —
            # остаются правила YARA, хэши и уверенная оценка модели
            installed = True
            res["facts"] = res.get("facts", []) + ["Файл установленной программы (Program Files, владелец — "
                                                   "администраторы): отсутствие подписи и энтропия не учитываются"]
        elif sig["signed"] is False:
            add(1, "нет цифровой подписи")
            if places.risky_path(path):
                add(1, "лежит во временной или пользовательской папке")
            image = head[:pe_image_end(head) or len(head)]
            if size > 4096 and len(image) > 4096 and entropy(image) > 7.3:
                add(2, "упакован или зашифрован (высокая энтропия)")
        if sig["signed"] is not True and not signature.own_build(res["sha256"]) and not places.is_ngen(path):
            # модель смотрит только программы без действительной подписи: подписанные оценивают правила и хэши,
            # а полная проверка диска не тратит на них время
            value = ml.pe_score(path, size)
            if value is not None:
                res["ml"] = round(value, 4)
                if value >= ml.THREAT:
                    add(6, f"статическая модель: строение файла как у вредоносных программ (оценка {value:.2f})")
                elif value >= ml.SUSPICIOUS and not installed:
                    add(3, f"статическая модель: файл похож на вредоносную программу (оценка {value:.2f})")
    return _finish(res)


_excluded_logged = set()


def _finish(res):
    """Ставит вердикт. Находка из списка исключений не показывается, но один раз пишется в журнал."""
    res["level"] = _level(res["score"])
    if res["level"] != "clean" and exclusions.is_excluded(res["path"], res["sha256"]):
        mark = (res["path"].lower(), res["sha256"])
        if mark not in _excluded_logged:
            _excluded_logged.add(mark)
            journal.log("excluded", path=res["path"], level=res["level"], sha256=res["sha256"], reasons=res["reasons"])
        res["excluded_level"] = res["level"]
        res["level"] = "clean"
    return res


def _level(score):
    return "threat" if score >= 6 else "suspicious" if score >= 3 else "clean"


def _link_dir(path):
    """Junction или символическая ссылка на папку: по ним обход не идёт. «Application Data» в профиле — junction
    на сам AppData\\Local, и обход по нему ходил по кругу, находя те же файлы по семь раз."""
    try:
        return os.path.islink(path) or os.path.isjunction(path)
    except OSError:
        return True


def iter_files(targets):
    """Файлы в целях проверки. Внутри папок ссылки на другие папки не раскрываются: их содержимое проверяется по
    настоящему пути (другие диски полная проверка берёт сама), а петли не бывает."""
    skip = str(paths.DATA).lower()
    for t in targets:
        t = Path(t)
        if t.is_file():
            yield t
        elif t.is_dir():
            for root, dirs, files in os.walk(t, onerror=lambda e: None):
                if root.lower().startswith(skip):
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if not _link_dir(os.path.join(root, d))]
                for name in files:
                    yield Path(root) / name


DRIVE_FIXED = 3


def full_targets():
    """Полная проверка: корни всех постоянных дисков. Сетевые, съёмные и оптические не входят: их человек проверяет
    сам кнопкой «Папка…» — так полная проверка не уходит на чужой сервер и не зависает на пустом приводе."""
    import ctypes
    import string
    kernel = ctypes.windll.kernel32
    mask = kernel.GetLogicalDrives()
    roots = [f"{letter}:\\" for i, letter in enumerate(string.ascii_uppercase) if mask >> i & 1]
    return [Path(r) for r in roots if kernel.GetDriveTypeW(r) == DRIVE_FIXED]


def quick_targets():
    home = Path(os.environ.get("USERPROFILE", ""))
    cand = [home / "Downloads", home / "Desktop", Path(os.environ.get("TEMP", ""))] + autoruns.startup_dirs()
    return [p for p in cand if p and p.is_dir()]


PROFILES_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def service_targets(named=False):
    """Папки для службы: «Загрузки», рабочий стол, временная папка и автозагрузка каждого пользователя ПК.
    named=True — все названные папки, включая временно отсутствующие (по ним служба решает, что снять со слежения)."""
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILES_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                sid = winreg.EnumKey(k, i)
                if not sid.startswith("S-1-5-21-"):
                    continue  # служебные учётные записи
                with winreg.OpenKey(k, sid) as p:
                    home = Path(os.path.expandvars(winreg.QueryValueEx(p, "ProfileImagePath")[0]))
                out += [home / "Downloads", home / "Desktop", home / "AppData" / "Local" / "Temp",
                        home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"]
    except OSError:
        pass
    windir = Path(os.environ.get("WINDIR", "C:\\Windows"))
    out += [windir / "Temp", Path(os.environ.get("PROGRAMDATA", "C:\\ProgramData")) / "Microsoft" / "Windows" /
            "Start Menu" / "Programs" / "Startup"]
    # временная папка и «Загрузки», перенесённые пользователем (TEMP=D:\Temp): слежение рекурсивное, поэтому
    # папку внутри уже охваченной не добавляем
    known = [os.path.normpath(str(p)).lower().rstrip("\\") + "\\" for p in out]
    for d in places.moved_hot_dirs():
        if not any(d.startswith(k) for k in known):
            out.append(Path(d))
            known.append(d)
    return out if named else [p for p in out if os.path.isdir(p)]  # os.path.isdir не падает на папке без доступа


def scan_paths(targets, on_progress=None, stop=None):
    rules.load_bad_hashes()
    started = time.time()
    found, total, errors, samples, stopped = [], 0, 0, [], False
    for f in iter_files(targets):
        if stop is not None and stop.is_set():
            stopped = True
            break
        r = scan_file(f, stop)
        if r.get("stopped"):
            stopped = True
            break
        total += 1
        if r["level"] == "error":
            errors += 1
            if len(samples) < 5:
                samples.append([r["path"], r["error"]])
            if errors <= 50:
                journal.log("scan_error", path=r["path"], error=r["error"])
        elif is_finding(r):
            found.append(r)
            journal.log("detect", path=r["path"], level=r["level"], score=r["score"], sha256=r["sha256"],
                reasons=r["reasons"])
        if on_progress and (total % 25 == 0 or is_finding(r)):
            on_progress(total, str(f), r if is_finding(r) else None)
    summary = {"files": total, "threats": sum(r["level"] == "threat" for r in found),
               "suspicious": sum(r["level"] == "suspicious" for r in found),
               "errors": errors, "error_samples": samples, "stopped": stopped,
               "seconds": round(time.time() - started, 1)}
    journal.log("scan", targets=[str(t) for t in targets], **summary)
    return found, summary
