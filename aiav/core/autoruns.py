"""Автозагрузка: сбор записей (реестр, папки, Планировщик), сравнение с эталоном, находки."""
import hashlib
import json
import os
import re
import subprocess
import winreg
from pathlib import Path

from aiav.core import journal, owners, paths, places, rules, scan, signature


BASELINE = paths.DATA / "autoruns-baseline.json"


# ---------------------------------------------------------------- автозагрузка

def startup_dirs():
    out = []
    for var in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(var)
        if base:
            out.append(Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    return out


def collect_autoruns():
    """Словарь «место -> команда» по реестру, папкам автозагрузки и Планировщику задач."""
    items = {}
    sub = r"Software\Microsoft\Windows\CurrentVersion"
    views = [(winreg.HKEY_CURRENT_USER, "HKCU", 0), (winreg.HKEY_LOCAL_MACHINE, "HKLM", winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, "HKLM32", winreg.KEY_WOW64_32KEY)]
    for hive, label, view in views:
        for key in ("Run", "RunOnce"):
            try:
                with winreg.OpenKey(hive, sub + "\\" + key, 0, winreg.KEY_READ | view) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items[f"Реестр {label}\\{key}\\{name}"] = str(value)
                        i += 1
            except OSError:
                pass
    for d in startup_dirs():
        if d.is_dir():
            for f in d.iterdir():
                if f.is_file() and f.name.lower() != "desktop.ini":
                    try:
                        digest = _file_digest(f)  # тот же отпечаток, что проверяет autorun_disable
                    except OSError:
                        digest = "?"
                    items[f"Папка автозагрузки\\{f.name}"] = f"{f} [{digest}]"
    ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-ScheduledTask | ForEach-Object { "
          "[pscustomobject]@{n=$_.TaskPath+$_.TaskName; a=(($_.Actions | ForEach-Object { "
          "\"$($_.Execute) $($_.Arguments)\" }) -join ' ; ')} } | ConvertTo-Json -Compress")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                             timeout=90, creationflags=0x08000000).stdout.decode("utf-8", "ignore").strip()
        tasks = json.loads(out) if out else []
        if isinstance(tasks, dict):
            tasks = [tasks]
        for t in tasks:
            items["Задача " + t["n"]] = (t.get("a") or "").strip()
    except Exception as e:
        journal.log("error", where="tasks", error=str(e))
    return items


def diff_autoruns(current, baseline):
    """Список строк: статус new | changed | removed | same, плюс причины подозрения."""
    rows = []
    for key in sorted(set(current) | set(baseline or {})):
        cur, old = current.get(key), (baseline or {}).get(key)
        if baseline is None or cur == old:
            status = "same"
        elif old is None:
            status = "new"
        elif cur is None:
            status = "removed"
        else:
            status = "changed"
        value = cur if cur is not None else old
        hits, _ = rules.command_rules(value)
        low = value.lower()
        if "\\appdata\\local\\temp\\" in low or "\\windows\\temp\\" in low:
            hits.append((3, "запуск из временной папки"))
        rows.append({"key": key, "value": value, "status": status, "reasons": [t for _, t in hits],
                     "score": sum(w for w, _ in hits)})
    return rows


def load_baseline():
    try:
        return json.loads(BASELINE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_baseline(items):
    BASELINE.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    journal.log("baseline", entries=len(items))


# ---- автозагрузка всех пользователей: для службы, без запуска других программ

SCRIPT_HOSTS = ("wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe",
                "regsvr32.exe")
_LNK_RX = re.compile(r"[A-Za-z]:\\[\x20-\x7e\u0400-\u04ff]{2,240}?\.(?:exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta)",
                     re.I)
_file_cache = {}


def _by_file(path, make):
    """Значение, вычисленное по файлу; пересчитывается, только когда файл изменился. None — файл не прочитан."""
    try:
        st = os.stat(path)
        mark = (st.st_mtime_ns, st.st_size)
        hit = _file_cache.get(str(path))
        if not hit or hit[0] != mark:
            if len(_file_cache) > 5000:
                _file_cache.clear()
            hit = _file_cache[str(path)] = (mark, make(path))
        return hit[1]
    except OSError:
        return None


def task_command(path):
    """Команды задачи Планировщика из её файла в System32\\Tasks."""
    import html
    with open(path, "rb") as f:
        raw = f.read(1 << 18)
    text = raw.decode("utf-16", "ignore") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "ignore")
    acts = []
    for block in re.findall(r"<Exec>(.*?)</Exec>", text, re.S):
        c = re.search(r"<Command>(.*?)</Command>", block, re.S)
        a = re.search(r"<Arguments>(.*?)</Arguments>", block, re.S)
        acts.append(((html.unescape(c.group(1)) if c else "") + " " + (html.unescape(a.group(1)) if a else "")).strip())
    acts += ["COM " + c for c in re.findall(r"<ClassId>(.*?)</ClassId>", text)]
    return " ; ".join(acts)


def _file_digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read(1 << 22)).hexdigest()[:16]


def _file_digests(path):
    """За одно чтение: отпечаток снимка автозагрузки (_file_digest, первые 4 МБ) и полный SHA-256."""
    full, head, n = hashlib.sha256(), hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            full.update(chunk)
            if n < 1 << 22:
                head.update(chunk[:(1 << 22) - n])
            n += len(chunk)
    return head.hexdigest()[:16], full.hexdigest()


def system_autoruns():
    """Автозагрузка всего ПК глазами службы: реестр системы и вошедших пользователей, папки автозагрузки всех
    профилей, файлы задач Планировщика.

    Возвращает (записи «место -> команда», загруженные разделы пользователей, места, которые не удалось прочитать)."""
    items, scopes, unread = {}, set(), set()
    sub = r"Software\Microsoft\Windows\CurrentVersion"
    views = [(winreg.HKEY_LOCAL_MACHINE, "", "HKLM", winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, "", "HKLM32", winreg.KEY_WOW64_32KEY)]
    homes = owners.profiles()[0]
    i = 0
    while True:
        try:
            sid = winreg.EnumKey(winreg.HKEY_USERS, i)
        except OSError:
            break
        i += 1
        if sid.startswith("S-1-5-21-") and not sid.endswith("_Classes"):
            label = "HKU\\" + (homes[sid].name if sid in homes else owners._user_name(sid))
            scopes.add(label)
            views.append((winreg.HKEY_USERS, sid + "\\", label, 0))
    for hive, prefix, label, view in views:
        for key in ("Run", "RunOnce"):
            try:
                with winreg.OpenKey(hive, prefix + sub + "\\" + key, 0, winreg.KEY_READ | view) as k:
                    n = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, n)
                        except OSError:
                            break
                        items[f"Реестр {label}\\{key}\\{name}"] = str(value)
                        n += 1
            except OSError:
                pass
    tail = Path("AppData") / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    dirs = [(home.name, home / tail) for home in homes.values()]
    dirs.append(("все", Path(os.environ.get("PROGRAMDATA", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" /
                 "Programs" / "Startup"))
    for who, d in dirs:
        try:
            names = [e.name for e in os.scandir(d) if e.is_file() and e.name.lower() != "desktop.ini"]
        except OSError:
            continue
        for name in names:
            key = f"Папка автозагрузки ({who})\\{name}"
            digest = _by_file(d / name, _file_digest)
            if digest is None:
                unread.add(key)
            else:
                items[key] = f"{d / name} [{digest}]"
    tasks = Path(os.environ.get("WINDIR", "C:\\Windows")) / "System32" / "Tasks"
    for root, _, files in os.walk(tasks, onerror=lambda e: None):
        for name in files:
            f = os.path.join(root, name)
            key = "Задача " + f[len(str(tasks)):]
            cmd = _by_file(f, task_command)
            if cmd is None:
                unread.add(key)
            else:
                items[key] = cmd
    return items, scopes, unread


def command_exe(cmd):
    """Полный путь программы из командной строки или '': кавычки, пробелы в пути без кавычек, имя без папки."""
    cmd = os.path.expandvars(cmd.strip())
    m = re.match(r'"([^"]+)"', cmd)
    if m:
        cands = [m.group(1)]
    else:
        parts = cmd.split(" ")
        cands = [" ".join(parts[:i]) for i in range(1, min(len(parts), 12) + 1)]
    for c in cands:
        if re.match(r"[A-Za-z]:\\", c):
            for name in (c, c + ".exe"):
                if os.path.isfile(name):
                    return os.path.normpath(name)
    if cands and cands[0] and not re.search(r"[\\/:]", cands[0]):
        import shutil
        return shutil.which(cands[0]) or ""
    return ""


def autorun_finding(key, value, status):
    """Находка по новой или изменённой записи автозагрузки. Уровень info — запись выглядит обычной: о ней
    сообщается спокойно, тревога — только когда есть причины."""
    hits, decoded = rules.command_rules(value)
    low = value.lower()
    if "\\appdata\\local\\temp\\" in low or "\\windows\\temp\\" in low:
        hits.append((3, "запуск из временной папки"))
    exe = ""
    if key.startswith("Папка автозагрузки"):
        exe = value.rsplit(" [", 1)[0]
        if exe.lower().endswith(".lnk"):  # цель ярлыка ищется прямо в его содержимом
            try:
                with open(exe, "rb") as f:
                    raw = f.read(1 << 16)
                m = _LNK_RX.search(raw.decode("utf-16-le", "ignore")) or _LNK_RX.search(raw.decode("cp1251", "ignore"))
            except OSError:
                m = None
            if m:
                exe = m.group(0)
                value += "\nЦель ярлыка: " + exe
            else:
                exe = ""
                hits.append((3, "ярлык с неизвестной целью"))
    elif not value.startswith("COM "):
        exe = command_exe(value.split(" ; ")[0])
        if value.strip() and not exe:
            hits.append((1, "программа записи не найдена на диске"))
    if exe:
        el = exe.lower()
        windir = os.environ.get("WINDIR", "C:\\Windows").lower() + "\\"
        if os.path.basename(el) in SCRIPT_HOSTS:
            hits.append((3, "запуск через интерпретатор команд или скриптов"))
        elif os.path.splitext(el)[1] in rules.SCRIPT_EXT:
            hits.append((3, "в автозагрузке скрипт, а не программа"))
        elif not el.startswith(windir) or el.startswith(windir + "temp\\"):
            if places.risky_path(el):
                hits.append((2, "программа лежит в папке пользователя или во временной"))
            if signature.signed_cached(exe) is False:
                hits.append((2, "нет цифровой подписи"))
    score = sum(w for w, _ in hits)
    level = scan._level(score)
    title = "новая запись автозагрузки" if status == "new" else "запись автозагрузки изменена"
    return {"path": key, "level": "info" if level == "clean" else level, "score": score,
            "reasons": [title] + [t for _, t in hits], "kind": "автозагрузка", "exe": exe,
            "text": value + ("\nРаскодированная команда: " + decoded[:1500] if decoded else "")}


def autoruns_step(state, items, scopes, unread=()):
    """Сравнивает автозагрузку с прошлым разом: (новое состояние, находки по новым и изменённым записям).

    Первый раз — исходный список без находок. Записи пользователя, чей раздел реестра сейчас не загружен
    (он вышел из Windows), и места, которые не удалось прочитать, остаются как были: иначе каждый вход
    в систему выглядел бы как пачка новых записей."""
    if not state:
        return {"items": dict(items), "scopes": sorted(scopes)}, []

    def scope(key):
        m = re.match(r"Реестр (HKU\\[^\\]+)\\", key)
        return m.group(1) if m else ""

    old, seen = state["items"], set(state["scopes"])
    merged = dict(items)
    for k, v in old.items():
        if k not in items and (k in unread or (scope(k) and scope(k) not in scopes)):
            merged[k] = v
    rows = []
    for k, v in items.items():
        if scope(k) and scope(k) not in seen:
            continue  # пользователь вошёл впервые: его записи — исходный список
        if k not in old or old[k] != v:
            rows.append(autorun_finding(k, v, "new" if k not in old else "changed"))
    return {"items": merged, "scopes": sorted(seen | set(scopes))}, rows
