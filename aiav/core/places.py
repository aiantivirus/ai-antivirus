"""Где лежит файл: рискованные и системные папки, перенесённые TEMP/Downloads, NGen."""
import ctypes
import os
import re
import time
import winreg

from aiav.core import acl, quarantine, scan


# Папки, куда может писать обычная программа. Шаблоны по пути, а не по переменным среды:
# служба работает от имени системы и должна узнавать папки любого пользователя.
RISKY_RX = re.compile(r"^[a-z]:\\(users\\[^\\]+\\(appdata\\roaming|appdata\\local\\temp|downloads)|users\\public"
                      r"|programdata|windows\\temp)\\", re.I)
HOT_RX = re.compile(r"^[a-z]:\\(users\\[^\\]+\\(appdata\\local\\temp|downloads)|windows\\temp)\\", re.I)
_moved_dirs = None


def moved_hot_dirs():
    """Перенесённые временные папки и «Загрузки» текущего пользователя (например, TEMP=D:\\Temp): шаблоны выше
    знают только места по умолчанию. Слишком широкие пути — корень диска, Windows, Program Files, корень
    профиля — не берутся, чтобы не объявить подозрительным всё подряд."""
    global _moved_dirs
    if _moved_dirs is not None and time.time() - _moved_dirs[0] < 300:
        return _moved_dirs[1]
    home = os.environ.get("USERPROFILE", "")
    cands = [(os.environ.get("TEMP"), home), (os.environ.get("TMP"), home)]
    cands += _user_moved(winreg.HKEY_CURRENT_USER, None)
    try:  # служба работает от имени системы: берёт папки каждого вошедшего пользователя из его раздела реестра
        with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
            for i in range(winreg.QueryInfoKey(users)[0]):
                sid = winreg.EnumKey(users, i)
                if sid.startswith("S-1-5-21-") and not sid.endswith("_Classes"):
                    cands += _user_moved(winreg.HKEY_USERS, sid)
    except OSError:
        pass
    out = {p + "\\" for p in (_narrow_dir(c, h) for c, h in cands) if p}
    _moved_dirs = (time.time(), tuple(sorted(out)))
    return _moved_dirs[1]


def _user_moved(root, sid):
    """[(путь, профиль)] TEMP, TMP и «Загрузки» из раздела пользователя; %USERPROFILE% берётся из его профиля, а не из
    своего окружения."""
    home = None if sid else os.environ.get("USERPROFILE", "")
    if sid:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, scan.PROFILES_KEY + "\\" + sid, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as p:
                home = os.path.expandvars(winreg.QueryValueEx(p, "ProfileImagePath")[0])
        except OSError:
            return []
    out = []
    for sub, names in (("Environment", ("TEMP", "TMP")),
                       (r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                        ("{374DE290-123F-4565-9164-39C4925E467B}",))):  # FOLDERID_Downloads
        try:
            with winreg.OpenKey(root, (sid + "\\" + sub) if sid else sub) as k:
                for n in names:
                    try:
                        v = str(winreg.QueryValueEx(k, n)[0])
                    except OSError:
                        continue
                    if sid:
                        v = re.sub(r"%USERPROFILE%", lambda m: home, v, flags=re.I)
                    else:
                        v = os.path.expandvars(v)
                    out.append((v, home))
        except OSError:
            pass
    return out


def _link_or_missing(p):
    """Нет папки, или в цепочке пути есть ссылка или точка соединения (junction). Рецензия 0.2.7, P2 №2: служба
    от имени системы открыла бы папку сквозь ссылку, и находки из чужой папки достались бы этому пользователю."""
    return not os.path.isdir(p) or quarantine._through_link(p) is not None


_PROFILE_RX = re.compile(r"^[a-z]:\\users\\[^\\]+(?=\\|$)")


def _narrow_dir(c, home=None):
    """Путь папки в нижнем регистре или '' — если он слишком широк для правила «временная папка», ведёт сквозь ссылку
    или в профиль другого пользователя (home — профиль того, чья это настройка)."""
    if not c or "%" in c:
        return ""
    low = os.path.normpath(c).lower()
    prof = _PROFILE_RX.match(low)
    if prof and home and prof.group(0) != os.path.normpath(home).lower().rstrip("\\"):
        return ""
    if _link_or_missing(low.rstrip("\\")):
        return ""
    windir = os.path.normpath(os.environ.get("WINDIR", "C:\\Windows")).lower()
    wide = {windir} | {os.path.normpath(os.environ.get(v, "")).lower()
                       for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE") if os.environ.get(v)}
    p = os.path.normpath(c).lower().rstrip("\\")
    parts = p.split("\\")
    if len(parts) < 2 or not re.match(r"^[a-z]:$", parts[0]) or p in wide:
        return ""
    if p.startswith(windir + "\\") and not (p + "\\").startswith(windir + "\\temp\\"):
        return ""
    if len(parts) <= 3 and parts[1] == "users":
        return ""  # C:\Users или корень профиля
    return p


def hot_path(path):
    """Временная папка или «Загрузки», включая перенесённые."""
    low = str(path).lower()
    return bool(HOT_RX.match(low)) or low.startswith(moved_hot_dirs())


def risky_path(path):
    """Временная или пользовательская папка, включая перенесённые временную и «Загрузки»."""
    low = str(path).lower()
    return bool(RISKY_RX.match(low)) or low.startswith(moved_hot_dirs())


_sysdirs = {}


def windows_dirs():
    """Настоящие папка Windows и Program Files этого ПК: из Windows API и HKLM, а не из окружения процесса и не по
    шаблону «любой диск:\\Windows» (рецензия 0.2.7, P1 №1: ISO или флешка с E:\\Windows\\System32 не «системная папка»)."""
    if not _sysdirs:
        win = ""
        try:
            buf = ctypes.create_unicode_buffer(300)
            if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 300):
                win = buf.value
        except (AttributeError, OSError):
            pass
        progs, pf = set(), ""
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                for name in ("ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramW6432Dir"):
                    try:
                        v = str(winreg.QueryValueEx(k, name)[0])
                    except OSError:
                        continue
                    if v and "%" not in v:
                        progs.add(os.path.normpath(v).lower().rstrip("\\"))
                        pf = pf or (os.path.normpath(v) if name == "ProgramFilesDir" else "")
        except OSError:
            pass
        _sysdirs.update(win=os.path.normpath(win or "C:\\Windows").lower().rstrip("\\"),
                        progs=tuple(sorted(progs)) or ("c:\\program files", "c:\\program files (x86)"),
                        pf=pf or "C:\\Program Files")  # та же папка, что svcsetup.install_dir()
    return _sysdirs


def _under(low, base):
    return low.startswith(base + "\\")


def in_system_dir(path):
    low = os.path.normpath(str(path)).lower()
    win = windows_dirs()["win"]
    return any(_under(low, win + "\\" + d) for d in ("system32", "syswow64", "winsxs", "servicing"))


def is_windows_program(path):
    """Файл внутри настоящей папки Windows (кроме Windows\\Temp): его можно только завершить, но не убрать в карантин.
    `D:\\Windows\\` на втором диске или на смонтированном ISO — не Windows (рецензия 0.2.9, P2-1)."""
    low = os.path.normpath(str(path)).lower()
    win = windows_dirs()["win"]
    return _under(low, win) and not _under(low, win + "\\temp")


def in_program_files(path):
    low = os.path.normpath(str(path)).lower()
    return any(_under(low, p) for p in windows_dirs()["progs"])
# Кэш NGen: .NET сам компилирует сборки в эту папку настоящей Windows (запись только у администратора) и никогда их
# не подписывает. Путь сверяется после папки Windows из windows_dirs().
NGEN_RX = re.compile(r"assembly\\nativeimages_v[\d.]+_(32|64)\\[^\\]+\\[0-9a-f]{32}\\[^\\]+\.ni\.(dll|exe)", re.I)
TRUSTED_OWNERS = acl.OWNERS  # система, администраторы, TrustedInstaller


def is_ngen(path):
    """Предкомпилированная сборка .NET: точный путь внутри настоящей папки Windows и владелец — система,
    администраторы или TrustedInstaller."""
    low = os.path.normpath(str(path)).lower()
    win = windows_dirs()["win"]
    if not _under(low, win) or not NGEN_RX.fullmatch(low[len(win) + 1:]):
        return False
    return acl.owner(path) in TRUSTED_OWNERS


def installed_program(path):
    """Файл установленной программы: внутри настоящей Program Files и его владелец — система, администраторы или
    TrustedInstaller (положить туда файл может только установщик с правами администратора)."""
    return in_program_files(path) and acl.owner(path) in TRUSTED_OWNERS


def place_of(path):
    """Короткое описание расположения файла для человека и модели."""
    low = os.path.normpath(str(path)).lower()
    if in_system_dir(low):
        return "системная папка Windows"
    if risky_path(low):
        return "временная папка, «Загрузки» или AppData пользователя"
    if in_program_files(low):
        return "Program Files"
    if re.match(r"^[a-z]:\\users\\[^\\]+\\", low):
        return "папка профиля пользователя"
    if _under(low, windows_dirs()["win"]):
        return "папка Windows"
    return "другая папка"
