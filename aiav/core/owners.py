"""Чья запись: профили пользователей и SID → имя."""
import os
import time
import winreg
from pathlib import Path

from aiav.core import scan


def _user_name(sid):
    try:
        import win32security
        return win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))[0]
    except Exception:
        return sid


_PROFILES = {"t": 0.0, "homes": {}, "base": None}


def profiles():
    """Профили пользователей ПК из реестра: ({SID: папка профиля}, общая папка профилей). Кэш на пять минут."""
    if time.time() - _PROFILES["t"] < 300:
        return _PROFILES["homes"], _PROFILES["base"]
    homes, base = {}, None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, scan.PROFILES_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            try:
                base = Path(os.path.expandvars(winreg.QueryValueEx(k, "ProfilesDirectory")[0]))
            except OSError:
                pass
            for i in range(winreg.QueryInfoKey(k)[0]):
                sid = winreg.EnumKey(k, i)
                if sid.startswith("S-1-5-21-"):
                    with winreg.OpenKey(k, sid) as p:
                        homes[sid] = Path(os.path.expandvars(winreg.QueryValueEx(p, "ProfileImagePath")[0]))
    except OSError:
        pass
    _PROFILES.update(t=time.time(), homes=homes, base=base)
    return homes, base


def owner_of(text):
    """Чья это находка, по пути в её тексте: SID пользователя, если путь в его профиле или его разделе реестра;
    «?имя» — профиль, которого Windows не знает (такую находку видит только администратор); "" — общее для ПК."""
    low = str(text or "").lower().replace("/", "\\")
    homes, base = profiles()
    for sid, home in homes.items():
        h = str(home).lower()
        if (h + "\\") in low or low.endswith(h) or ("hku\\" + home.name.lower() + "\\") in low \
                or ("hku\\" + sid.lower() + "\\") in low:
            return sid
    if base:
        b = str(base).lower() + "\\"
        i = low.find(b)
        if i >= 0:
            name = low[i + len(b):].split("\\", 1)[0].strip()
            if name and name not in ("public", "default", "default user", "all users"):
                return "?" + name
    return ""


def event_owner(d):
    """SID пользователя, от имени которого случилось событие журнала Windows; системные учётные записи — ""."""
    for k in ("TargetUserSid", "SubjectUserSid", "_UserID"):
        v = d.get(k) or ""
        if v.startswith("S-1-5-21-"):
            return v
    return ""
