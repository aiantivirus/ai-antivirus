"""Папка данных программы: где лежит, кому принадлежит, как закрыта (FR-01)."""
import os
from pathlib import Path


DATA_ACL = {"state": "не проверялась"}  # закрыта ли папка данных от других учётных записей (FR-01)


def _mine(path, me):
    """Папка моя: владелец я, или владелец — администраторы, а права уже только у меня, системы и администраторов
    (так бывает, когда папку создало окно, запущенное от администратора)."""
    from aiav.core import acl
    who = acl.owner(path)
    return who == me or (who == acl.ADMINS and acl.owner_only(path, me))


def _data_dir():
    """Папка журнала, настроек и карантина окна. Общая папка на D: используется, только если она принадлежит
    этой учётной записи; иначе — своя папка в профиле. Папка закрывается: другие учётные записи не могут ни читать
    журнал, ни подменить настройки (FR-01). Явно заданная AIAV_DATA (служба, проверки) не трогается; в собранном
    окне вне режима проверки она не действует (P2 №8)."""
    from aiav.core import svcclient
    env = svcclient.debug_env("AIAV_DATA")
    if env:
        base = Path(env)
        DATA_ACL["state"] = "задана переменной AIAV_DATA, права не меняются"
    else:
        shared = Path("D:/ai-antivirus-data")
        base = Path(os.environ.get("LOCALAPPDATA", ".")) / "ai-antivirus"
        me = ""
        try:
            from aiav.core import acl
            me = acl.current_sid()
            if Path("D:/").exists():
                if not shared.exists():
                    acl.make_private_dir(shared, me)
                if _mine(shared, me):
                    base = shared
            base.mkdir(parents=True, exist_ok=True)
            note = ""
            if acl.owner_only(base, me):
                DATA_ACL["state"] = "закрыта: только эта учётная запись, система и администраторы"
            else:
                why = acl.close_dir(base, me)
                if why and base == shared:  # общую папку закрыть не вышло — журнал туда не пишем (FR-01)
                    note = f"общая папка {shared} не закрыта ({why}); "
                    base = Path(os.environ.get("LOCALAPPDATA", ".")) / "ai-antivirus"
                    base.mkdir(parents=True, exist_ok=True)
                    why = acl.close_dir(base, me)
                DATA_ACL["state"] = note + ("закрыта сейчас" if not why else "не закрыта: " + why)
        except Exception as e:  # окно должно открыться и без этого; состояние видно в проверке
            DATA_ACL["state"] = "не закрыта: " + str(e)[:160]
        DATA_ACL["sid"] = me
    for sub in ("quarantine", "logs"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


DATA = _data_dir()
