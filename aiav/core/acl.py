# -*- coding: utf-8 -*-
"""Права на папки окна и сборки: доступ только владельцу, системе и администраторам (FR-01, FR-02).

Папку данных окна и папку сборки Windows по умолчанию даёт менять всем вошедшим пользователям (права наследуются
от корня диска). Здесь — проверка и закрытие таких папок. Ничего не удаляется: меняются только права."""
import hashlib
import os
import subprocess
from pathlib import Path

SYSTEM, ADMINS, CREATOR = "S-1-5-18", "S-1-5-32-544", "S-1-3-0"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
TRUSTED = {SYSTEM, ADMINS, CREATOR, TRUSTED_INSTALLER}  # доверенные: система, администраторы, «создатель», TrustedInstaller
OWNERS = TRUSTED - {CREATOR}  # доверенные владельцы (у владельца не бывает «создателя»)
OWNER_SDDL = "D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
_PROTECTED = 0x1000  # SE_DACL_PROTECTED: права не наследуются от папки выше


def current_sid():
    """SID пользователя, от имени которого работает программа."""
    import win32api
    import win32security
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 0x0008)  # TOKEN_QUERY
    return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])


def _sd(path):
    import win32security
    return win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)


def owner(path):
    """SID владельца файла или папки; "" — если узнать не удалось."""
    import win32security
    try:
        return win32security.ConvertSidToStringSid(_sd(path).GetSecurityDescriptorOwner())
    except Exception:
        return ""


def owner_only(path, me, top=True):
    """True, если объект могут читать и менять только me, система и администраторы.

    top=True — для самой закрываемой папки: её права ещё и не должны наследоваться сверху, а владелец — только me,
    система или администраторы (владелец может переписать права, кто бы в них ни значился). Вложенные файлы
    наследуют права от неё, поэтому для них top=False."""
    import win32security
    try:
        sd = _sd(path)
        if top and not sd.GetSecurityDescriptorControl()[0] & _PROTECTED:
            return False
        if top and win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in (me, SYSTEM, ADMINS):
            return False
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return False
        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            if ace[0][0] == win32security.ACCESS_DENIED_ACE_TYPE:
                continue
            if ace[0][0] != win32security.ACCESS_ALLOWED_ACE_TYPE or len(ace) != 3:
                return False
            if win32security.ConvertSidToStringSid(ace[2]) not in (me, SYSTEM, ADMINS, CREATOR):
                return False
        return True
    except Exception:
        return False


def _descriptor(me):
    import win32security
    return win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        OWNER_SDDL.format(me=me), win32security.SDDL_REVISION_1)


def take_owner(path, me):
    """Делает me владельцем папки, если владелец другой. Ошибку не поднимает: тогда всё остаётся как есть, а проверка
    (owner_only, source_closed) сама откажет.

    Зачем: процесс с правами администратора (раннер GitHub, повышенная консоль) создаёт новые папки с владельцем
    «Администраторы», а права выдаются учётной записи сборщика (me). svcsetup.source_closed берёт владельца папки
    за «своего» и видит в правах сборщика постороннего. Проверки не ослаблены: владельцем становится тот, кому
    папка и закрыта. Менять владельца на себя администратору можно (WRITE_OWNER даёт и выданный me полный доступ)."""
    try:
        if owner(path) == me:
            return
        import win32security
        win32security.SetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION,
            win32security.ConvertStringSidToSid(me), None, None, None)
    except Exception:
        pass


def make_private_dir(path, me):
    """Создаёт папку сразу закрытой: между созданием и защитой нет промежутка."""
    import pywintypes
    import win32file
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = _descriptor(me)
    win32file.CreateDirectory(str(path), sa)
    take_owner(path, me)


def lock_dir(path, me):
    """Закрывает папку и всё внутри: права только у me, системы и администраторов.

    Windows сама переносит новые права на вложенные файлы; отдельно выданные права у вложенных файлов
    сбрасываются к унаследованным (icacls /reset). Возвращает число файлов, у которых не удалось сбросить права."""
    import win32security
    dacl = _descriptor(me).GetSecurityDescriptorDacl()
    win32security.SetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)
    take_owner(path, me)
    if not any(Path(path).iterdir()):
        return 0
    run = subprocess.run(["icacls", str(Path(path) / "*"), "/reset", "/T", "/C", "/Q"],
                         capture_output=True, timeout=600, creationflags=0x08000000)
    if not run.returncode:
        return 0
    text = run.stdout.decode("cp866", "ignore")
    digits = [int(w) for w in text.replace(";", " ").split() if w.isdigit()]
    return max(digits[-1] if digits else 0, 1)  # «Failed processing N files»; ошибка без числа — тоже отказ


def close_dir(path, me):
    """Закрывает папку и проверяет результат заново. "" — папка закрыта; иначе причина, почему нет (FR-01)."""
    try:
        if owner_only(path, me):
            return ""
        failed = lock_dir(path, me)
    except Exception as e:  # нет прав, таймаут icacls
        return "права не изменились: " + str(e)[:120]
    if failed:
        return f"права не сброшены у файлов: {failed}"
    if not owner_only(path, me):
        return "после закрытия у папки чужой владелец или лишние права"
    return ""


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_link(path):
    """Ссылка или точка повторного разбора (junction): через неё комплект мог бы указывать за свои пределы."""
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400) or os.path.islink(path)
    except OSError:
        return True
