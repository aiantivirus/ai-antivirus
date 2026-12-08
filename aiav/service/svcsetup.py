# -*- coding: utf-8 -*-
"""Установка и удаление службы AI Antivirus. Запускается только человеком и только с подтверждением Windows (UAC).

Правила: программа — в Program Files, данные — в папке, куда пишут только система и администраторы.
Чужая папка с нужным именем не используется и не стирается: она переименовывается в сторону.
"""
import ctypes
import json
import os
import re
import shutil
import sys
import time
import winreg
from pathlib import Path

from aiav.core import acl
from aiav.core import jsonstore
from aiav.core import svcclient
from aiav.service.bundle import MANIFEST, WINDOW_EXE

SDDL_ROOT = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"  # пользователям — только чтение
SDDL_PRIVATE = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"                      # пользователям — ничего
TRUSTED, OWNERS = acl.TRUSTED, acl.OWNERS  # один набор SID на установщик и движок (aiav/core/acl.py)
WRITE_BITS = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
_LEFTOVER = re.compile(r"\.(stage|old|loader)-\d+$")  # промежуточные папки прошлых установок
_WINDOW_LEFTOVER = re.compile(re.escape(WINDOW_EXE) + r"\.(new|old)-\d+$", re.I)  # файлы прошлых замен окна
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "AIAntivirus"
# рядом с окном в Program Files: из какой папки сборки его поставили — там окно ищет установщик службы (0.2.12)
SOURCE_FILE = "source.json"
DESCRIPTION = ("Следит за новыми файлами, запусками программ и скриптами PowerShell. Только наблюдает и записывает: "
               "ничего не удаляет и не заменяет Защитник Windows.")


def is_protected(path, private=False):
    """True, если папку не может изменить никто, кроме системы и администраторов (private — и прочитать тоже)."""
    import win32file
    import win32security
    try:
        attrs = win32file.GetFileAttributes(str(path))
        if attrs == -1 or not attrs & 0x10 or attrs & 0x400:  # не папка или точка повторного разбора (ссылка)
            return False
        sd = win32security.GetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
        if win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in OWNERS:
            return False
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return False  # список доступа отсутствует — значит, можно всем
        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            kind = ace[0][0]
            if kind == win32security.ACCESS_DENIED_ACE_TYPE:
                continue
            if kind != win32security.ACCESS_ALLOWED_ACE_TYPE or len(ace) != 3:
                return False  # непонятная запись — не доверяем
            if win32security.ConvertSidToStringSid(ace[2]) in TRUSTED:
                continue
            if ace[1] & WRITE_BITS or (private and ace[1] & 0x1):
                return False
        return True
    except Exception:
        return False


def make_dir(path, sddl):
    """Создаёт папку сразу с нужными правами: между созданием и защитой нет промежутка."""
    import pywintypes
    import win32file
    import win32security
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, win32security.SDDL_REVISION_1)
    win32file.CreateDirectory(str(path), sa)


def _hklm(key, name):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return os.path.expandvars(str(winreg.QueryValueEx(k, name)[0]))
    except OSError:
        return ""


def install_dir():
    pf = _hklm(r"SOFTWARE\Microsoft\Windows\CurrentVersion", "ProgramFilesDir")
    if not pf:
        raise RuntimeError("Windows не сообщила путь к Program Files")
    return Path(pf) / "AI Antivirus"


def _default_root():
    import win32api
    import win32file
    try:
        if win32file.GetDriveType("D:\\") == 3 and win32api.GetVolumeInformation("D:\\")[4] == "NTFS":
            return Path("D:/ai-antivirus-service")  # на диске C мало места
    except Exception:
        pass
    base = _hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProgramData")
    if not base:
        raise RuntimeError("Windows не сообщила путь к ProgramData")
    return Path(base) / "AI Antivirus Service"


def prepare_root(note):
    """Возвращает защищённую папку данных службы: прежнюю, если она в порядке, иначе новую."""
    old = svcclient.reg_value("DataDir")
    root = Path(old) if old and is_protected(old) else _default_root()
    if root.exists() and not is_protected(root):
        aside = root.with_name(root.name + "-old-" + time.strftime("%Y%m%d-%H%M%S"))
        os.rename(root, aside)
        note(f"Папка {root} уже существовала с небезопасными правами. Она не тронута, а переименована в {aside.name}.")
    if not root.exists():
        make_dir(root, SDDL_ROOT)
        note(f"Создана папка данных {root}: писать в неё могут только система и администраторы.")
    private = root / "private"
    if private.exists() and not is_protected(private, private=True):
        raise RuntimeError(f"у папки {private} небезопасные права, установка остановлена")
    if not private.exists():
        make_dir(private, SDDL_PRIVATE)
    for sub in ("rules", "hashes"):
        (root / sub).mkdir(exist_ok=True)
    if not (is_protected(root) and is_protected(private, private=True)):
        raise RuntimeError("не удалось защитить папку данных")
    return root


def read_manifest(folder):
    """Манифест сборки из папки комплекта (его пишет bundle.py). Повреждённый или неполный — отказ."""
    try:
        data = json.loads((Path(folder) / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RuntimeError("в комплекте нет манифеста сборки или он повреждён — соберите программу заново (bundle.py)")
    files = data.get("service") if isinstance(data, dict) else None
    good = re.compile(r"[0-9a-f]{64}")
    if not isinstance(files, dict) or svcclient.EXE_NAME not in files or \
            not all(isinstance(v, str) and good.fullmatch(v) for v in files.values()) or \
            not (isinstance(data.get("window"), str) and good.fullmatch(data["window"])):
        raise RuntimeError("манифест сборки повреждён")
    return data


def verify_tree(folder, files):
    """Сверка папки с манифестом: лишний, изменённый или недостающий файл, ссылка или junction — проблема."""
    folder = Path(folder)
    problems, seen = [], set()
    for top, dirs, names in os.walk(folder):
        for name in list(dirs):
            if acl.is_link(Path(top) / name):
                problems.append("ссылка: " + (Path(top) / name).relative_to(folder).as_posix())
                dirs.remove(name)
        for name in names:
            p = Path(top) / name
            rel = p.relative_to(folder).as_posix()
            if rel == MANIFEST:
                continue
            seen.add(rel)
            if acl.is_link(p):
                problems.append("ссылка: " + rel)
            elif rel not in files:
                problems.append("лишний файл: " + rel)
            elif acl.file_sha(p) != files[rel]:
                problems.append("изменён: " + rel)
    problems += ["нет файла: " + rel for rel in sorted(set(files) - seen)]
    return problems


def source_closed(src):
    """FR-02: папка сборки (окно и комплект службы) закрыта от других учётных записей — менять её могут только её
    владелец, система и администраторы. Иначе другая учётная запись могла подменить и файлы, и манифест разом,
    а сверка с манифестом этого бы не заметила. "" — закрыта; иначе причина отказа."""
    src = Path(src)
    dist = src.parent
    if acl.is_link(dist) or acl.is_link(src):
        return f"папка сборки {dist} — ссылка"
    who = acl.owner(dist)
    if not who:
        return f"владелец папки сборки {dist} не читается"
    if not acl.owner_only(dist, who):
        return (f"папка сборки {dist} открыта другим учётным записям (или чужой владелец) — "
                "соберите программу заново: bundle.py закрывает папку")
    for p in (src, dist / WINDOW_EXE):
        if p.exists() and not acl.owner_only(p, who, top=False):
            return f"у {p.name} в папке сборки лишние права"
    return ""


def record_bundle(root, data, src, note):
    """Опора в службе: отпечаток поставленного комплекта — в защищённой папке службы (писать туда могут только
    система и администраторы). По нему видно, какая сборка стоит, и подмену после установки."""
    rec = {"version": data.get("version", ""), "built": data.get("built", ""), "manifest": data.get("_sha", ""),
           "window": data.get("window", ""), "service": data["service"].get(svcclient.EXE_NAME, ""),
           "installed": time.strftime("%Y-%m-%d %H:%M:%S"), "from": str(src)}
    (Path(root) / "private" / "installed-bundle.json").write_text(
        json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")
    note(f"Отпечаток комплекта {rec['manifest'][:16]} записан в защищённую папку службы.")
    return rec


def stage_bundle(src, target, note):
    """Копирует комплект в защищённую промежуточную папку рядом с target и сверяет копию с манифестом.

    Проверяется именно копия, которую потом поставят: после проверки обычный пользователь её уже не изменит.
    Служба в это время ещё работает: при любой проблеме она не остановлена и не тронута."""
    src = Path(src)
    stage = target.with_name(f"{target.name}.stage-{os.getpid()}")
    make_dir(stage, SDDL_ROOT)
    try:
        if acl.is_link(src):
            raise RuntimeError(f"папка комплекта {src} — ссылка")
        shutil.copytree(src, stage, symlinks=True, dirs_exist_ok=True)
        data = read_manifest(stage)
        data["_sha"] = acl.file_sha(stage / MANIFEST)
        problems = verify_tree(stage, data["service"])
        window = src.parent / WINDOW_EXE
        if not window.is_file() or acl.is_link(window) or acl.file_sha(window) != data["window"]:
            problems.append("окно программы не совпадает с манифестом: " + WINDOW_EXE)
        if problems:
            more = f" и ещё {len(problems) - 5}" if len(problems) > 5 else ""
            raise RuntimeError("комплект сборки не прошёл проверку, служба не тронута: " + "; ".join(problems[:5]) + more)
        if not is_protected(stage):
            raise RuntimeError("промежуточная папка не защищена, служба не тронута")
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    note(f"Комплект сборки {data.get('version', '')} проверен по манифесту до остановки службы: "
         f"{len(data['service'])} файлов совпали, лишних нет.")
    return stage, data


def window_dir():
    """Окно программы ставится рядом со службой, но в свою папку (0.2.11): папку службы обновление и откат
    переименовывают и удаляют целиком — работающее окно не должно ни мешать этому, ни пропадать вместе с ней."""
    return install_dir().with_name(svcclient.WINDOW_DIR)


def install_window(src, digest, note):
    """Окно из комплекта — в Program Files (папка window_dir(), права как у папки службы): автозапуск и ярлыки
    указывают туда, а пересборка dist больше ничего живого не трогает (0.2.11). Копия сверяется с манифестом
    уже в защищённой папке, где её не подменит обычный пользователь. Работающее окно прежней версии не мешает:
    файл запущенной программы Windows даёт переименовать (не удалить) — он уходит в сторону, новое окно начнёт
    работать со следующего запуска, а старый файл уберёт следующая установка. Возвращает путь окна."""
    folder = window_dir()
    if folder.exists() and not is_protected(folder):
        aside = folder.with_name(folder.name + "-old-" + time.strftime("%Y%m%d-%H%M%S"))
        os.rename(folder, aside)
        note(f"Папка {folder} была с небезопасными правами: она не тронута, а переименована в {aside.name}.")
    if not folder.exists():
        make_dir(folder, SDDL_ROOT)
    if not is_protected(folder):
        raise RuntimeError(f"папка окна {folder} не защищена")
    for p in folder.parent.iterdir():  # папки окна, не удалённые до конца прошлым удалением службы
        if p.name.lower().startswith(folder.name.lower() + ".old-") and p.name[len(folder.name) + 5:].isdigit():
            shutil.rmtree(p, ignore_errors=True)
    for p in folder.iterdir():  # остатки прошлых замен: файл окна, которое тогда ещё работало
        if _WINDOW_LEFTOVER.search(p.name):
            try:
                p.unlink()
            except OSError:
                pass
    exe = folder / WINDOW_EXE
    if exe.is_file() and not acl.is_link(exe) and acl.file_sha(exe) == digest:
        note(f"Окно программы этой сборки уже стоит в {exe}.")
        return exe
    new = folder / f"{WINDOW_EXE}.new-{os.getpid()}"
    try:
        shutil.copyfile(Path(src).parent / WINDOW_EXE, new)
        if acl.file_sha(new) != digest:
            raise RuntimeError("копия окна в Program Files не совпала с манифестом сборки")
        old = None
        if exe.exists():
            old = folder / f"{WINDOW_EXE}.old-{os.getpid()}"
            _rename(exe, old, 4)
        try:
            _rename(new, exe, 4)
        except Exception:
            if old:
                _rename(old, exe, 4)
            raise
    finally:
        new.unlink(missing_ok=True)
    if old:
        try:
            old.unlink()
        except OSError:
            pass  # окно прежней версии ещё работает
    note(f"Окно программы поставлено в {exe} (сверено с манифестом).")
    return exe


def record_source(exe, src, data, note):
    """Окно в Program Files лежит не рядом со сборкой, и кнопке «Обновить службу…» негде взять установщик (0.2.12).
    Путь папки сборки пишется рядом с окном: папка окна защищена, обычный пользователь его не подменит."""
    jsonstore.write(Path(exe).parent / SOURCE_FILE, {"from": os.path.abspath(src), "version": data.get("version", ""),
                                                     "manifest": data.get("_sha", "")})
    note(f"Окно запомнило папку сборки {os.path.abspath(src)}: из неё оно обновит службу.")


def autostart_value(old, exe):
    """Новое значение Run\\AIAntivirus: прежнее запускало окно программы (из любой папки, например из папки
    сборки) — теперь запускает поставленное. Пусто, чужая программа или уже верно — None, не трогаем."""
    m = re.fullmatch(r'\s*"([^"]+)"\s+--watch\s*', str(old or ""))
    if not m or Path(m.group(1)).name.lower() != WINDOW_EXE.lower():
        return None
    new = f'"{exe}" --watch'
    return None if os.path.normcase(m.group(1)) == os.path.normcase(str(exe)) else new


def repoint_autostart(exe, note):
    """Автозапуск окна этого пользователя (HKCU\\Run) — на окно в Program Files, если он был включён. Включает
    и выключает автозапуск по-прежнему только человек галочкой в окне."""
    try:
        old = _run_value()
        new = autostart_value(old, exe)
        if new:
            _run_value(new)
            note(f"Автозапуск окна теперь из {exe} (был {old}).")
    except OSError as e:
        note(f"Автозапуск окна не переведён на Program Files: {e}")


def _run_value(value=None, delete=False):
    """HKCU\\Run\\AIAntivirus этого пользователя: прочитать (нет записи — ""), записать value или удалить."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
        if delete:
            winreg.DeleteValue(k, RUN_NAME)
        elif value is not None:
            winreg.SetValueEx(k, RUN_NAME, 0, winreg.REG_SZ, value)
        else:
            try:
                return str(winreg.QueryValueEx(k, RUN_NAME)[0])
            except OSError:
                return ""


def remove_window(note):
    """Удаление службы убирает и поставленное ею окно; автозапуск, указывавший на него, — тоже."""
    folder = window_dir()
    if not folder.exists():
        return
    try:
        m = re.fullmatch(r'\s*"([^"]+)".*', _run_value())
        if m and os.path.normcase(str(Path(m.group(1)).parent)) == os.path.normcase(str(folder)):
            _run_value(delete=True)
            note("Автозапуск окна из Program Files убран: включить его снова можно галочкой в окне программы.")
    except OSError:
        pass
    aside = folder.with_name(f"{folder.name}.old-{os.getpid()}")
    try:
        _rename(folder, aside, 4)
    except OSError:
        note(f"Папка окна {folder} не удалена: окно ещё работает. Закройте его и удалите папку вручную.")
        return
    shutil.rmtree(aside, ignore_errors=True)
    if aside.exists():  # файл ещё работающего окна Windows удалить не даёт; остаток уберёт следующая установка
        note(f"Окно программы убрано из {folder}, но его файл ещё занят работающим окном: он остался в {aside} — "
             "закройте окно и удалите папку вручную.")
    else:
        note(f"Папка окна {folder} удалена.")


def _rename(a, b, tries=40):
    """Переименование с повтором: Windows может ещё держать файлы только что завершившейся программы."""
    for i in range(tries):
        try:
            os.rename(a, b)
            return
        except OSError:
            if i == tries - 1:
                raise
            time.sleep(0.5)


def swap_in(stage, target):
    """Ставит проверенную промежуточную папку на место программы; при неудаче возвращает прежнюю.

    Прежняя папка не удаляется: её путь возвращается, чтобы откатиться, если новая служба не заработает (FR-19).
    Убирает её install() только после того, как новая служба дошла до рабочего состояния."""
    old = None
    if target.exists():
        old = target.with_name(f"{target.name}.old-{os.getpid()}")
        _rename(target, old)
    try:
        _rename(stage, target, 4)
    except Exception:
        if old:
            _rename(old, target, 4)
        raise
    return old


def _roll_back(target, old, root, prev, note):
    """FR-19: новая версия не заработала — вернуть прежнюю папку программы, отпечаток комплекта и записи реестра,
    запустить прежнюю службу. Неудача отката — ошибка с указанием, где лежит прежняя версия."""
    try:
        try:
            stop_service(note)
        except Exception:
            pass  # служба могла и не стартовать; переименование ниже само скажет, если файлы заняты
        bad = target.with_name(f"{target.name}.stage-{os.getpid()}")
        if target.exists():
            _rename(target, bad)
        _rename(old, target)
        shutil.rmtree(bad, ignore_errors=True)
        if root and "bundle" in prev:
            rec = Path(root) / "private" / "installed-bundle.json"
            if prev["bundle"] is None:
                # до установки отпечатка не было (старая версия без него): не оставлять отпечаток неудавшейся
                # версии рядом с вернувшейся прежней (рецензия 0.2.7, P2 №7)
                rec.unlink(missing_ok=True)
            else:
                rec.write_text(prev["bundle"], encoding="utf-8")
        untrust_build(prev.get("hashes"), root, note)
        if prev.get("reg"):
            _set_reg(prev["reg"])
    except Exception as e:
        raise RuntimeError(f"откат не удался ({e}); прежняя версия программы лежит в {old}") from e
    _start_quiet()
    note("Возвращена прежняя версия программы службы, прежняя служба запущена.")


def clean_leftovers(target, keep=()):
    """Убирает промежуточные папки прошлых установок рядом с target (кроме keep — папки, откуда работаем)."""
    keep = {Path(k) for k in keep}
    try:
        items = list(target.parent.iterdir())
    except OSError:
        return
    for p in items:
        if p.name.lower().startswith(target.name.lower() + ".") and _LEFTOVER.search(p.name) and p not in keep:
            shutil.rmtree(p, ignore_errors=True)


def runs_from_install_dir():
    return bool(getattr(sys, "frozen", False)) and _own_dir() == install_dir()


def make_loader():
    """Доверенный загрузчик: копия установленной программы во второй защищённой папке. Установленная папка
    занята работающей программой, поэтому заменяет её копия, а сама программа сразу завершается."""
    own = _own_dir()
    loader = own.with_name(f"{own.name}.loader-{os.getpid()}")
    make_dir(loader, SDDL_ROOT)
    shutil.copytree(own, loader, dirs_exist_ok=True)
    if not is_protected(loader):
        shutil.rmtree(loader, ignore_errors=True)
        raise RuntimeError("папка загрузчика не защищена")
    return loader / svcclient.EXE_NAME


def _start_quiet():
    import win32service
    try:
        h = _service(win32service.SERVICE_START)
        try:
            win32service.StartService(h, None)
        finally:
            win32service.CloseServiceHandle(h)
    except Exception:
        pass


def _admin():
    return ctypes.windll.shell32.IsUserAnAdmin()


def _change_exclusions(root, change):
    """Исключения службы: чтение-изменение-запись под замком и атомарно (0.2.11), как в самой службе."""
    def shaped(data):
        data.setdefault("paths", [])
        data.setdefault("hashes", [])
        return change(data)

    out = {}
    jsonstore.update(Path(root) / "private" / "exclusions.json", lambda d: out.update(r=shaped(d)))
    return out["r"]


def trust_build(hashes, root, note):
    """Программы этой же сборки служба не считает находкой: исключение по контрольной сумме, не по пути.
    Возвращает добавленные суммы: при откате их убирает untrust_build (рецензия 0.2.7, P2 №7)."""
    def change(data):
        added = [d for d in dict.fromkeys(hashes) if d and d not in data["hashes"]]
        data["hashes"].extend(added)
        return added

    added = _change_exclusions(root, change)
    if added:
        note("Программы этой сборки (окно и служба) внесены в исключения службы по контрольной сумме.")
    return added


def untrust_build(added, root, note):
    """Откат: убрать из исключений только те суммы, что добавила неудавшаяся установка. Суммы, которые были
    в исключениях и до неё (например, окно не менялось между версиями), остаются."""
    if not root or not isinstance(added, list) or not added:
        return

    def change(data):
        keep = [h for h in data["hashes"] if h not in added]
        removed = len(keep) != len(data["hashes"])
        data["hashes"] = keep
        return removed

    if _change_exclusions(root, change):
        note("Из исключений службы убраны контрольные суммы программ неудавшейся версии.")


def _service(access):
    import win32service
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
    try:
        return win32service.OpenService(scm, svcclient.SERVICE, access)
    finally:
        win32service.CloseServiceHandle(scm)


def stop_service(note):
    import pywintypes
    import win32service
    try:
        h = _service(win32service.SERVICE_STOP | win32service.SERVICE_QUERY_STATUS)
    except pywintypes.error as e:
        if e.winerror == 1060:  # службы ещё нет
            return False
        raise
    try:
        if win32service.QueryServiceStatus(h)[1] != win32service.SERVICE_STOPPED:
            try:
                win32service.ControlService(h, win32service.SERVICE_CONTROL_STOP)
            except pywintypes.error as e:
                if e.winerror != 1062:  # уже не запущена
                    raise
            for _ in range(60):
                if win32service.QueryServiceStatus(h)[1] == win32service.SERVICE_STOPPED:
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError("служба не остановилась за 30 секунд")
            note("Прежняя служба остановлена.")
            time.sleep(1)  # Windows отпускает файлы программы
    finally:
        win32service.CloseServiceHandle(h)
    return True


def _admin_check():
    """Установщик работает с правами администратора: служба обязана узнать его по каналу."""
    for _ in range(40):
        try:
            r = svcclient.call("admin_check")
            return ("Проверка канала: служба узнаёт администратора — ослабить защиту можно только с подтверждением Windows."
                    if r.get("elevated") else "Проверка канала: служба НЕ узнала администратора — выключить слежение из окна "
                    "не получится. " + str(r.get("problem", "")))
        except OSError:
            time.sleep(1)
    return "Проверка канала: служба не ответила за 40 секунд."


def _own_dir():
    if not getattr(sys, "frozen", False):
        raise RuntimeError("установка возможна только из собранной программы (dist\\service)")
    return Path(sys.executable).resolve().parent


def service_registered():
    """Служба записана в Windows (работает или остановлена). Не удалось узнать — считаем, что записана: запрет
    понижения ошибкой чтения не снимается."""
    import win32service
    import winerror
    try:
        win32service.CloseServiceHandle(_service(win32service.SERVICE_QUERY_STATUS))
        return True
    except win32service.error as e:
        return e.winerror != winerror.ERROR_SERVICE_DOES_NOT_EXIST
    except Exception:
        return True


def version_tuple(text):
    """«0.2.10 beta» → (0, 2, 10); пусто или без чисел → ()."""
    return tuple(int(x) for x in re.findall(r"\d+", str(text or ""))[:3])


def install(version, src=None):
    """Установка или обновление. src — папка комплекта службы (по умолчанию — своя). Комплект копируется
    в защищённую промежуточную папку и сверяется с манифестом сборки до остановки службы (FR-02).

    FR-19: прежняя папка программы хранится до рабочего состояния новой службы. Сбой после замены или запуск,
    не дошедший до рабочего состояния за 30 секунд, — откат к прежней версии и ошибка (ненулевой код установщика)."""
    lines = []
    note = lines.append
    if not _admin():
        raise RuntimeError("нужны права администратора")
    own, target = _own_dir(), install_dir()
    src = Path(src) if src else own
    clean_leftovers(target, keep={own})
    stage, data = None, None
    if src != target:
        why = source_closed(src)
        if why:
            raise RuntimeError("комплект не поставлен, служба не тронута: " + why)
        stage, data = stage_bundle(src, target, note)
        version = str(data.get("version") or version)
        hashes = [data["window"], data["service"][svcclient.EXE_NAME]]
    else:
        hashes = [acl.file_sha(target / svcclient.EXE_NAME)]
    try:
        # Версия в реестре переживает удаление службы. Запрет понижения — пока служба стоит: после удаления, на
        # которое ссылается сам отказ, более старый комплект должен ставиться (08.12 отказ повторился и после него).
        have = svcclient.reg_value("Version") if service_registered() else ""
        if version_tuple(have) > version_tuple(version):
            # 04.12: старое окно 0.2.0 (повышение без запроса) молча откатило службу на свою версию
            raise RuntimeError(f"комплект не поставлен, служба не тронута: установлена более новая служба {have}, "
                               f"а этот комплект — {version}. Откат — только через удаление службы на странице «Служба»")
        confirm("установка службы", describe_install(data, src, target, version))  # P2 №3: до остановки службы
    except Exception:
        if stage:
            shutil.rmtree(stage, ignore_errors=True)
        raise
    existed = stop_service(note)
    old = None
    if stage:
        try:
            old = swap_in(stage, target)
        except Exception:
            shutil.rmtree(stage, ignore_errors=True)
            if existed:
                _start_quiet()
            raise
        note(f"Программа службы поставлена в {target} из проверенной промежуточной папки.")
    root, prev = None, {"reg": {k: svcclient.reg_value(k) for k in ("InstallDir", "Version")}}
    try:
        root = prepare_root(note)
        prev["hashes"] = trust_build(hashes, root, note)
        if data:
            try:
                prev["bundle"] = (root / "private" / "installed-bundle.json").read_text(encoding="utf-8")
            except OSError:
                prev["bundle"] = None
            record_bundle(root, data, src, note)
        _set_reg({"DataDir": str(root), "InstallDir": str(target), "Version": version})
        running = _register_and_start(target, existed, note)
    except BaseException as e:
        if not old:
            raise
        _fail_back(target, old, root, prev, lines, f"служба новой версии не поставлена ({e})", e)
    if running:
        if old:
            shutil.rmtree(old, ignore_errors=True)
        if data:
            try:  # окно — не защита: его неудача не откатывает уже работающую службу, но видна в отчёте
                exe = install_window(src, data["window"], note)
                record_source(exe, src, data, note)
                repoint_autostart(exe, note)
            except Exception as e:
                note(f"Окно программы в Program Files не поставлено: {e}")
        note(_admin_check())
        _report(root, "Установка службы", lines)
        return lines
    reason = "служба не запустилась за 30 секунд — причина в журнале Windows «Приложение», источник AIAntivirus"
    if old:
        _fail_back(target, old, root, prev, lines, reason)
    raise InstallFailed(reason, lines)


class InstallFailed(RuntimeError):
    """Неудача установки с уже сделанными шагами: report_failure пишет их одним блоком с причиной."""
    def __init__(self, text, lines=()):
        super().__init__(text)
        self.lines = list(lines)


def _fail_back(target, old, root, prev, lines, reason, cause=None):
    try:
        _roll_back(target, old, root, prev, lines.append)
    except RuntimeError as e:
        raise InstallFailed(f"{reason}; {e}", lines) from (cause or e)
    raise InstallFailed(reason + "; возвращена прежняя версия", lines) from cause


def _set_reg(values):
    """Записи службы в разделе реестра, доступном на запись только администраторам. Пустые значения пропускаются."""
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, svcclient.REG_KEY, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        for name, value in values.items():
            if value:
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))


def _register_and_start(target, existed, note):
    """Регистрирует службу и запускает её. True — служба дошла до рабочего состояния за 30 секунд."""
    import pywintypes
    import win32service
    binpath = f'"{target / svcclient.EXE_NAME}" --service'  # кавычки обязательны: в пути есть пробел
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
    try:
        if existed:
            h = win32service.OpenService(scm, svcclient.SERVICE, win32service.SERVICE_ALL_ACCESS)
            win32service.ChangeServiceConfig(
                h, win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL, binpath, None, 0, None, "LocalSystem", None, svcclient.DISPLAY)
        else:
            h = win32service.CreateService(
                scm, svcclient.SERVICE, svcclient.DISPLAY, win32service.SERVICE_ALL_ACCESS,
                win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL, binpath, None, 0, None, None, None)
    finally:
        win32service.CloseServiceHandle(scm)
    try:
        win32service.ChangeServiceConfig2(h, win32service.SERVICE_CONFIG_DESCRIPTION, DESCRIPTION)
        win32service.ChangeServiceConfig2(h, win32service.SERVICE_CONFIG_FAILURE_ACTIONS, {
            "ResetPeriod": 86400, "RebootMsg": "", "Command": "",
            # после третьего сбоя за сутки Windows повторяет последнее действие: оно «ничего», иначе служба,
            # которая не может стартовать, перезапускалась бы каждые 60 с без конца (0.2.12)
            "Actions": [(win32service.SC_ACTION_RESTART, 60000)] * 3 + [(win32service.SC_ACTION_NONE, 0)]})
        # то же, что «sc failureflag AIAntivirus 1»: перезапуск и тогда, когда служба остановилась сама с кодом ошибки
        # (отказ при старте), а не только при падении процесса (0.2.11)
        win32service.ChangeServiceConfig2(h, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True)
        note("Служба «AI Antivirus» зарегистрирована: запускается вместе с Windows, после сбоя или отказа при старте "
             "перезапускается.")
        try:
            win32service.StartService(h, None)
        except pywintypes.error as e:
            if e.winerror != 1056:  # уже запущена
                raise
        for _ in range(60):
            if win32service.QueryServiceStatus(h)[1] == win32service.SERVICE_RUNNING:
                note("Служба запущена.")
                return True
            time.sleep(0.5)
        return False
    finally:
        win32service.CloseServiceHandle(h)


def remove():
    import win32service
    lines = []
    note = lines.append
    if not _admin():
        raise RuntimeError("нужны права администратора")
    root = svcclient.reg_value("DataDir")
    confirm("удаление службы", "Удалить службу AI Antivirus из Windows?\n\nСлежение без входа в систему прекратится. "
            "Журнал и базы службы останутся на диске.\n\nЕсли вы сейчас не удаляли службу из окна программы, "
            "нажмите «Нет».")
    if stop_service(note):
        h = _service(win32service.SERVICE_ALL_ACCESS)
        try:
            win32service.DeleteService(h)
        finally:
            win32service.CloseServiceHandle(h)
        note("Служба «AI Antivirus» удалена из Windows.")
    else:
        note("Службы в Windows не было.")
    remove_window(note)
    target = install_dir()
    if target.exists() and _own_dir() != target:
        old = target.with_name(f"{target.name}.old-{os.getpid()}")
        _rename(target, old)  # программа, запустившая загрузчик, может ещё завершаться
        shutil.rmtree(old, ignore_errors=True)
        note(f"Папка программы {target} удалена.")
    clean_leftovers(target, keep={_own_dir()})
    if root:
        note(f"Журнал и базы службы оставлены в {root}: удалить их можно вручную.")
        if is_protected(root):
            _report(Path(root), "Удаление службы", lines)
    return lines


def _report(root, title, lines):
    try:
        with open(root / "install.log", "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + title + "\n" + "\n".join("  " + x for x in lines) + "\n")
    except OSError:
        pass


def report_failure(title, error):
    """Причина неудачи — в отчёт установки, чтобы окно программы показало её само. False — отчёт писать некуда."""
    root = svcclient.reg_value("DataDir")
    if not root or not is_protected(root):
        return False
    steps = [str(x) for x in getattr(error, "lines", [])][-30:]
    _report(Path(root), title[:1].upper() + title[1:], steps + [f"Не получилось: {error}"])
    return True


def message(title, text, bad=False):
    ctypes.windll.user32.MessageBoxW(None, text, "AI Antivirus — " + title, 0x10 if bad else 0x40)


CONFIRM_TIMEOUT = 90  # секунд: окно без ответа — это «Нет»; окно программы ждёт повышенный процесс 120 секунд
DECLINED_EXIT = 3  # код выхода «человек нажал «Нет»» — окно программы различает его и отказ службы


class Declined(RuntimeError):
    """Человек нажал «Нет» в окне подтверждения повышенного процесса (или не ответил)."""


def interactive():
    """Процесс в сеансе с рабочим столом человека (не сеанс 0 служб и входа по SSH)."""
    sid = ctypes.c_ulong(0)
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        return True  # не узнали — спрашиваем: лишнее окно лучше молчаливого действия
    return sid.value != 0


def confirm(title, text):
    """Рецензия 0.2.7, P2 №3: повышенный процесс сам показывает, что именно сделает, и ждёт «Да».

    Запрос UAC не говорит, с какими аргументами запущен установщик, поэтому программа с правами администратора могла
    бы сама попросить «--control exclude C:\\Users» или установку из своей папки. Окно открывает уже повышенный
    процесс, и нажать в нём кнопку программе с обычными правами не даёт UIPI. Ключ --quiet это окно не убирает:
    он только прячет итог. Окна нет лишь в сеансе 0 (служба, вход по SSH): там нет рабочего стола, а вызвавший
    и так администратор без запроса UAC. По умолчанию выбрано «Нет»."""
    if not interactive():
        return
    flags = 0x4 | 0x20 | 0x100 | 0x10000 | 0x40000  # Да/Нет, вопрос, «Нет» по умолчанию, на передний план, поверх всех
    caption = "AI Antivirus — " + title
    box = getattr(ctypes.windll.user32, "MessageBoxTimeoutW", None)
    if box:
        answer = box(None, text, caption, flags, 0, CONFIRM_TIMEOUT * 1000)
    else:
        answer = ctypes.windll.user32.MessageBoxW(None, text, caption, flags)
    if answer != 6:  # IDYES
        raise Declined("отменено: в окне подтверждения не нажато «Да», ничего не изменено")


CONFIRM_MAX_ITEMS = 25  # столько объектов исключения окно подтверждения показывает целиком


def unsafe_text(s):
    """Управляющие и невидимые символы (перевод строки, знаки направления текста U+202E, нулевой ширины): ими
    в окне подтверждения можно нарисовать не то, что будет сделано (рецензия 0.2.9, P2-2)."""
    import unicodedata
    return any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in str(s))


def _broad_dirs():
    """Папки, исключить которые целиком значит ослепить службу: Windows, Program Files, ProgramData, папка профилей."""
    buf = ctypes.create_unicode_buffer(300)
    win = buf.value if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 300) else "C:\\Windows"
    drive = win[:2]  # %SystemDrive% — из Windows API, а не из окружения процесса
    out = {win}
    for key, names in ((r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                        ("ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramW6432Dir")),
                       (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", ("ProfilesDirectory", "ProgramData"))):
        for name in names:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    v = str(winreg.QueryValueEx(k, name)[0])
            except OSError:
                continue
            out.add(re.sub(r"(?i)%systemdrive%", lambda _: drive, v))
    out.add(drive + "\\Users")
    return {os.path.normpath(p).lower().rstrip("\\") for p in out if p and "%" not in p}


PROFILE_ROOTS = {"downloads", "desktop", "documents", "appdata", "onedrive", "pictures", "videos", "music",
                 "загрузки", "рабочий стол", "документы"}


def broad_exclusion(path):
    """True для слишком широкого исключения (рецензия 0.2.9, P2-3): корень диска или сетевой папки, Windows,
    Program Files, ProgramData, папка профилей, корень профиля и его главные папки — и всё, что их содержит."""
    p = os.path.normpath(str(path)).lower().rstrip("\\")
    if re.fullmatch(r"[a-z]:", p) or (p.startswith("\\\\") and p.count("\\") <= 3):
        return True
    broad = _broad_dirs()
    if any(b == p or b.startswith(p + "\\") for b in broad):
        return True
    for prof in [b for b in broad if b.endswith("\\users")] + [os.path.normpath(
            _hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProfilesDirectory")).lower()]:
        if p.startswith(prof + "\\"):
            rest = p[len(prof) + 1:].split("\\")
            if len(rest) == 1 or (len(rest) == 2 and rest[1] in PROFILE_ROOTS):
                return True
    return False


def check_exclude(items):
    """Проверка аргументов --control exclude в повышенном процессе до окна подтверждения. Ошибка — RuntimeError."""
    if not items or len(items) > CONFIRM_MAX_ITEMS:
        raise RuntimeError(f"за один раз можно исключить от 1 до {CONFIRM_MAX_ITEMS} объектов")
    for item in items:
        if unsafe_text(item) or len(item) > 400:
            raise RuntimeError("в пути исключения есть невидимые или управляющие символы")
        if re.fullmatch(r"[0-9a-fA-F]{64}", item):
            continue
        if not re.match(r"^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)", item):
            raise RuntimeError(f"исключение — только полный путь или SHA-256: {item}")
        if broad_exclusion(item):
            raise RuntimeError(f"слишком широкое исключение, служба ослепла бы: {item}")


def describe_install(data, src, target, version):
    """Текст окна подтверждения установки: что именно поставится."""
    if data:
        what = (f"Версия: {data.get('version') or version}\nСобрана: {data.get('built') or 'не указано'}\n"
                f"Отпечаток комплекта: {str(data.get('_sha', ''))[:16]}\nОткуда: {src}")
    else:
        what = f"Версия: {version}\nПрограмма службы: {target}\nОтпечаток: {acl.file_sha(target / svcclient.EXE_NAME)[:16]}"
    return ("Поставить или обновить службу AI Antivirus?\n\n" + what +
            "\n\nКомплект уже сверен с манифестом сборки. Если вы сейчас не ставили и не обновляли службу из окна "
            "программы, нажмите «Нет».")
