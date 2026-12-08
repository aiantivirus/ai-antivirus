"""Лечение автозагрузки: отключить запись и вернуть её (с квитанциями службы)."""
import hashlib
import json
import os
import re
import time
import winreg
from pathlib import Path

from aiav.core import autorun_admin
from aiav.core import autoruns, journal, paths, quarantine
from aiav.core import jsonstore


# ---- лечение автозагрузки: запись убирается обратимо и только по подтверждению человека в окне

AUTORUN_OFF = paths.DATA / "autoruns-disabled.json"
_REG_KEY_RX = re.compile(r"^Реестр (HKCU|HKLM32|HKLM|HKU\\[^\\]+)\\(RunOnce|Run)\\(.+)$", re.S)
_REG_TYPES = autorun_admin.TYPES


def autorun_parse(key, value=""):
    """Разбирает название записи автозагрузки: словарь с kind = reg | file | task и полем ident (одно и то же
    для названия из окна и из службы). Чужая или непонятная запись — OSError с объяснением."""
    key = str(key)
    m = _REG_KEY_RX.match(key)
    if m:
        root, sub, name = m.groups()
        if root.startswith("HKU\\"):
            if root[4:].lower() != Path(os.environ.get("USERPROFILE", "")).name.lower():
                raise OSError("это запись другого пользователя Windows: убрать её может только он сам")
            root = "HKCU"
        return {"kind": "reg", "root": "HKCU" if root == "HKCU" else "HKLM", "view": 32 if root == "HKLM32" else 64,
                "sub": sub, "name": name, "ident": f"reg|{root}|{sub}|{name}".lower()}
    if key.startswith("Папка автозагрузки"):
        path = os.path.normpath(str(value).split("\n")[0].rsplit(" [", 1)[0].strip() or ".")
        mine = [os.path.normpath(str(d)).lower() for d in autoruns.startup_dirs()]
        if os.path.dirname(path).lower() not in mine or os.path.basename(path) != key.rsplit("\\", 1)[-1]:
            raise OSError("файл записи не в папке автозагрузки этого пользователя: возможно, это запись другого человека")
        return {"kind": "file", "file": path, "ident": "file|" + path.lower()}
    if key.startswith("Задача "):
        tn = key[7:].strip()
        tn = tn if tn.startswith("\\") else "\\" + tn
        if '"' in tn or len(tn) < 2:
            raise OSError("непонятное название задачи")
        return {"kind": "task", "tn": tn, "ident": "task|" + tn.lower()}
    raise OSError("такую запись программа убирать не умеет")


def autorun_ident(key, value=""):
    try:
        return autorun_parse(key, value)["ident"]
    except OSError:
        return ""


def _autorun_guard(spec, value):
    """Записи, которые программа не трогает никогда: сама Windows, Защитник, собственный автозапуск."""
    low = str(value).lower()
    if spec["kind"] == "task" and spec["tn"].lower().startswith("\\microsoft\\windows\\"):
        raise OSError("это задача самой Windows: такие записи программа не трогает")
    if spec["kind"] == "reg" and spec["root"] == "HKCU" and spec["sub"] == "Run" and spec["name"] == "AIAntivirus":
        raise OSError("это автозапуск самого антивируса: он выключается галочкой на странице «Слежение»")
    if any(w in low for w in ("\\windows defender\\", "securityhealth", "msascuil", "msmpeng")):
        raise OSError("это часть Защитника Windows: программа его не отключает")


def _read_list(path):
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError("не список")
    return rows


def _autorun_warn_path():
    return AUTORUN_OFF.with_name(AUTORUN_OFF.stem + ".warning.txt")


def autorun_off_warning():
    """Предупреждение для окна: список убранных восстановлен из копии и мог потерять запись. "" — всё в порядке."""
    try:
        return _autorun_warn_path().read_text(encoding="utf-8").strip()[:1000]
    except OSError:
        return ""


def autorun_off_warning_clear():
    _autorun_warn_path().unlink(missing_ok=True)


def _autorun_off_load():
    """Список убранных записей. Повреждённый файл не читается как пустой (FR-16): он откладывается в сторону,
    список берётся из копии; если и её нет — отказ с именем отложенного файла, чтобы новая операция
    не затёрла то, по чему записи можно вернуть.

    Рецензия 0.2.7, P2 №5: не удалось отложить повреждённый файл — отказ, файл остаётся на месте (раньше его
    затирала копия). Восстановление из копии видно в окне: копия могла не успеть получить последнюю запись."""
    try:
        return _read_list(AUTORUN_OFF)
    except FileNotFoundError:
        return []
    except OSError as e:  # занят или нет доступа — это не «пусто»
        raise OSError("список убранных записей не читается: " + str(e)[:120])
    except ValueError:
        bad = AUTORUN_OFF.with_name(AUTORUN_OFF.stem + time.strftime(".broken-%Y%m%d-%H%M%S") + AUTORUN_OFF.suffix)
        try:
            os.replace(AUTORUN_OFF, bad)
        except OSError as e:
            journal.log("error", where="autorun-off-list", error="повреждён и не отложен: " + str(e)[:120])
            raise OSError(f"список убранных записей повреждён ({AUTORUN_OFF}) и не отложен в сторону: {str(e)[:120]}. "
                          "Файл не тронут, по нему записи можно вернуть вручную. Новые операции не начаты")
        journal.log("error", where="autorun-off-list", error="повреждён, отложен в " + bad.name)
        try:
            rows = _read_list(AUTORUN_OFF.with_suffix(".bak"))
        except (OSError, ValueError):
            raise OSError(f"список убранных записей повреждён и отложен в {bad}; по нему записи можно вернуть "
                          "вручную. Новые операции не начаты")
        _autorun_off_save(rows, backup=False)
        try:
            _autorun_warn_path().write_text(
                f"Список убранных записей автозагрузки был повреждён и восстановлен из копии ({len(rows)} записей). "
                f"Если последняя убранная запись не видна ниже, её копия — в файле {bad} (для записей реестра "
                "пользователя это единственная копия значения).", encoding="utf-8")
        except OSError:
            pass
        return rows


def _atomic_write(path, rows):
    jsonstore.write(path, rows)


def _autorun_off_save(rows, backup=True):
    """Список и копия .bak с тем же содержимым: копия не отстаёт на одну операцию (рецензия 0.2.7, P2 №5).
    Копия пишется после основного файла: сбой между записями оставляет целым основной."""
    _atomic_write(AUTORUN_OFF, rows)
    if backup:
        try:
            _atomic_write(AUTORUN_OFF.with_suffix(".bak"), rows)
        except OSError as e:
            journal.log("error", where="autorun-off-bak", error=str(e)[:120])


def _autorun_off_update(change):
    """Чтение-изменение-запись списка убранных под замком (jsonstore.locked): две операции сразу не теряют
    записи друг друга. change(rows) возвращает новый список или None, если менять нечего. Вернёт актуальный список.
    Замок не вложенный: внутри change его брать нельзя."""
    with jsonstore.locked(AUTORUN_OFF):
        rows = _autorun_off_load()
        new = change(rows)
        if new is None:
            return rows
        _autorun_off_save(new)
        return new


def _reg_open(spec, access, create=False):
    hive = winreg.HKEY_CURRENT_USER if spec["root"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    view = winreg.KEY_WOW64_32KEY if spec["view"] == 32 else winreg.KEY_WOW64_64KEY
    path = "Software\\Microsoft\\Windows\\CurrentVersion\\" + spec["sub"]
    return (winreg.CreateKeyEx if create else winreg.OpenKey)(hive, path, 0, access | view)


def _reg_read(spec):
    """(значение, тип) или None, если записи нет."""
    try:
        with _reg_open(spec, winreg.KEY_READ) as k:
            return winreg.QueryValueEx(k, spec["name"])
    except FileNotFoundError:
        return None


def _schtasks(*args):
    return autorun_admin._schtasks(*args)  # путь к schtasks.exe — от Windows, не из переменных окружения


def _admin_do(run_admin, args):
    """Действие, которому нужны права администратора, выполняет установленная служба после подтверждения
    Windows (FR-03). run_admin(args) возвращает (текст ошибки или None, итог службы)."""
    if not run_admin:
        raise OSError("для этой записи нужны права администратора")
    err, res = run_admin(args)
    if err:
        raise OSError(err)
    return res


def _task_try(tn, on):
    """Переключает задачу с правами пользователя. True — получилось и подтвердилось."""
    code, _ = _schtasks("/change", "/tn", tn, "/enable" if on else "/disable")
    state = autorun_admin.task_state(tn, _schtasks)
    return not code and state is not None and state[0] is on


def _svc_receipt(rid):
    """Квитанция службы для записи, которой нужны права администратора, или None."""
    from aiav.core import svcclient
    root = svcclient.reg_value("DataDir")
    try:
        return autorun_admin.load(root, rid) if root else None
    except OSError:
        return None


def _autorun_check(rec):
    """FR-03: запись из списка убранных перепроверяется так же строго, как при отключении. Неизвестный вид,
    изменённые поля или чужая цель — отказ до обращения к реестру, Планировщику и карантину."""
    if not isinstance(rec, dict) or rec.get("kind") not in ("reg", "file", "task"):
        raise OSError("неизвестный вид записи: программа её не возвращает")
    if not isinstance(rec.get("id"), str) or not autorun_admin.RID_RX.fullmatch(rec["id"]):
        raise OSError("запись в списке убранных повреждена")
    spec = autorun_parse(rec.get("key", ""), rec.get("value", "") if rec["kind"] == "file" else "")
    if any(rec.get(k) != v for k, v in spec.items()):
        raise OSError("запись в списке убранных изменена или повреждена")
    _autorun_guard(spec, rec.get("data", rec.get("value", "")))
    receipt = rec.get("receipt")
    if receipt is not None and (not isinstance(receipt, str) or not autorun_admin.RID_RX.fullmatch(receipt)):
        raise OSError("запись в списке убранных повреждена")
    if spec["kind"] == "reg":
        if spec["root"] == "HKLM" and not receipt:
            raise OSError("у записи всего компьютера нет квитанции службы: вернуть её программа не может")
        if spec["root"] == "HKCU" and (receipt or rec.get("type") not in _REG_TYPES or not isinstance(rec.get("data"), str)):
            raise OSError("запись в списке убранных повреждена")
    elif spec["kind"] == "task":
        if not receipt and not re.fullmatch(r"[0-9a-f]{64}", str(rec.get("actions", ""))):
            raise OSError("запись в списке убранных повреждена")
    elif not isinstance(rec.get("qid"), str):
        raise OSError("запись в списке убранных повреждена")
    return spec


def _startup_digest(value):
    """Начало SHA-256 файла из снимка папки автозагрузки: «путь [16 знаков]» (см. collect_autoruns)."""
    m = re.search(r"\[([0-9a-f]{16})\]\s*$", str(value or ""))
    return m.group(1) if m else ""


def _autorun_seen(value, now):
    """Совпадает ли запись сейчас с тем, что видел человек (FR-15). value — первая строка снимка, в инцидентах
    обрезана до 600 знаков; пустой снимок (старые вызовы) не сверяется."""
    if not value:
        return True
    now = str(now).split("\n")[0]
    return now == value or (len(value) >= 590 and now.startswith(value))


def autorun_disable(key, value="", reasons=(), run_admin=None):
    """Обратимо убирает запись из автозагрузки. Значение реестра удаляется, а его копия ложится в список
    убранных; файл уходит в карантин; задача Планировщика выключается, но не удаляется. Запись всего
    компьютера и задачу, которую не выключить правами пользователя, убирает служба: копию она хранит в своей
    квитанции, а в список окна попадает только её номер."""
    spec = autorun_parse(key, value)
    _autorun_guard(spec, value)
    rec = dict(spec, id=time.strftime("%Y%m%d-%H%M%S") + "-" + hashlib.sha256(spec["ident"].encode()).hexdigest()[:8],
               key=str(key), time=time.strftime("%Y-%m-%d %H:%M:%S"), reasons=list(reasons), value=str(value).split("\n")[0])
    if any(r.get("ident") == spec["ident"] for r in autorun_disabled_list()):
        raise OSError("эта запись уже в списке убранных")
    if spec["kind"] == "reg" and spec["root"] == "HKLM":
        got = _reg_read(spec)
        if got is None:
            raise OSError("такой записи уже нет, обновите список")
        if not _autorun_seen(rec["value"], got[0]):
            raise OSError("запись изменилась после того, как вы её видели: обновите список и решите заново")
        _autorun_guard(spec, got[0])
        res = _admin_do(run_admin, ["autorun-off", "reg", str(spec["view"]), spec["sub"], spec["name"]])
        done = res.get("rec") or {}
        rec.update(receipt=res["id"], value=str(done.get("data", got[0])))
        _autorun_off_update(lambda rows: [rec] + rows)
    elif spec["kind"] == "reg":
        got = _reg_read(spec)
        if got is None:
            raise OSError("такой записи уже нет, обновите список")
        if got[1] not in _REG_TYPES or not isinstance(got[0], str):
            raise OSError("запись необычного типа: программа её не трогает")
        if not _autorun_seen(rec["value"], got[0]):
            raise OSError("запись изменилась после того, как вы её видели: обновите список и решите заново")
        _autorun_guard(spec, got[0])
        rec.update(data=got[0], type=got[1], value=str(got[0]))
        _autorun_off_update(lambda rows: [rec] + rows)  # копия записывается до удаления
        try:
            try:
                with _reg_open(spec, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, spec["name"])
            except PermissionError:
                raise OSError("Windows не разрешила изменить запись")
            if _reg_read(spec) is not None:
                raise OSError("запись осталась на месте")
        except OSError:
            if _reg_read(spec) is not None:  # не убрана: копия не нужна
                _autorun_off_update(lambda rows: [r for r in rows if r.get("id") != rec["id"]])
            raise
    elif spec["kind"] == "file":
        # рецензия 0.2.7, P2 №6: без отпечатка в снимке файл не трогается — человек решает по свежему списку.
        # Отпечаток снимка считается по первым 4 МБ: сверяем его тем же способом, а карантину передаём полный
        # SHA-256 того же чтения, и копия в карантине сверяется с ним.
        seen = _startup_digest(value)
        if not seen:
            raise OSError("в карточке нет отпечатка файла: обновите список автозагрузки и решите по свежей карточке")
        try:
            head, full = autoruns._file_digests(spec["file"])
        except FileNotFoundError:
            raise OSError("такого файла уже нет, обновите список")
        if head != seen:
            raise OSError("файл изменился после того, как вы его видели: обновите список и решите заново")
        try:
            meta = quarantine.quarantine(spec["file"], list(reasons) or ["убран из автозагрузки"], expect_sha=full)
        except PermissionError:
            raise OSError("файл лежит в общей папке автозагрузки: для неё нужны права администратора, "
                          "так программа пока не умеет")
        rec.update(qid=meta["id"], value=spec["file"])
        _autorun_off_update(lambda rows: [rec] + rows)
    else:
        state = autorun_admin.task_state(spec["tn"], _schtasks)
        if state is None:
            raise OSError("задачи уже нет или Windows не даёт её прочитать")
        if not state[0]:
            raise OSError("задача уже выключена")
        rec["actions"] = state[1]
        # FR-16: запись для возврата сохраняется до выключения; не выключилась — запись убирается
        _autorun_off_update(lambda rows: [rec] + rows)
        try:
            if not _task_try(spec["tn"], False):
                rec["receipt"] = _admin_do(run_admin, ["autorun-off", "task", spec["tn"]])["id"]
                _autorun_off_update(lambda rows: [rec if r.get("id") == rec["id"] else r for r in rows])
        except BaseException:
            st = autorun_admin.task_state(spec["tn"], _schtasks)
            if st is not None and st[0]:  # задача по-прежнему включена: запись о возврате не нужна
                _autorun_off_update(lambda rows: [r for r in rows if r.get("id") != rec["id"]])
            raise
    journal.log("autorun_off", path=rec["key"], id=rec["id"], kind=rec["kind"], text=rec["value"][:600], reasons=rec["reasons"])
    return rec


def autorun_disabled_list():
    """Список убранных. Для записей с квитанцией службы показывается то, что хранит квитанция: именно это
    и вернётся."""
    alive = {m["id"] for m in quarantine.quarantine_list()}

    def drop_gone(rows):
        keep = [r for r in rows if not isinstance(r, dict) or r.get("kind") != "file" or r.get("qid") in alive]
        return keep if len(keep) != len(rows) else None
    keep = _autorun_off_update(drop_gone)
    out = []
    for r in keep:
        if not isinstance(r, dict):
            continue
        r = dict(r)
        if isinstance(r.get("receipt"), str):
            got = _svc_receipt(r["receipt"])
            r["admin"] = True
            if got is None:
                r["broken"] = "квитанции службы нет или она повреждена: вернуть запись программа не может"
            elif got["ident"] != r.get("ident"):
                r["broken"] = "квитанция службы относится к другой записи"
            elif got["kind"] == "reg":
                r["value"] = got["data"]
        out.append(r)
    return out


def autorun_restore(rid, run_admin=None):
    """Возвращает убранную запись в прежнем виде. Запись с квитанцией возвращает служба по своей квитанции."""
    rec = next((r for r in _autorun_off_load() if isinstance(r, dict) and r.get("id") == rid), None)
    if not rec:
        raise OSError("запись не найдена в списке убранных")
    spec = _autorun_check(rec)
    if rec.get("receipt"):
        got = _svc_receipt(rec["receipt"])
        if got is None or got["ident"] != spec["ident"]:
            raise OSError("квитанция службы не найдена или относится к другой записи: возврат отменён")
        _admin_do(run_admin, ["autorun-on", rec["receipt"]])
    elif spec["kind"] == "reg":
        got = _reg_read(spec)
        if got is not None and (got[0], got[1]) != (rec["data"], rec["type"]):
            raise OSError("в автозагрузке уже есть другая запись с таким именем")
        if got is None:
            try:
                with _reg_open(spec, winreg.KEY_SET_VALUE, create=True) as k:
                    winreg.SetValueEx(k, spec["name"], 0, rec["type"], rec["data"])
            except PermissionError:
                raise OSError("Windows не разрешила вернуть запись")
            got = _reg_read(spec)
            if got is None or got[0] != rec["data"]:
                raise OSError("запись не вернулась в прежнем виде, копия сохранена в списке убранных")
    elif spec["kind"] == "file":
        quarantine.restore(rec["qid"])
    else:
        state = autorun_admin.task_state(spec["tn"], _schtasks)
        if state is None:
            raise OSError("задачи больше нет или Windows не даёт её прочитать")
        if state[1] != rec["actions"]:
            raise OSError("задачу изменили после того, как её выключили: возврат отменён")
        if not state[0] and not _task_try(spec["tn"], True):
            raise OSError("Windows не разрешила включить задачу")
    _autorun_off_update(lambda rows: [r for r in rows if not (isinstance(r, dict) and r.get("id") == rid)])
    journal.log("autorun_on", path=rec["key"], id=rid, kind=rec["kind"])
    return rec
