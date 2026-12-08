# -*- coding: utf-8 -*-
"""Обновление программы, сторона окна (docs/UPDATES.md): проверка выпуска раз в сутки, скачивание и проверка комплекта.

Окно только готовит комплект: скачивает zip, сверяет размер и SHA-256 из подписанной записи, распаковывает в
закрытую папку, сверяет её с манифестом сборки и закрывает права. Ставит комплект не этот модуль: человек нажимает
кнопку, дальше работает обычная установка службы (запрос Windows, сверка манифеста, запрет понижения версии)."""
import hashlib
import os
import shutil
import stat
import threading
import time
import zipfile
from pathlib import Path

from aiav.core import acl, bases, cloud, jsonstore, paths, settings
from aiav.service import svcsetup
from aiav.service.bundle import SERVICE_DIR, WINDOW_EXE
from aiav.version import VERSION

ROOT = paths.DATA / "updates"            # updates/<версия>/ — папка вида dist; рядом <версия>.zip(.part) при скачивании
STATE = paths.DATA / "update.json"       # когда проверяли и что нашли
CHECK_EVERY = 24 * 3600
MIRROR_BUDGET = 900                      # секунд на одно зеркало: мёртвое зеркало не держит остальные
MAX_FILES = 20000
MAX_UNPACKED = 1 << 30                   # распакованный комплект не больше 1 ГиБ
EXPECTED = (WINDOW_EXE, SERVICE_DIR)

PROGRESS = {"stage": "idle", "done": 0, "total": 0, "error": "", "version": ""}
_lock = threading.Lock()
_worker = {"thread": None}


class UpdateError(RuntimeError):
    """Комплект не скачан или не принят. Текст — для человека."""


def _channel():
    value = settings.load_settings().get("update_channel", "stable")
    return value if value in cloud.CHANNELS else "stable"


def _progress(**kw):
    with _lock:
        PROGRESS.update(kw)


def progress():
    with _lock:
        return dict(PROGRESS)


# ---------------------------------------------------------------- проверка выпуска

def _result(manifest, current):
    if cloud.is_newer(manifest, current):
        if not cloud.can_update_from(manifest, current):
            return {"state": "error", "version": manifest["version"], "notes": manifest.get("notes", {}),
                    "error": f"Эта версия ({current}) слишком старая для прямого обновления: "
                             f"сначала нужна версия {manifest['min_from']} или новее."}
        return {"state": "available", "version": manifest["version"], "notes": manifest.get("notes", {}), "error": ""}
    return {"state": "none", "version": manifest["version"], "notes": {}, "error": ""}


def check(now=None, current=None, channel=None, force=False, fetch=None):
    """Не чаще раза в 24 часа спрашивает сервер о новом выпуске. Возвращает
    {state: "disabled"|"none"|"available"|"error", version, notes, error}.
    Между проверками отвечает по сохранённой записи (подпись проверяется заново), сравнивая её с текущей версией."""
    now = time.time() if now is None else now
    current = current or VERSION
    if not cloud.enabled():
        return {"state": "disabled", "version": "", "notes": {}, "error": "Обновление отключено: в этой сборке нет ключа выпусков."}
    channel = channel or _channel()
    saved = jsonstore.read(STATE)
    age = now - float(saved.get("checked") or 0)
    fresh = saved.get("channel") == channel and 0 <= age < CHECK_EVERY
    if fresh and not force:
        if saved.get("error"):
            return {"state": "error", "version": "", "notes": {}, "error": str(saved["error"])}
        try:
            return _result(cloud.accept(saved["manifest"], channel), current)
        except (cloud.CloudError, KeyError, TypeError):
            pass  # сохранённое не подошло — спросим сервер
    try:
        manifest = (fetch or cloud.fetch_manifest)(channel)
        record = {"checked": now, "channel": channel, "manifest": manifest, "error": ""}
        out = _result(manifest, current)
    except cloud.Disabled as e:
        return {"state": "disabled", "version": "", "notes": {}, "error": str(e)}
    except cloud.CloudError as e:
        record = {"checked": now, "channel": channel, "error": str(e)}
        out = {"state": "error", "version": "", "notes": {}, "error": str(e)}
    jsonstore.update(STATE, lambda d: (d.clear(), d.update(record)))
    return out


NONE = {"state": "none", "version": "", "notes": {}, "error": ""}
_bg = {"thread": None, "failed": 0.0}
RETRY_AFTER_CRASH = 600


def _due(channel, now):
    """True, если check() пошёл бы в сеть: ключ есть, а сохранённая проверка старше суток или другого канала."""
    saved = jsonstore.read(STATE)
    age = now - float(saved.get("checked") or 0)
    return not (saved.get("channel") == channel and 0 <= age < CHECK_EVERY)


def check_background(now=None, current=None, channel=None, fetch=None):
    """check() для окна: не ждёт сети. Если проверка не нужна (ответ по сохранённой записи, ключа нет) — отвечает
    сразу; если пора спрашивать сервер, запускает проверку в фоновом потоке и пока отвечает «нового нет».
    Результат ляжет в update.json, и следующий вызов вернёт его без сети. Одновременно идёт одна проверка."""
    now = time.time() if now is None else now
    channel = channel or _channel()
    if not cloud.enabled() or not _due(channel, now):
        return check(now=now, current=current, channel=channel, fetch=fetch)

    def work():
        try:
            check(now=now, current=current, channel=channel, fetch=fetch)
        except Exception:  # сбой проверки не должен ни ронять поток, ни крутить сеть на каждый вызов страницы
            _bg["failed"] = time.time()

    with _lock:
        th = _bg["thread"]
        if (th is None or not th.is_alive()) and time.time() - _bg["failed"] >= RETRY_AFTER_CRASH:
            th = _bg["thread"] = threading.Thread(target=work, name="update-check", daemon=True)
            th.start()
    return dict(NONE, notes={})


def cached_manifest(channel=None):
    """Подписанная запись из последней проверки (подпись и поля проверяются заново) или None."""
    channel = channel or _channel()
    saved = jsonstore.read(STATE)
    try:
        return cloud.accept(saved["manifest"], channel) if saved.get("channel") == channel else None
    except (cloud.CloudError, KeyError, TypeError):
        return None


# ---------------------------------------------------------------- скачивание и распаковка

def _rmtree(path):
    shutil.rmtree(path, ignore_errors=True)


def clean_old(keep, root=None):
    """Убирает всё в updates/, кроме комплекта версии keep (и его скачиваемого zip): старые версии и обломки."""
    root = Path(root or ROOT)
    if not root.is_dir():
        return
    for p in root.iterdir():
        if p.name in (keep, keep + ".zip", keep + ".zip.part", keep + ".zip.tag"):
            continue
        if p.is_dir() and not acl.is_link(p):
            _rmtree(p)
        else:
            try:
                p.unlink()
            except OSError:
                pass


def _safe_member(info):
    """Относительный путь элемента zip внутри комплекта (список частей) или UpdateError."""
    name = info.filename.replace("\\", "/")
    is_dir = name.endswith("/")
    parts = name.rstrip("/").split("/")
    if (not name or name.startswith("/") or ":" in name or "\x00" in name or
            any(p in ("", ".", "..") or p != p.strip() or p.endswith(".") for p in parts)):
        raise UpdateError(f"в комплекте недопустимый путь: {info.filename!r}")
    if parts[0] not in EXPECTED:
        raise UpdateError(f"в комплекте лишний элемент верхнего уровня: {parts[0]!r}")
    if parts[0] == WINDOW_EXE and (len(parts) > 1 or is_dir):
        raise UpdateError("в комплекте окно AIAntivirus.exe — не файл")
    mode = info.external_attr >> 16
    if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise UpdateError(f"в комплекте ссылка или особый файл: {info.filename!r}")
    if info.flag_bits & 0x1:
        raise UpdateError("комплект зашифрован паролем")
    return parts, is_dir


def unpack(zip_path, dest):
    """Безопасная распаковка комплекта в пустую папку dest. Все пути проверяются до первой записи."""
    dest = Path(dest)
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        raise UpdateError("скачанный файл — не zip-архив")
    with zf:
        infos = zf.infolist()
        if not infos or len(infos) > MAX_FILES:
            raise UpdateError("в комплекте нет файлов или их слишком много")
        total, seen, plan = 0, set(), []
        for info in infos:
            parts, is_dir = _safe_member(info)
            key = "/".join(parts).lower()
            if key in seen:
                raise UpdateError(f"в комплекте повторяется путь: {info.filename!r}")
            seen.add(key)
            total += info.file_size
            plan.append((info, parts, is_dir))
        if total > MAX_UNPACKED:
            raise UpdateError("комплект слишком большой после распаковки")
        base = os.path.abspath(dest)
        written = 0
        for info, parts, is_dir in plan:
            target = os.path.abspath(os.path.join(base, *parts))
            if os.path.commonpath([base, target]) != base or target == base:
                raise UpdateError(f"путь выходит за пределы папки: {info.filename!r}")
            if is_dir:
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "xb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_UNPACKED or written > total:
                        raise UpdateError("комплект больше, чем заявлено в архиве")
                    out.write(chunk)


def _fetch_zip(entry, zip_path, fetch, on_progress):
    """Зеркала по порядку; успех — когда размер и SHA-256 совпали. Иначе UpdateError с причиной последнего зеркала."""
    last = "нет адресов"
    for url in entry["urls"]:
        try:
            done, size = fetch(url, zip_path, budget=MIRROR_BUDGET, on_progress=on_progress)
        except Exception as e:
            last = f"зеркало не отвечает: {str(e)[:100]}"
            continue
        if not done:
            last = "скачивание не закончилось за отведённое время"
            continue
        if size != entry["size"] or acl.file_sha(zip_path) != entry["sha256"]:
            Path(zip_path).unlink(missing_ok=True)  # чужое или битое содержимое: к докачке не годится
            last = "размер или контрольная сумма файла не совпали с подписанной записью"
            continue
        return
    raise UpdateError("Не удалось скачать обновление: " + last)


def _verify_unpacked(dist, version):
    svc = Path(dist) / SERVICE_DIR
    try:
        data = svcsetup.read_manifest(svc)
    except RuntimeError as e:
        raise UpdateError(str(e))
    if svcsetup.version_tuple(data.get("version")) != svcsetup.version_tuple(version):
        raise UpdateError(f"версия комплекта ({data.get('version')}) не совпала с выпуском ({version})")
    problems = svcsetup.verify_tree(svc, data["service"])
    window = Path(dist) / WINDOW_EXE
    if not window.is_file() or acl.is_link(window) or acl.file_sha(window) != data["window"]:
        problems.append("окно AIAntivirus.exe не совпало с манифестом")
    if problems:
        raise UpdateError("комплект не прошёл сверку с манифестом: " + "; ".join(problems[:3]))


def download(manifest, on_progress=None, fetch=None, root=None, channel=None):
    """Скачивает и проверяет комплект выпуска. Возвращает {"ok", "error", "source"}: source — папка
    AIAntivirusService закрытого проверенного комплекта. Любой сбой убирает неполную папку."""
    root = Path(root or ROOT)
    fetch = fetch or bases.download_resume
    version = str((manifest or {}).get("version", ""))
    tmp = None

    def report(done, total):
        _progress(stage="downloading", done=done, total=total or manifest["bundle"]["size"])
        if on_progress:
            on_progress(done, total)

    try:
        manifest = cloud.accept(manifest, channel or manifest.get("channel", "stable"))
        version = manifest["version"]
        _progress(stage="downloading", done=0, total=manifest["bundle"]["size"], error="", version=version)
        root.mkdir(parents=True, exist_ok=True)
        clean_old(version, root)
        if ready_source(root=root, version=version):
            _progress(stage="ready")
            return {"ok": True, "error": "", "source": ready_source(root=root, version=version)}
        _rmtree(root / version)
        zip_path = root / (version + ".zip")
        _fetch_zip(manifest["bundle"], zip_path, fetch, report)
        _progress(stage="verifying")
        me = acl.current_sid()
        tmp = root / f"{version}.tmp-{os.getpid()}"
        _rmtree(tmp)
        acl.make_private_dir(tmp, me)
        unpack(zip_path, tmp)
        _verify_unpacked(tmp, version)
        failed = acl.lock_dir(tmp, me)
        if failed:
            raise UpdateError("не удалось закрыть права папки комплекта")
        final = root / version
        os.replace(tmp, final)
        tmp = None
        why = svcsetup.source_closed(final / SERVICE_DIR)
        if why:
            _rmtree(final)
            raise UpdateError("комплект не закрыт от других учётных записей: " + why)
        zip_path.unlink(missing_ok=True)
        _progress(stage="ready", error="")
        return {"ok": True, "error": "", "source": str(final / SERVICE_DIR)}
    except Exception as e:
        err = str(e) if isinstance(e, (UpdateError, cloud.CloudError)) else "Обновление не скачано: " + str(e)[:160]
        if tmp:
            _rmtree(tmp)
        if version and cloud.VERSION_RE.fullmatch(version):
            if not ready_source(root=root, version=version):
                _rmtree(root / version)
            (root / (version + ".zip")).unlink(missing_ok=True)
        _progress(stage="error", error=err)
        return {"ok": False, "error": err, "source": ""}


def start_download(manifest):
    """Скачивание в фоновом потоке; ход — progress(). False, если уже идёт."""
    with _lock:
        t = _worker["thread"]
        if t and t.is_alive():
            return False
        _worker["thread"] = threading.Thread(target=download, args=(manifest,), daemon=True, name="aiav-update")
        _worker["thread"].start()
    return True


def running():
    t = _worker["thread"]
    return bool(t and t.is_alive())


def ready_source(root=None, version=None, full=True):
    """Папка AIAntivirusService проверенного закрытого комплекта (самого нового, либо указанной версии) или "".
    full=False — без пересчёта сумм всех файлов (для частых опросов страницы)."""
    root = Path(root or ROOT)
    try:
        folders = [p for p in root.iterdir() if p.is_dir() and ".tmp-" not in p.name and cloud.VERSION_RE.fullmatch(p.name)]
    except OSError:
        return ""
    if version:
        folders = [p for p in folders if p.name == version]
    for dist in sorted(folders, key=lambda p: svcsetup.version_tuple(p.name), reverse=True):
        svc = dist / SERVICE_DIR
        try:
            if acl.is_link(dist) or svcsetup.source_closed(svc):
                continue
            data = svcsetup.read_manifest(svc)
            if svcsetup.version_tuple(data.get("version")) != svcsetup.version_tuple(dist.name):
                continue
            if full:
                if svcsetup.verify_tree(svc, data["service"]) or not (dist / WINDOW_EXE).is_file() \
                        or acl.file_sha(dist / WINDOW_EXE) != data["window"]:
                    continue
        except Exception:
            continue
        return str(svc)
    return ""
