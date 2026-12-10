"""Базы: правила YARA и хэши MalwareBazaar — загрузка, поколения, обновление."""
import os
import re
import threading
import time
from pathlib import Path

from aiav.core import journal, paths, scan, settings


# ---------------------------------------------------------------- базы: правила YARA и хэши

RULES_DIR = paths.DATA / "rules"
HASH_DIR = paths.DATA / "hashes"
HASH_BIN = HASH_DIR / "known-bad.bin"
ABUSE_KEY = paths.DATA / "abuse-auth-key.txt"
YARA_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
BASES = {"loaded": False, "rules": None, "rule_count": 0, "yara_error": "", "hashes": b""}
_bases_lock = threading.Lock()
BASES_SHARED = False  # True: окно читает базы из папки службы и само их не меняет


def use_bases(root, shared=False):
    """Переключает папки правил и хэшей: служба держит их отдельно от личных данных, окно читает оттуда же."""
    global RULES_DIR, HASH_DIR, HASH_BIN, BASES_SHARED
    RULES_DIR, HASH_DIR = Path(root) / "rules", Path(root) / "hashes"
    HASH_BIN = HASH_DIR / "known-bad.bin"
    BASES_SHARED = shared
    load_bases(force=True)


def load_yara():
    """Собирает все *.yar из папки правил; собранный вариант кэшируется рядом.

    Если набор на диске не собирается, прежние правила в памяти остаются рабочими (FR-09)."""
    try:
        import yara
    except ImportError:
        BASES.update(rules=None, rule_count=0, yara_error="библиотека yara-python не встроена в эту сборку")
        return
    try:
        RULES_DIR.mkdir(exist_ok=True)
    except OSError:
        pass
    sources = sorted(RULES_DIR.glob("*.yar"))
    if not sources:
        BASES.update(rules=None, rule_count=0, yara_error="правил ещё нет, нажмите «Обновить базы»")
        return
    compiled = RULES_DIR / "compiled.bin"
    rules = None
    try:
        # строго новее источника: при равном времени (грубые часы, быстрая замена) собираем из источника заново
        if compiled.exists() and compiled.stat().st_mtime_ns > max(f.stat().st_mtime_ns for f in sources):
            rules = yara.load(str(compiled))
    except Exception:
        rules = None
    if rules is None:
        try:
            rules = yara.compile(filepaths={f.stem: str(f) for f in sources})
        except Exception as e:
            BASES["yara_error"] = ("ошибка в правилах: " + str(e)[:200]
                                   + ("; работают прежние правила" if BASES["rules"] is not None else ""))
            return
        try:
            rules.save(str(compiled))
        except Exception:
            pass  # папка только для чтения (базы службы): правила работают и без сохранённой сборки
    BASES.update(rules=rules, rule_count=sum(1 for _ in rules), yara_error="")


def yara_reasons(rules, path):
    """Список (вес, текст) по совпавшим правилам. Вес берётся из поля score правила."""
    out = []
    try:
        matches = rules.match(str(path), timeout=20, fast=True)
    except Exception:
        return out
    for m in matches[:4]:
        try:
            score = int(m.meta.get("score", 60))
        except (TypeError, ValueError):
            score = 60
        out.append((6, "YARA: " + m.rule + scan.YARA_STRONG) if score >= 75 else (3 if score >= 50 else 1, "YARA: " + m.rule))
    return out


def yara_data_reasons(rules, data):
    """То же для содержимого в памяти (файл из архива): на диск ничего не пишется."""
    out = []
    try:
        matches = rules.match(data=data, timeout=20, fast=True)
    except Exception:
        return out
    for m in matches[:4]:
        try:
            score = int(m.meta.get("score", 60))
        except (TypeError, ValueError):
            score = 60
        out.append((6, "YARA: " + m.rule + scan.YARA_STRONG) if score >= 75 else (3 if score >= 50 else 1, "YARA: " + m.rule))
    return out


def pack_hashes(hex_digests):
    return b"".join(sorted({bytes.fromhex(h) for h in hex_digests}))


def hash_in(blob, hex_digest):
    """Двоичный поиск по отсортированному блоку 32-байтных хэшей."""
    key = bytes.fromhex(hex_digest)
    lo, hi = 0, len(blob) // 32
    while lo < hi:
        mid = (lo + hi) // 2
        cur = blob[mid * 32: mid * 32 + 32]
        if cur < key:
            lo = mid + 1
        elif cur > key:
            hi = mid
        else:
            return True
    return False


def build_hash_bin():
    """Собирает все SHA-256 из текстовых файлов папки hashes в один двоичный файл."""
    HASH_DIR.mkdir(exist_ok=True)
    found = set()
    rx = re.compile(r"\b[0-9a-fA-F]{64}\b")
    for f in list(HASH_DIR.glob("*.txt")) + list(HASH_DIR.glob("*.csv")):
        with open(f, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if not line.startswith("#"):
                    found.update(h.lower() for h in rx.findall(line))
    _write_atomic(HASH_BIN, pack_hashes(found))  # обрыв записи или полный диск оставляют прежний индекс
    return len(found)


def _write_atomic(path, data):
    """Пишет файл рядом и подменяет целиком: читатель видит либо старое, либо новое содержимое.
    Имя временного файла своё у каждого вызова: два одновременных обновления не портят друг другу запись."""
    tmp = _stage_path(path, ".tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _stage_path(target, suffix):
    """Свободное имя рядом с target для временного файла; файл создан пустым, занять его другим нельзя."""
    import tempfile
    target = Path(target)
    fd, name = tempfile.mkstemp(prefix=target.name + ".", suffix=suffix, dir=str(target.parent))
    os.close(fd)
    return Path(name)


def load_bases(force=False):
    with _bases_lock:
        if BASES["loaded"] and not force:
            return
        load_yara()
        try:
            BASES["hashes"] = HASH_BIN.read_bytes()
        except OSError:
            BASES["hashes"] = b""
        BASES["loaded"] = True


def bases_status():
    load_bases()
    lines = []
    if BASES["rules"] is not None:
        try:
            newest = max(f.stat().st_mtime for f in RULES_DIR.glob("*.yar"))
            lines.append(f"Правила YARA: {BASES['rule_count']} (обновлены {time.strftime('%d.%m.%Y', time.localtime(newest))}).")
        except (OSError, ValueError):  # файлы правил убрали с диска
            lines.append(f"Правила YARA: {BASES['rule_count']}, но файлов правил на диске нет.")
    else:
        lines.append("Правила YARA: не подключены — " + BASES["yara_error"] + ".")
    lines.append(f"Хэш-база: {len(BASES['hashes']) // 32} известных вредоносных файлов.")
    if not ABUSE_KEY.exists():
        lines.append("MalwareBazaar: не подключён. С 21.10.2026 abuse.ch отдаёт выгрузки только с бесплатным ключом "
                     f"Auth-Key (auth.abuse.ch). Положите ключ одной строкой в файл {ABUSE_KEY}.")
    if BASES_SHARED:
        lines.append(f"Базы общие со службой и лежат в её защищённой папке {RULES_DIR.parent}; обновляет их служба.")
        lines.append(f"Свои плохие хэши: по одному на строку в файле {paths.DATA / 'bad_hashes.txt'}.")
    else:
        lines.append(f"Свои списки хэшей можно класть файлами .txt в папку {HASH_DIR}.")
    return "\n".join(lines)


def _download(url, limit=200 << 20):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "rules-updater"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise OSError("файл больше ожидаемого, загрузка прервана")
    return data


PROGRESS = {"stage": "", "done": 0, "total": 0}
_progress_lock = threading.Lock()


def set_progress(stage="", done=0, total=0):
    """Ход долгого обновления для полосы в окне. stage: '' — ничего не идёт, 'full' — качается полная выгрузка
    (done и total в байтах, total 0 — сервер ещё не назвал размер), 'unpack' — распаковка, 'index' — сборка базы."""
    with _progress_lock:
        PROGRESS.update(stage=stage, done=int(done or 0), total=int(total or 0))


def progress():
    with _progress_lock:
        return dict(PROGRESS)


def download_resume(url, dest, budget=1500, secret="", on_progress=None, verify=None):
    """Качает большой файл с докачкой: обрыв или лимит сервера не теряют уже скачанное.

    Возвращает (готово, байт на диске). При ответе 429 ждёт минуту; за budget секунд не успел — доделает в следующий раз.
    on_progress(байт на диске, размер всего файла или 0) вызывается в начале ответа и после каждого куска.
    verify(путь) — проверка содержимого, когда сервер не назвал размер (ответ 200 без Content-Length и
    Content-Range): оборванную молча передачу иначе не отличить от целого файла (A14). Не прошла — кусок
    удаляется и качается заново.
    """
    import urllib.error
    import urllib.request
    part = Path(str(dest) + ".part")
    tag = Path(str(dest) + ".tag")  # версия выгрузки, к которой относится докачанная часть (FR-09)
    started = time.time()
    while time.time() - started < budget:
        have = part.stat().st_size if part.exists() else 0
        headers = {"User-Agent": "rules-updater", "Range": f"bytes={have}-"}
        if have and tag.exists():
            # If-Range: если выгрузка на сервере сменилась, он отдаст её целиком, а не хвост новой версии
            headers["If-Range"] = tag.read_text(encoding="ascii", errors="ignore").strip()
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                rng = r.headers.get("Content-Range", "")
                total = int(rng.rsplit("/", 1)[1]) if "/" in rng and rng.rsplit("/", 1)[1].isdigit() else None
                m = re.match(r"bytes\s+(\d+)-", rng)
                start = int(m.group(1)) if m else None
                if total is None and r.status != 206 and (r.headers.get("Content-Length") or "").isdigit():
                    total = int(r.headers["Content-Length"])  # ответ 200: длина всего файла; обрезок не считается готовым
                if r.status == 206 and start not in (0, have):
                    raise OSError("сервер прислал не тот кусок файла")
                # сервер отдал файл с начала: ответ 200 или 206 от нулевого байта (обычный ответ на bytes=0-)
                fresh = r.status != 206 or start == 0
                if fresh:
                    stamp = r.headers.get("ETag") or r.headers.get("Last-Modified") or ""
                    if stamp:
                        tag.write_text(stamp, encoding="ascii", errors="ignore")
                    elif tag.exists():
                        tag.unlink()
                on_disk = 0 if fresh else have
                if on_progress:
                    on_progress(on_disk, total or 0)
                with open(part, "wb" if fresh else "ab") as f:
                    while time.time() - started < budget:
                        chunk = r.read(1 << 18)
                        if not chunk:
                            break
                        f.write(chunk)
                        on_disk += len(chunk)
                        if on_progress:
                            on_progress(on_disk, total or 0)
            size = part.stat().st_size
            unsized = fresh and total is None and time.time() - started < budget
            if unsized and verify and not verify(part):
                part.unlink(missing_ok=True)  # продолжать нечего: у ответа без размера нет места докачки
                tag.unlink(missing_ok=True)
                time.sleep(5)
                continue
            if (total and size >= total) or unsized:
                os.replace(part, dest)
                tag.unlink(missing_ok=True)
                return True, size
        except urllib.error.HTTPError as e:
            if e.code == 416 and have:  # запрошено за концом файла: всё уже скачано
                os.replace(part, dest)
                tag.unlink(missing_ok=True)
                return True, have
            if e.code != 429:
                raise OSError(f"сервер ответил {e.code}")
            try:
                wait = int(e.headers.get("Retry-After") or 60)
            except ValueError:
                wait = 60
            if wait > 120:  # суточный лимит сервера: не стучимся, пока он не истечёт
                settings.save_settings(full_retry_at=time.time() + wait)
                return False, have
            time.sleep(wait + 1)
        except OSError as e:
            if secret and secret in str(e):
                raise OSError("ошибка сети")
            time.sleep(5)
    return False, part.stat().st_size if part.exists() else 0


YARA_MEMBER_LIMIT = 100 << 20  # распакованный файл правил из архива YARA Forge
HASH_MEMBER_LIMIT = 1 << 30    # распакованная полная выгрузка хэшей MalwareBazaar
MIN_FULL_HASHES = 10000        # меньше — это не полная выгрузка, а ошибка или обрезок
BASES_RETRY = 3 * 3600         # после неудачной попытки следующая обычная — через 3 ч, а не через сутки


def bases_due(s, now=None):
    """Пора ли обычное обновление: прошли сутки с последнего успеха и 3 ч с последней попытки."""
    now = now or time.time()
    return now - s.get("bases_updated", 0) > 86400 and now - s.get("bases_tried", 0) > BASES_RETRY


def _update_rules(notes):
    """Новое поколение правил: распаковка с ограничением, сборка вместе с остальными правилами, проверка числа
    правил — и только потом подмена рабочего файла (FR-09). Любой сбой оставляет прежние правила."""
    import io
    import zipfile
    try:
        import yara
    except ImportError:
        notes.append("Правила YARA не обновлялись: библиотека yara-python не встроена в эту сборку.")
        return False
    stage, cstage = None, None
    try:
        with zipfile.ZipFile(io.BytesIO(_download(YARA_URL))) as z:
            info = next((i for i in z.infolist() if i.filename.lower().endswith(".yar")), None)
            if info is None:
                raise ValueError("в архиве нет файла правил")
            if info.file_size > YARA_MEMBER_LIMIT:
                raise ValueError("файл правил в архиве больше 100 МБ")
            with z.open(info) as src:  # пути из архива не используются; контрольная сумма проверяется при чтении
                data = src.read(YARA_MEMBER_LIMIT + 1)
        if len(data) > YARA_MEMBER_LIMIT:
            raise ValueError("файл правил в архиве больше 100 МБ")
        if b"rule " not in data:
            raise ValueError("в файле нет правил YARA")
        stage = _stage_path(RULES_DIR / "yara-forge-core.yar", ".new")
        stage.write_bytes(data)
        live = {f.stem: str(f) for f in RULES_DIR.glob("*.yar") if f.name != "yara-forge-core.yar"}
        live["yara-forge-core"] = str(stage)
        rules = yara.compile(filepaths=live)
        count, old = sum(1 for _ in rules), BASES["rule_count"]
        if not count or (old and count < old // 2):
            raise ValueError(f"в новом наборе {count} правил, в действующем {old}")
        os.replace(stage, RULES_DIR / "yara-forge-core.yar")  # единственная точка публикации нового поколения
    except Exception as e:
        notes.append("Правила YARA не обновлены, работают прежние: " + str(e)[:150])
        return False
    finally:
        if stage is not None:
            try:
                stage.unlink(missing_ok=True)
            except OSError:
                pass
    # Собранный файл — только кэш: правила уже проверены и опубликованы. Не удалось его заменить — прежний
    # compiled.bin старше нового источника, и load_yara соберёт правила из источника заново (FR-09).
    try:
        cstage = _stage_path(RULES_DIR / "compiled.bin", ".new")
        rules.save(str(cstage))
        os.replace(cstage, RULES_DIR / "compiled.bin")
    except Exception:
        if cstage is not None:
            try:
                cstage.unlink(missing_ok=True)
            except OSError:
                pass
    notes.append(f"Правила YARA обновлены: {count}.")
    return True


def _zip_whole(path):
    """Архив дочитан до конца: оглавление zip лежит в хвосте файла, у обрезка его нет."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            return bool(z.infolist())
    except (zipfile.BadZipFile, OSError):
        return False


def _extract_full(archive, target):
    """Распаковывает полную выгрузку хэшей рядом с целевым файлом, проверяет её и только потом подменяет."""
    import zipfile
    tmp = _stage_path(target, ".tmp")
    rx = re.compile(rb"\b[0-9a-f]{64}\b")
    try:
        with zipfile.ZipFile(archive) as z:
            info = z.infolist()[0]
            if info.file_size > HASH_MEMBER_LIMIT:
                raise ValueError("выгрузка в архиве больше 1 ГБ")
            count, size = 0, 0
            with z.open(info) as src, open(tmp, "wb") as dst:
                for line in src:
                    size += len(line)
                    if size > HASH_MEMBER_LIMIT:
                        raise ValueError("выгрузка в архиве больше 1 ГБ")
                    if not line.startswith(b"#"):
                        count += len(rx.findall(line.lower()))
                    dst.write(line)
                dst.flush()
                os.fsync(dst.fileno())
        if count < MIN_FULL_HASHES:
            raise ValueError(f"в выгрузке всего {count} хэшей")
        os.replace(tmp, target)
        return count
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def update_bases(full=False):
    """Скачивает правила YARA Forge (набор core) и, если задан ключ, хэши MalwareBazaar.

    Обычное обновление берёт хэши за последние двое суток и добавляет их к накопленным.
    full=True докачивает полную выгрузку: сервер отдаёт её медленно, это десятки минут.
    Каждый источник активируется только целиком проверенным; при сбое остаётся прежнее поколение. Дата успеха
    (bases_updated) двигается, только если обычные источники обновились; попытка пишется отдельно (FR-09).
    Одновременно идёт только одно обновление: второй вызов (кнопка во время фонового) сразу получает отказ."""
    if not _update_lock.acquire(blocking=False):
        return "Обновление баз уже идёт, дождитесь его окончания."
    try:
        return _update_bases(full)
    finally:
        set_progress()
        _update_lock.release()


_update_lock = threading.Lock()


def updating():
    return _update_lock.locked()


def _update_bases(full):
    notes = []
    RULES_DIR.mkdir(exist_ok=True)
    HASH_DIR.mkdir(exist_ok=True)
    ok = {"yara": _update_rules(notes)}
    if ABUSE_KEY.exists():
        key, base = "", ""
        try:
            key = ABUSE_KEY.read_text(encoding="utf-8").strip()
            base = f"https://mb-api.abuse.ch/v2/files/exports/{key}/"
            recent = HASH_DIR / "malwarebazaar-recent.txt"
            old = set(recent.read_text(encoding="utf-8", errors="ignore").split()) if recent.exists() else set()
            new = set(re.findall(r"\b[0-9a-f]{64}\b", _download(base + "sha256_recent.txt").decode("ascii", "ignore")))
            if not new:
                raise ValueError("в ответе нет ни одного хэша")
            _write_atomic(recent, "\n".join(sorted(old | new)).encode("utf-8"))
            ok["recent"] = True
            notes.append(f"Свежие хэши MalwareBazaar скачаны: новых {len(new - old)}.")
        except Exception as e:
            ok["recent"] = False
            notes.append("Свежие хэши MalwareBazaar не скачались, работают прежние: "
                         + (str(e).replace(key, "***") if key else str(e))[:150])
        if full:
            try:
                retry_at = settings.load_settings().get("full_retry_at", 0)
                if not (key and base):
                    raise ValueError("ключ abuse.ch не прочитан")
                if retry_at > time.time():
                    notes.append("Полную выгрузку сервер abuse.ch разрешит докачать после " +
                                 time.strftime("%H:%M %d.%m", time.localtime(retry_at)) + " (его суточный лимит).")
                else:
                    archive = HASH_DIR / "malwarebazaar-full.zip"
                    part = Path(str(archive) + ".part")  # докачка: полоса начинается с уже скачанного
                    set_progress("full", part.stat().st_size if part.exists() else 0)
                    done, size = download_resume(base + "sha256_full.txt.zip", archive, secret=key,
                                                 on_progress=lambda got, total: set_progress("full", got, total),
                                                 verify=_zip_whole)
                    retry_at = settings.load_settings().get("full_retry_at", 0)
                    if not done and retry_at > time.time():
                        notes.append(f"Полная выгрузка скачана не до конца ({size >> 20} МБ): сервер abuse.ch включил "
                                     "суточный лимит. Докачка продолжится сама после " +
                                     time.strftime("%H:%M %d.%m", time.localtime(retry_at)) + ".")
                    elif done:
                        set_progress("unpack")
                        try:
                            n = _extract_full(archive, HASH_DIR / "malwarebazaar-full.txt")
                        finally:
                            archive.unlink(missing_ok=True)  # битый архив не докачивается, а качается заново
                        ok["full"] = True
                        notes.append(f"Полная выгрузка MalwareBazaar скачана: {n} хэшей.")
                    else:
                        notes.append(f"Полная выгрузка скачана не до конца ({size >> 20} МБ), сервер отдаёт её медленно. "
                                     "Запустите ещё раз — продолжит с того же места.")
            except Exception as e:
                ok["full"] = False
                notes.append("Полная выгрузка MalwareBazaar не принята, работает прежняя: "
                             + (str(e).replace(key, "***") if key else str(e))[:150])
    if full:
        set_progress("index")
    try:
        count = build_hash_bin()
    except Exception as e:
        ok["index"] = False
        count = len(BASES["hashes"]) // 32
        notes.append("Хэш-база не пересобрана, работает прежняя: " + str(getattr(e, "strerror", None) or e)[:150])
    load_bases(force=True)
    now = time.time()
    try:
        s = settings.load_settings()
        per = dict(s.get("bases_ok") or {})
        per.update({k: now for k, v in ok.items() if v})
        changes = {"bases_tried": now, "bases_ok": per}
        if all(v for k, v in ok.items() if k != "full"):  # полная выгрузка идёт своим расписанием
            changes["bases_updated"] = now
        settings.save_settings(**changes)
        journal.log("bases", yara_rules=BASES["rule_count"], hashes=count, ok=ok, notes=notes)
    except OSError as e:
        notes.append("Итог обновления не записан: " + str(getattr(e, "strerror", None) or e)[:120])
    return " ".join(notes)
