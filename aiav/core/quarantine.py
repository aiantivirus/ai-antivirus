"""Карантин: обратимое изъятие файла, возврат, удаление насовсем."""
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

from aiav.core import journal, paths, scan, signature


QDIR = paths.DATA / "quarantine"


# ---------------------------------------------------------------- карантин

_XOR = bytes(b ^ 0xA5 for b in range(256))


def _xor_stream(a, b=None):
    """Перекодирует поток a в b (если задан). Возвращает SHA-256 входа и выхода."""
    hin, hout = hashlib.sha256(), hashlib.sha256()
    while True:
        chunk = a.read(1 << 20)
        if not chunk:
            break
        out = chunk.translate(_XOR)
        hin.update(chunk)
        hout.update(out)
        if b is not None:
            b.write(out)
    return hin.hexdigest(), hout.hexdigest()


def _copy_xor(src, dst, mode="wb"):
    with open(src, "rb") as a, open(dst, mode) as b:
        return _xor_stream(a, b)


def _same_object(a, b):
    return (a.st_size, a.st_mtime_ns, a.st_ino, a.st_dev) == (b.st_size, b.st_mtime_ns, b.st_ino, b.st_dev)


# Ссылки, сквозь которые возврат не пишет: символическая ссылка и точка соединения (junction).
_LINK_TAGS = {0xA000000C, 0xA0000003}


def _through_link(folder):
    """Первая папка цепочки, которая является ссылкой, или None."""
    folder = Path(folder)
    for d in (folder, *folder.parents):
        try:
            st = os.lstat(d)
        except OSError:
            continue
        if getattr(st, "st_reparse_tag", 0) in _LINK_TAGS:
            return d
    return None


def quarantine(path, reasons=(), expect_sha=""):
    """Обратимо убирает файл: зашифрованная копия в папке карантина, оригинал снимается с места.

    У каждой операции своя запись (имя не зависит от содержимого), копия сверяется по SHA-256,
    а оригинал снимается, только если это всё ещё тот же файл, что был скопирован.
    expect_sha — отпечаток файла из карточки, которую видел человек: другой файл по тому же пути не трогается (FR-15).
    """
    path = Path(path)
    before = os.stat(path)
    qid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:12]
    blob, info = QDIR / (qid + ".quar"), QDIR / (qid + ".json")
    try:
        sha, _ = _copy_xor(path, blob, "xb")
        with open(blob, "rb") as f:
            _, check = _xor_stream(f)
        if check != sha or blob.stat().st_size != before.st_size:
            raise OSError("копия в карантине не совпала с оригиналом, оригинал не тронут")
        exp = str(expect_sha or "").lower()
        if exp and not (len(exp) >= 16 and sha.lower().startswith(exp)):
            raise OSError("файл изменился после находки: по этому пути уже другое содержимое. Оригинал не тронут — "
                          "проверьте файл заново и решите по свежей карточке")
        if not _same_object(before, os.stat(path)):
            raise OSError("файл изменился во время копирования в карантин, оригинал не тронут")
        meta = {"id": qid, "original": str(path), "sha256": sha, "size": before.st_size,
                "time": time.strftime("%Y-%m-%d %H:%M:%S"), "reasons": list(reasons)}
        with open(info, "x", encoding="utf-8") as f:
            f.write(json.dumps(meta, ensure_ascii=False, indent=1))
        if not _same_object(before, os.stat(path)):
            raise OSError("файл изменился во время копирования в карантин, оригинал не тронут")
        os.chmod(path, 0o666)
        path.unlink()
    except BaseException:
        for f in (blob, info):
            try:
                f.unlink()
            except OSError:
                pass
        raise
    journal.log("quarantine", **meta)
    return meta


def _full_sha(value):
    v = str(value or "").lower()
    return v if len(v) == 64 and all(c in "0123456789abcdef" for c in v) else ""


def file_card(path):
    """Свежая карточка файла для согласия человека (рецензия 0.2.7, P2 №6): оценка сейчас и полный SHA-256.
    Нужна, когда в карточке находки отпечатка нет: тогда карантин спрашивает заново по этой карточке."""
    res = scan.scan_file(path)
    sha = _full_sha(res.get("sha256"))
    if not sha:
        try:
            sha = signature._sha_file(path)
        except OSError as e:
            raise OSError("файл не читается: " + str(e)[:120])
    return {"path": str(path), "sha256": sha, "level": res.get("level", "clean"),
            "reasons": list(res.get("reasons") or [])}


def quarantine_list():
    out = []
    for f in sorted(QDIR.glob("*.json"), reverse=True):
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
    return out


def restore(qid):
    """Возвращает файл на прежнее место; занятое имя не трогает, а берёт свободное рядом.

    Имена по порядку: исходное, <имя>.restored, <имя>.restored-2 … Файл создаётся эксклюзивно,
    поэтому существующий файл никогда не перезаписывается. Сквозь ссылку на другую папку не пишет.
    """
    meta = json.loads((QDIR / (qid + ".json")).read_text(encoding="utf-8"))
    original = Path(meta["original"])
    link = _through_link(original.parent)
    if link:
        raise OSError(f"путь возврата проходит через ссылку {link}; файл оставлен в карантине")
    original.parent.mkdir(parents=True, exist_ok=True)
    blob = QDIR / (qid + ".quar")
    with open(blob, "rb") as src:
        for n in range(1, 1000):
            target = original if n == 1 else original.with_name(
                original.name + (".restored" if n == 2 else f".restored-{n - 1}"))
            try:
                dst = open(target, "xb")
            except FileExistsError:
                continue
            break
        else:
            raise OSError("рядом с исходным местом нет свободного имени, файл оставлен в карантине")
        try:
            with dst:
                _, sha = _xor_stream(src, dst)
            if sha != meta["sha256"]:
                raise OSError("восстановленный файл не совпал с исходным по хэшу, копия в карантине сохранена")
        except BaseException:
            try:
                target.unlink()
            except OSError:
                pass
            raise
    blob.unlink()
    (QDIR / (qid + ".json")).unlink()
    journal.log("restore", id=qid, path=str(target))
    return str(target)


def delete_forever(qid):
    """Вызывается только после явного подтверждения человека в окне."""
    for ext in (".quar", ".json"):
        f = QDIR / (qid + ext)
        if f.exists():
            f.unlink()
    journal.log("delete", id=qid)
