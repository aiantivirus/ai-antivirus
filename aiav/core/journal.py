"""Журнал: строки JSONL по дням и события в SQLite (aiav.db)."""
import json
import os
import threading
import time
import uuid

from aiav.core import paths


# Создание базы и разовый перенос JSONL — под одним замком: два потока не переносят журнал дважды, а поток,
# пишущий строку журнала, не успевает дописать её между созданием базы и переносом (иначе строка попала бы в базу дважды).
_db_lock = threading.RLock()


def log(event, _time=None, **fields):
    with _db_lock:
        if not DB_FILE.exists():  # база появится до строки журнала: перенос её не захватит, вставка ниже запишет один раз
            try:
                db().close()
            except Exception:
                pass
    rec = {"time": _time or time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, **fields}
    name = paths.DATA / "logs" / (time.strftime("%Y-%m-%d") + ".jsonl")
    with open(name, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    try:
        con = db()
        try:
            _db_insert(con, rec)
            con.commit()
        finally:
            con.close()
    except Exception:
        pass  # текстовый журнал уже записан; база — второй носитель
    return rec


def db_rows(sql, args=()):
    con = db()
    try:
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    finally:
        con.close()


DB_FILE = paths.DATA / "aiav.db"


def db():
    """Соединение с базой событий. Каждое обращение открывает своё: так безопасно из любого потока."""
    import sqlite3
    with _db_lock:
        return _db_connect(sqlite3)


def _db_connect(sqlite3):
    fresh = not DB_FILE.exists()
    con = sqlite3.connect(str(DB_FILE), timeout=10)
    con.row_factory = sqlite3.Row
    if fresh:
        con.executescript(
            "CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, time TEXT, event TEXT, path TEXT, level TEXT, data TEXT);"
            "CREATE INDEX IF NOT EXISTS log_event ON log(event, time);"
            "CREATE INDEX IF NOT EXISTS log_path ON log(path);"
            "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);")
        # новая база — новая метка: номера событий в ней начинаются заново (FR-17)
        con.execute("INSERT OR IGNORE INTO meta VALUES ('db_id', ?)", (uuid.uuid4().hex,))
        for f in sorted((paths.DATA / "logs").glob("*.jsonl")):  # разовый перенос прежнего текстового журнала
            for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    _db_insert(con, json.loads(line))
                except ValueError:
                    pass
        con.commit()
    return con


def db_ident(old=""):
    """Метка базы событий. Меняется при пересоздании файла базы, и читатель её номеров начинает с начала (FR-17).
    old — метка из настроек для базы, созданной до появления таблицы meta."""
    con = db()
    try:
        con.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
        con.execute("INSERT OR IGNORE INTO meta VALUES ('db_id', ?)", (old or uuid.uuid4().hex,))
        con.commit()
        return con.execute("SELECT v FROM meta WHERE k = 'db_id'").fetchone()[0]
    finally:
        con.close()


def svc_imported(keys):
    """Какие находки службы («метка базы:номер») уже переписаны в журнал окна (FR-17)."""
    keys = [k for k in keys if k]
    if not keys:
        return set()
    marks = ",".join("?" * len(keys))
    return {r["k"] for r in db_rows("SELECT json_extract(data, '$.svc') AS k FROM log WHERE event IN ('detect', 'autorun') "
                                    f"AND json_extract(data, '$.svc') IN ({marks})", tuple(keys))}


def _db_insert(con, rec):
    path = str(rec.get("path") or rec.get("original") or "")
    con.execute("INSERT INTO log(time, event, path, level, data) VALUES (?, ?, ?, ?, ?)",
                (rec.get("time", ""), rec.get("event", ""), os.path.normpath(path).lower() if path else "",
                 rec.get("level", ""), json.dumps(rec, ensure_ascii=False)))
