# -*- coding: utf-8 -*-
"""Ядро службы AI Antivirus: датчики реального времени под системной учётной записью и канал для окна.

Служба только наблюдает и записывает. Карантин, восстановление, завершение процессов и обращение к модели остаются
в окне и выполняются с правами пользователя по его нажатию: по просьбе из канала служба не трогает ни одного файла.
Папку данных и имя канала задаёт svc_main.py до загрузки этого модуля.
"""
import ctypes
import json
import os
import re
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path

from aiav.core import (
    autoruns, bases, behavior, exclusions, journal, owners, paths, processes, rules, scan, settings, watcher, winevents
)
from aiav.core import svcclient
from aiav.version import VERSION

# Канал: из сети — запрет; система и администраторы — всё; вошедшим пользователям — чтение и запись
# без права создавать свои экземпляры канала (иначе чужая программа могла бы выдать себя за службу).
PIPE_SDDL = "D:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"
KEY_RX = re.compile(r"[A-Za-z0-9]{16,128}")
SHA_RX = re.compile(r"[0-9a-fA-F]{64}")
PATH_RX = re.compile(r"[A-Za-z]:\\[^<>\"|?*\x00-\x1f]{1,400}")
EVENT_REPEAT = 6 * 3600  # одинаковое событие журнала повторно записывается не чаще


def proc_stamp(path):
    """Отпечаток файла программы (размер и время изменения): подменённый файл по тому же пути — новый объект."""
    try:
        st = os.stat(path)
        return f"{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return ""


def proc_key(path, level, reasons, stamp):
    """FR-22: повтор процесса — тот же путь, уровень, причины и файл. Рост до угрозы, новая командная строка
    с другими правилами или подмена файла сообщаются заново."""
    return (str(path).lower(), str(level), tuple(sorted(str(x) for x in (reasons or ()))), str(stamp or ""))


class Core:
    def __init__(self, root, stop=None, debug=False, pipe=""):
        self.root = Path(root)
        self.debug = debug
        self.pipe_name = pipe or svcclient.PIPE
        self.stop = stop or threading.Event()
        self.lock = threading.Lock()
        self.watcher = None
        self.live = 0            # открытые экземпляры канала
        self.updating = False
        self.update_note = ""
        self.started = time.time()
        self.sensors = {"files": "выключено", "runs": "запускается", "scripts": "запускается",
                        "autoruns": "запускается", "channel": "запускается"}
        self.autoruns_file = paths.DATA / "autoruns-service.json"
        self.autoruns = None     # прошлое состояние автозагрузки: записи и разделы пользователей
        self.seen = {}           # отпечаток события журнала -> время записи
        self.blocks = {}         # части скриптов PowerShell, ждущие продолжения
        self.behavior = behavior.Tracker()  # «скачал → запустил»: недавно скачанные файлы из событий 4688
        self.proc_seen = set()
        self.errors = set()
        self.audit_hour, self.audit_count = 0, 0
        s = settings.load_settings()
        if "db_id" not in s:
            settings.save_settings(db_id=uuid.uuid4().hex, watch=True)
        # метка живёт в самой базе: пересоздали файл — у окна новая метка и чтение с начала (FR-17)
        try:
            self.db_id = journal.db_ident(settings.load_settings().get("db_id", ""))
        except Exception as e:  # база занята или повреждена: служба работает, окно читает по прежней метке
            self.db_id = settings.load_settings().get("db_id", "")
            journal.log("error", where="db_ident", error=str(e)[:120])

    # ---- запуск и остановка
    def run(self):
        bases.use_bases(self.root)
        rules.load_bad_hashes()
        journal.log("service", state="start", version=VERSION, debug=self.debug)
        for _ in range(4):  # несколько ждущих экземпляров канала: окно не ждёт, пока обслужат соседний запрос
            threading.Thread(target=self._serve, daemon=True).start()
        threading.Thread(target=self._subscribe, daemon=True, args=(
            "runs", "Security", "*[System[(EventID=4688)]]", self.on_runs)).start()
        threading.Thread(target=self._subscribe, daemon=True, args=(
            "scripts", winevents.PS_LOG, "*[System[(EventID=4104)]]", self.on_scripts)).start()
        if settings.load_settings().get("watch", True):
            self.set_watch(True)
        tick = 0
        self.check_autoruns()
        while not self.stop.wait(10):
            tick += 1
            try:
                self.check_autoruns()
                if tick % 6 == 0:
                    self.check_processes()
                    self.flush_blocks()
                if tick % 30 == 0:
                    self.refresh_watch()
                if tick % 60 == 1:
                    self.auto_update()
            except Exception as e:
                self.error("loop", e)
        self.set_watch(False, save=False)
        journal.log("service", state="stop")

    def error(self, where, e):
        """Одна и та же ошибка пишется в журнал один раз, чтобы сбой датчика не заполнил диск."""
        mark = (where, str(e)[:120])
        if mark not in self.errors and len(self.errors) < 200:
            self.errors.add(mark)
            journal.log("error", where="service." + where, error=str(e)[:300])

    def set_watch(self, on, save=True):
        with self.lock:
            if on and not self.watcher:
                self.watcher = watcher.Watcher(scan.service_targets(), lambda r: None)
                files, procs = self.known()
                self.watcher.reported |= files
                self.proc_seen |= procs
                self.watcher.start()
            elif not on and self.watcher:
                self.watcher.stop()
                self.watcher = None
            self.sensors["files"] = self.watcher.describe() if self.watcher else "выключено"
        if save:
            settings.save_settings(watch=bool(on))

    def refresh_watch(self):
        """Раз в 5 минут: новые папки слежения (пользователь вошёл позже или перенёс TEMP и «Загрузки»)."""
        with self.lock:
            w = self.watcher
            if not w:
                return []
            w.drop_dirs(scan.service_targets(named=True))
            added = w.add_dirs(scan.service_targets())
            if added:
                self.sensors["files"] = w.describe()
        return added

    def known(self):
        """Подозрительные (не угрозы) находки за 30 дней: о них уже сообщено, после перезапуска служба их не повторяет."""
        since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 30 * 86400))
        files, procs = set(), set()
        try:
            rows = journal.db_rows("SELECT data FROM log WHERE event = 'detect' AND level = 'suspicious' AND time > ?", (since,))
            for r in rows:
                d = json.loads(r["data"])
                if d.get("source") == "process":
                    procs.add(proc_key(d.get("path", ""), d.get("level", "suspicious"), d.get("reasons"),
                                       d.get("stamp", "")))
                elif d.get("sha256"):
                    files.add((str(d.get("path", "")).lower(), d["sha256"]))
        except Exception as e:
            self.error("known", e)
        return files, procs

    # ---- датчики: журналы Windows в реальном времени
    def _subscribe(self, key, channel, query, handler):
        import pywintypes
        import win32event
        import win32evtlog
        while not self.stop.is_set():
            try:
                signal = win32event.CreateEvent(None, True, False, None)
                sub = win32evtlog.EvtSubscribe(channel, win32evtlog.EvtSubscribeToFutureEvents,
                                               SignalEvent=signal, Query=query)
                self.sensors[key] = "работает"
                while not self.stop.is_set():
                    win32event.WaitForSingleObject(signal, 2000)
                    while True:
                        try:
                            batch = win32evtlog.EvtNext(sub, 32, 0)
                        except pywintypes.error as e:
                            if e.winerror not in (259, 1460, 4317):  # событий пока нет
                                raise
                            batch = ()
                        if not batch:
                            break
                        xml = "".join(win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml) for ev in batch)
                        try:
                            handler(winevents.parse_events(xml))
                        except Exception as e:
                            self.error(key, e)
                    win32event.ResetEvent(signal)
            except Exception as e:
                self.sensors[key] = "не работает: " + str(getattr(e, "strerror", e))[:120]
                self.error(key, e)
                self.stop.wait(60)

    def report(self, row, source):
        """Записывает находку из журнала Windows: только угрозы, без повторов и не из исключений."""
        if row["level"] != "threat":
            return
        target = row["path"].split(": ", 1)[-1]
        if PATH_RX.fullmatch(target) and exclusions.is_excluded(target):
            return
        now = time.time()
        with self.lock:
            if now - self.seen.get(row["id"], 0) < EVENT_REPEAT:
                return
            if len(self.seen) > 5000:
                self.seen.clear()
            self.seen[row["id"]] = now
        journal.log("detect", _time=row["when"], source=source, path=row["path"], level=row["level"],
                 score=row["score"], reasons=row["reasons"], kind=row["kind"], text=row["text"][:4000],
                 owner=row.get("owner", ""))

    def on_runs(self, events):
        w = self.watcher
        if not w:
            return
        for _, d in events:
            exe = d.get("NewProcessName", "")
            if exe:
                w.check(exe, "exec")  # сам файл запущенной программы — в очередь проверки
        for row in winevents.score_process_events(events, self.behavior):
            self.report(row, "events")

    def on_scripts(self, events):
        if not self.watcher:
            return
        ready, now = [], time.time()
        with self.lock:
            for when, d in events:
                sid = d.get("ScriptBlockId") or when
                b = self.blocks.setdefault(sid, {"t": now, "ev": []})
                b["ev"].append((when, d))
                try:
                    total = int(d.get("MessageTotal") or 1)
                except ValueError:
                    total = 1
                if len(b["ev"]) >= total:
                    ready += self.blocks.pop(sid)["ev"]
        self._score_scripts(ready)

    def flush_blocks(self):
        """Скрипт, чьи части так и не пришли целиком, оценивается по тому, что есть."""
        now = time.time()
        with self.lock:
            stale = [k for k, b in self.blocks.items() if now - b["t"] > 30]
            ready = [ev for k in stale for ev in self.blocks.pop(k)["ev"]]
        self._score_scripts(ready)

    def _score_scripts(self, events):
        if events:
            for row in winevents.score_scriptblocks(events):
                self.report(row, "events")

    def check_processes(self):
        if not self.watcher:
            return
        for r in processes.collect_processes():
            if r["level"] == "clean":
                continue
            stamp = proc_stamp(r["path"])
            key = proc_key(r["path"], r["level"], r["reasons"], stamp)
            if key in self.proc_seen:
                continue
            self.proc_seen.add(key)
            journal.log("detect", source="process", path=r["path"], level=r["level"], score=r["score"],
                     reasons=r["reasons"], kind=r["kind"], text=r["text"][:4000], pid=r["pid"],
                     owner=owners.owner_of(r["path"]), stamp=stamp)

    def check_autoruns(self):
        """Автозагрузка сверяется с прошлым разом каждые десять секунд: о новой или изменённой записи служба
        сообщает сразу. Сама она ничего не запускает и не меняет — читает реестр, папки и файлы задач."""
        if not self.watcher:
            self.sensors["autoruns"] = "слежение выключено"
            return
        try:
            if self.autoruns is None:
                try:
                    self.autoruns = json.loads(self.autoruns_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    self.autoruns = {}
            items, scopes, unread = autoruns.system_autoruns()
            state, rows = autoruns.autoruns_step(self.autoruns, items, scopes, unread)
            for r in rows:
                if r["exe"] and exclusions.is_excluded(r["exe"]):
                    continue
                journal.log("detect", source="autoruns", path=r["path"], level=r["level"], score=r["score"],
                         reasons=r["reasons"], kind=r["kind"], text=r["text"][:4000], owner=owners.owner_of(r["path"]))
            if state != self.autoruns:
                self.autoruns = state
                tmp = self.autoruns_file.with_suffix(".tmp")
                tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, self.autoruns_file)
            self.sensors["autoruns"] = f"работает, записей: {len(items)}"
        except Exception as e:
            self.sensors["autoruns"] = "не работает: " + str(e)[:120]
            self.error("autoruns", e)

    # ---- базы
    def auto_update(self):
        s = settings.load_settings()
        need_full = (bases.ABUSE_KEY.exists()
                     and not (bases.HASH_DIR / "malwarebazaar-full.txt").exists()
                     and s.get("full_retry_at", 0) < time.time() and time.time() - s.get("full_tried", 0) > 6 * 3600)
        if bases.bases_due(s) or need_full:  # после сбоя — повтор через 3 ч, а не через сутки (FR-09)
            # отдельным потоком: полная выгрузка качается долго, датчики не должны её ждать
            threading.Thread(target=self.update, args=(bool(need_full),), daemon=True).start()

    def update(self, full):
        with self.lock:
            if self.updating:
                return False
            self.updating = True
        try:
            if full:
                settings.save_settings(full_tried=time.time())
            self.update_note = bases.update_bases(full=full)
        except Exception as e:
            self.update_note = "Не получилось: " + str(e)[:200]
            self.error("update", e)
        finally:
            self.updating = False
            w = self.watcher
            if w:
                w.clean.clear()  # по новым базам прежние «чистые» файлы проверяются заново
        return True

    # ---- канал для окна
    def _new_pipe(self):
        import pywintypes
        import win32pipe
        import win32security
        sa = None
        if not self.debug:
            sa = pywintypes.SECURITY_ATTRIBUTES()
            sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                PIPE_SDDL, win32security.SDDL_REVISION_1)
        with self.lock:
            first = self.live == 0  # пока своих экземпляров нет, имя обязано быть свободным
            h = win32pipe.CreateNamedPipe(
                self.pipe_name, win32pipe.PIPE_ACCESS_DUPLEX | (0x00080000 if first else 0),
                win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT | 0x8,
                16, 1 << 16, svcclient.MAX_REQUEST, 0, sa)
            self.live += 1
        return h

    def _close_pipe(self, h, disconnect=False):
        import win32file
        import win32pipe
        try:
            if disconnect:
                win32pipe.DisconnectNamedPipe(h)
        except Exception:
            pass
        try:
            win32file.CloseHandle(h)
        except Exception:
            pass
        with self.lock:
            self.live -= 1

    def _serve(self):
        import pywintypes
        import win32pipe
        cur = None
        while not self.stop.is_set():
            try:
                if cur is None:
                    cur = self._new_pipe()
                    self.sensors["channel"] = "работает"
                try:
                    win32pipe.ConnectNamedPipe(cur, None)
                except pywintypes.error as e:
                    if e.winerror != 535:  # 535 — окно успело подключиться раньше, это нормально
                        self._close_pipe(cur)
                        cur = None
                        continue
                h, cur = cur, None
                try:
                    cur = self._new_pipe()  # следующий экземпляр — до обработки запроса: имя канала не пустует
                except pywintypes.error:
                    pass
                threading.Thread(target=self._client, args=(h,), daemon=True).start()
            except Exception as e:
                code = getattr(e, "winerror", 0)
                if code != 231:  # 231 — все экземпляры заняты запросами, это не ошибка
                    self.sensors["channel"] = ("имя канала занято чужой программой" if code == 5 else
                                               "не работает: " + str(getattr(e, "strerror", e))[:120])
                    self.error("channel", e)
                self.stop.wait(1)

    def _client(self, h):
        import win32file
        import win32pipe
        raw = wintypes.HANDLE(int(h))
        timer = threading.Timer(15, lambda: ctypes.windll.kernel32.CancelIoEx(raw, None))  # молчащий клиент не держит канал
        timer.daemon = True
        timer.start()
        try:
            try:
                code, data = win32file.ReadFile(h, svcclient.MAX_REQUEST)
                if code:
                    raise ValueError("запрос слишком большой")
                req = json.loads(data.decode("utf-8"))
                if not isinstance(req, dict):
                    raise ValueError("запрос не разобран")
                # в отладочном режиме права администратора изображает сам проверочный запрос; служба так не умеет
                real, problem, sid = self.elevated(h)
                admin = req.get("debug_admin") is True if self.debug else real
                if self.debug and isinstance(req.get("debug_sid"), str):
                    sid = req["debug_sid"]
                reply = self.handle(req, win32pipe.GetNamedPipeClientProcessId(h), admin, problem, sid)
            except Exception as e:
                reply = {"error": str(getattr(e, "strerror", e))[:200]}
            win32file.WriteFile(h, json.dumps(reply, ensure_ascii=False).encode("utf-8"))
            win32file.FlushFileBuffers(h)
        except Exception:
            pass
        finally:
            timer.cancel()
            self._close_pipe(h, disconnect=True)

    def elevated(self, h):
        """(администратор ли, что помешало проверить, SID пользователя) для программы на том конце канала.

        Администратор — значит, человек подтвердил запрос Windows. SID нужен, чтобы отдавать каждому пользователю
        только его находки и общие для ПК; если его не удалось узнать — "", и программа считается чужой."""
        try:
            import win32api
            import win32con
            import win32pipe
            import win32security
            win32security.ImpersonateNamedPipeClient(h)
            try:
                token = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)
            finally:
                win32security.RevertToSelf()
            try:
                sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
            except Exception as e:
                self.error("client_sid", e)
                sid = ""
            admins = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
            return bool(win32security.CheckTokenMembership(token, admins)), "", sid
        except Exception as e:
            self.error("elevated", e)
            return False, str(getattr(e, "strerror", e))[:160], ""  # не удалось проверить — не администратор и чужой

    def audit(self, cmd, pid, **fields):
        exe = ""
        try:
            import psutil
            exe = psutil.Process(pid).exe()
        except Exception:
            pass
        hour = int(time.time() // 3600)
        if self.audit_hour != hour:
            self.audit_hour, self.audit_count = hour, 0
        self.audit_count += 1
        if self.audit_count <= 300:  # чужая программа не должна заполнить диск записями о своих запросах
            journal.log("control", cmd=cmd, client_pid=pid, client=exe, **fields)

    def handle(self, req, pid, admin=False, problem="", sid=""):
        """Разрешённые команды окна. Ни одна не читает, не перемещает и не удаляет файлы по указанному пути.

        Находки и исключения обычной программе отдаются только её пользователя и общие для ПК (sid — пользователь
        на том конце канала); администратору — все.

        Всё, что ослабляет защиту (выключить слежение, добавить исключение, заменить ключ), принимается только
        от программы с правами администратора: обычная программа пользователя этого сделать не может."""
        cmd = req.get("cmd")

        def need_admin(what):
            if not admin:
                self.audit(cmd, pid, refused=what)
                raise ValueError(f"{what} — только с подтверждением Windows (права администратора)")

        if cmd == "admin_check":
            return {"elevated": bool(admin), "problem": problem}
        if cmd == "status":
            return self.status()
        if cmd == "findings":
            since = req.get("since", 0)
            if not isinstance(since, int) or since < 0:
                raise ValueError("неверный номер")
            rows = journal.db_rows("SELECT id, data FROM log WHERE event = 'detect' AND id > ? ORDER BY id LIMIT 100",
                                (since,))
            out = []
            for r in rows:
                try:
                    d = json.loads(r["data"])
                except ValueError:
                    continue
                owner = d["owner"] if "owner" in d else owners.owner_of(d.get("path", ""))  # старые записи — по пути
                if admin or not owner or (sid and owner == sid):
                    out.append(dict(d, id=r["id"]))
            # номер двигается по всем просмотренным записям, иначе чужие находки остановили бы чтение
            return dict(self.status(), rows=out, last=rows[-1]["id"] if rows else since)
        if cmd == "set_watch":
            on = req.get("on") is True
            if not on:
                need_admin("выключить слежение")
            self.set_watch(on)
            self.audit(cmd, pid, on=on)
            return self.status()
        if cmd == "exclusions":
            e = exclusions.exclusions()
            paths = [p for p in e["paths"] if admin or owners.owner_of(p) in ("", sid)]  # хэши общие, чужие папки скрыты
            return {"paths": paths, "hashes": list(e["hashes"])}
        if cmd == "exclusion":
            add, path, sha = req.get("add") is True, req.get("path"), req.get("sha")
            if add:
                need_admin("добавить исключение")
            if isinstance(sha, str) and SHA_RX.fullmatch(sha):
                exclusions.change_exclusion(add, sha=sha)
            elif isinstance(path, str) and PATH_RX.fullmatch(path):
                exclusions.change_exclusion(add, path=path)
            else:
                raise ValueError("исключение — это полный путь внутри диска или SHA-256")
            if not add and self.watcher:
                self.watcher.reported.clear()
                self.watcher.clean.clear()
            self.audit(cmd, pid, add=add, value=sha or path)
            return {"ok": True}
        if cmd == "update_bases":
            if self.updating:
                return {"started": False}
            full = req.get("full") is True
            if full:  # рецензия 0.2.7, P2 №4: около 1 ГБ трафика и диска — только с подтверждением Windows
                need_admin("полная загрузка базы MalwareBazaar")
            threading.Thread(target=self.update, args=(full,), daemon=True).start()
            self.audit(cmd, pid, full=full)
            return {"started": True}
        if cmd == "set_abuse_key":
            key = req.get("key")
            if not isinstance(key, str) or not KEY_RX.fullmatch(key):
                raise ValueError("ключ должен состоять из латинских букв и цифр")
            # и первый ключ тоже: иначе чужая программа поставила бы свой раньше настоящего (рецензия 0.2.7, P2 №4)
            need_admin("поставить ключ abuse.ch")
            bases.ABUSE_KEY.write_text(key, encoding="ascii")
            self.audit(cmd, pid)  # сам ключ в журнал не пишется
            return {"ok": True}
        raise ValueError("неизвестная команда")

    def status(self):
        s = settings.load_settings()
        w = self.watcher
        rules = list(bases.RULES_DIR.glob("*.yar"))
        last = journal.db_rows("SELECT MAX(id) AS n FROM log WHERE event = 'detect'")[0]["n"] or 0
        sensors = dict(self.sensors)
        if w:  # состояние слежения за папками считается в момент запроса: разрыв и сбой журнала видны сразу (FR-07)
            sensors["files"] = w.describe()
        return {
            "ok": True, "version": VERSION, "pid": os.getpid(), "debug": self.debug, "watch": w is not None,
            "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started)),
            "dirs": list(w.dirs) if w else [], "checked": w.checked if w else 0, "errors": w.errors if w else 0, "sensors": sensors,
            "watch_health": w.health() if w else None,
            "rules": bases.BASES["rule_count"], "hashes": len(bases.BASES["hashes"]) // 32,
            "bases_time": max((f.stat().st_mtime for f in rules), default=0), "bases_updated": s.get("bases_updated", 0),
            "updating": self.updating, "update_note": self.update_note, "abuse_key": bases.ABUSE_KEY.exists(),
            "update_progress": bases.progress(),
            "root": str(self.root), "db_id": self.db_id, "last_id": last,
        }
