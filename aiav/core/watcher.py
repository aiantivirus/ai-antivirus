"""Датчик новых файлов: ReadDirectoryChangesW по рискованным папкам."""
import ctypes
import os
import threading
import time
from ctypes import wintypes

from aiav.core import exclusions, journal, paths, rules, scan


class Watcher:
    """Ловит новые и изменённые файлы в папках через ReadDirectoryChangesW и проверяет их сканером.

    Работает в пользовательском режиме: файл проверяется через секунду-две после появления, а не до запуска.
    Отказ датчика виден (FR-07): подписка на папку, оборвавшаяся по ошибке, переоткрывается с паузой 5–60 с, а пока
    её нет, папка числится «без охвата» в describe(). После восстановления подписки и после переполнения очереди
    событий (ответ нулевой длины) папка досматривается по времени изменения и создания файлов. Ошибка записи журнала
    не останавливает проверку: находка уходит дальше, её запись повторяется, а датчик показывает «не пишет журнал».
    """

    RETRY = (5, 60)        # пауза перед повторным открытием папки: от и до, секунд
    RESYNC_MARGIN = 5      # досмотр берёт файлы не старше начала разрыва минус этот запас, секунд
    RESYNC_LIMIT = 200000  # больше записей досмотр не просматривает; не успел — датчик честно показывает «частично»
    LOG_RETRY = 30         # через сколько секунд повторить запись находки, если журнал не писался
    UNLOGGED_MAX = 1000    # сколько незаписанных находок держать в памяти

    def __init__(self, dirs, on_found):
        self.dirs = [str(d) for d in dirs]
        self.on_found = on_found
        self.stopping = threading.Event()
        self.pending = {}
        self.lock = threading.Lock()
        self.live = {}      # папка -> открытая подписка
        self.lost = {}      # папка -> с какого момента (time.time()) нет охвата
        self.unlogged = []  # находки, которые не удалось записать в журнал: [поля, когда повторить]
        self.dropped = 0    # незаписанные находки, вытесненные из памяти (держится до перезапуска датчика)
        self.partial = {}   # папка -> с какого момента досмотр после разрыва неполный (до следующего полного)
        self.seen = {}      # папка -> до какого момента события папки точно получены
        self.gen = {}       # папка -> поколение: снятая со слежения папка останавливает свой поток
        self.log_error = ""
        self.worker = None
        self.reported = set()
        self.clean = set()
        self.checked = 0
        self.errors = 0  # файлы, которые так и не удалось прочитать после всех попыток
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32.CreateFileW.restype = wintypes.HANDLE
        self.k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        self.k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
                                                   wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                                   ctypes.c_void_p]
        self.k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        self.k32.CloseHandle.argtypes = [wintypes.HANDLE]

    # -- доступ к папкам; тесты подменяют эти четыре метода, чтобы изобразить разрыв и восстановление
    def _open(self, folder):
        h = self.k32.CreateFileW(folder, 0x0001, 7, None, 3, 0x02000000, None)
        return None if h in (None, wintypes.HANDLE(-1).value) else h

    def _read(self, handle, buf, got):
        return self.k32.ReadDirectoryChangesW(handle, buf, len(buf), True, 0x19, ctypes.byref(got), None, None)

    def _cancel(self, handle):
        self.k32.CancelIoEx(handle, None)

    def _close(self, handle):
        self.k32.CloseHandle(handle)

    @property
    def handles(self):
        with self.lock:
            return list(self.live.values())

    def start(self):
        rules.load_bad_hashes()
        for d in self.dirs:
            h = self._open(d)
            if h is None:
                self._mark_lost(d, "не удалось открыть папку")
            else:
                with self.lock:
                    self.live[d] = h
            threading.Thread(target=self._listen, args=(d, h, self.gen.get(d, 0)), daemon=True).start()
        self.worker = threading.Thread(target=self._work, daemon=True)
        self.worker.start()
        self._safe_log("watch", on=True, dirs=self.dirs)

    def add_dirs(self, dirs):
        """Добавляет к работающему слежению новые папки (пользователь перенёс TEMP или вошёл в систему позже)."""
        added = []
        for d in map(str, dirs):
            with self.lock:
                if self.stopping.is_set() or d.lower() in (x.lower() for x in self.dirs):
                    continue
                self.dirs.append(d)
            h = self._open(d)
            if h is None:
                self._mark_lost(d, "не удалось открыть папку")
            else:
                with self.lock:
                    self.live[d] = h
            threading.Thread(target=self._listen, args=(d, h, self.gen.get(d, 0)), daemon=True).start()
            added.append(d)
        if added:
            self._safe_log("watch", on=True, added=added)
        return added

    def drop_dirs(self, keep):
        """Снимает со слежения папки, которых больше нет среди названных (TEMP вернули на место или удалили):
        иначе удалённая папка навсегда держала бы жёлтый статус (рецензия 0.2.7, P2 №2)."""
        keep = {os.path.normpath(str(k)).lower() for k in keep}
        gone = []
        with self.lock:
            for d in list(self.dirs):
                if os.path.normpath(d).lower() in keep:
                    continue
                self.dirs.remove(d)
                self.gen[d] = self.gen.get(d, 0) + 1  # поток этой папки увидит новое поколение и завершится
                h = self.live.pop(d, None)
                self.lost.pop(d, None)
                self.partial.pop(d, None)
                if h is not None:
                    self._cancel(h)
                gone.append(d)
        if gone:
            self._safe_log("watch", on=True, removed=gone)
        return gone

    def stop(self):
        self.stopping.set()
        for h in self.handles:
            self._cancel(h)
        self._safe_log("watch", on=False, checked=self.checked)

    def _safe_log(self, event, **fields):
        """Запись в журнал, которая не роняет датчик: при ошибке (диск полон, нет доступа) помнит её текст."""
        try:
            journal.log(event, **fields)
        except Exception as e:
            self.log_error = time.strftime("%H:%M:%S") + " " + str(getattr(e, "strerror", None) or e)[:120]
            return False
        self.log_error = ""
        return True

    def _mark_lost(self, folder, why, since=None):
        with self.lock:
            first = folder not in self.lost
            if first:
                self.lost[folder] = since or time.time()
        if first:
            self._safe_log("error", where="watch", error=why + ": " + folder)

    @staticmethod
    def _wanted(low, skip):
        ext = os.path.splitext(low)[1]
        return ext in rules.SCAN_EXT and not low.startswith(skip) and not exclusions.mei_noise(low, ext)

    def _alive(self, folder, gen):
        return not self.stopping.is_set() and self.gen.get(folder, 0) == gen

    def _listen(self, folder, handle=None, gen=0):
        """Поток папки. Любое неожиданное исключение не убивает слежение молча: подписка закрывается, папка
        числится без охвата с последнего полученного события, поток переоткрывает её и досматривает пропущенное."""
        self.seen[folder] = time.time()
        while True:
            try:
                self._listen_loop(folder, handle, gen)
                return
            except Exception as e:
                with self.lock:
                    h = self.live.pop(folder, None)
                if h is not None:
                    try:
                        self._close(h)
                    except Exception:
                        pass
                handle = None
                if self.gen.get(folder, 0) != gen:  # папку сняли со слежения
                    return
                self._mark_lost(folder, "сбой слежения за папкой (" + str(e)[:100] + ")",
                                since=self.seen.get(folder))
                if self.stopping.is_set():  # повторное открытие само выждет паузу RETRY
                    return

    def _listen_loop(self, folder, handle=None, gen=0):
        import struct
        buf = ctypes.create_string_buffer(64 * 1024)
        got = wintypes.DWORD(0)
        skip = str(paths.DATA).lower()
        delay = self.RETRY[0]
        last = self.seen.get(folder) or time.time()  # последний момент, до которого события папки точно получены
        while self._alive(folder, gen):
            if handle is None:
                if self.stopping.wait(delay) or not self._alive(folder, gen):
                    break
                handle = self._open(folder)
                if handle is None:
                    delay = min(delay * 2, self.RETRY[1])
                    continue
                with self.lock:
                    if self.gen.get(folder, 0) != gen:
                        break
                    self.live[folder] = handle
                    since = self.lost.pop(folder, None)
                delay = self.RETRY[0]
                if since is not None:
                    self._safe_log("watch_restored", folder=folder,
                                   lost_since=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)))
                    self._resync(folder, since)
                last = self.seen[folder] = time.time()
                continue
            got.value = 0
            ok = self._read(handle, buf, got)
            if not self._alive(folder, gen):
                break
            if not ok:
                with self.lock:
                    self.live.pop(folder, None)
                self._close(handle)
                handle = None
                self._mark_lost(folder, "подписка на папку оборвалась", since=last)
                continue
            if not got.value:  # очередь событий переполнилась: часть изменений потеряна, досмотреть папку
                self._resync(folder, last)
                last = self.seen[folder] = time.time()
                continue
            last = self.seen[folder] = time.time()
            off = 0
            while True:
                nxt, action, size = struct.unpack_from("<III", buf, off)
                name = buf[off + 12: off + 12 + size].decode("utf-16-le", "ignore")
                full = os.path.join(folder, name)
                if action in (1, 3, 5) and self._wanted(full.lower(), skip):
                    with self.lock:
                        self.pending[full] = [time.time() + 1.5, 0, "watch"]
                if not nxt:
                    break
                off += nxt
        if handle is not None:
            with self.lock:
                if self.live.get(folder) == handle:  # у снова добавленной папки уже своя подписка
                    self.live.pop(folder, None)
            self._close(handle)

    def _resync(self, folder, since):
        """Досмотр папки после разрыва: в очередь идут файлы, изменённые или созданные после начала разрыва."""
        edge = since - self.RESYNC_MARGIN
        skip = str(paths.DATA).lower()
        seen, found, stack, broken = 0, [], [folder], False
        while stack and seen <= self.RESYNC_LIMIT and not self.stopping.is_set():
            top = stack.pop()
            try:
                it = os.scandir(top)
            except OSError:
                broken = broken or top == folder  # закрытая вложенная папка — обычное дело, сама папка — нет
                continue
            with it:
                try:
                    for e in it:
                        seen += 1
                        if seen > self.RESYNC_LIMIT:
                            break
                        try:
                            if e.is_dir(follow_symlinks=False):
                                stack.append(e.path)
                                continue
                            if not self._wanted(e.path.lower(), skip):
                                continue
                            st = e.stat()
                            # копия со старым временем изменения получает новое время создания
                            if max(st.st_mtime, getattr(st, "st_birthtime", st.st_ctime)) >= edge:
                                found.append(e.path)
                        except OSError:
                            continue
                except OSError:  # папка пропала посреди обхода: досмотр неполный
                    broken = True
        with self.lock:
            for p in found:
                self.pending.setdefault(p, [time.time() + 1.5, 0, "watch"])
            complete = not broken and seen <= self.RESYNC_LIMIT and not self.stopping.is_set()
            if complete:
                self.partial.pop(folder, None)
            else:  # неполный досмотр не выдаётся за восстановление: предупреждение держится до полного (FR-07)
                self.partial.setdefault(folder, since)
        self._safe_log("watch_resync", folder=folder, files=len(found), complete=complete)

    def check(self, path, source):
        """Ставит файл в очередь проверки из другого датчика, например при запуске программы."""
        if os.path.splitext(path)[1].lower() in rules.SCAN_EXT:
            with self.lock:
                self.pending.setdefault(path, [0, 0, source])

    def health(self):
        with self.lock:
            live, lost, unlogged, partial = len(self.live), dict(self.lost), len(self.unlogged), dict(self.partial)
        stamp = lambda d: {f: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) for f, t in sorted(d.items())}
        return {"total": len(self.dirs), "live": live, "unlogged": unlogged, "dropped": self.dropped,
                "lost": stamp(lost), "partial": stamp(partial),
                "worker": bool(self.worker and self.worker.is_alive()), "log_error": self.log_error}

    def describe(self):
        """Строка датчика для окна. «следит…» — только когда охвачены все папки и журнал пишется."""
        h = self.health()
        if not h["worker"]:
            return "не работает: проверка новых файлов остановилась"
        if h["log_error"] or h["unlogged"]:
            return (f"не пишет журнал ({h['log_error'] or 'ждёт повтора'}); находок ждёт записи: {h['unlogged']}"
                    + (f", потеряно: {h['dropped']}" if h["dropped"] else ""))
        if h["lost"]:
            first = min(h["lost"].values())
            return (f"частично: следит за {h['live']} из {h['total']} папок; без охвата с {first[11:16]}: "
                    + ", ".join(h["lost"]) + " — переподключается")
        if h["partial"]:  # подписка вернулась, но пропущенное за разрыв досмотрено не целиком
            first = min(h["partial"].values())
            return (f"частично: следит за папками: {h['live']}, но пропущенное с {first[11:16]} досмотрено не целиком: "
                    + ", ".join(h["partial"]) + " — запустите быструю проверку")
        if h["dropped"]:  # записи о находках потеряны безвозвратно: не зелёный до перезапуска датчика
            return f"журнал неполон: {h['dropped']} находок не записаны (диск был полон); следит за папками: {h['live']}"
        return f"следит за папками: {h['live']}"

    def _flush_unlogged(self):
        now = time.time()
        with self.lock:
            due = [u for u in self.unlogged if u[1] <= now]
        for u in due:
            if not self._safe_log("detect", **u[0]):
                with self.lock:
                    for v in due:
                        v[1] = now + self.LOG_RETRY
                return
            with self.lock:
                self.unlogged.remove(u)

    def _work(self):
        while not self.stopping.wait(0.5):
            self._flush_unlogged()
            now = time.time()
            with self.lock:
                due = [p for p, v in self.pending.items() if v[0] <= now]
            for p in due:
                with self.lock:
                    _, tries, source = self.pending.pop(p, (0, 0, "watch"))
                try:
                    self._process(p, tries, source)
                except Exception as e:  # один сбойный файл не останавливает проверку остальных
                    self.errors += 1
                    self._safe_log("error", where="watch.work", error=(p + ": " + str(e))[:300])

    def _process(self, p, tries, source):
        if not os.path.isfile(p):
            return
        try:
            st = os.stat(p)
            stamp = (p.lower(), st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = None
        if stamp and stamp in self.clean:  # тот же неизменившийся файл уже проверен и чист
            return
        r = scan.scan_file(p)
        if r.get("error") and tries < 5:  # файл ещё пишется или занят: повторить позже
            with self.lock:
                self.pending.setdefault(p, [time.time() + 2, tries + 1, source])
            return
        if r["level"] == "error":
            self.errors += 1
            self._safe_log("scan_error", source=source, path=r["path"], error=r["error"])
            return
        self.checked += 1
        if r["level"] == "clean" and stamp:
            if len(self.clean) > 20000:
                self.clean.clear()
            self.clean.add(stamp)
        mark = (p.lower(), r["sha256"])
        if scan.is_finding(r) and mark not in self.reported:
            self.reported.add(mark)
            fields = dict(_time=time.strftime("%Y-%m-%d %H:%M:%S"), source=source, path=r["path"], level=r["level"],
                          score=r["score"], sha256=r["sha256"], reasons=r["reasons"])
            if not self._safe_log("detect", **fields):  # журнал не пишется: запись повторится, находка идёт дальше
                with self.lock:
                    self.unlogged.append([fields, time.time() + self.LOG_RETRY])
                    if len(self.unlogged) > self.UNLOGGED_MAX:
                        self.unlogged.pop(0)
                        self.dropped += 1
            self.on_found(r)
