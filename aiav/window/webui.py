# -*- coding: utf-8 -*-
"""Окно AI Antivirus на WebView2: мост между страницей ui/index.html и ядром aiav.py.

Страница ничего не решает сама: каждое действие — вызов метода Api, который выполняет ядро.
"""
import ctypes
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path

from aiav.core import (
    ai, autorun_fix, autoruns, bases, exclusions, incidents, journal, paths, processes, quarantine, respond, scan,
    settings, watcher, winevents,
)
from aiav.window import startup
from aiav.core.labmarks import is_lab
from aiav.core import svcclient
from aiav.version import VERSION


# папка комплекта службы (…\dist\AIAntivirusService): «picked» — выбранная человеком кнопкой «Выбрать сборку…»,
# «recorded» — записанная установщиком рядом с окном в Program Files (source.json, 0.2.12)
_source = {}


def recorded_source():
    """Папка сборки, из которой установщик поставил это окно. Читается один раз (run() — при запуске): удаление
    службы убирает папку окна вместе с source.json, а работающее окно должно и дальше уметь поставить службу."""
    # Запись перечитывается: установщик обновляет её при каждом обновлении службы, а окно живёт сутками. 08.12 окно,
    # запущенное до двух обновлений, ставило «свою» сборку 0.2.14 поверх службы 0.2.16. Прежнее значение остаётся
    # только на случай, когда записи уже нет (службу удалили вместе с папкой окна).
    if getattr(sys, "frozen", False):
        from aiav.core import jsonstore
        from aiav.service import svcsetup
        try:
            rec = jsonstore.read(Path(sys.executable).parent / svcsetup.SOURCE_FILE)
        except Exception:
            rec = {}
        if rec.get("from"):
            _source["recorded"] = str(rec["from"])
    return _source.setdefault("recorded", "")


def installer_path():
    """Программа службы из сборки: выбранной человеком, лежащей рядом с окном (окно из dist) или той, из которой
    поставлено это окно (окно из Program Files, 0.2.12). Запускает её только человек кнопкой на странице «Служба»."""
    if _source.get("picked"):
        return Path(_source["picked"]) / svcclient.EXE_NAME
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2] / "dist"
    own = base / "AIAntivirusService" / svcclient.EXE_NAME
    rec = recorded_source()
    return Path(rec) / svcclient.EXE_NAME if rec and not own.exists() else own


def window_older(service_version):
    """Это окно старее службы: окно работает с прошлой версии, а службу с тех пор обновили. Обновлять службу из
    такого окна нечем — ему нужен перезапуск (файл окна установщик уже заменил)."""
    from aiav.service import svcsetup
    mine, have = svcsetup.version_tuple(VERSION), svcsetup.version_tuple(service_version)
    return bool(mine and have and mine < have)


def probe(path):
    """"yes" — файл есть, "no" — нет, "denied" — папка закрыта и из этого сеанса не читается (закрыл её другой
    пользователь или группа «Администраторы»: прочитать её сможет установленная служба). Path.is_file на 3.12
    на отказ в доступе не отвечает False, а бросает исключение."""
    try:
        os.stat(path)
        return "yes"
    except PermissionError:
        return "denied"
    except OSError:
        return "no"


def pick_bundle(folder):
    """«Выбрать сборку…»: папка dist или сама AIAntivirusService. None — выбрана, иначе причина отказа."""
    from aiav.service import svcsetup
    folder = Path(folder)
    for src in (folder / "AIAntivirusService", folder):
        seen = probe(src / svcclient.EXE_NAME)
        if seen == "no":
            continue
        if seen == "yes":  # закрытую от этого сеанса сборку сверит с манифестом установленная служба
            try:
                svcsetup.read_manifest(src)
            except RuntimeError as e:
                return f"{src}: {e}"
        _source["picked"] = str(src)
        return None
    return f"в {folder} нет программы службы {svcclient.EXE_NAME} — выберите папку dist собранной программы"


def bundle_info():
    """Сборка, из которой кнопка поставит службу: папка, версия по манифесту и закрыта ли папка от других учётных
    записей (без этого установщик откажет)."""
    from aiav.service import svcsetup
    exe = installer_path()
    seen = probe(exe)
    info = {"path": str(exe.parent.parent), "found": seen != "no", "version": "", "problem": ""}
    if seen == "denied":
        info["problem"] = "папка сборки закрыта и из этого окна не читается — поставить её сможет установленная служба"
    if seen != "yes":
        return info
    try:
        info["version"] = str(svcsetup.read_manifest(exe.parent).get("version") or "")
        info["problem"] = svcsetup.source_closed(exe.parent)
    except Exception as e:  # манифест, права папки — на странице, а не падением
        info["problem"] = str(e)
    return info


def trusted_installer(least=(0, 2, 3)):
    """Установленная служба 0.2.3+ в защищённой папке Program Files — доверенный загрузчик (FR-02): с правами
    администратора запускается она, а не программа из папки сборки, и новый комплект сверяется до остановки
    службы. Первая установка и обновление с 0.2.2 идут по-старому — из папки сборки. least — наименьшая
    версия службы, которая умеет нужное действие."""
    from aiav.service import svcsetup
    folder, version = svcclient.reg_value("InstallDir"), svcclient.reg_value("Version") or ""
    nums = tuple(int(x) for x in re.findall(r"\d+", version)[:3])
    if not folder or nums < least or not svcsetup.is_protected(folder):
        return None
    exe = Path(folder) / svcclient.EXE_NAME
    return exe if exe.is_file() else None


class _ShellExec(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]


# окно подтверждения повышенного процесса ждёт человека до 90 с, до него — копирование и сверка комплекта:
# окно программы ждёт с запасом (рецензия 0.2.9, P2-5)
ELEVATED_WAIT = 240


def run_elevated(exe, args):
    """Запускает программу с запросом Windows (UAC) и ждёт её. Возвращает None или текст причины неудачи."""
    info = _ShellExec(cbSize=ctypes.sizeof(_ShellExec), fMask=0x40, lpVerb="runas", lpFile=str(exe),
                      lpParameters=subprocess.list2cmdline(args), nShow=1)
    # nShow=1: программа службы оконная (консоли нет), а скрытый показ Windows могла бы отдать окну
    # подтверждения — первому окну процесса (рецензия 0.2.9, P2-6)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        return "запрос Windows отклонён" if ctypes.get_last_error() == 1223 else f"не запустилось (код {ctypes.get_last_error()})"
    try:
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        if k32.WaitForSingleObject(info.hProcess, ELEVATED_WAIT * 1000) != 0:
            return "действие не завершилось за четыре минуты"
        code = wintypes.DWORD(0)
        k32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        if code.value == 3:  # svcsetup.DECLINED_EXIT: в окне подтверждения программы службы не нажато «Да»
            return "отменено: в окне подтверждения AI Antivirus не нажато «Да»"
        return None if code.value == 0 else "служба отказала"
    finally:
        k32.CloseHandle(info.hProcess)


def service_control(args, least, reader, what):
    """Действие с правами администратора выполняет установленная служба (`--control … <метка>`), итог она пишет в
    свою папку данных, окно читает его по метке. (ошибка или None, итог службы)."""
    exe = trusted_installer(least)
    if not exe:
        return (f"для этого нужна установленная служба {'.'.join(map(str, least))} или новее — "
                f"установите или обновите её на странице «Служба»"), None
    token = secrets.token_hex(8)
    err = run_elevated(exe, ["--control", *args, token])
    res = reader(svcclient.reg_value("DataDir") or ".", token)
    if res is None:
        return (err or f"служба не оставила итог: {what}"), None
    if not res.get("ok"):
        return str(res.get("error") or "служба отказала"), res
    return None, res


def request_enable_logging():
    """FR-04: окно передаёт службе только SID своей учётной записи из маркера процесса."""
    from aiav.core import logging_admin
    err, res = service_control(["enable-logging", logging_admin.current_sid()], (0, 2, 5),
                               logging_admin.read_result, "полная запись событий")
    steps = ((res or {}).get("rec") or {}).get("steps") or []
    failed = [f"{s.get('what')}: {s.get('error')}" for s in steps if isinstance(s, dict) and not s.get("ok")]
    journal.log("enable_logging", ok=not err, failed=failed, error=err or "")
    if err and failed:
        err = "не всё получилось — " + "; ".join(failed)
    return err, (res or {}).get("rec") or {}


def install_report(since):
    """Строки последнего отчёта установщика службы, если он не старше since. Отчёт пишет только администратор."""
    try:
        text = (Path(svcclient.reg_value("DataDir") or ".") / "install.log").read_text(encoding="utf-8")
    except OSError:
        return []
    block = []
    for line in text.splitlines():
        if line.startswith("  "):
            block.append(line.strip())
        else:
            block = [line]
    if not block or block[0][:19] < since:
        return []
    return block[1:][:40]


def ui_dir():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "ui"


class Api:
    def __init__(self):
        self._window = None
        self._tray = None
        self._events = queue.Queue()
        self._stop_scan = threading.Event()
        self._scanning = False
        self._watcher = None
        self._visible = True
        self._updating = False
        self._seen_events = set()
        self._autoruns_items = {}
        self._restored = {}  # записи автозагрузки, которые человек только что вернул: о них служба не тревожит
        self._svc = None  # последнее состояние службы, пока она подключена
        self._svc_state = "missing"
        self._quiet = False  # собственные проверки программы не показывают уведомлений у часов
        self._told = {}      # о каком объекте человеку уже сообщено: путь -> (время, уровень)
        self._triage_q = queue.Queue()
        self._triage_thread = None
        self._triage_lock = threading.Lock()  # выключение сортировки и начало отправки не перекрываются (FR-10)
        self._svc_error = ""

    def push(self, **event):
        self._events.put(event)

    @staticmethod
    def finding(r, **extra):
        out = {k: r.get(k) for k in ("level", "path", "sha256", "reasons", "kind", "score") if r.get(k) is not None}
        if r.get("text"):
            out["text"] = r["text"][:4000]
        out.update(extra)
        return out

    # ---- обзор
    def overview(self):
        bases.load_bases()
        today = time.strftime("%Y-%m-%d")
        detects, last_scan = [], None
        f = paths.DATA / "logs" / (today + ".jsonl")
        if f.exists():
            for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("event") == "detect":
                    detects.append(r)
                elif r.get("event") == "scan":
                    last_scan = {"time": r["time"][5:16].replace("-", "."), "files": r["files"], "threats": r["threats"]}
        recent, seen, more = [], set(), 0
        calm = ai.quiet_paths()
        quiet_today = sum(1 for q in calm.values() if q["t"][:10] == today)
        for r in reversed(detects):  # показываем только то, что ещё лежит на месте и не в исключениях
            p = r.get("path", "")
            if p in seen or not os.path.isfile(p) or exclusions.is_excluded(p, r.get("sha256", "")):
                continue
            seen.add(p)  # по объекту решает только самая свежая находка: прежняя спокойная не заменяет новую
            if ai.quiet_covers(calm.get(os.path.normpath(p).lower()), r.get("time", ""), r.get("level"),
                                 r.get("sha256", "")):
                continue  # сортировка сочла безопасной именно эту находку: в закрытых инцидентах, а не на обзоре
            if len(recent) < 5:
                # P1 №5: учебный файл собственной проверки не прячется, а помечается — метку может дописать и вредонос
                recent.append(dict(self.finding(r), lab=is_lab(p)))
            else:
                more += 1  # FR-21: список — пять свежих, но счёт идёт по всем
        # FR-21: заголовок решают все открытые инциденты (файлы, записи автозагрузки, события), а не пять файлов
        try:
            opened = [x for x in incidents.incidents() if not x["closed"]]
            open_info = {"open": len(opened), "open_threats": sum(x["level"] == "threat" for x in opened)}
        except Exception as e:
            open_info = {"open": None, "open_threats": None, "open_error": str(e)[:200]}
        rules = list(bases.RULES_DIR.glob("*.yar"))
        # FR-07: обзор берёт фактическое состояние файлового датчика (службы или своего), а не только «включено»
        if self._svc:
            sensor = str(self._svc["sensors"].get("files") or "")
        else:
            w = self._watcher
            sensor = w.describe() if w else ""
        watching = self.watching()
        return {
            "version": VERSION, "watch": watching, "service": bool(self._svc),
            "watch_state": sensor, "watch_ok": not watching or not sensor or sensor.startswith("следит"),
            "service_state": self._svc_state, "service_sensors": self._sensors(),
            "triage": self.triage_on(), "triage_can": ai.ai_config()["provider"] in ("auto", "openai"),
            # режим ответа: "ask" | "auto"; пока человек не выбрал — пусто, и страница один раз спрашивает
            # (в проверках окна вопрос не задаётся: они нажимают кнопки по своему сценарию)
            "respond": respond.mode(), "respond_choose": respond.mode() == "" and not self._lang_forced,
            "quiet_today": quiet_today,
            "service_outdated": bool(self._svc and self._svc["version"] != VERSION and not window_older(self._svc["version"])),
            "window_outdated": bool(self._svc and window_older(self._svc["version"])),
            "autostart": startup.autostart_get(),
            "theme": settings.load_settings().get("theme", "dark"), "rules": bases.BASES["rule_count"],
            "lang": self.get_lang(), "lang_setting": settings.lang_setting(),
            "hashes": len(bases.BASES["hashes"]) // 32,
            "bases_date": time.strftime("%d.%m.%Y", time.localtime(max(x.stat().st_mtime for x in rules))) if rules else "нет",
            "quarantine": len(quarantine.quarantine_list()), "today": len(detects), "last_scan": last_scan,
            "recent": recent, "recent_more": more, **open_info,
            "watch_dirs": self._svc["dirs"] if self._svc and self._svc["dirs"] else [str(d) for d in scan.quick_targets()],
        }

    def _sensors(self):
        """Сколько датчиков службы работает и сколько их всего."""
        s = self._svc["sensors"] if self._svc else {}
        return [sum(str(v).startswith(("работает", "следит")) for v in s.values()), len(s)]

    def set_theme(self, theme):
        settings.save_settings(theme="light" if theme == "light" else "dark")
        return {}

    _lang_forced = None  # проверки окна (--clicktest, --uitest) идут по-русски: они сверяют русские тексты страницы

    def get_lang(self):
        """Язык страницы и ответов модели: "ru" или "en"."""
        return self._lang_forced or settings.ui_language()

    def set_lang(self, value):
        settings.save_settings(lang=value if value in settings.LANG_SETTINGS else "auto")
        return {"lang": self.get_lang(), "lang_setting": settings.lang_setting()}

    def poll(self):
        out = []
        while True:
            try:
                out.append(self._events.get_nowait())
            except queue.Empty:
                return out

    # ---- проверка
    def scan(self, kind):
        import webview
        if self._scanning:
            return {"started": False}
        if kind == "quick":
            targets = scan.quick_targets()
        elif kind == "full":
            targets = scan.full_targets()
        else:
            mode = webview.FileDialog.FOLDER if kind == "folder" else webview.FileDialog.OPEN
            picked = self._window.create_file_dialog(mode)
            if not picked:
                return {"started": False}
            targets = [picked[0]]
        self._scanning = True
        self._stop_scan.clear()

        seen = {"files": 0, "threats": 0, "suspicious": 0}
        started = time.time()

        def progress(n, path, found):
            seen["files"] = n
            if found:
                key = {"threat": "threats", "suspicious": "suspicious"}.get(found.get("level"))
                if key:
                    seen[key] += 1
                self.push(type="scan_found", finding=self.finding(found))
            self.push(type="scan_progress", files=n, path=path[-110:])

        def work():
            try:
                _, summary = scan.scan_paths(targets, on_progress=progress, stop=self._stop_scan)
            except Exception as e:
                # FR-11: уже проверенное не обнуляем, а честно показываем как неполный результат
                summary = {"files": seen["files"], "threats": seen["threats"], "suspicious": seen["suspicious"],
                           "seconds": round(time.time() - started, 1), "errors": 0, "error": str(e)[:300]}
                self.push(type="toast", title="Проверка прервалась", text=str(e), tone="bad")
            self._scanning = False
            self.push(type="scan_done", summary=summary)

        threading.Thread(target=work, daemon=True).start()
        return {"started": True}

    def scan_stop(self):
        self._stop_scan.set()
        return {}

    # ---- слежение
    def on_watch_found(self, r):
        self.deliver(r, tray=True)

    # ---- тишина: без повторов, подозрительное сначала разбирает модель
    REPEAT = 6 * 3600

    def triage_on(self):
        # Выключена, пока человек сам её не включил: автоматическая отправка находок модели — передача данных с машины,
        # а правило 3 и политика приватности обещают «по умолчанию ничего не уходит» (0.3.1, CODE_SIGNING_POLICY.md).
        return settings.load_settings().get("ai_triage", False) and ai.ai_config()["provider"] in ("auto", "openai")

    def triage_set(self, on):
        with self._triage_lock:
            settings.save_settings(ai_triage=bool(on))
            on = self.triage_on()
            revoked = [] if on else self._drain_triage()
        # FR-10: находки, отправка которых ещё не началась, в облако уже не уходят — их сразу видит человек
        for r, tray in revoked:
            journal.log("triage", path=r.get("path", ""), level="revoked", of=r["time"], sha256=r.get("sha256", ""))
            self.alert(r, tray)
        return {"triage": on}

    # ---- режим «сам»: уверенная угроза уходит в карантин без нажатия (aiav.core.respond)
    def respond_set(self, mode):
        try:
            return {"respond": respond.set_mode(mode)}
        except ValueError as e:
            return {"error": str(e), "respond": respond.mode()}

    AUTO_TEXT = {
        "ru": ("AI Antivirus: угроза остановлена", "{name} перенесён в карантин. Вернуть можно на странице «Карантин»."),
        "en": ("AI Antivirus: threat stopped", "{name} was moved to quarantine. You can restore it on the Quarantine page."),
    }

    def _auto_respond(self, r):
        """Возвращает запись о сделанном или None: тогда находку, как и раньше, решает человек."""
        if r.get("level") != "threat" or not r.get("path") or respond.mode() != "auto":
            return None
        try:
            done = respond.act(r["path"], r.get("pid"))
        except Exception as e:
            journal.log("error", where="auto_response", error=str(e)[:300])
            return None
        if not done or done.get("error"):
            return None  # не вышло — человек увидит находку и решит сам
        name = os.path.basename(done["path"])
        self.push(type="auto_done", name=name, killed=bool(done.get("killed")))
        title, text = self.AUTO_TEXT[self.get_lang() if self.get_lang() in self.AUTO_TEXT else "en"]
        self.notify(title, text.format(name=name))
        self.push(type="overview")
        return done

    def _drain_triage(self):
        out = []
        while True:
            try:
                out.append(self._triage_q.get_nowait())
            except queue.Empty:
                return out

    def deliver(self, r, tray=False):
        """Находка идёт человеку. Об одном объекте — не чаще раза в шесть часов (если уровень не вырос);
        подозрение сначала разбирает модель и явно безопасное не показывает; угроза показывается сразу."""
        r.setdefault("reasons", [])
        # время находки (у находок службы оно уже есть; своя записана в журнал мгновением раньше)
        r.setdefault("time", time.strftime("%Y-%m-%d %H:%M:%S"))
        if self._auto_respond(r):
            return "auto"
        key, now = str(r.get("path", "")).lower(), time.time()
        was = self._told.get(key)
        if was and now - was[0] < self.REPEAT and not (r.get("level") == "threat" and was[1] != "threat"):
            return "repeat"
        if len(self._told) > 2000:
            self._told.clear()
        self._told[key] = (now, r.get("level"))
        if r.get("level") == "suspicious" and self.triage_on():
            self._triage_q.put((r, tray))
            if not (self._triage_thread and self._triage_thread.is_alive()):
                self._triage_thread = threading.Thread(target=self._triage_loop, daemon=True)
                self._triage_thread.start()
            return "triage"
        self.alert(r, tray)
        return "alert"

    def alert(self, r, tray, ai=None):
        f = self.finding(r)
        if ai:
            f["ai"] = {"verdict": ai["verdict"], "risk": ai["risk"], "explain": ai["explain"][:300]}
        self.push(type="watch_found", finding=f)
        bad = r.get("level") == "threat" or (ai and ai["verdict"] == "вредоносно")
        if tray or bad or r.get("source") == "autoruns":
            title = "угроза" if bad else "подозрительная автозагрузка" if r.get("source") == "autoruns" else "подозрительный файл"
            self.notify("AI Antivirus: " + title, os.path.basename(r.get("path", "")) + " — " +
                        (ai["explain"] if ai else "; ".join(r["reasons"]))[:180])

    def _triage_loop(self):
        while True:
            try:
                r, tray = self._triage_q.get(timeout=120)
            except queue.Empty:
                return
            answer = None
            with self._triage_lock:  # согласие сверяется перед каждой отправкой, а не только при постановке в очередь
                allowed = self.triage_on()
            if not allowed:
                journal.log("triage", path=r.get("path", ""), level="revoked", of=r["time"], sha256=r.get("sha256", ""))
                self.alert(r, tray)
                continue
            try:
                answer = ai.ai_explain(dict(r), auto=True, gate=self._triage_gate)
                quiet = ai.triage_quiet(r, answer)
                # FR-06: решение относится к этой находке — её время и отпечаток, а не просто к пути
                journal.log("triage", path=r.get("path", ""), level="quiet" if quiet else "shown", verdict=answer["verdict"],
                         risk=answer["risk"], provider=answer.get("provider", ""), of=r["time"], sha256=r.get("sha256", ""))
                if quiet:
                    self.push(type="overview")
                    continue
            except ai.SendRevoked:  # сортировку выключили, пока находка готовилась к отправке: в сеть не ушла
                journal.log("triage", path=r.get("path", ""), level="revoked", of=r["time"], sha256=r.get("sha256", ""))
                answer = None
            except Exception as e:  # модель недоступна или предел исчерпан: находка показывается как раньше
                journal.log("triage", path=r.get("path", ""), level="failed", error=str(e)[:200])
            self.alert(r, tray, answer)

    def _triage_gate(self):
        """Последняя сверка перед сетевым запросом (FR-10). Под тем же замком, что и выключение: либо запрос
        начался до выключения и доходит до конца, либо выключение было раньше и находка в сеть не уходит."""
        with self._triage_lock:
            if not self.triage_on():
                raise ai.SendRevoked()

    def notify(self, title, text):
        if self._tray and not self._visible and not self._quiet:
            try:
                self._tray.notify(text, title)
            except Exception:
                pass

    def watch_set(self, on):
        if self._svc:  # слежение ведёт служба; выключить его можно только с подтверждением Windows
            try:
                if on:
                    self._svc = svcclient.call("set_watch", on=True)
                else:
                    err = self._elevate("watch-off")
                    if err:
                        return {"watch": self.watching(), "error": err}
                    self._svc = svcclient.call("status")
            except OSError as e:
                return {"watch": self.watching(), "error": str(e)}
            settings.save_settings(watch=self.watching())
            return {"watch": self.watching()}
        if on and not self._watcher:
            self._watcher = watcher.Watcher(scan.quick_targets(), self.on_watch_found)
            self._watcher.start()
        elif not on and self._watcher:
            self._watcher.stop()
            self._watcher = None
        settings.save_settings(watch=self._watcher is not None)
        return {"watch": self._watcher is not None}

    def autostart_set(self, on):
        try:
            startup.autostart_set(bool(on))
        except OSError as e:
            return {"autostart": startup.autostart_get(), "error": str(e)}
        return {"autostart": startup.autostart_get()}

    # ---- автозагрузка, процессы, события
    def autoruns(self):
        self._autoruns_items = autoruns.collect_autoruns()
        base = autoruns.load_baseline()
        rows = autoruns.diff_autoruns(self._autoruns_items, base)
        journal.log("autoruns", entries=len(rows), changes=sum(r["status"] != "same" for r in rows))
        return {"rows": rows, "has_baseline": base is not None}

    def accept_baseline(self):
        if self._autoruns_items:
            autoruns.save_baseline(self._autoruns_items)
        return {"entries": len(self._autoruns_items)}

    @staticmethod
    def _admin(args):
        """FR-03: запись автозагрузки с правами администратора меняет установленная служба из Program Files по
        своей квитанции, а не reg.exe или schtasks.exe с данными из списка окна. (ошибка или None, итог)."""
        from aiav.core import autorun_admin
        err, res = service_control(args, (0, 2, 4), autorun_admin.read_result, "запись автозагрузки")
        if err:
            return err, None
        if not isinstance(res.get("id"), str) or not autorun_admin.RID_RX.fullmatch(res["id"]):
            return "служба вернула непонятный номер квитанции", None
        return None, res

    def autorun_off(self, finding):
        """Только по нажатию человека в окне: обратимо убирает запись из автозагрузки."""
        try:
            value = str(finding.get("text") or "").split("\n")[0]
            rec = autorun_fix.autorun_disable(finding["path"], value, finding.get("reasons") or [], run_admin=self._admin)
            return {"ok": True, "id": rec["id"], "kind": rec["kind"]}
        except Exception as e:
            return {"error": str(e)}

    def autorun_removed(self):
        return {"rows": autorun_fix.autorun_disabled_list(), "warning": autorun_fix.autorun_off_warning()}

    def autorun_warning_clear(self):
        autorun_fix.autorun_off_warning_clear()
        return {"ok": True}

    def autorun_restore(self, rid):
        try:
            rec = autorun_fix.autorun_restore(rid, run_admin=self._admin)
            # FR-22: помним и содержимое: подавляется только эхо самого возврата, а не следующее изменение записи
            self._restored[rec["ident"]] = (time.time(), str(rec.get("value") or "").split("\n")[0])
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    def processes(self):
        return {"rows": processes.collect_processes()}

    def kill(self, pid, path):
        try:
            processes.kill_process(int(pid), path)
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    def file_card(self, path):
        """Свежая проверка файла перед подтверждением карантина (рецензия 0.2.7, P2 №6)."""
        try:
            return quarantine.file_card(path)
        except Exception as e:
            return {"error": str(e)}

    def kill_quarantine(self, pid, path, reasons, sha256=""):
        try:
            processes.kill_and_quarantine(int(pid), path, reasons or [], expect_sha=sha256 or "")
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    def events_rows(self, hours, status=None):
        rows, notes = winevents.collect_events(hours, status)
        return [dict(r, text=r["text"][:4000]) for r in rows], notes

    def events(self, hours):  # noqa: A003 — имя метода видно странице
        st = {}
        rows, notes = self.events_rows(float(hours), st)
        self._seen_events.update(r["id"] for r in rows)
        return {"rows": rows, "notes": notes, "read": st.get("read", 0), "failed": st.get("failed", 0)}

    def enable_logging(self):
        try:
            err, rec = request_enable_logging()
        except OSError as e:
            return {"error": str(e)}
        return {"error": err} if err else {"ok": True, "account": rec.get("account", "")}

    # ---- инциденты
    def incidents(self, everything=False, offset=0, limit=200):
        """FR-21: сначала отбор (открытые или все), потом страница. total — сколько всего после отбора."""
        rows = incidents.incidents()
        picked = [r for r in rows if everything or not r["closed"]]
        offset, limit = max(0, int(offset or 0)), max(1, min(int(limit or 200), 1000))
        return {"rows": picked[offset:offset + limit], "total": len(picked), "offset": offset,
                "closed": sum(r["closed"] for r in rows)}

    def incident_hide(self, path):
        incidents.hide_incident(path)
        return {"ok": True}

    def incident(self, path):
        return {"nodes": incidents.incident_timeline(path)}

    def incident_story(self, item, nodes):
        try:
            return ai.ai_explain({"kind": "инцидент: хронология событий вокруг объекта", "path": item["path"],
                                    "reasons": item.get("reasons") or [], "level": item.get("level"),
                                    "text": incidents.timeline_text(nodes)}, system=incidents.AI_STORY_SYSTEM,
                                   lang=self.get_lang())
        except Exception as e:
            return {"error": str(e)}

    # ---- карантин и исключения
    def quarantine_list(self):
        return {"rows": quarantine.quarantine_list()}

    def quarantine_add(self, finding):
        try:
            # FR-15: переносится только тот файл, который человек видел в карточке. Отпечатка в карточке нет —
            # файл не трогается: окно получает свежую карточку и спрашивает заново по ней (рецензия 0.2.7, P2 №6)
            sha = quarantine._full_sha(finding.get("sha256"))
            if not sha:
                return {"recheck": quarantine.file_card(finding["path"])}
            quarantine.quarantine(finding["path"], finding.get("reasons") or [], expect_sha=sha)
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    def restore(self, qid):
        try:
            return {"path": quarantine.restore(qid)}
        except Exception as e:
            return {"error": str(e)}

    def delete_forever(self, qid):
        quarantine.delete_forever(qid)
        return {"ok": True}

    def _svc_missing(self):
        """Исключения человека, которых ещё нет в службе."""
        if not self._svc:
            return []
        try:
            there = svcclient.call("exclusions")
        except OSError:
            return []
        e = exclusions.exclusions()
        return [p for p in e["paths"] if p not in there["paths"]] + [h for h in e["hashes"] if h not in there["hashes"]]

    def exclusions(self, error=None):
        e = exclusions.exclusions()
        out = {"paths": list(e["paths"]), "hashes": list(e["hashes"]), "service": bool(self._svc),
               "missing": len(self._svc_missing())}
        if error:
            out["error"] = error
        return out

    def _exclude(self, add, path=None, sha=None):
        """Меняет исключение у службы и у окна. Добавление в службу — только через запрос Windows."""
        if path:
            path = os.path.normpath(path)
        if self._svc:
            if add:
                err = self._elevate("exclude", sha or path)
                if err:
                    return err
            else:
                try:
                    svcclient.call("exclusion", add=False, **({"sha": sha} if sha else {"path": path}))
                except OSError as e:
                    return str(e)
        exclusions.change_exclusion(add, path=path, sha=sha)
        return None

    def exclusion_pick(self, kind):
        import webview
        picked = self._window.create_file_dialog(webview.FileDialog.FOLDER if kind == "dir" else webview.FileDialog.OPEN)
        return self.exclusions(self._exclude(True, path=picked[0]) if picked else None)

    def exclusion_add(self, finding):
        if finding.get("sha256"):
            return self.exclusions(self._exclude(True, sha=finding["sha256"]))
        return self.exclusions(self._exclude(True, path=finding["path"]))

    def exclusion_remove(self, kind, value):
        return self.exclusions(self._exclude(False, sha=value) if kind == "hash" else self._exclude(False, path=value))

    def exclusions_sync(self):
        missing = self._svc_missing()
        return self.exclusions(self._elevate("exclude", *missing[:25]) if missing else None)

    # ---- базы, разбор, журнал
    def bases(self):
        text = bases.bases_status()
        if self._svc and not self._svc.get("abuse_key") and bases.ABUSE_KEY.exists():
            text += ("\nУ службы ещё нет ключа abuse.ch. Нажмите «Обновить полностью»: Windows спросит подтверждение, "
                     "служба получит ключ и скачает полную базу MalwareBazaar.")
        return {"text": text}

    def bases_progress(self):
        """Ход долгого обновления баз для полосы на странице: стадия, скачано и всего байт, идёт ли обновление.
        Страница опрашивает его, пока ждёт ответ bases_update, и при открытии — вдруг служба качает сама."""
        idle = {"stage": "", "done": 0, "total": 0, "updating": False}
        if self._svc:
            try:
                st = svcclient.call("status")
            except OSError:
                return idle
            p = st.get("update_progress")  # служба старше 0.2.16 хода не сообщает
            return dict(idle, **(p if isinstance(p, dict) else {}), updating=bool(st.get("updating")))
        return dict(bases.progress(), updating=bases.updating())

    def bases_update(self, full):
        if self._svc:  # базы общие: их качает служба, окно ждёт и перечитывает
            try:
                if full:  # полная загрузка и первый ключ abuse.ch — только с подтверждением Windows (P2 №4)
                    key = not self._svc.get("abuse_key") and bases.ABUSE_KEY.exists()
                    err = self._elevate("update-full", *([str(bases.ABUSE_KEY)] if key else []))
                    if err:
                        return {"note": "Не получилось: " + err, "text": bases.bases_status()}
                else:
                    svcclient.call("update_bases", full=False)
                end = time.time() + (1700 if full else 300)
                while True:
                    time.sleep(2)
                    st = svcclient.call("status")
                    if not st["updating"] or time.time() > end:
                        break
                note = st["update_note"] if not st["updating"] else "Служба ещё качает базы — окно можно закрыть."
                bases.load_bases(force=True)
            except OSError as e:
                note = "Не получилось: " + str(e)
            return {"note": note, "text": bases.bases_status()}
        try:
            note = bases.update_bases(full=bool(full))
        except Exception as e:
            note = "Не получилось: " + str(e)
        return {"note": note, "text": bases.bases_status()}

    def explain(self, finding):
        try:
            return ai.ai_explain(finding, lang=self.get_lang())
        except Exception as e:
            return {"error": str(e)}

    # ---- служба Windows
    def watching(self):
        return bool(self._svc["watch"]) if self._svc else self._watcher is not None

    def _elevate(self, *args):
        """Действие, ослабляющее защиту службы: его выполняет программа службы из Program Files после запроса Windows."""
        if svcclient.test_pipe():
            return "в проверочном режиме служба не управляется"
        exe = Path(svcclient.reg_value("InstallDir") or ".") / svcclient.EXE_NAME
        if not exe.is_file():
            return "программа службы не найдена — переустановите службу"
        err = run_elevated(exe, ["--control", *args])
        journal.log("service_control", action=args[0], ok=err is None, error=err or "")
        return err

    def _svc_tick(self):
        """Один шаг связи со службой: состояние, новые находки, общие базы. Вызывается каждые несколько секунд."""
        state, _ = svcclient.state()
        self._svc_state = state
        if state != "running":
            if self._svc:
                self._svc_lost()
            return
        s = settings.load_settings()
        try:
            r = svcclient.call("findings", since=s.get("svc_since", 0) if s.get("svc_db") else 0)
            if r["db_id"] != s.get("svc_db"):  # у службы новая база событий: читаем её с начала
                r = svcclient.call("findings", since=0)
                settings.save_settings(svc_db=r["db_id"], svc_since=0)
        except OSError as e:
            self._svc_error = str(e)
            if self._svc:
                self._svc_lost()
            return
        self._svc_error = ""
        rows, last = r.pop("rows"), r.pop("last")
        old, self._svc = self._svc, r
        if old is None:
            self._svc_found()
        stamp = (r["bases_updated"], r["bases_time"])
        if r["rules"] and not r["updating"] and (not bases.BASES_SHARED or (old and stamp != (old["bases_updated"], old["bases_time"]))):
            bases.use_bases(r["root"], shared=True)  # базы службы: только чтение, обновляет их она
            self.push(type="overview")
        if rows:
            self._svc_rows(rows, r["db_id"])
        if last != s.get("svc_since"):
            settings.save_settings(svc_since=last)

    def _svc_found(self):
        if self._watcher:  # служба следит сама, второй наблюдатель не нужен
            self._watcher.stop()
            self._watcher = None
        if not self._svc["abuse_key"] and bases.ABUSE_KEY.exists():
            # ключ службе передаёт только «Обновить полностью» с запросом Windows (рецензия 0.2.7, P2 №4)
            journal.log("service_key_missing")
        journal.log("service_link", on=True, version=self._svc["version"])
        self.push(type="overview")

    def _svc_lost(self):
        self._svc = None
        if bases.BASES_SHARED:
            bases.use_bases(paths.DATA)
        journal.log("service_link", on=False, state=self._svc_state, error=self._svc_error)
        if settings.load_settings().get("watch"):
            self.watch_set(True)  # служба пропала — слежение продолжает сама программа
        self.push(type="overview")

    def _svc_rows(self, rows, db_id=""):
        """Находки службы переписываются в журнал окна, чтобы обзор, инциденты и журнал показывали их как свои.
        Каждая помнит свой номер в базе службы: повтор после сбоя не даёт второй записи и второго уведомления (FR-17)."""
        key = lambda r: f"{db_id}:{r['id']}" if db_id and r.get("id") is not None else ""
        done = journal.svc_imported([key(r) for r in rows])
        rows = [r for r in rows if not key(r) or key(r) not in done]
        def back(r):
            if r.get("source") != "autoruns":
                return False
            t, value = self._restored.get(autorun_fix.autorun_ident(r.get("path", ""), str(r.get("text", ""))), (0, ""))
            return time.time() - t < 300 and autorun_fix._autorun_seen(value, str(r.get("text", "")))
        rows = [r for r in rows if not back(r)]  # человек сам вернул эту запись минуту назад: это не новость
        calm = [r for r in rows if r.get("level") == "info"]  # обычная новая запись автозагрузки: не находка
        rows = [r for r in rows if r.get("level") != "info"]
        for r in rows:
            fields = {k: r[k] for k in ("source", "path", "level", "score", "sha256", "reasons", "kind", "text", "pid")
                      if r.get(k) is not None}
            journal.log("detect", _time=r.get("time"), via="service", svc=key(r), **fields)
        for r in calm:
            journal.log("autorun", _time=r.get("time"), via="service", svc=key(r), path=r.get("path", ""),
                     text=str(r.get("text", ""))[:600])
        # учебные файлы собственных проверок записываются в журнал и видны в инцидентах с пометкой, но не тревожат
        # человека всплывающим сообщением. Угрозы тревожат всегда: метку может дописать и вредонос (рецензия, P1 №5).
        # Автозагрузка тревожит всегда, с меткой или без: так вредонос назвал бы свою запись (рецензия 0.2.9, P2-4)
        lab = lambda r: is_lab(r.get("path", ""))  # только метки, записанные самими проверками (FR-20)
        rows = [r for r in rows if r.get("level") == "threat" or r.get("source") == "autoruns" or not lab(r)]
        if len(calm) > 3:
            self.push(type="toast", title=f"Новых записей автозагрузки: {len(calm)}",
                      text="Причин для тревоги нет. Список — в журнале, полная сверка — на странице «Автозагрузка».")
        else:
            for r in calm:
                self.push(type="toast", title="Новая запись автозагрузки",
                          text=r.get("path", "") + " — " + str(r.get("text", ""))[:200].replace("\n", " ") +
                          ". Причин для тревоги нет.")
        if not rows:
            return
        if len(rows) > 5:
            bad = sum(r.get("level") == "threat" for r in rows)
            self.push(type="toast", title=f"Служба нашла без вас: {len(rows)}",
                      text=f"Из них угроз: {bad}. Подробности — на странице «Инциденты».", tone="bad" if bad else "warn")
            if bad or any(r.get("source") == "autoruns" for r in rows):
                # FR-13: окно может быть скрыто в трее — сводка об угрозах уходит и в уведомление Windows
                self.notify("AI Antivirus: " + (f"угроз: {bad}" if bad else "подозрительная автозагрузка"),
                            f"Служба нашла без вас: {len(rows)}. Подробности — на странице «Инциденты».")
            self.push(type="overview")
            return
        for r in rows:
            self.deliver(r)

    def service(self):
        state, _ = svcclient.state()
        s = self._svc if state == "running" else None
        bundle = bundle_info()
        version = s["version"] if s else svcclient.reg_value("Version")
        return {"state": state, "connected": bool(s), "installer": bundle["found"], "bundle": bundle,
                "ui_version": VERSION, "window_old": state != "missing" and window_older(version),
                "version": version, "error": self._svc_error,
                "watch": bool(s and s["watch"]), "sensors": s["sensors"] if s else {},
                "root": s["root"] if s else svcclient.reg_value("DataDir"), "started": s["started"] if s else "",
                "checked": s["checked"] if s else 0, "errors": (s or {}).get("errors", 0), "test": bool(svcclient.test_pipe())}

    def service_setup(self, action):
        """Запускает установщик службы. Дальше решает человек: Windows спросит подтверждение (UAC)."""
        dist = installer_path()
        arg = "--remove" if action == "remove" else "--install"
        if arg == "--install" and svcclient.state()[0] != "missing":
            have, kit = svcclient.reg_value("Version"), bundle_info().get("version", "")
            if kit and window_older(have) and kit != have:
                # понятный отказ до запроса Windows: иначе человек видит «откат — только через удаление» и удаляет службу
                return {"started": False, "error": f"это окно ({VERSION}) и его сборка ({kit}) старее службы ({have}). "
                        "Служба в порядке, обновлять её нечем: закройте окно через значок у часов и откройте заново — "
                        "запустится новая версия."}
        trusted = trusted_installer()
        if trusted:
            exe, args = trusted, ([arg, "--quiet"] if arg == "--remove" else [arg, "--from", str(dist.parent), "--quiet"])
        else:
            exe, args = dist, [arg, "--quiet"]
        if probe(exe) == "no" or (arg == "--install" and probe(dist) == "no"):
            return {"started": False, "error": f"не найдена сборка с программой службы ({dist.parent.parent}) — "
                                               "выберите папку dist кнопкой «Выбрать сборку…»"}
        if exe == dist:
            # права администратора получит сама программа из папки сборки (служба ещё не стоит): папка должна быть
            # закрыта от других учётных записей, иначе они могли подменить её (0.2.12; путь может прийти из source.json
            # или выбора человека, а не только «рядом с окном»)
            from aiav.service import svcsetup
            why = svcsetup.source_closed(dist.parent)
            if why:
                return {"started": False, "error": why}
        since = time.strftime("%Y-%m-%d %H:%M:%S")
        err = run_elevated(exe, args)  # ждёт установщик; итог он пишет в отчёт, а не в отдельное окошко
        started = err != "запрос Windows отклонён" and not (err or "").startswith("не запустилось")
        journal.log("service_setup", action=arg, started=started, ok=err is None, trusted=bool(trusted))
        if not started:
            return {"started": False, "error": err}
        lines = install_report(since)
        if trusted and err is None:  # работу доделывает загрузчик: ждём его отчёт
            for _ in range(ELEVATED_WAIT * 2):
                if lines:
                    break
                time.sleep(0.5)
                lines = install_report(since)
            if not lines:
                err = "загрузчик не оставил отчёт за четыре минуты — посмотрите состояние службы"
        if err and not lines:
            lines = ["Установщик сообщил о неудаче." if err == "служба отказала" else err]
        failed = any(str(x).startswith("Не получилось") for x in lines)  # FR-19: загрузчик пишет неудачу в отчёт
        return {"started": True, "ok": err is None and not failed, "lines": lines}

    def bundle_pick(self):
        import webview
        picked = self._window.create_file_dialog(webview.FileDialog.FOLDER)
        if not picked:
            return {"picked": False}
        err = pick_bundle(picked[0])
        journal.log("bundle_pick", path=picked[0], ok=err is None)
        return {"picked": err is None, "error": err}

    def log_tail(self):
        lines = []
        for f in sorted((paths.DATA / "logs").glob("*.jsonl"))[-3:]:
            lines += f.read_text(encoding="utf-8", errors="ignore").splitlines()
        out = []
        for line in reversed(lines[-300:]):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            rest = {k: v for k, v in r.items() if k not in ("time", "event")}
            out.append({"time": r.get("time", ""), "event": r.get("event", ""), "rest": json.dumps(rest, ensure_ascii=False)[:600]})
        return {"lines": out}

    # ---- обновление программы (docs/UPDATES.md)

    def _offline(self):
        """Проверки окна (--selfcheck, --clicktest, язык принудительный) в сеть не ходят."""
        return bool(self._lang_forced or getattr(self, "_quiet", False))

    def update_info(self):
        """Состояние обновления. Сервер спрашивается не чаще раза в сутки (update.check).
        {state: "disabled"|"none"|"available"|"error", version, notes: {ru, en}, error, current,
         ready: bool (комплект версии скачан и проверен),
         download: {stage: "idle"|"downloading"|"verifying"|"ready"|"error", done, total, error}}"""
        from aiav.window import update
        # Сеть не ждём: пора спрашивать сервер — проверка идёт в фоне, пока отвечаем по сохранённому; в режимах
        # самопроверки сети нет вовсе.
        info = dict(update.NONE, notes={}) if self._offline() else update.check_background()
        got = update.progress()
        info["current"] = VERSION
        info["ready"] = bool(info["version"] and info["state"] == "available"
                             and update.ready_source(version=info["version"], full=False))
        info["download"] = {k: got[k] for k in ("stage", "done", "total", "error")}
        return info

    def update_download(self):
        """Запускает скачивание в фоновом потоке; ход — в update_info()["download"]. {started: bool, error}."""
        from aiav.window import update
        if self._offline():
            return {"started": False, "error": "Нового выпуска нет."}
        info = update.check()
        if info["state"] != "available":
            return {"started": False, "error": info["error"] or "Нового выпуска нет."}
        manifest = update.cached_manifest()
        if not manifest or manifest["version"] != info["version"]:
            return {"started": False, "error": "Запись о выпуске недоступна — повторите проверку позже."}
        started = update.start_download(manifest)
        journal.log("update_download", version=manifest["version"], started=started)
        return {"started": started, "error": "" if started else "Скачивание уже идёт."}

    def update_install(self):
        """Ставит скачанный и проверенный комплект обычным путём service_setup("install"): человек нажимает кнопку,
        Windows спрашивает подтверждение (UAC), установщик сверяет манифест и не даёт понизить версию.
        Те же поля, что у service_setup: {started, ok, lines} или {started: False, error}."""
        from aiav.window import update
        src = update.ready_source()
        if not src:
            return {"started": False, "error": "Скачанного и проверенного комплекта нет — сначала скачайте обновление."}
        _source["picked"] = src
        journal.log("update_install", source=src)
        return self.service_setup("install")


def background(api):
    """Фоновые дела: автообновление баз раз в сутки и проверка свежих событий раз в 5 минут."""
    time.sleep(30)
    try:
        ai.clean_system_files()  # остатки запроса к модели, убитого вместе с прошлым окном (A16)
    except Exception as e:
        journal.log("error", where="background", error=str(e))
    tick = 0
    while True:
        try:
            s = settings.load_settings()
            need_full = (bases.ABUSE_KEY.exists() and not (bases.HASH_DIR / "malwarebazaar-full.txt").exists()
                         and s.get("full_retry_at", 0) < time.time() and time.time() - s.get("full_tried", 0) > 6 * 3600)
            if api._svc:
                pass  # базы обновляет служба
            elif bases.bases_due(s) or need_full:
                if need_full:
                    settings.save_settings(full_tried=time.time())
                bases.update_bases(full=need_full)
                api.push(type="overview")
            if api._watcher and tick % 5 == 0:
                rows, _ = api.events_rows(0.1)
                for r in rows:
                    if r["level"] == "threat" and r["id"] not in api._seen_events:
                        api._seen_events.add(r["id"])
                        journal.log("detect", source="events", path=r["path"], level=r["level"], score=r["score"],
                                 reasons=r["reasons"])
                        api.push(type="toast", title="Угроза в журнале Windows", text="; ".join(r["reasons"]), tone="bad")
                        api.notify("AI Antivirus: угроза в журнале Windows", "; ".join(r["reasons"]))
        except Exception as e:
            journal.log("error", where="background", error=str(e))
        tick += 1
        time.sleep(60)


def service_link(api):
    while True:
        try:
            api._svc_tick()
        except Exception as e:
            api._svc_error = str(e)
        time.sleep(2 if api._svc else 5)


def run(start_watch=False, selfcheck=False, clicktest=False):
    import webview
    api = Api()
    recorded_source()  # до того, как удаление службы уберёт папку окна вместе с source.json
    hidden = bool(start_watch) or selfcheck or clicktest  # самопроверка идёт без окна на экране
    theme = settings.load_settings().get("theme", "dark")
    window = webview.create_window(
        f"AI Antivirus {VERSION}", str(ui_dir() / "index.html"), js_api=api, width=1200, height=780,
        min_size=(980, 640), hidden=hidden, background_color="#0a1224" if theme == "dark" else "#f2f5fb")
    api._window = window
    api._quiet = selfcheck or clicktest
    api._lang_forced = "ru" if (selfcheck or clicktest) else None  # язык настроек в этих режимах не действует
    api._visible = not hidden

    def show(*_):
        api._visible = True
        window.show()
        window.restore()

    def quit_app(*_):
        if api._watcher:
            api._watcher.stop()
        if api._tray:
            api._tray.stop()
        api._quitting = True
        window.destroy()

    try:
        import pystray
        api._tray = pystray.Icon("AIAntivirus", startup.make_icon(), f"AI Antivirus {VERSION}", pystray.Menu(
            pystray.MenuItem("Открыть", show, default=True),
            pystray.MenuItem("Слежение", lambda *_: (api.watch_set(not api.watching()), api.push(type="overview")),
                             checked=lambda item: api.watching()),
            pystray.MenuItem("Быстрая проверка", lambda *_: (show(), api.push(type="quick"))),
            pystray.MenuItem("Выход", quit_app)))
        threading.Thread(target=api._tray.run, daemon=True).start()
    except Exception as e:
        journal.log("error", where="tray", error=str(e))

    api._quitting = False
    told = []

    def on_closing():
        if api._quitting or not api._tray:
            return True
        api._visible = False
        window.hide()
        if not told:
            told.append(1)
            try:
                api._tray.notify("Программа продолжает работать. Значок — в трее у часов, выход — в его меню.", "AI Antivirus")
            except Exception:
                pass
        return False

    window.events.closing += on_closing
    try:
        api._svc_tick()  # если служба работает, слежение ведёт она
    except Exception as e:
        api._svc_error = str(e)
    if not api._svc and (start_watch or settings.load_settings().get("watch")):
        api.watch_set(True)
    threading.Thread(target=background, args=(api,), daemon=True).start()
    threading.Thread(target=service_link, args=(api,), daemon=True).start()

    def uitest():
        """Проверка настоящего окна: страница загрузилась, мост отвечает, обзор заполнен данными ядра."""
        out = {"time": time.strftime("%Y-%m-%d %H:%M:%S")}
        try:
            for _ in range(40):
                time.sleep(0.5)
                out["title"] = window.evaluate_js("document.getElementById('hero-title').textContent")
                if out["title"] and "Проверяю" not in out["title"]:
                    break
            out["version"] = window.evaluate_js("document.getElementById('ver').textContent")
            out["bases"] = window.evaluate_js("document.getElementById('t-bases').textContent")
            out["guard"] = window.evaluate_js("document.getElementById('guard-text').textContent")
            window.evaluate_js("location.hash = 'quarantine'")
            time.sleep(1.5)
            out["quarantine_page"] = window.evaluate_js(
                "document.getElementById('q-list').textContent.slice(0, 80)")
            window.evaluate_js("location.hash = 'incidents'")
            time.sleep(2.5)
            out["incidents_page"] = window.evaluate_js("document.getElementById('inc-list').textContent.slice(0, 80)")
            window.evaluate_js("var b = document.querySelector('#inc-list .btn'); if (b) b.click();")
            time.sleep(7)
            out["timeline_nodes"] = window.evaluate_js("document.querySelectorAll('#inc-timeline .node').length")
            window.evaluate_js("location.hash = 'service'")
            time.sleep(2)
            out["service_page"] = window.evaluate_js("document.getElementById('sv-status').textContent.slice(0, 160)")
            out["service_rows"] = window.evaluate_js("document.querySelectorAll('#sv-list .item').length")
            out["service_linked"] = bool(api._svc)
            out["ok"] = bool(out["version"] == VERSION and "правил" in (out["bases"] or "")
                             and out["incidents_page"] and out["service_page"])
        except Exception as e:
            out["ok"], out["error"] = False, str(e)
        (paths.DATA / "uitest.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        api._test_passed = bool(out["ok"])
        quit_app()

    if clicktest:
        from aiav.checks import clicktest as ct
        webview.start(lambda: ct.run(window, api, quit_app))
    elif selfcheck:
        webview.start(uitest)
    else:
        webview.start()
    # итог проверки окна: None — проверка не дошла до отчёта (FR-18: тогда код завершения тоже ненулевой)
    return getattr(api, "_test_passed", None)
