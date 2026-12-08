"""Процессы: снимок, завершение, «завершить и в карантин»."""
import os
import sys
import time

from aiav.core import exclusions, journal, places, quarantine, rules, scan, signature


def collect_processes():
    """Запущенные программы с оценкой: подпись, папка запуска, командная строка, сетевые соединения."""
    import psutil
    conns = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid:
                conns.setdefault(c.pid, []).append(c)
    except (psutil.AccessDenied, OSError):
        pass
    local = ("127.", "::1", "0.0.0.0", "::")
    rows = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        info = p.info
        exe = info.get("exe") or ""
        if not exe:
            continue  # системные процессы, к которым нет доступа без прав администратора
        low = exe.lower()
        cmd = " ".join(info.get("cmdline") or [])
        hits, _ = rules.process_rules(exe, cmd)
        mine = conns.get(info["pid"], [])
        remote = sorted({f"{c.raddr.ip}:{c.raddr.port}" for c in mine
                         if c.raddr and not c.raddr.ip.startswith(local[:2])})
        listen = sorted({c.laddr.port for c in mine if c.status == "LISTEN" and not c.laddr.ip.startswith(local[:2])})
        win_prog = places.is_windows_program(low)
        if not win_prog and signature.signed_cached(exe) is False:
            hits.append((1, "нет цифровой подписи"))
            if places.hot_path(low):
                hits.append((2, "запущена из временной папки или из «Загрузок»"))
            if remote:
                hits.append((1, "без подписи и с соединениями в интернет"))
        score = sum(w for w, _ in hits)
        reasons = [t for _, t in hits]
        if exclusions.is_excluded(exe):
            score, reasons = 0, ["в исключениях"]
        rows.append({"pid": info["pid"], "name": info.get("name") or "?", "path": exe, "cmd": cmd, "remote": remote,
                     "listen": listen, "reasons": reasons, "score": score, "level": scan._level(score),
                     "windows": win_prog, "kind": "запущенный процесс",
                     "text": f"Командная строка: {cmd[:1500]}\nСоединения наружу: {', '.join(remote[:20]) or 'нет'}\n"
                             f"Слушает порты: {', '.join(map(str, listen)) or 'нет'}"})
    return rows


def kill_process(pid, path):
    """Завершает процесс после подтверждения человека; сверяет путь, чтобы не попасть в чужой PID."""
    import psutil
    p = psutil.Process(pid)
    if p.exe().lower() != path.lower():
        raise OSError("под этим номером уже другой процесс, обновите список")
    p.terminate()
    journal.log("kill", pid=pid, path=path)


def kill_and_quarantine(pid, path, reasons=(), expect_sha=""):
    """Одно действие для работающей вредоносной программы: завершить все её копии и убрать файл в карантин.
    Вызывается только после подтверждения человека в окне. Программы самой Windows так не убираются.

    expect_sha — полный отпечаток из свежей карточки (file_card), которую человек видел в подтверждении
    (рецензия 0.2.7, P2 №6). Без него — отказ; другой файл по тому же пути — отказ до завершения процессов."""
    import psutil
    low = os.path.normpath(path).lower()
    if places.is_windows_program(low):  # настоящая папка Windows из API, а не %WINDIR% (рецензия 0.2.9, P2-1)
        raise OSError("это программа Windows: её можно только завершить, файл в карантин не переносится")
    if low == os.path.normpath(sys.executable).lower():
        raise OSError("это сама программа антивируса")
    exp = quarantine._full_sha(expect_sha)
    if not exp:
        raise OSError("нет отпечатка файла из подтверждения: обновите список и подтвердите заново")
    try:
        now = signature._sha_file(path)
    except OSError as e:
        raise OSError("файл не читается, процессы не тронуты: " + str(e)[:120])
    if now != exp:
        raise OSError("файл изменился после подтверждения: по этому пути уже другое содержимое. Процессы и файл "
                      "не тронуты — обновите список и решите по свежей карточке")
    procs = []
    for p in psutil.process_iter(["exe"]):
        if os.path.normpath(p.info.get("exe") or "").lower() == low:
            procs.append(p)
    if not any(p.pid == int(pid) for p in procs):
        raise OSError("под этим номером уже другой процесс, обновите список")
    for p in procs:
        try:
            p.terminate()
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            raise OSError("Windows не разрешила завершить процесс: он запущен с более высокими правами")
    _, alive = psutil.wait_procs(procs, timeout=5)
    journal.log("kill", pid=int(pid), path=path, copies=len(procs))
    if alive:
        raise OSError("процесс не завершился за пять секунд, файл не тронут")
    for _ in range(10):  # Windows отпускает файл завершённой программы не мгновенно
        try:
            return quarantine.quarantine(path, reasons, expect_sha=exp)
        except PermissionError:
            time.sleep(0.3)
    raise OSError("процесс завершён, но файл всё ещё занят: повторите через несколько секунд")
