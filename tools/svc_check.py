# -*- coding: utf-8 -*-
"""Проверка службы без установки: поднимает её ядро в отладочном режиме от имени текущего пользователя
и проверяет канал, датчики и отказы на неправильные запросы.

  python tools/svc_check.py                — ядро из исходников
  python tools/svc_check.py <путь к exe>   — собранная программа службы

Отчёт: svc-check.json в папке данных окна. Установку и работу под системной учётной записью этот тест не покрывает.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import winreg
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))  # корень репозитория: пакет aiav
USER_DATA = Path(os.environ.get("AIAV_DATA") or "D:/ai-antivirus-data")


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else ""
    work = Path("D:/ai-antivirus-build") if Path("D:/ai-antivirus-build").is_dir() else Path(tempfile.gettempdir())
    root = Path(tempfile.mkdtemp(prefix="svc-test-", dir=work))
    pipe = rf"\\.\pipe\AIAntivirusTest{os.getpid()}"
    for sub in ("private", "rules", "hashes"):
        (root / sub).mkdir()
    seed = USER_DATA / "rules" / "yara-forge-core.yar"
    if seed.exists():  # только в тесте: настоящая служба чужие правила не берёт, а скачивает сама
        shutil.copy(seed, root / "rules")
    (root / "private" / "settings.json").write_text(json.dumps({"bases_updated": time.time()}), encoding="utf-8")
    os.environ.update(AIAV_SERVICE_DIR=str(root), AIAV_PIPE=pipe)
    from aiav.core import svcclient
    cmd = [exe, "--debug"] if exe else [sys.executable, str(ROOT / "run_service.py"), "--debug"]
    proc = subprocess.Popen(cmd, cwd=str(root), creationflags=0x08000000)
    checks, made, reg_made = [], [], []
    from aiav.core import labmarks
    mark = labmarks.new_mark()
    labmarks.mark(mark)  # окно в трее не тревожит человека учебными объектами этой проверки (FR-20)
    words = " ".join(["Invoke-" + "WebRequest", "Invoke-" + "Expression"])  # слова, на которые срабатывают правила

    def check(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)[:300]})

    def refused(name, **req):
        try:
            svcclient.call(**req)
            check(name, False, "служба выполнила запрос")
        except OSError as e:
            check(name, "служба:" in str(e), e)

    def findings():
        return svcclient.call("findings", since=0)["rows"]

    def wait_for(test, seconds):
        end = time.time() + seconds
        while time.time() < end:
            hit = [r for r in findings() if test(r)]
            if hit:
                return hit[0]
            time.sleep(1)
        return None

    def drop(folder, name):
        f = Path(folder) / name
        f.write_text(f"# {mark}: {words} -WindowStyle Hidden\n", encoding="utf-8")
        made.append(f)
        return f

    try:
        st = None
        for _ in range(120):
            try:
                st = svcclient.call("status")
                break
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(1)
        check("служба поднялась и отвечает по каналу", st and st.get("ok"), st and st.get("version"))
        if not st:
            raise RuntimeError("служба не ответила")
        time.sleep(3)
        st = svcclient.call("status")
        check("слежение включено, папки открыты", st["watch"] and st["dirs"], st["sensors"]["files"])
        check("правила YARA загружены", st["rules"] > 0, st["rules"])
        check("подписка на запуски программ", st["sensors"]["runs"] == "работает", st["sensors"]["runs"])
        check("подписка на скрипты PowerShell", st["sensors"]["scripts"] == "работает", st["sensors"]["scripts"])

        temp = Path(tempfile.gettempdir())
        f1 = drop(temp, mark + "-a.ps1")
        hit = wait_for(lambda r: r.get("path", "").lower() == str(f1).lower(), 15)
        check("новый файл во временной папке найден", hit and hit["level"] == "threat" and hit.get("source") == "watch",
              hit and hit.get("reasons"))

        if st["sensors"]["runs"] == "работает":
            subprocess.run(["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
                            f"Write-Output '{mark} {words}'"], capture_output=True, timeout=60,
                           creationflags=0x08000000)
            hit = wait_for(lambda r: r.get("source") == "events" and mark in r.get("text", ""), 20)
            check("запуск программы пойман в реальном времени", hit, hit and hit.get("path"))
        else:
            check("запуск программы пойман в реальном времени", False, "подписка не работает")

        # автозагрузка: учебные записи в разделе Run текущего пользователя, после проверки удаляются
        check("датчик автозагрузки работает", st["sensors"].get("autoruns", "").startswith("работает"),
              st["sensors"].get("autoruns"))
        run_key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                                 winreg.KEY_SET_VALUE)
        notepad = os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "System32", "notepad.exe")
        winreg.SetValueEx(run_key, mark + "-bad", 0, winreg.REG_SZ, f'wscript.exe //B "C:\\Users\\Public\\{mark}\\u.vbs"')
        winreg.SetValueEx(run_key, mark + "-good", 0, winreg.REG_SZ, f'"{notepad}"')
        reg_made.extend([mark + "-bad", mark + "-good"])
        hit = wait_for(lambda r: r.get("source") == "autoruns" and r.get("path", "").endswith(mark + "-bad"), 25)
        check("новая запись автозагрузки со скриптом замечена сразу и считается подозрительной",
              hit and hit["level"] in ("suspicious", "threat") and "новая запись автозагрузки" in hit["reasons"],
              hit and hit.get("reasons"))
        hit = wait_for(lambda r: r.get("source") == "autoruns" and r.get("path", "").endswith(mark + "-good"), 5)
        check("обычная новая запись автозагрузки сообщается без тревоги", hit and hit["level"] == "info", hit and hit.get("level"))
        winreg.SetValueEx(run_key, mark + "-good", 0, winreg.REG_SZ, f'cmd.exe /c "C:\\Users\\Public\\{mark}\\x.cmd"')
        hit = wait_for(lambda r: r.get("source") == "autoruns" and "запись автозагрузки изменена" in r.get("reasons", []), 25)
        check("изменение команды в существующей записи замечено", hit and hit["path"].endswith(mark + "-good"),
              hit and hit.get("path"))
        n = len([r for r in findings() if r.get("source") == "autoruns"])
        time.sleep(22)
        check("о той же записи служба не сообщает повторно",
              len([r for r in findings() if r.get("source") == "autoruns"]) == n == 3, n)

        # находки по владельцу: своя, чужая и общая для ПК; старая запись без поля owner — по пути
        import sqlite3
        import win32api
        import win32security
        tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 0x0008)
        me = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
        other = "S-1-5-21-1111111111-2222222222-3333333333-1999"
        home = os.path.expanduser("~")
        lab = {"own": (home + "\\" + mark + "-own.ps1", me), "foreign": ("C:\\Users\\other-lab\\" + mark + "-f.ps1", other),
               "shared": ("C:\\ProgramData\\" + mark + "-s.ps1", ""), "old": ("C:\\Users\\other-lab\\" + mark + "-old.ps1", None)}
        con = sqlite3.connect(str(root / "private" / "aiav.db"), timeout=10)
        with con:
            for key, (p, owner) in lab.items():
                rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": "detect", "source": "lab", "path": p,
                       "level": "threat", "score": 9, "reasons": [key], "kind": "учебная", "text": mark}
                if owner is not None:
                    rec["owner"] = owner
                con.execute("INSERT INTO log(time, event, path, level, data) VALUES (?, 'detect', ?, 'threat', ?)",
                            (rec["time"], p.lower(), json.dumps(rec, ensure_ascii=False)))
        con.close()

        def lab_seen(**extra):
            rep = svcclient.call("findings", since=0, **extra)
            return {r["reasons"][0] for r in rep["rows"] if r.get("source") == "lab"}, rep["last"]

        mine, last_user = lab_seen()
        allrows, last_admin = lab_seen(debug_admin=True)
        stranger, _ = lab_seen(debug_sid=other)
        nobody, _ = lab_seen(debug_sid="")
        check("пользователь видит свои и общие находки, но не чужие", mine == {"own", "shared"}, sorted(mine))
        check("администратор видит все находки", allrows == {"own", "shared", "foreign", "old"}, sorted(allrows))
        check("номер прочитанного одинаков для пользователя и администратора", last_user == last_admin,
              (last_user, last_admin))
        check("другой пользователь видит только свои и общие", stranger == {"foreign", "shared"}, sorted(stranger))
        check("программа с неизвестным пользователем видит только общие", nobody == {"shared"}, sorted(nobody))
        foreign_dir = "C:\\Users\\other-lab\\" + mark
        svcclient.call("exclusion", add=True, path=foreign_dir, debug_admin=True)
        try:
            check("чужие исключения-папки скрыты от пользователя",
                  foreign_dir.lower() not in svcclient.call("exclusions")["paths"]
                  and foreign_dir.lower() in svcclient.call("exclusions", debug_admin=True)["paths"])
        finally:
            svcclient.call("exclusion", add=False, path=foreign_dir)

        sub = temp / (mark + "-excluded")
        sub.mkdir()
        made.append(sub)
        refused("исключение без прав администратора отклонено", cmd="exclusion", add=True, path=str(sub))
        check("отказанное исключение не записано", str(sub).lower() not in svcclient.call("exclusions")["paths"])
        check("служба различает администратора и обычную программу",
              svcclient.call("admin_check")["elevated"] is False and svcclient.call("admin_check", debug_admin=True)["elevated"] is True)
        check("проверка прав программы на том конце канала выполняется без ошибок",
              svcclient.call("admin_check")["problem"] == "", svcclient.call("admin_check")["problem"])
        svcclient.call("exclusion", add=True, path=str(sub), debug_admin=True)
        check("исключение записано", str(sub).lower() in svcclient.call("exclusions")["paths"])
        f2 = drop(sub, "b.ps1")
        hit = wait_for(lambda r: r.get("path", "").lower() == str(f2).lower(), 6)
        check("файл из исключённой папки не показан", hit is None, hit)
        svcclient.call("exclusion", add=False, path=str(sub))

        refused("выключение слежения без прав администратора отклонено", cmd="set_watch", on=False)
        check("после отказа слежение включено", svcclient.call("status")["watch"] is True)
        check("слежение выключается", svcclient.call("set_watch", on=False, debug_admin=True)["watch"] is False)
        f3 = drop(temp, mark + "-c.ps1")
        hit = wait_for(lambda r: r.get("path", "").lower() == str(f3).lower(), 5)
        check("при выключенном слежении файл не проверяется", hit is None, hit)
        check("слежение включается", svcclient.call("set_watch", on=True)["watch"] is True)

        refused("неизвестная команда отклонена", cmd="delete_file", path="C:\\Windows\\win.ini")
        refused("исключение с относительным путём отклонено", cmd="exclusion", add=True, path="..\\..\\windows")
        refused("ключ с посторонними символами отклонён", cmd="set_abuse_key", key="../../x?y=1")
        refused("ключ abuse.ch без прав администратора отклонён", cmd="set_abuse_key", key="abc123def456")
        refused("полная загрузка базы без прав администратора отклонена", cmd="update_bases", full=True)
        refused("отрицательный номер отклонён", cmd="findings", since=-5)
        try:
            svcclient.call("status", pad="x" * (svcclient.MAX_REQUEST + 10))
            check("слишком большой запрос отклонён", False)
        except OSError as e:
            check("слишком большой запрос отклонён", True, e)

        # молчащий клиент не должен мешать остальным
        silent = svcclient._open(pipe)
        results = []
        threads = [threading.Thread(target=lambda: results.append(svcclient.call("status")["ok"])) for _ in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        svcclient._k32.CloseHandle(silent)
        check("24 одновременных запроса при зависшем клиенте", len(results) == 24 and all(results), len(results))

        audit = [json.loads(line) for f in (root / "private" / "logs").glob("*.jsonl")
                 for line in f.read_text(encoding="utf-8").splitlines()]
        control = [r for r in audit if r.get("event") == "control"]
        check("команды окна записаны в журнал службы с именем программы",
              len(control) >= 4 and all(r.get("client") for r in control), len(control))
        check("отказы записаны в журнал службы", sum(1 for r in control if r.get("refused")) >= 2)
        check("служба жива после всех проверок", proc.poll() is None and svcclient.call("status")["ok"])
    except Exception as e:
        check("проверка дошла до конца", False, repr(e))
    finally:
        proc.terminate()
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                                winreg.KEY_SET_VALUE) as k:
                for name in reg_made:
                    winreg.DeleteValue(k, name)
        except OSError:
            pass
        try:
            proc.wait(10)
        except Exception:
            proc.kill()
        for f in made:
            try:
                shutil.rmtree(f) if f.is_dir() else f.unlink()
            except OSError:
                pass
        shutil.rmtree(root, ignore_errors=True)
    rep = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "target": exe or "исходники", "passed": all(c["ok"] for c in checks),
           "checks": checks}
    (USER_DATA / "svc-check.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    for c in checks:
        print(("OK   " if c["ok"] else "FAIL ") + c["name"] + (" — " + c["detail"] if c["detail"] and not c["ok"] else ""))
    sys.exit(0 if rep["passed"] else 1)


if __name__ == "__main__":
    main()
