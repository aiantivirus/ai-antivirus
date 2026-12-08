"""Точка входа окна: разбор ключей командной строки (--watch, --selftest, --clicktest, --uitest, --explain,
--update). Запускается из run_window.py; AIAntivirus.exe собирается из него же."""
import ctypes
import json
import os
import sys

from aiav.checks import selftest
from aiav.core import ai, bases, journal, paths, rules, scan
from aiav.window import startup

NO_WINDOW = ("Окно AI Antivirus не открылось: {error}\n\n"
             "Окну нужен Microsoft Edge WebView2 Runtime. В Windows 11 он есть сразу; в Windows 10 его ставит "
             "обновление Windows или установщик с сайта Microsoft. Служба AI Antivirus, если она установлена, "
             "продолжает следить; карантин, уведомления и разбор находок вернутся вместе с окном.")


def message(text, icon=0x40):
    ctypes.windll.user32.MessageBoxW(None, text, "AI Antivirus", icon)


def main():
    if "--explain" in sys.argv:
        target = sys.argv[sys.argv.index("--explain") + 1]
        rules.load_bad_hashes()
        found = scan.scan_file(target)
        try:
            found["ai"] = ai.ai_explain(found)
        except Exception as e:
            found["ai_error"] = str(e)
        (paths.DATA / "last-explain.json").write_text(json.dumps(found, ensure_ascii=False, indent=1), encoding="utf-8")
        try:
            print(json.dumps(found, ensure_ascii=False, indent=1))
        except Exception:
            pass
        sys.exit(0 if "ai" in found else 1)
    if "--update" in sys.argv or "--update-full" in sys.argv:
        note = bases.update_bases(full="--update-full" in sys.argv)
        (paths.DATA / "last-update.txt").write_text(note + "\n" + bases.bases_status(), encoding="utf-8")
        sys.exit(0 if bases.BASES["rules"] is not None else 1)
    if "--selftest" in sys.argv:
        rep = selftest.selftest()
        try:
            print(json.dumps(rep, ensure_ascii=False, indent=1))
        except Exception:
            pass
        sys.exit(0 if rep["passed"] else 1)
    if "--uitest" in sys.argv or "--clicktest" in sys.argv:
        from aiav.window import webui
        passed = webui.run(selfcheck="--uitest" in sys.argv, clicktest="--clicktest" in sys.argv)
        sys.exit(0 if passed else 1)  # проваленная или не дошедшая до отчёта проверка окна — ненулевой код (FR-18)
    if startup.hand_off_to_installed():
        sys.exit(0)
    if not startup.single_instance():
        if "--watch" not in sys.argv:  # автозапуск при входе — молча: окно поверх игры не нужно
            message("AI Antivirus уже запущен. Его значок — в трее у часов.")
        sys.exit(0)
    try:
        from aiav.window import webui
        webui.run(start_watch="--watch" in sys.argv)
    except Exception as e:  # нет WebView2 или окно не поднялось
        # Запасного окна на tkinter больше нет (0.2.13): оно не знало службы, инцидентов и сортировки и писало
        # исключения мимо службы. Человек получает причину и что делать. Выход жёсткий: недоподнятое окно могло
        # оставить свои потоки (трей, датчик), и процесс висел бы невидимым, занимая место единственного экземпляра.
        journal.log("error", where="webui", error=str(e))
        message(NO_WINDOW.format(error=str(e)[:300]), 0x10)
        os._exit(1)
