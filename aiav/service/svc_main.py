# -*- coding: utf-8 -*-
"""Точка входа службы AI Antivirus.

  --service   запуск диспетчером служб Windows (так её запускает сама система);
  --install   установка или обновление службы, --remove — удаление: только с подтверждением Windows (UAC);
              с ключом --quiet итог не показывается отдельным окошком, а пишется в отчёт install.log
              в папке данных службы — его показывает окно программы; --from <папка> — откуда взять новый
              комплект (его сверяют с манифестом сборки до остановки службы). Запущенная из Program Files
              программа передаёт работу своей копии-загрузчику и сразу завершается;
  --control   действие, ослабляющее защиту, после подтверждения Windows: watch-off или exclude <путь|SHA-256>…;
              autorun-off reg <32|64> <Run|RunOnce> <имя>, autorun-off task <задача>, autorun-on <квитанция>
              с последним словом-меткой окна — запись автозагрузки с правами администратора (autorun_admin.py);
              enable-logging <SID> <метка> — полная запись событий Windows для этой учётной записи
              (logging_admin.py);
  Перед любым изменением повышенный процесс сам показывает окно «что именно будет сделано» (версия и отпечаток
  комплекта, путь исключения…) с «Нет» по умолчанию; ключ --quiet его не убирает. Окна нет только в сеансе 0
  (служба, вход по SSH). «Нет» или 90 секунд без ответа — код выхода 3, ничего не изменено (рецензия 0.2.7, P2 №3).
  --debug     то же ядро от имени обычного пользователя для проверок: папка и канал берутся из
              переменных AIAV_SERVICE_DIR и AIAV_PIPE. В режиме --service эти переменные не действуют.
"""
import os
import subprocess
import sys
import threading
from pathlib import Path

from aiav.core import svcclient


def start_core(root, stop, debug=False, pipe=""):
    os.environ["AIAV_DATA"] = str(Path(root) / "private")  # журнал и настройки службы — в закрытой части папки
    from aiav.service import svc_core
    core = svc_core.Core(root, stop=stop, debug=debug, pipe=pipe)
    core.run()


class StartRefused(RuntimeError):
    """Служба не может работать безопасно (папка данных пропала или её права ослаблены)."""


def check_data_dir():
    """Папка данных службы из реестра, если её права безопасны; иначе StartRefused с причиной."""
    from aiav.service import svcsetup
    root = svcclient.reg_value("DataDir")
    if not root:
        raise StartRefused("в реестре нет папки данных службы (DataDir); переустановите службу из окна программы")
    if not svcsetup.is_protected(root) or not svcsetup.is_protected(Path(root) / "private", private=True):
        raise StartRefused(f"папка данных службы {root} не найдена или её права небезопасны; "
                           "переустановите службу из окна программы")
    return root


def service_run(halt, log_error):
    """Тело службы. Любая ошибка — причина в журнал Windows «Приложение» (источник AIAntivirus), затем исключение
    уходит наверх: pywin32 сообщает диспетчеру служб SERVICE_STOPPED с ненулевым кодом, и срабатывают действия
    при сбое (перезапуск через 60 с) — установщик включает их и для таких отказов (FailureActionsOnNonCrashFailures).
    Раньше служба штатно возвращалась с кодом 0 и тихо стояла до ручной переустановки (0.2.11).
    Ошибка во время остановки по команде (halt уже поднят) — только запись: перезапускать её не нужно."""
    try:
        start_core(check_data_dir(), halt)
    except Exception as e:
        log_error(f"AI Antivirus: служба остановлена с ошибкой — {e}")
        if not halt.is_set():
            raise


def run_service():
    import servicemanager
    import win32service
    import win32serviceutil

    class Svc(win32serviceutil.ServiceFramework):
        _svc_name_ = svcclient.SERVICE
        _svc_display_name_ = svcclient.DISPLAY

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.halt = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.halt.set()

        def SvcDoRun(self):
            service_run(self.halt, servicemanager.LogErrorMsg)

    for name in ("AIAV_DATA", "AIAV_SERVICE_DIR", "AIAV_PIPE"):  # отладочные переменные службе не указ
        os.environ.pop(name, None)
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(Svc)
    servicemanager.StartServiceCtrlDispatcher()


def describe_control(args):
    """Текст окна подтверждения для --control (рецензия 0.2.7, P2 №3): что именно сделает повышенный процесс."""
    tail = "\n\nЕсли вы сейчас не нажимали эту кнопку в окне программы, нажмите «Нет»."
    if args == ["watch-off"]:
        return "Выключить слежение службы AI Antivirus?\n\nСлужба перестанет замечать новые файлы и запуски." + tail
    if args[:1] == ["exclude"]:  # все объекты целиком: число и символы проверил svcsetup.check_exclude (P2-2)
        items = "\n".join("  " + a for a in args[1:])
        return ("Добавить в исключения службы AI Antivirus?\n\n" + items +
                "\n\nО находках в этих объектах служба больше сообщать не будет." + tail)
    if args[:1] == ["update-full"]:
        return ("Скачать полную базу MalwareBazaar (около 1 ГБ)?" +
                ("\n\nСлужбе будет передан ключ abuse.ch из файла окна программы." if len(args) == 2 else "") + tail)
    if args[:1] == ["enable-logging"]:
        return ("Включить полную запись событий Windows (запуски программ и скрипты PowerShell) для учётной записи "
                f"{args[1] if len(args) > 1 else ''}?" + tail)
    if args[:1] == ["autorun-off"]:
        return "Убрать запись из автозагрузки Windows (её можно вернуть на странице «Автозагрузка»)?\n\n  " + \
            " ".join(args[1:-1]) + tail
    if args[:1] == ["autorun-on"]:
        return "Вернуть запись в автозагрузку Windows?\n\n  " + " ".join(args[1:-1]) + tail
    return "Выполнить действие службы: " + " ".join(args) + "?" + tail


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--service":
        try:
            run_service()
        except Exception:
            sys.exit(2)  # запущено не диспетчером служб
    elif mode in ("--install", "--remove"):
        from aiav.service import svcsetup
        title = "установка службы" if mode == "--install" else "удаление службы"
        args = sys.argv[2:]
        quiet = "--quiet" in args
        try:
            os.environ.pop("AIAV_PIPE", None)  # установщик работает только с настоящей службой
            src = None
            if "--from" in args:
                i = args.index("--from")
                src = Path(args[i + 1]) if i + 1 < len(args) else None
                if src is None or not src.is_absolute() or not src.is_dir():
                    raise RuntimeError("после --from нужен полный путь к папке комплекта службы")
            if "--loader" not in args and svcsetup.runs_from_install_dir():
                if not svcsetup._admin():
                    raise RuntimeError("нужны права администратора")
                exe = svcsetup.make_loader()
                subprocess.Popen([str(exe), mode, *args, "--loader"], creationflags=0x08000000, close_fds=True)
                return  # итог загрузчик напишет в отчёт установки; окно его дождётся
            if mode == "--install":
                from aiav.version import VERSION  # ядро здесь не загружается: оно создало бы папку данных
                lines = svcsetup.install(VERSION, src)
            else:
                lines = svcsetup.remove()
            if not quiet:
                svcsetup.message(title, "\n\n".join(lines))
        except Exception as e:
            if isinstance(e, svcsetup.Declined):  # человек сам нажал «Нет»: только запись в отчёт, без второго окна
                if quiet:
                    svcsetup.report_failure(title, e)
                sys.exit(svcsetup.DECLINED_EXIT)
            if not (quiet and svcsetup.report_failure(title, e)):
                svcsetup.message(title, f"Не получилось: {e}", bad=True)
            sys.exit(1)
    elif mode == "--control":
        import ctypes
        import re
        from aiav.service import svcsetup
        try:
            os.environ.pop("AIAV_PIPE", None)
            if not ctypes.windll.shell32.IsUserAnAdmin():
                raise RuntimeError("нужны права администратора")
            args = sys.argv[2:]
            receipt = len(args) >= 3 and (args[0].startswith("autorun-") or args[0] == "enable-logging") \
                and re.fullmatch(r"[0-9a-f]{16}", args[-1])
            known = args == ["watch-off"] or (len(args) > 1 and args[0] == "exclude") or \
                (args[:1] == ["update-full"] and len(args) <= 2) or receipt
            if not known:
                raise RuntimeError("неизвестное действие")
            if args[0] == "exclude":
                svcsetup.check_exclude(args[1:])  # рецензия 0.2.9, P2-2 и P2-3: до окна подтверждения
            elif any(svcsetup.unsafe_text(a) for a in args):
                raise RuntimeError("в аргументах есть невидимые или управляющие символы")
            try:
                svcsetup.confirm("управление службой", describe_control(args))  # P2 №3: окно повышенного процесса
            except svcsetup.Declined as e:
                if receipt:  # окно ждёт квитанцию: пусть сразу узнает, что человек отказался
                    root = svcclient.reg_value("DataDir")
                    if root and svcsetup.is_protected(root):
                        if args[0] == "enable-logging":
                            from aiav.core import logging_admin as mod
                        else:
                            from aiav.core import autorun_admin as mod
                        mod.write_result(root, args[-1], error=str(e))
                sys.exit(svcsetup.DECLINED_EXIT)  # человек сам нажал «Нет»: второе окно с ошибкой не нужно
            if args == ["watch-off"]:
                svcclient.call("set_watch", on=False)
            elif len(args) > 1 and args[0] == "exclude":
                for item in args[1:]:
                    svcclient.call("exclusion", add=True, **({"sha": item} if re.fullmatch(r"[0-9a-fA-F]{64}", item)
                                                             else {"path": item}))
            elif args[:1] == ["update-full"] and len(args) <= 2:
                # полная загрузка базы и, если у службы ещё нет ключа abuse.ch, ключ из файла окна: сам ключ
                # в командную строку не попадает
                if len(args) == 2:
                    kf = Path(args[1])
                    if not kf.is_absolute() or kf.name != "abuse-auth-key.txt" or not kf.is_file() \
                            or kf.stat().st_size > 256:
                        raise RuntimeError("файл ключа abuse.ch не найден")
                    svcclient.call("set_abuse_key", key=kf.read_text(encoding="utf-8").strip())
                svcclient.call("update_bases", full=True)
            elif len(args) == 3 and args[0] == "enable-logging" and re.fullmatch(r"[0-9a-f]{16}", args[-1]):
                from aiav.core import logging_admin  # FR-04: четыре постоянных шага, без оболочки и без данных окружения
                root = svcclient.reg_value("DataDir")
                if not root or not svcsetup.is_protected(root):
                    raise RuntimeError("папка данных службы не найдена или её права небезопасны")
                try:
                    rec = logging_admin.control(args[:-1])
                    logging_admin.write_result(root, args[-1], rec)
                except Exception as e:  # и тайм-аут схемы, и любая другая неудача — квитанция с причиной
                    logging_admin.write_result(root, args[-1], error=str(e))
                    sys.exit(1)
            elif len(args) >= 3 and args[0].startswith("autorun-") and re.fullmatch(r"[0-9a-f]{16}", args[-1]):
                from aiav.core import autorun_admin  # FR-03: итог пишется в квитанции службы, отдельного окошка нет
                root = svcclient.reg_value("DataDir")
                if not root or not svcsetup.is_protected(root):
                    raise RuntimeError("папка данных службы не найдена или её права небезопасны")
                try:
                    rec = autorun_admin.control(root, args[:-1])
                    autorun_admin.write_result(root, args[-1], rec)
                except Exception as e:
                    autorun_admin.write_result(root, args[-1], error=str(e))
                    sys.exit(1)
            else:
                raise RuntimeError("неизвестное действие")
        except Exception as e:
            svcsetup.message("управление службой", f"Не получилось: {e}", bad=True)
            sys.exit(1)
    elif mode == "--debug":
        root, pipe = os.environ.get("AIAV_SERVICE_DIR", ""), os.environ.get("AIAV_PIPE", "")
        if not root or not pipe:
            sys.exit("для --debug задайте переменные AIAV_SERVICE_DIR и AIAV_PIPE")
        for sub in ("private", "rules", "hashes"):
            (Path(root) / sub).mkdir(parents=True, exist_ok=True)
        stop = threading.Event()
        try:
            start_core(root, stop, debug=True, pipe=pipe)
        except KeyboardInterrupt:
            stop.set()
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
