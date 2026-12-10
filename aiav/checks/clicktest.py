# -*- coding: utf-8 -*-
"""Проверка кнопок настоящего окна: программа сама нажимает их в своей странице и смотрит на результат.

Запуск: AIAntivirus.exe --clicktest (окно на экран не выводится). Данные окна — в папке из переменной AIAV_DATA:
для проверки её задают временной, чтобы не трогать настоящие журнал и карантин. Мышь и клавиатура не используются.
Действия выполняются только над учебными файлами и учебным процессом, которые проверка создаёт сама.
Отчёт: clicktest.json в папке данных.
"""
import json
import os
import subprocess
import tempfile
import time
import winreg
from pathlib import Path

from aiav.core import ai, autorun_fix, exclusions, paths, quarantine, respond, settings
from aiav.window import startup
from aiav.core import svcclient
from aiav.version import VERSION


def _run_raw():
    """Запись HKCU\\Run\\AIAntivirus как есть (None — нет записи)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, startup.RUN_KEY) as k:
            return winreg.QueryValueEx(k, "AIAntivirus")[0]
    except OSError:
        return None


def _run_restore(raw):
    """Вернуть запись автозапуска ровно такой, какой она была до проверки. Раньше возвращалась «галочка»: запись,
    указывавшая на другую копию окна (например, на Program Files или прежнюю dist), после проверки пропадала."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, startup.RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if raw is None:
            try:
                winreg.DeleteValue(k, "AIAntivirus")
            except OSError:
                pass
        else:
            winreg.SetValueEx(k, "AIAntivirus", 0, winreg.REG_SZ, raw)

HELPERS = """
window.__t = {
  vis: (b) => b && !b.hidden && !b.disabled && !b.closest('[hidden]'),
  item: (box, text) => [...document.querySelectorAll('#' + box + ' .item')].find((i) => i.textContent.includes(text)),
  itemBtn: (box, text, label) => { const i = __t.item(box, text); return i && [...i.querySelectorAll('button')].find((b) => b.textContent.trim() === label); },
  dlg: (label) => document.getElementById('dlg').open && [...document.querySelectorAll('#dlg-actions button')].find((b) => b.textContent.trim() === label),
  text: (id) => (document.getElementById(id) || {}).textContent || '',
  count: (sel) => document.querySelectorAll(sel).length,
};
"""


def run(window, api, finish):
    out = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "version": VERSION, "checks": []}
    from aiav.core import labmarks
    mark = labmarks.new_mark()
    temp = Path(tempfile.gettempdir())
    words = "# " + " ".join(["Invoke-" + "WebRequest", "Invoke-" + "Expression", "-WindowStyle Hidden"])
    made, lab_proc = [], None
    autostart_was = startup.autostart_get()
    run_was = _run_raw()
    labmarks.mark(mark)  # настоящее окно в трее не тревожит человека учебными файлами этой проверки
    labmarks.SHOW = (mark,)  # а в окне самой проверки они должны быть видны в инцидентах

    def js(code):
        return window.evaluate_js(code)

    def check(name, ok, detail=""):
        out["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail if detail is not None else "")[:240]})
        return bool(ok)

    def click(expr):
        return bool(js(f"(function(){{ const b = {expr}; if (b && __t.vis(b)) {{ b.click(); return true; }} return false; }})()"))

    def wait(expr, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            try:
                v = js(f"(function(){{ return {expr}; }})()")
            except Exception:
                v = None
            if v:
                return v
            time.sleep(0.4)
        return None

    def wait_py(fn, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            if fn():
                return True
            time.sleep(0.4)
        return False

    def page(name):
        js(f"location.hash = '{name}'")
        time.sleep(0.8)

    def text(el):
        return js(f"__t.text('{el}')") or ""

    def lab(name):
        f = temp / name
        f.write_text(words + "\n", encoding="utf-8")
        made.append(f)
        return f

    try:
        wait("!document.getElementById('hero-title').textContent.includes('Проверяю')", 25)
        js(HELPERS)
        check("обзор загрузился", text("ver") == VERSION, text("hero-title"))
        linked = bool(api._svc)
        out["service_linked"] = linked
        settings.save_settings(ai_triage=False)  # учебные находки в настоящую модель не уходят; сортировка проверяется ниже
        tile = text("t-svc")
        check("плитка «Служба Windows» на обзоре показывает состояние",
              tile in (("Работает", "Обновите") if linked else ("Нет", "Остановлена", "Нет связи")) and text("t-svc-note"),
              tile + " — " + text("t-svc-note"))
        fit = js("(function(){ const t = [...document.querySelectorAll('.tiles .tile')]; return JSON.stringify({n: t.length, "
                 "row: new Set(t.map((x) => x.offsetTop)).size, wide: t.filter((x) => x.scrollWidth > x.clientWidth + 1).length, "
                 "w: window.innerWidth}); })()")
        fit = json.loads(fit or "{}")
        check("пять плиток обзора стоят в один ряд и текст в них не вылезает за край",
              fit.get("n") == 5 and fit.get("wide") == 0 and (fit.get("row") == 1 or fit.get("w", 0) <= 1080), fit)

        # тема
        before = js("document.documentElement.dataset.theme")
        click("document.getElementById('theme-btn')")
        after = js("document.documentElement.dataset.theme")
        click("document.getElementById('theme-btn')")
        check("кнопка темы переключает и возвращает тему", before != after and js("document.documentElement.dataset.theme") == before,
              f"{before} → {after}")

        # проверка: остановка и полный проход
        f1 = lab(mark + "-a.ps1")
        click("document.querySelector('#page-home [data-act=quick]')")
        started = wait("!document.getElementById('scan-stop').hidden", 10)
        click("document.getElementById('scan-stop')")
        check("«Быстрая проверка» запускается, «Остановить» прерывает", started and wait("__t.text('scan-status').includes('остановлена')", 60),
              text("scan-status")[:120])
        click("document.querySelector('#page-scan [data-act=full]')")
        started = wait("!document.getElementById('scan-stop').hidden", 10)
        click("document.getElementById('scan-stop')")
        check("«Полная проверка» запускается по дискам компьютера, «Остановить» прерывает",
              started and wait("document.getElementById('scan-stop').hidden "
                               "&& __t.text('scan-status').includes('остановлена')", 60),
              text("scan-status")[:120])
        click("document.querySelector('#page-scan [data-act=quick]')")
        wait("!document.getElementById('scan-stop').hidden", 10)  # прежнее «Готово» сменилось ходом новой проверки
        done = wait("document.getElementById('scan-stop').hidden && __t.text('scan-status').includes('Готово')", 900)
        check("быстрая проверка доходит до конца и находит учебный файл",
              done and js(f"!!__t.item('scan-list', '{f1.name}')"), text("scan-status")[:160])
        js("onScanEvent({type: 'scan_done', summary: {files: 10, threats: 0, suspicious: 0, seconds: 1, errors: 2, "
           "error_samples: [['C:/lab/a.bat', 'нет доступа'], ['C:/lab/b.bat', 'занят']], stopped: false}})")
        check("непрочитанные файлы видны в итоге проверки, статус не «всё хорошо»",
              "не удалось прочитать: 2" in text("scan-status") and "C:/lab/a.bat" in text("scan-status")
              and js("!document.getElementById('scan-status').classList.contains('ok')"), text("scan-status")[:160])

        # разбор моделью
        click(f"__t.itemBtn('scan-list', '{f1.name}', 'Объяснить')")
        verdict = wait("(document.querySelector('#dlg-body .verdict') || {}).textContent", 150)
        check("«Объяснить» возвращает разбор модели", verdict and "не получился" not in verdict, verdict or text("dlg-body")[:200])
        click("__t.dlg('Закрыть')")

        # карантин и возврат
        click(f"__t.itemBtn('scan-list', '{f1.name}', 'В карантин')")
        check("«В карантин» убирает файл с диска", wait_py(lambda: not f1.exists(), 15))
        page("quarantine")
        wait(f"!!__t.item('q-list', '{f1.name}')", 10)
        click(f"__t.itemBtn('q-list', '{f1.name}', 'Вернуть на место')")
        check("«Вернуть на место» возвращает тот же файл",
              wait_py(lambda: f1.exists(), 15) and f1.read_text(encoding="utf-8").strip() == words)

        # инцидент: история, рассказ модели, карантин из истории, удаление навсегда
        page("incidents")
        wait(f"!!__t.item('inc-list', '{f1.name}')", 15)
        click(f"__t.itemBtn('inc-list', '{f1.name}', 'Открыть историю')")
        nodes = wait("__t.count('#inc-timeline .node')", 60)
        check("«Открыть историю» показывает хронологию", nodes, nodes)
        click("[...document.querySelectorAll('#inc-actions button')].find((b) => b.textContent.includes('Рассказать'))")
        story = wait("(document.querySelector('#inc-story strong') || {}).textContent", 150)
        check("«Рассказать, что произошло (ИИ)» возвращает рассказ", story and "не получился" not in story,
              story or text("inc-story")[:200])
        click("[...document.querySelectorAll('#inc-actions button')].find((b) => b.textContent.trim() === 'В карантин')")
        # без отпечатка в карточке окно проверяет файл заново и спрашивает по свежей карточке (рецензия 0.2.7, P2 №6)
        if wait("!!__t.dlg('В карантин')", 15):  # свежая проверка файла бывает дольше 3 с (сбой clicktest 04.12)
            click("__t.dlg('В карантин')")
        check("«В карантин» из истории инцидента работает", wait_py(lambda: not f1.exists(), 15))
        page("quarantine")
        wait(f"!!__t.item('q-list', '{f1.name}')", 10)
        click(f"__t.itemBtn('q-list', '{f1.name}', 'Удалить навсегда…')")
        asked = wait("!!__t.dlg('Отмена')", 5)
        click("__t.dlg('Отмена')")
        time.sleep(0.5)
        kept = bool(js(f"!!__t.item('q-list', '{f1.name}')"))
        click(f"__t.itemBtn('q-list', '{f1.name}', 'Удалить навсегда…')")
        wait("!!__t.dlg('Удалить')", 5)
        click("__t.dlg('Удалить')")
        gone = wait(f"!__t.item('q-list', '{f1.name}')", 10)
        check("«Удалить навсегда…» спрашивает подтверждение: «Отмена» оставляет, «Удалить» удаляет",
              asked and kept and gone and not f1.exists())

        # слежение, «Доверять», исключения
        page("watch")
        if not js("document.getElementById('sw-watch').checked"):
            click("document.getElementById('sw-watch')")
        on = wait("document.getElementById('sw-watch').checked && !__t.text('guard-text').includes('выключено')", 15)
        check("переключатель «Следить за новыми файлами» включает слежение", on and api.watching(), text("guard-text"))
        time.sleep(3)
        f2 = lab(mark + "-b.ps1")
        seen = wait(f"!!__t.item('watch-list', '{f2.name}')", 40)
        check("новый файл появляется на странице «Слежение»" + (" (нашла служба)" if linked else ""), seen)
        # сортировка ИИ: ответы модели подставные, наружу ничего не уходит
        real_explain = ai.ai_explain
        calm_file, loud_file = str(temp / (mark + "-quiet.exe")), str(temp / (mark + "-loud.exe"))
        row = lambda p, level="suspicious": {"path": p, "level": level, "reasons": ["нет цифровой подписи"], "kind": "файл"}
        try:
            click("document.getElementById('sw-triage')")
            switched = wait_py(api.triage_on, 10)
            ai.ai_explain = lambda f, auto=False, **k: {"risk": 1, "verdict": "скорее безопасно", "action": "оставить",
                                                          "explain": "учебный ответ", "provider": "проверка"}
            sent = api.deliver(row(calm_file))
            hushed = wait_py(lambda: os.path.normpath(calm_file).lower() in ai.quiet_paths(), 15)
            ai.ai_explain = lambda f, auto=False, **k: {"risk": 7, "verdict": "подозрительно", "action": "проверить вручную",
                                                          "explain": "учебный ответ", "provider": "проверка"}
            api.deliver(row(loud_file))
            shown = wait(f"(__t.item('watch-list', '{mark}-loud.exe') || {{}}).textContent", 15) or ""
            again = api.deliver(row(loud_file))
            raised = api.deliver(row(calm_file, "threat"))
            check("сортировка ИИ: безопасное не показано, подозрительное показано с вердиктом, повтор не тревожит, "
                  "угроза проходит сразу",
                  switched and sent == "triage" and hushed and "ИИ: подозрительно" in shown
                  and not js(f"!!__t.item('watch-list', '{mark}-quiet.exe') && !__t.item('watch-list', '{mark}-quiet.exe').textContent.includes('Угроза')")
                  and again == "repeat" and raised == "alert",
                  f"переключатель {switched}, в очередь {sent}, тихо {hushed}, показано «{shown[-60:]}», повтор {again}, угроза {raised}")
        finally:
            ai.ai_explain = real_explain
            settings.save_settings(ai_triage=False)

        def refused(**req):
            try:
                svcclient.call(**req)
                return False
            except OSError as e:
                return "подтверждением Windows" in str(e)

        if linked:  # ослабить защиту службы без запроса Windows нельзя: сами кнопки здесь не нажимаются
            check("служба отказывает добавить исключение без подтверждения Windows",
                  refused(cmd="exclusion", add=True, sha="0" * 64) and "0" * 64 not in svcclient.call("exclusions")["hashes"])
            check("служба отказывает выключить слежение без подтверждения Windows",
                  refused(cmd="set_watch", on=False) and svcclient.call("status")["watch"])
            page("exclusions")
            check("страница «Исключения» сообщает, что список общий со службой",
                  wait("__t.text('ex-status').includes('подтверждения Windows')", 10), text("ex-status")[:120])
        else:
            click(f"__t.itemBtn('watch-list', '{f2.name}', 'Доверять')")
            wait("!!__t.dlg('Доверять')", 5)
            click("__t.dlg('Доверять')")
            wait(f"!__t.item('watch-list', '{f2.name}')", 10)
            page("exclusions")
            row = wait("__t.count('#ex-list .item')", 10)
            check("«Доверять» добавляет исключение", row and exclusions.exclusions()["hashes"], exclusions.exclusions()["hashes"][:1])
            click("document.querySelector('#ex-list .item button')")
            check("«Убрать» удаляет исключение", wait_py(lambda: not exclusions.exclusions()["hashes"], 10))
            page("watch")
            click("document.getElementById('sw-watch')")
            off = wait("!document.getElementById('sw-watch').checked && __t.text('guard-text').includes('выключено')", 15)
            click("document.getElementById('sw-watch')")
            back = wait("document.getElementById('sw-watch').checked && !__t.text('guard-text').includes('выключено')", 15)
            check("слежение выключается и включается обратно", off and back and wait_py(api.watching, 15))

        # инциденты: «Скрыть» и «Показать закрытые»
        page("incidents")
        wait(f"!!__t.item('inc-list', '{f2.name}')", 15)
        click(f"__t.itemBtn('inc-list', '{f2.name}', 'Скрыть')")
        hid = wait(f"!__t.item('inc-list', '{f2.name}') && __t.text('inc-status').includes('Закрытых')", 10)
        click("document.getElementById('inc-all')")
        again = wait(f"(__t.item('inc-list', '{f2.name}') || {{}}).textContent || ''", 10)
        click("document.getElementById('inc-all')")
        check("«Скрыть» убирает инцидент, «Показать закрытые» возвращает его в список",
              hid and again and "скрыта вами" in again)
        page("watch")
        respond_was = respond.mode()
        click("document.getElementById('sw-respond')")
        on = wait("document.getElementById('sw-respond').checked && __t.text('respond-note').includes('сам переносит')", 10)
        mode_on = respond.mode()
        click("document.getElementById('sw-respond')")
        off = wait("!document.getElementById('sw-respond').checked && __t.text('respond-note').includes('спрашивает')", 10)
        check("выключатель «действовать самой при точном совпадении» меняет режим и возвращает его",
              on and mode_on == "auto" and off and respond.mode() == "ask", f"{respond_was!r} → {mode_on!r} → {respond.mode()!r}")
        click("document.getElementById('sw-auto')")
        time.sleep(1.5)
        flipped = startup.autostart_get() != autostart_was
        click("document.getElementById('sw-auto')")
        time.sleep(1.5)
        check("галочка «Запускать при входе в Windows» меняет автозапуск и возвращает его", flipped and startup.autostart_get() == autostart_was)

        # автозагрузка
        page("autoruns")
        click("document.getElementById('ar-check')")
        got = wait("__t.text('ar-status').includes('записей')", 180)
        check("«Проверить сейчас» читает автозагрузку", got, text("ar-status")[:140])
        # «Изменений нет» уже стоит после «Проверить сейчас»: без очистки ожидание ниже кончалось сразу, пока окно
        # ещё перечитывало автозагрузку после «Принять», и записи считались в заглушке «Читаю…» (0 до и 0 после
        # галочки — провал 05.12 под нагрузкой)
        js("document.getElementById('ar-status').textContent = ''")
        click("document.getElementById('ar-accept')")
        wait("!!__t.dlg('Принять')", 5)
        click("__t.dlg('Принять')")
        check("«Принять как эталон» сохраняет эталон", wait("__t.text('ar-status').includes('Изменений нет')", 180), text("ar-status")[:140])
        few = js("__t.count('#ar-list .item')")
        click("document.getElementById('ar-all')")
        more = wait(f"__t.count('#ar-list .item') > {few}", 10)
        after = js("__t.count('#ar-list .item')")
        check("галочка «Показать все записи» раскрывает список", more, f"{few} → {after}")

        # лечение автозагрузки: учебная запись своего пользователя убирается кнопкой и возвращается кнопкой
        ar_name = mark + "-ar"
        ar_cmd = '"C:\\aiav-click-none\\run.exe" /x'
        ar_spec = autorun_fix.autorun_parse("Реестр HKCU\\Run\\" + ar_name)
        try:
            with autorun_fix._reg_open(ar_spec, 2) as k:
                winreg.SetValueEx(k, ar_name, 0, winreg.REG_SZ, ar_cmd)
            click("document.getElementById('ar-check')")
            seen = wait(f"!!__t.itemBtn('ar-list', '{ar_name}', 'Убрать из автозагрузки…')", 180)
            click(f"__t.itemBtn('ar-list', '{ar_name}', 'Убрать из автозагрузки…')")
            wait("!!__t.dlg('Убрать')", 5)
            click("__t.dlg('Убрать')")
            gone = wait_py(lambda: autorun_fix._reg_read(ar_spec) is None, 20)
            listed = wait(f"!!__t.itemBtn('ar-off', '{ar_name}', 'Вернуть')", 20)
            check("«Убрать из автозагрузки…» убирает запись и показывает её в «Убранных записях»",
                  seen and gone and listed, f"видна {seen}, убрана {gone}, в списке {listed}")
            click(f"__t.itemBtn('ar-off', '{ar_name}', 'Вернуть')")
            came = wait_py(lambda: autorun_fix._reg_read(ar_spec) == (ar_cmd, winreg.REG_SZ), 20)
            check("«Вернуть» возвращает запись автозагрузки в прежнем виде",
                  came and wait(f"!__t.item('ar-off', '{ar_name}')", 20), autorun_fix._reg_read(ar_spec))
        finally:
            try:
                with autorun_fix._reg_open(ar_spec, 2) as k:
                    winreg.DeleteValue(k, ar_name)
            except OSError:
                pass

        # процессы
        lab_proc = subprocess.Popen(["ping.exe", "-n", "900", "127.0.0.1"], stdout=subprocess.DEVNULL, creationflags=0x08000000)
        page("procs")
        wait("__t.text('pr-status').includes('Процессов')", 120)
        click("document.getElementById('pr-all')")
        click("document.getElementById('pr-check')")
        tag = f"({lab_proc.pid})"
        shown = wait(f"!!__t.item('pr-list', '{tag}')", 120)
        check("«Обновить список» и «Показать все процессы» показывают учебный процесс", shown)
        click(f"__t.itemBtn('pr-list', '{tag}', 'Завершить…')")
        wait("!!__t.dlg('Завершить')", 5)
        click("__t.dlg('Завершить')")
        check("«Завершить…» завершает процесс после подтверждения", wait_py(lambda: lab_proc.poll() is not None, 15))

        # одно действие для работающей подозрительной программы: завершить все копии и убрать файл в карантин
        import shutil
        lab_exe = temp / (mark + "-run.exe")
        shutil.copy(Path(os.environ.get("WINDIR", "C:\\Windows")) / "System32" / "ping.exe", lab_exe)
        made.append(lab_exe)
        # копия ping.exe подписана по каталогу Windows и честно считается чистой; хвост в конце файла меняет его
        # отпечаток, и учебная программа становится неподписанной программой во временной папке
        with open(lab_exe, "ab") as f:
            f.write(b"\0" * 512)
        copies = [subprocess.Popen([str(lab_exe), "-n", "900", "127.0.0.1"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, creationflags=0x08000000) for _ in range(2)]
        lab_proc = copies[0]
        time.sleep(1)
        click("document.getElementById('pr-check')")
        tag = f"({lab_proc.pid})"
        wait(f"!!__t.item('pr-list', '{tag}')", 120)
        offered = click(f"__t.itemBtn('pr-list', '{tag}', 'Завершить и в карантин…')")
        named = wait("!!__t.dlg('Завершить и убрать')", 5) and lab_exe.name in text("dlg-body")
        click("__t.dlg('Отмена')")
        calm = lab_exe.exists() and all(p.poll() is None for p in copies)
        click(f"__t.itemBtn('pr-list', '{tag}', 'Завершить и в карантин…')")
        wait("!!__t.dlg('Завершить и убрать')", 5)
        click("__t.dlg('Завершить и убрать')")
        gone = wait_py(lambda: all(p.poll() is not None for p in copies) and not lab_exe.exists(), 20)
        kept = [m for m in quarantine.quarantine_list() if m["original"].lower() == str(lab_exe).lower()]
        check("«Завершить и в карантин…»: подтверждение с именем программы, «Отмена» ничего не трогает, после согласия "
              "завершены обе копии и файл в карантине", offered and named and calm and gone and len(kept) == 1,
              f"кнопка {offered}, диалог {bool(named)}, отмена {calm}, завершено и убрано {gone}, в карантине {len(kept)}")
        for p in copies:
            if p.poll() is None:
                p.kill()
        for m in kept:
            quarantine.delete_forever(m["id"])
        # своя программа Windows из System32 запускается здесь же: в спокойную минуту в списке может не оказаться
        # ни одной, и проверка зависела бы от фона
        sys_proc = subprocess.Popen([str(Path(os.environ.get("WINDIR", "C:\\Windows")) / "System32" / "ping.exe"),
                                     "-n", "900", "127.0.0.1"], stdout=subprocess.DEVNULL, creationflags=0x08000000)
        try:
            sys_tag = f"({sys_proc.pid})"
            click("document.getElementById('pr-check')")
            wait(f"!!__t.item('pr-list', '{sys_tag}')", 120)
            sys_row = js(f"(function(){{ const i = __t.item('pr-list', '{sys_tag}'); "
                         "return i ? [...i.querySelectorAll('button')].map((b) => b.textContent.trim()).join('|') : ''; })()")
        finally:
            sys_proc.kill()
        check("у программ самой Windows кнопки «Завершить и в карантин…» нет", sys_row and "карантин" not in sys_row, sys_row)

        # события
        page("events")
        click("document.getElementById('ev-check')")
        check("«Проверить за сутки» читает журналы Windows", wait("__t.text('ev-status').includes('Подозрительных событий')", 240),
              text("ev-status")[:200])
        click("document.getElementById('ev-enable')")
        asked = wait("!!__t.dlg('Отмена')", 5)
        click("__t.dlg('Отмена')")
        check("«Включить полную запись…» спрашивает подтверждение; «Отмена» ничего не меняет",
              asked and not js("document.getElementById('dlg').open"))

        # базы
        page("bases")
        wait("__t.count('#bs-list .item')", 15)
        click("document.getElementById('bs-update')")
        fin = wait("__t.text('bs-status') && !__t.text('bs-status').includes('Скачиваю')", 420)
        check("«Обновить базы» обновляет базы" + (" (через службу)" if linked else ""),
              fin and "не скачались" not in text("bs-status") and "Не получилось" not in text("bs-status"), text("bs-status")[:200])

        # журнал
        page("log")
        click("document.getElementById('log-refresh')")
        check("журнал показывает записи", wait("__t.count('#log-list p')", 10))

        # служба: кнопки открывают подтверждение, «Отмена» ничего не запускает
        page("service")
        click("document.getElementById('sv-refresh')")
        rows = wait("__t.count('#sv-list .item')", 15)
        check("страница «Служба» показывает состояние", rows, text("sv-status")[:160])
        before_log = sum(1 for _ in open(paths.DATA / "logs" / (time.strftime("%Y-%m-%d") + ".jsonl"), encoding="utf-8"))
        click("document.getElementById('sv-install')")
        asked = wait("!!__t.dlg('Отмена')", 5)
        title = text("dlg-title")
        click("__t.dlg('Отмена')")
        ok = asked and not js("document.getElementById('dlg').open")
        if linked:
            click("document.getElementById('sv-remove')")
            asked2 = wait("!!__t.dlg('Отмена')", 5)
            title += " / " + text("dlg-title")
            click("__t.dlg('Отмена')")
            ok = ok and asked2
        setup = [x for x in list(open(paths.DATA / "logs" / (time.strftime("%Y-%m-%d") + ".jsonl"), encoding="utf-8"))[before_log:]
                 if '"service_setup"' in x]
        check("кнопки установки и удаления службы спрашивают подтверждение; «Отмена» ничего не запускает", ok and not setup, title)
    except Exception as e:
        check("проверка дошла до конца", False, repr(e))
    finally:
        if lab_proc and lab_proc.poll() is None:
            lab_proc.kill()
        for f in made:
            try:
                f.unlink()
            except OSError:
                pass
        try:
            if _run_raw() != run_was:
                _run_restore(run_was)

            for h in list(exclusions.exclusions()["hashes"]):  # учебные исключения не должны остаться в службе
                exclusions.change_exclusion(False, sha=h)
            if api._svc and not api.watching():
                api.watch_set(True)
        except Exception:
            pass
    out["passed"] = bool(out["checks"]) and all(c["ok"] for c in out["checks"])
    try:
        (paths.DATA / "clicktest.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    finally:
        api._test_passed = out["passed"]  # код завершения процесса берётся отсюда (FR-18)
        finish()
