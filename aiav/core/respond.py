"""Ответ без человека: уверенная угроза сама уходит в карантин, а её процесс останавливается.

Режим выбирает человек (настройка auto_response): "ask" — всё решает он сам, как было до 0.4; "auto" — антивирус
действует сам, но только когда уверен. Пока человек не выбрал, режим пустой и работает как "ask".

Уверенность — это не оценка «похоже на вирус», а одно из точных оснований (поле certain в итоге проверки файла):
  hash   — отпечаток файла есть в базе известных вредоносных файлов;
  eicar  — учебный файл EICAR.
Список расширяется только основаниями, которые на чистом наборе файлов не дали ни одной ложной тревоги
(tools/bench). Даже при точном основании файл не трогается, если это программа самой Windows, сама программа
антивируса или у файла действительная подпись издателя: такие случаи показываются человеку.

Насовсем ничего не удаляется: карантин обратим, запись о действии остаётся в журнале с пометкой auto.
"""
import os
import sys

from aiav.core import journal, places, processes, quarantine, scan, settings, signature

MODES = ("ask", "auto")


def mode():
    """Выбранный режим или пустая строка, если человек ещё не выбирал."""
    value = settings.load_settings().get("auto_response")
    return value if value in MODES else ""


def set_mode(value):
    if value not in MODES:
        raise ValueError("режим ответа: ask или auto")
    settings.save_settings(auto_response=value)
    journal.log("settings", auto_response=value)
    return value


def sure(path):
    """Свежая проверка файла прямо перед действием. Возвращает (основание, итог проверки); основание пустое, если
    уверенности нет или файл из тех, что без человека не трогаются."""
    r = scan.scan_file(path)
    basis = r.get("certain") or ""
    if not basis or r.get("level") != "threat":  # в том числе файл из исключений: человек уже решил за него
        return "", r
    low = os.path.normpath(str(path)).lower()
    if places.is_windows_program(low) or low == os.path.normpath(sys.executable).lower():
        return "", r
    if signature.own_build(r.get("sha256", "")):
        return "", r
    try:
        if signature.signature_info(path)["signed"] is True:
            return "", r  # подписанный файл в базе вредоносных — редкость и повод показать человеку, а не решать за него
    except OSError:
        pass
    return basis, r


def act(path, pid=None):
    """Уносит уверенную угрозу в карантин (и завершает её процесс, если он назван). Возвращает запись о сделанном
    или None, если уверенности нет: тогда находку решает человек. Ошибку действия возвращает полем error."""
    basis, r = sure(path)
    if not basis:
        return None
    done = {"path": str(path), "sha256": r["sha256"], "basis": basis, "reasons": r["reasons"], "killed": False}
    try:
        if pid:
            try:
                processes.kill_and_quarantine(int(pid), str(path), r["reasons"], expect_sha=r["sha256"])
                done["killed"] = True
            except Exception as e:  # процесс уже завершился или сменился — файл всё равно убираем
                done["kill_error"] = str(e)[:200]
                if os.path.exists(path):
                    done["qid"] = quarantine.quarantine(path, r["reasons"], expect_sha=r["sha256"]).get("id", "")
        else:
            done["qid"] = quarantine.quarantine(path, r["reasons"], expect_sha=r["sha256"]).get("id", "")
    except Exception as e:
        done["error"] = str(e)[:300]
    journal.log("auto", **{k: v for k, v in done.items() if k != "reasons"})
    return done
