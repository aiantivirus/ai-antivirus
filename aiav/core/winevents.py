"""Журналы Windows: чтение 4104/4688, оценка скриптов и запусков."""
import hashlib
import subprocess
import time
import winreg

from aiav.core import logging_admin
from aiav.core import behavior, owners, rules, scan


# ---------------------------------------------------------------- журналы Windows

EVNS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PS_LOG = "Microsoft-Windows-PowerShell/Operational"
SBL_KEY = logging_admin.SBL_KEY
AUDIT_KEY = logging_admin.AUDIT_KEY


def parse_events(xml_text):
    """Разбирает вывод wevtutil /f:xml в список (время, поля). Битые записи пропускает."""
    import calendar
    import xml.etree.ElementTree as ET
    out = []
    for chunk in xml_text.split("</Event>"):
        i = chunk.find("<Event ")
        if i < 0:
            continue
        try:
            e = ET.fromstring(chunk[i:] + "</Event>")
            stamp = e.find(f"{EVNS}System/{EVNS}TimeCreated").get("SystemTime")
            when = time.localtime(calendar.timegm(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")))
        except Exception:
            continue
        fields = {d.get("Name"): (d.text or "") for d in e.iter(EVNS + "Data")}
        sec = e.find(f"{EVNS}System/{EVNS}Security")
        if sec is not None and sec.get("UserID"):
            fields["_UserID"] = sec.get("UserID")  # кто запустил скрипт PowerShell (у 4688 это поля SubjectUserSid)
        out.append((time.strftime("%Y-%m-%d %H:%M:%S", when), fields))
    return out


def read_events(log_name, event_id, hours, limit=4000):
    query = f"*[System[(EventID={event_id}) and TimeCreated[timediff(@SystemTime) <= {int(hours * 3600000)}]]]"
    try:
        run = subprocess.run(["wevtutil", "qe", log_name, "/q:" + query, "/f:xml", f"/c:{limit}", "/rd:true"],
                             capture_output=True, timeout=120, creationflags=0x08000000)
    except subprocess.TimeoutExpired:
        raise OSError("wevtutil не ответил вовремя")
    if run.returncode:
        raise OSError("нет доступа" if run.returncode == 5 else f"wevtutil вернул код {run.returncode}")
    try:
        text = run.stdout.decode("utf-8")
    except UnicodeDecodeError:
        text = run.stdout.decode("cp866", "ignore")
    return parse_events(text)


def score_scriptblocks(events):
    """Склеивает части скриптов PowerShell (событие 4104) и оценивает их теми же правилами, что и файлы."""
    blocks = {}
    for when, d in events:
        b = blocks.setdefault(d.get("ScriptBlockId") or when, {"when": when, "parts": {}, "path": d.get("Path", ""),
                                                               "owner": owners.event_owner(d)})
        try:
            b["parts"][int(d.get("MessageNumber") or 1)] = d.get("ScriptBlockText", "")
        except ValueError:
            pass
    rows, seen = [], {}
    for b in blocks.values():
        text = "".join(b["parts"][k] for k in sorted(b["parts"]))
        digest = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()
        if digest in seen:
            seen[digest]["count"] += 1
            continue
        hits = rules.text_rules(text) + behavior.memory_rules(text)
        score = sum(w for w, _ in hits)
        if score < 3:
            continue
        seen[digest] = row = {
            "when": b["when"], "source": "PowerShell", "path": "Скрипт PowerShell: " + (b["path"] or "введённая команда"),
            "text": text, "reasons": [t for _, t in hits], "score": score, "level": scan._level(score), "count": 1,
            "kind": "скрипт PowerShell из журнала Windows", "id": digest, "owner": b["owner"]}
        rows.append(row)
    return rows


def score_process_events(events, tracker=None):
    """Запуски программ с командной строкой (событие 4688).

    Вместе с правилами командной строки судится цепочка «родитель → потомок» (aiav.core.behavior). tracker — память
    «скачал → запустил» между вызовами (служба держит одну на всё время работы); без неё память живёт в пределах
    одного вызова. События идут по времени: wevtutil /rd:true отдаёт их от новых к старым."""
    rows, seen = [], {}
    tracker = tracker if tracker is not None else behavior.Tracker()
    for when, d in sorted(events, key=lambda e: e[0]):
        cmd = d.get("CommandLine", "")
        exe = d.get("NewProcessName", "")
        hits, decoded = rules.process_rules(exe, cmd)
        hits = hits + behavior.chain_rules(exe, cmd, d.get("ParentProcessName", ""), when, decoded, tracker)
        if "\\appdata\\local\\temp\\" in exe.lower():
            hits.append((2, "запуск из временной папки"))
        score = sum(w for w, _ in hits)
        if score < 3:
            continue
        digest = hashlib.sha256((exe + cmd + "\0" + d.get("ParentProcessName", "")).encode("utf-8", "ignore")).hexdigest()
        if digest in seen:
            seen[digest]["count"] += 1
            continue
        seen[digest] = row = {
            "when": when, "source": "Запуск программы", "path": "Запуск: " + exe,
            "text": f"Командная строка: {cmd[:1200]}\nРодитель: {d.get('ParentProcessName', '')}" +
                    (f"\nРаскодированная команда: {decoded[:2500]}" if decoded else ""),
            "reasons": [t for _, t in hits], "score": score, "level": scan._level(score), "count": 1,
            "kind": "запуск программы из журнала Windows", "id": digest, "owner": owners.event_owner(d)}
        rows.append(row)
    return rows


def _policy(key, name):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0] == 1
    except OSError:
        return False


def collect_events(hours=24, status=None):
    """Подозрительные события за период и пояснения о том, что удалось прочитать.
    status (словарь) получает read/failed — сколько журналов прочитано и сколько нет (FR-12)."""
    rows, notes = [], []
    st = status if status is not None else {}
    st.update(read=0, failed=0)
    try:
        ps = read_events(PS_LOG, 4104, hours)
        rows += score_scriptblocks(ps)
        notes.append(f"Скрипты PowerShell: прочитано записей {len(ps)}. " + (
            "Полная запись включена." if _policy(SBL_KEY, "EnableScriptBlockLogging") else
            "Windows сейчас записывает только те скрипты, которые сама сочла подозрительными."))
        st["read"] += 1
    except OSError as e:
        notes.append(f"Скрипты PowerShell: журнал не прочитан ({e}).")
        st["failed"] += 1
    try:
        pr = read_events("Security", 4688, hours)
        rows += score_process_events(pr)
        notes.append(f"Запуски программ: прочитано записей {len(pr)}." + (
            "" if _policy(AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled") else
            " Командные строки в них не записываются."))
        st["read"] += 1
    except OSError as e:
        st["failed"] += 1
        notes.append(f"Запуски программ: журнал безопасности не прочитан ({e}). Нужен аудит запуска программ "
                     "и право чтения журнала — кнопка «Включить полную запись…».")
    rows.sort(key=lambda r: (-r["score"], r["when"]))
    return rows, notes
