"""Поведенческие правила: судят действие, а не файл.

Источник — журналы Windows, которые служба уже читает: 4688 (запуск программы: кто кого запустил и с какой командной
строкой) и 4104 (текст скрипта PowerShell). Правила только добавляют вес к находке; служба по-прежнему ничего не
трогает, а записывает. Каждое правило — сочетание «кто запустил» и «что запущено», а не одно слово: интерпретатор,
запущенный установщиком, сборкой или обновлением программы, сюда не попадает.

Цепочки:
- документ (Word, Excel, Outlook…) → интерпретатор или системная утилита;
- скрипт (wscript, cscript, mshta) → интерпретатор;
- ClickFix: команда со скачиванием, вставленная в окно «Выполнить» (её родитель — explorer.exe), и приманка
  «я не робот» в комментарии командной строки;
- закодированная команда PowerShell от документа, скрипта или окна «Выполнить»;
- «скачал → запустил»: файл, названный целью загрузки, вскоре запущен сам или через системную утилиту
  (нужна память между событиями — класс Tracker);
- 4104: обход AMSI и загрузка сборки .NET из памяти.
"""
import calendar
import re
import time

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "onenotem.exe", "msaccess.exe",
          "mspub.exe", "visio.exe", "acrord32.exe", "acrobat.exe", "wordpad.exe"}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "msiexec.exe", "wmic.exe", "schtasks.exe",
          "conhost.exe"}
# Запуск файла чужими руками: имя файла стоит в командной строке этих программ.
RUNNERS = {"rundll32.exe", "regsvr32.exe", "msiexec.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmd.exe",
           "powershell.exe", "pwsh.exe", "conhost.exe"}

_NET = re.compile(r"https?://|downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b"
                  r"|\bcurl(\.exe)?\s|start-bitstransfer|net\.webclient|-urlcache|/transfer\b", re.I)
_ENC = re.compile(r"(?<![\w-])-e(nc|ncodedcommand)?\s+[\"']?[a-z0-9+/=]{40,}", re.I)
_LURE = re.compile(r"(#|\brem\b|::).{0,120}(captcha|not\s+a\s+robot|i'?m\s+not\s+a\s+robot|human\s+verification"
                   r"|verif(y|ication)\s+(id|code|step)|cloudflare)", re.I | re.S)

_PATH = r"[\"']?([^\"'\s|&;<>]+)[\"']?"
_TARGETS = [re.compile(p, re.I) for p in (
    r"\bcurl(?:\.exe)?\b[^\n|&;]*?\s(?:-o|--output)\s+" + _PATH,
    r"-urlcache\b[^\n|&;]*?https?://\S+\s+" + _PATH,
    r"/transfer\b[^\n|&;]*?https?://\S+\s+" + _PATH,
    r"-outfile\s+" + _PATH,
    r"-destination\s+" + _PATH,
    r"downloadfile\s*\(\s*[\"'][^\"']+[\"']\s*,\s*[\"']?([^\"'\s)]+)",
)]

AMSI = re.compile(r"amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext", re.I)
REFLECT = re.compile(r"\[(system\.)?reflection\.assembly\]::load(file|from)?\s*\(", re.I)
REFLECT_SRC = re.compile(r"frombase64string|downloaddata|net\.webclient|invoke-webrequest|\biwr\b", re.I)

WINDOW = 600  # «скачал → запустил»: столько секунд помним скачанный файл


def name_of(path):
    return str(path or "").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].strip("\"' ").lower()


def download_targets(text):
    """Имена файлов (без папки, в нижнем регистре), которые команда сохраняет из сети."""
    out = set()
    for rx in _TARGETS:
        for m in rx.finditer(text or ""):
            n = name_of(m.group(1))
            if "." in n and len(n) >= 5 and not n.startswith(("http", "-")):
                out.add(n)
    return out


def _epoch(when):
    try:
        return calendar.timegm(time.strptime(str(when)[:19], "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return 0


class Tracker:
    """Память между событиями 4688: какие файлы недавно скачаны. Ограничена по размеру и по времени."""

    def __init__(self, window=WINDOW, cap=2000):
        self.window, self.cap, self.files = window, cap, {}

    def saw_download(self, names, when, cmd):
        t = _epoch(when)
        if len(self.files) > self.cap:
            self.files = {k: v for k, v in self.files.items() if t - v[0] <= self.window}
        for n in names:
            self.files[n] = (t, cmd[:300])

    def recent(self, name, when):
        got = self.files.get(name)
        if got and 0 <= _epoch(when) - got[0] <= self.window:
            return got[1]
        return None


def chain_rules(exe, cmd, parent, when="", decoded="", tracker=None):
    """[(вес, причина)] по связи «родитель → потомок» и по памяти «скачал → запустил»."""
    child, par = name_of(exe), name_of(parent)
    text = f"{cmd or ''}\n{decoded or ''}"
    hits = []
    shell = child in SHELLS
    if shell and par in OFFICE:
        hits.append((5, f"документ или почта ({par}) запустили {child}"))
    elif shell and par in SCRIPT_HOSTS and child != par:
        hits.append((3, f"скрипт ({par}) запустил {child}"))
    elif shell and par == "explorer.exe" and _NET.search(text) and not re.search(r"(?<![\w-])-file\s", cmd or "", re.I):
        hits.append((3, "команда со скачиванием из окна «Выполнить» или ярлыка (ClickFix)"))
    if shell and _LURE.search(cmd or ""):
        hits.append((4, "приманка «я не робот» в командной строке (ClickFix)"))
    if hits and child in ("powershell.exe", "pwsh.exe") and _ENC.search(cmd or ""):
        hits.append((2, "закодированная команда от документа, скрипта или окна «Выполнить»"))
    if tracker is not None:
        hits += _download_run(child, cmd or "", text, when, shell, tracker)
    return hits


# Чем запущен скачанный файл. rundll32, regsvr32, mshta и хосты скриптов почти не запускают то, что минуту назад
# скачал curl или certutil, — разве что вредонос. msiexec, cmd и PowerShell так ставят программы скрипты сборки.
# Что запускают «одной командой» вредоносы (установщик .msi так ставят и скрипты сборки, архив — распаковывают).
_RUNNABLE = (".exe", ".dll", ".scr", ".com", ".pif", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
             ".hta", ".lnk", ".jar", ".cpl")
_RUN_WEIGHT = {"rundll32.exe": 6, "regsvr32.exe": 6, "mshta.exe": 6, "wscript.exe": 6, "cscript.exe": 6}


def _download_run(child, cmd, text, when, shell, tracker):
    hits, low = [], cmd.lower()
    names = download_targets(text) if shell else set()
    if child in RUNNERS:  # запуск чужими руками: имя скачанного файла в командной строке
        for n in sorted(tracker.files):
            if n in low and n not in names and tracker.recent(n, when) is not None:
                w = _RUN_WEIGHT.get(child, 2)
                hits.append((w, f"{child} запустил только что скачанный файл {n}"))
                break
    elif tracker.recent(child, when) is not None:
        hits.append((4, f"запуск только что скачанного файла {child}"))
    if any(n.endswith(_RUNNABLE) and re.search(
            r"(start-process|\bstart\s|&&|;|\binvoke-item\b|\bii\b)[^\n]{0,80}" + re.escape(n), low) for n in names):
        hits.append((4, "скачивание и запуск одной командой"))
    if names:
        tracker.saw_download(names, when, cmd)
    return hits


def memory_rules(text):
    """4104: признаки выполнения из памяти в тексте скрипта PowerShell."""
    hits = []
    if AMSI.search(text or ""):
        hits.append((5, "обход проверки AMSI"))
    if REFLECT.search(text or "") and REFLECT_SRC.search(text or ""):
        hits.append((3, "загрузка программы .NET прямо в память"))
    return hits
