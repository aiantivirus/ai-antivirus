"""Эвристики для скриптов: что файл делает (запускает, качает, прячет) и как он спрятан (упаковка, мусор).

Правила подобраны по числам: свежие вредоносные скрипты против чистых скриптов Windows и обычных программ
(стенд tools/bench). Каждое правило — сочетание признаков, а не одно слово: «ActiveXObject» или «powershell»
сами по себе встречаются и в чистых файлах. Подписанный скрипт (каталог Windows) сканер этими правилами не судит.
"""
import re

_T = {name: re.compile(rx) for name, rx in {
    "wscript": r"wscript\s*\.", "wsh_shell": r"wscript\.shell", "fso": r"scripting\.filesystemobject",
    "wmi": r"winmgmts|win32_process", "shellapp": r"shell\.application", "adodb": r"adodb\.stream",
    "activex": r"activexobject", "createobject": r"createobject", "xmlhttp": r"xmlhttp|winhttp|serverxmlhttp",
    "powershell": r"powershell|pwsh", "cmd": r"cmd(\.exe)?\s*/c|cmd\.exe", "run": r"\.run\s*\(|\.run\s",
    "shellexecute": r"shellexecute", "startproc": r"start-process|invoke-expression|\biex\b",
    "mshta": r"mshta", "rundll32": r"rundll32", "regsvr32": r"regsvr32", "msiexec": r"msiexec",
    "curl": r"\bcurl\b|invoke-webrequest|\biwr\b|downloadstring|downloadfile|net\.webclient",
    "http": r"https?://", "bitsadmin": r"bitsadmin", "certutil": r"certutil", "base64": r"base64|frombase64",
    "temp": r"%temp%|%appdata%|\$env:temp|\$env:appdata|gettempname|getspecialfolder",
    "hidden": r"-w(indowstyle)?\s+hid|attrib\s+\+h", "schtasks": r"schtasks",
    "eval": r"\beval\s*\(", "execute": r"\bexecute(global)?\b", "fromcharcode": r"fromcharcode",
    "defender": r"mppreference|windows defender|disableantispyware",
    "web": r"\brequire\s*\(|\bimport\s|module\.exports|\bexport\s|\bdocument\.|\bwindow\.|addeventlistener",
    # собранный бандл (webpack): таблицы строк в кодах символов там обычное дело
    "bundle": r"webpackchunk|__webpack_require__|__webpack_modules__",
}.items()}
_CHR = re.compile(r"\bchrw?\s*\(")
_LONGSTR = re.compile(r"[a-z0-9+/=]{200,}")
_HEXESC = re.compile(r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[0-9a-f]{2}")
_BAT_VAR = re.compile(r"%[a-z0-9_]{1,12}%")
_WORD = re.compile(r"[a-z_][a-z0-9_]{2,}")
_COMMENT = ("//", "'", "rem ", "::", "#", "/*", "*")

JS_EXT = {".js", ".jse", ".wsf"}
VBS_EXT = {".vbs", ".vbe"}
BAT_EXT = {".bat", ".cmd"}
EXT = JS_EXT | VBS_EXT | BAT_EXT | {".hta", ".ps1"}


def script_rules(ext, text, size=None):
    """[(вес, текст причины)] для текста скрипта (первый мегабайт файла). size — размер файла целиком."""
    if ext not in EXT:
        return []
    low = text.lower()
    size = len(low) if size is None else size
    has = {name for name, rx in _T.items() if rx.search(low)}
    lines = low.splitlines() or [""]
    max_line = max(len(x) for x in lines)
    sample = low[:200000]
    n = max(len(sample), 1)
    digit = sum(ch.isdigit() for ch in sample) / n
    alpha = sum(ch.isalpha() for ch in sample) / n
    hexesc = len(_HEXESC.findall(low))
    longstr = len(_LONGSTR.findall(low))
    chrs = len(_CHR.findall(low))
    wsh = bool(has & {"wscript", "wsh_shell", "fso", "wmi", "shellapp", "adodb"})
    launch = bool(has & {"powershell", "cmd", "run", "shellexecute", "startproc", "wmi", "mshta", "rundll32", "regsvr32",
                         "msiexec"})
    net = bool(has & {"xmlhttp", "curl", "http", "bitsadmin", "certutil"})
    packed = (hexesc >= 30 or "fromcharcode" in has or longstr >= 1 or chrs >= 20 or (max_line > 5000 and digit > 0.08))
    out = []
    if ext in JS_EXT:
        web = "web" in has
        if wsh and launch and not web:
            out.append((6, "скрипт Windows Script Host запускает другие программы"))
        elif wsh and (net or packed) and not web:
            out.append((6, "скрипт Windows Script Host качает из сети или прячет свой код"))
        if not web and "eval" in has and packed:
            out.append((4, "скрипт выполняет код, собранный из зашифрованных строк"))
        if not web and "bundle" not in has and hexesc >= 300:
            out.append((3, "текст скрипта спрятан в кодах символов"))
        if hexesc >= 40 and digit > 0.25 and max_line > 20000 and size < 200000:
            out.append((6, "упакованный загрузчик: одна длинная строка из кодов"))
        if not web and size > 50000:
            words = _WORD.findall(low)
            comments = sum(1 for x in lines if x.lstrip().startswith(_COMMENT))
            if comments > 50 and words and len(set(words)) / len(words) < 0.1:
                out.append((3, "скрипт набит повторяющимся мусором, чтобы спрятать код"))
    elif ext in VBS_EXT:
        if "execute" in has and (chrs >= 10 or longstr >= 1):
            out.append((6, "скрипт выполняет код, собранный из зашифрованных строк"))
        if has & {"run", "shellexecute", "shellapp"} and has & {"powershell", "startproc", "curl", "temp", "msiexec", "mshta"}:
            out.append((6, "скрипт запускает PowerShell или программу из временной папки"))
        if longstr >= 3:
            out.append((3, "в скрипте длинные зашифрованные строки"))
        if max_line > 400 and alpha > 0.72:
            out.append((3, "текст скрипта слит в длинные плотные строки"))
        if has & {"run", "shellexecute"} and net:
            out.append((3, "скрипт качает из сети и запускает"))
    elif ext == ".hta":
        if has & {"xmlhttp", "run", "powershell", "activex", "createobject", "wsh_shell", "eval", "execute"}:
            out.append((6, "HTA-приложение с кодом, который качает или запускает программы"))
        elif max_line > 4000:
            out.append((6, "HTA-приложение со спрятанным кодом"))
        else:
            out.append((3, "HTA-приложение: такие файлы выполняются с правами программы"))
    elif ext in BAT_EXT:
        if has & {"startproc", "curl", "base64"} and has & {"powershell", "hidden", "http"}:
            out.append((6, "командный файл качает и запускает код через PowerShell"))
        if longstr >= 1:
            out.append((4, "в командный файл вшит зашифрованный груз"))
        if "hidden" in has:
            out.append((3, "командный файл прячет окно или файлы"))
        if len(_BAT_VAR.findall(low)) > 300:
            words = _WORD.findall(low)
            if words and len(set(words)) / len(words) > 0.8:
                out.append((4, "команды собраны из кусочков переменных"))
        if max_line > 2000:
            out.append((3, "очень длинная строка в командном файле"))
    elif ext == ".ps1":
        if "hidden" in has and (net or has & {"base64", "startproc"}):
            out.append((6, "скрытое окно вместе с загрузкой или выполнением кода"))
        if "base64" in has and "startproc" in has and has & {"curl", "http", "wmi", "schtasks", "temp"}:
            out.append((4, "расшифровывает и выполняет код"))
        if "curl" in has and "startproc" in has and has & {"temp", "schtasks", "cmd"}:
            out.append((4, "скачивает файл и запускает его"))
    return out
