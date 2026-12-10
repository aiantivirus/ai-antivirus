"""Правила текста и командной строки, расширения файлов, встроенные хэши."""
import re

from aiav.core import bases, paths


# ---------------------------------------------------------------- проверка файлов

SCAN_EXT = {".exe", ".dll", ".scr", ".msi", ".com", ".pif", ".sys", ".ps1", ".bat", ".cmd",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar"} | {
    # вложения и носители: сверяются с хэш-базой и правилами YARA; zip ещё и разбирается (aiav.core.archive)
    ".zip", ".iso", ".img", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".rtf", ".one"}
SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk"}
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".zip", ".rar"}
RUN_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".js", ".lnk", ".hta", ".ps1"}

# Стандартный безвредный тестовый файл EICAR: его обязан ловить любой антивирус.
EICAR_MARK = bytes.fromhex("45494341522d5354414e444152442d414e544956495255532d544553542d46494c45")
BAD_HASHES = {"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File"}

RULES = [(re.compile(p, re.I | re.S), w, t) for p, w, t in [
    (r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}", 4, "закодированная команда PowerShell"),
    (r"downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|bitsadmin\s+/transfer|certutil[^\n]{0,80}-urlcache",
     2, "загрузка из сети"),
    (r"\biex\b|invoke-expression", 2, "выполнение загруженного кода"),
    (r"frombase64string", 2, "распаковка Base64"),
    (r"-w(indowstyle)?\s+hidden", 2, "скрытое окно"),
    (r"add-mppreference\s+-exclusion|set-mppreference\s+-disable|disableantispyware", 5, "отключение защиты Windows"),
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete|recoveryenabled\s+no", 6, "удаление резервных копий"),
    (r"mshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)", 4, "mshta с кодом из сети"),
    (r"regsvr32[^\n]{0,80}(/i:https?|scrobj)", 4, "regsvr32 с кодом из сети"),
    (r"reg(\.exe)?\s+add[^\n]{0,120}currentversion\\run", 2, "запись себя в автозагрузку"),
]]


def load_bad_hashes():
    """Свой список плохих SHA-256: по одному на строку в bad_hashes.txt в папке данных."""
    f = paths.DATA / "bad_hashes.txt"
    if f.exists():
        for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
            h = line.strip().split()[0].lower() if line.strip() else ""
            if len(h) == 64:
                BAD_HASHES.setdefault(h, "список пользователя")
    bases.load_bases()


def text_rules(text):
    return [(w, t) for rx, w, t in RULES if rx.search(text)]


# Программы, чья командная строка — это команда или скрипт: к ней применяются правила текста. У остальных программ
# те же слова в аргументах — данные (шаблон поиска, текст сообщения), а не код. Сам интерпретатор, запущенный такой
# программой, получает своё событие запуска со своей командной строкой.
SHELL_NAMES = {"powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
               "regsvr32.exe", "rundll32.exe", "bitsadmin.exe", "certutil.exe", "reg.exe", "vssadmin.exe", "wbadmin.exe",
               "bcdedit.exe", "wmic.exe", "schtasks.exe", "conhost.exe", "forfiles.exe", "msiexec.exe"}


# Ключи запуска PowerShell: по ним виден интерпретатор, скопированный под чужим именем.
_PS_FLAGS_RX = re.compile(r"(?<![\w-])-(w(indowstyle)?\s+hidden|nop(rofile)?\b|noni(nteractive)?\b"
                          r"|e(p|xec|xecutionpolicy)\s+(bypass|unrestricted))", re.I)


def process_rules(exe, cmd):
    """Правила для запущенной программы (событие 4688, снимок процессов): (совпадения, раскодированный текст или '').

    Интерпретатор или системная утилита из SHELL_NAMES — командная строка судится целиком, как command_rules.
    Так же судится любая программа с ключами запуска PowerShell (-nop, -w hidden, -ep bypass): это интерпретатор
    под чужим именем. У остальных программ считается только раскодированная команда PowerShell (-enc …); слова
    «IEX», «DownloadString» в аргументах поиска по коду находкой не считаются, как и параметр «-e <текст>»,
    который не раскодировался в команду."""
    hits, decoded = command_rules(cmd)
    name = str(exe).replace("/", "\\").rsplit("\\", 1)[-1].lower()
    if not name or name in SHELL_NAMES or _PS_FLAGS_RX.search(cmd):
        return hits, decoded
    if not decoded:
        return [], ""
    return [(1, "закодированная команда PowerShell (раскодирована)")] + \
        [(w, t) for w, t in text_rules(decoded) if "закодированная" not in t], decoded


_ENC_RX = re.compile(r"-e(?:nc|ncodedcommand)?\s+[\"']?([a-z0-9+/=]{40,})", re.I)


def command_rules(cmd):
    """Правила для командной строки. Закодированную команду PowerShell раскодирует и судит по содержимому.

    Возвращает (совпадения, раскодированный текст или '')."""
    hits = text_rules(cmd)
    m = _ENC_RX.search(cmd)
    if not m:
        return hits, ""
    try:
        import base64
        raw = m.group(1)
        decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-16-le")
    except Exception:
        return hits, ""  # не раскодировалась — остаётся подозрительной как есть
    if sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) < 0.9 * max(1, len(decoded)):
        return hits, ""
    hits = [(1, "закодированная команда PowerShell (раскодирована)") if "закодированная" in t else (w, t)
            for w, t in hits]
    known = {t for _, t in hits}
    hits += [(w, t) for w, t in text_rules(decoded) if t not in known]
    return hits, decoded
