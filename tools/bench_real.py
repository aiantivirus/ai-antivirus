# -*- coding: utf-8 -*-
"""Стенд из настоящих находок этого ПК: что текущая версия антивируса на самом деле отдала бы модели.

  python bench_real.py build <rescan.json> [<wide.json> …]   — собрать черновик набора (real-draft.json)
  python bench_real.py check                                — показать набор с метками и доводами

Набор лежит в папке стенда (AIAV_BENCH, по умолчанию D:/ai-antivirus-build/bench), а не в репозитории: в нём пути
и начала настоящих скриптов. Перед сборкой имя пользователя заменяется на «user», ключи, токены, пароли и почта —
на «***». Метку (clean / malicious) и довод ставит человек или сессия разработки в real-labels.json; без метки
находка в сравнение не попадает. Сравнение моделей: python ai_bench.py --set real <группы>.
"""
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # корень репозитория: пакет aiav

OUT = Path(os.environ.get("AIAV_BENCH") or "D:/ai-antivirus-build/bench")
DRAFT = OUT / "real-draft.json"
LABELS = OUT / "real-labels.json"
SET = OUT / "real-set.json"

SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk"}
SECRET_RX = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "***"),
    (re.compile(r"(?i)((?:api[_-]?key|token|secret|passw(?:or)?d|pwd|auth|bearer|hmac)[\w-]*\s*[:=]\s*['\"]?)[^\s'\";]{6,}"),
     r"\1***"),
    (re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?(?:bearer|basic)\s+)[\w.+/=-]{8,}"), r"\1***"),
    (re.compile(r"\b(?:sk|gsk|ghp|gho|github_pat|xox[bap]|glpat|hf)_[A-Za-z0-9_-]{16,}"), "***"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "***"),  # токен бота Telegram
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-zA-Z]{2,}\b(?![/\\])"), "***@***"),
]
NAME_RX = [(re.compile(r"(?i)\\users\\(?!public\\|default\\|user\\)[^\\/\"' ]+"), r"\\Users\\user"),
           (re.compile(r"(?i)/home/[^/\"' ]+"), "/home/user")]


def personal_words():
    """Имена учётных записей этого ПК и владельцев репозиториев — заменяются целиком словом, где бы ни стояли."""
    words = {os.environ.get("USERNAME", ""), Path.home().name}
    words |= {w for w in os.environ.get("AIAV_BENCH_HIDE", "").split(",")}
    return sorted((w for w in words if len(w) >= 3 and w.lower() not in ("user", "admin")), key=len, reverse=True)


def anonymize(text):
    for rx, rep in NAME_RX:
        text = rx.sub(rep, text)
    for w in personal_words():
        text = re.sub(re.escape(w), "user", text, flags=re.I)
    for rx, rep in SECRET_RX:
        text = rx.sub(rep, text)
    return text


def read_text(path):
    from aiav.core import ai
    try:
        with open(path, "rb") as f:
            return ai.script_text(f.read(16000), os.path.splitext(str(path))[1])
    except OSError:
        return ""


def build(sources):
    """Каждый файл из списков проверяется заново текущим кодом: в набор попадает только то, что эта версия
    действительно показала бы тревогой, с её причинами и фактами."""
    from aiav.core import bases, scan
    bases.load_bases()
    seen, cases = set(), []
    for src in sources:
        for old in json.loads(Path(src).read_text(encoding="utf-8")):
            p = old["path"]
            if not Path(p).is_file():
                continue
            r = scan.scan_file(p)
            if r.get("level") not in ("suspicious", "threat"):
                continue
            text = read_text(p) if Path(p).suffix.lower() in SCRIPT_EXT else ""
            # копия того же файла в соседней рабочей копии — один случай; то же начало скрипта — тоже
            head = hashlib.sha256(text[:4000].encode("utf-8", "ignore")).hexdigest() if text else ""
            key = r.get("sha256") or head
            if key in seen or (head and head in seen):
                continue
            seen.update(x for x in (key, head) if x)
            f = {"kind": "файл", "path": anonymize(p), "reasons": r["reasons"], "sha256": r.get("sha256", "")}
            if r.get("facts"):
                f["facts"] = [anonymize(x) for x in r["facts"]]
            if text:
                f["text"] = anonymize(text[:4000])
            elif Path(p).suffix.lower() in SCRIPT_EXT:
                f["text"] = ""
            cases.append({"id": key[:12], "source": "real", "level": r["level"], "f": f})
    DRAFT.write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"черновик: {len(cases)} находок → {DRAFT}")


def load_set():
    """Настоящие находки с метками: clean → верно «скорее безопасно» (мягко — и «подозрительно»), malicious →
    «вредоносно» (мягко — и «подозрительно»)."""
    draft = {c["id"]: c for c in json.loads(DRAFT.read_text(encoding="utf-8"))}
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    out = []
    for cid, lab in labels.items():
        c = draft.get(cid)
        if not c or lab.get("label") not in ("clean", "malicious"):
            continue
        clean = lab["label"] == "clean"
        out.append({"name": lab.get("name") or c["f"]["path"].rsplit("\\", 1)[-1], "label": lab["label"],
                    "why": lab.get("why", ""), "want": ("скорее безопасно",) if clean else ("вредоносно",),
                    "soft": ("скорее безопасно", "подозрительно") if clean else ("вредоносно", "подозрительно"),
                    "act": ("оставить", "проверить вручную") if clean else ("карантин", "проверить вручную"),
                    "level": c.get("level", "suspicious"), "f": c["f"]})
    return out


def check():
    cases = load_set()
    for c in cases:
        print(f"{c['label']:9} {c['name'][:50]:50} {'; '.join(c['f']['reasons'])[:70]} — {c['why'][:60]}")
    print(len(cases), "с метками;", sum(c["label"] == "clean" for c in cases), "чистых")


if __name__ == "__main__":
    if sys.argv[1:2] == ["build"]:
        build(sys.argv[2:])
    else:
        check()
