# -*- coding: utf-8 -*-
"""Замер обнаружения: что движок говорит о каждом файле из папки образцов. Файлы только читаются, не запускаются.

  python tools/bench/detect_bench.py <итог.json> <папка образцов> [--no-hashes] [--meta meta.json]

--no-hashes  хэш-база выключена: видно, что дают правила и признаки без знания «этот файл уже встречали».
             Образцы из того же источника, что и база, с базой дают 100% по построению — такой замер ничего не значит.
--meta       файл загрузчика (fetch_samples.py): по нему итог раскладывается по видам файлов и семействам.

Итог: доля «угроза», доля «угроза или подозрительное», разбивка по расширениям и причинам, список пропущенных.
Журнал и настройки окна не трогает: своя временная папка данных, если AIAV_DATA не задана.
"""
import collections
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # корень репозитория: пакет aiav
if not os.environ.get("AIAV_DATA"):
    os.environ["AIAV_DATA"] = tempfile.mkdtemp(prefix="aiav-detect-bench-")

from aiav.core import bases, rules, scan, svcclient  # noqa: E402


def reason_kind(text):
    if text.startswith("YARA"):
        return text.split("(")[0].strip()[:80]
    return text.split(":")[0].strip()[:80]


def rate(part, whole):
    return round(100.0 * part / whole, 1) if whole else 0.0


def summarize(rows):
    n = len(rows)
    threat = sum(r["level"] == "threat" for r in rows)
    susp = sum(r["level"] == "suspicious" for r in rows)
    return {"files": n, "threat": threat, "suspicious": susp, "clean": sum(r["level"] == "clean" for r in rows),
            "error": sum(r["level"] == "error" for r in rows), "skipped_ext": sum(r["level"] == "skipped" for r in rows),
            "threat_pct": rate(threat, n), "any_finding_pct": rate(threat + susp, n)}


def main():
    args = sys.argv[1:]
    no_hashes = "--no-hashes" in args
    meta = {}
    if "--meta" in args:
        i = args.index("--meta")
        meta = {m["sha256"]: m for m in json.loads(Path(args[i + 1]).read_text(encoding="utf-8"))}
        del args[i:i + 2]
    args = [a for a in args if not a.startswith("--")]
    if len(args) != 2:
        sys.exit(__doc__)
    out, root = Path(args[0]), Path(args[1])
    svc_root = svcclient.reg_value("DataDir")
    if svc_root and (Path(svc_root) / "rules").is_dir():
        bases.use_bases(svc_root, shared=True)
    else:
        bases.load_bases()
    rules.load_bad_hashes()
    hashes_loaded = len(bases.BASES["hashes"]) // 32
    if no_hashes:
        bases.BASES["hashes"] = b""
        rules.BAD_HASHES.clear()
    rows, started = [], time.time()
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        t = time.time()
        ext = f.suffix.lower()
        if ext not in rules.SCAN_EXT and f.name.count(".") < 2:
            r = {"level": "skipped", "score": 0, "reasons": [], "sha256": ""}  # сканер такие расширения не читает
        else:
            r = scan.scan_file(f)
        m = meta.get(f.stem.lower(), {})
        rows.append({"name": f.name, "ext": ext, "level": r["level"], "score": r.get("score", 0),
                     "reasons": r.get("reasons", []), "sha256": r.get("sha256", ""), "ms": round((time.time() - t) * 1000),
                     "family": m.get("signature") or "", "file_type": m.get("file_type") or ext.lstrip("."),
                     "first_seen": m.get("first_seen") or ""})
    by_type = collections.defaultdict(list)
    for r in rows:
        by_type[r["file_type"]].append(r)
    found = [r for r in rows if r["level"] in ("threat", "suspicious")]
    times = sorted(r["ms"] for r in rows) or [0]
    summary = {
        "seconds": round(time.time() - started, 1),
        "bases": {"yara_rules": bases.BASES["rule_count"], "yara_error": bases.BASES["yara_error"],
                  "hashes_loaded": hashes_loaded, "hashes_used": not no_hashes},
        "all": summarize(rows),
        "by_type": {k: summarize(v) for k, v in sorted(by_type.items(), key=lambda kv: -len(kv[1]))},
        "by_reason": collections.Counter(reason_kind(t) for r in found for t in r["reasons"]).most_common(40),
        "ms_median": times[len(times) // 2], "ms_p95": times[int(len(times) * 0.95) - 1 if len(times) > 1 else 0],
    }
    out.write_text(json.dumps({"summary": summary, "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
