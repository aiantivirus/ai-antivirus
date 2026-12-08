# -*- coding: utf-8 -*-
"""Широкая проверка машины без окна: что сканер назвал бы находкой на настоящих файлах. Для разбора ложных тревог.

  python tools/wide_scan.py <итог.json> [--minutes N] <папка> [<папка> …]

Ничего не меняет и не переносит: только читает файлы и пишет итог в <итог.json>. Журнал и настройки окна не
трогает (своя временная папка данных, если AIAV_DATA не задана) — поэтому исключения человека здесь НЕ действуют:
видно, что дают сами правила. Базы (YARA и хэши) берутся из папки установленной службы, если она есть.
Время делится между папками поровну; что не успело — в итоге помечено «не дошли». Приоритет процесса понижен.
"""
import collections
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # корень репозитория: пакет aiav
if not os.environ.get("AIAV_DATA"):
    os.environ["AIAV_DATA"] = tempfile.mkdtemp(prefix="aiav-wide-scan-")

from aiav.core import bases, rules, scan, svcclient  # noqa: E402


def reason_kind(text):
    """Причина без подробностей: «YARA: имя_правила (…)» → «YARA: имя_правила», остальное — до двоеточия."""
    if text.startswith("YARA"):
        return text.split("(")[0].strip()[:80]
    return text.split(":")[0].strip()[:80]


def main():
    args = sys.argv[1:]
    minutes = 10.0
    if "--minutes" in args:
        i = args.index("--minutes")
        minutes = float(args[i + 1])
        del args[i:i + 2]
    if len(args) < 2:
        sys.exit(__doc__)
    out, roots = Path(args[0]), [Path(a) for a in args[1:]]
    try:
        import psutil
        psutil.Process().nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    except Exception:
        pass
    svc_root = svcclient.reg_value("DataDir")
    if svc_root and (Path(svc_root) / "rules").is_dir():
        bases.use_bases(svc_root, shared=True)
    else:
        bases.load_bases()
    rules.load_bad_hashes()
    started = time.time()
    end = started + minutes * 60
    found, per_root, by_ext = [], [], collections.Counter()
    for n, root in enumerate(roots):
        share_end = min(end, time.time() + (end - time.time()) / (len(roots) - n))
        files = scanned = errors = 0
        done = True
        for f in scan.iter_files([root]):
            if time.time() > share_end:
                done = False
                break
            files += 1
            if f.suffix.lower() not in rules.SCAN_EXT and f.name.count(".") < 2:
                continue
            r = scan.scan_file(f)
            if r["level"] == "error":
                errors += 1
                continue
            scanned += 1
            by_ext[f.suffix.lower()] += 1
            if scan.is_finding(r):
                try:
                    size = f.stat().st_size
                except OSError:
                    size = -1
                found.append({"path": r["path"], "level": r["level"], "score": r["score"], "reasons": r["reasons"],
                              "facts": r.get("facts", []), "sha256": r["sha256"], "size": size})
        per_root.append({"root": str(root), "files": files, "scanned": scanned, "errors": errors, "complete": done})
    reasons = collections.Counter(reason_kind(t) for r in found for t in r["reasons"])
    combos = collections.Counter(" + ".join(sorted(reason_kind(t) for t in r["reasons"])) for r in found)
    summary = {
        "seconds": round(time.time() - started, 1),
        "bases": {"yara_rules": bases.BASES["rule_count"], "yara_error": bases.BASES["yara_error"],
                  "hashes": len(bases.BASES["hashes"]) // 32},
        "roots": per_root,
        "findings": {"threat": sum(r["level"] == "threat" for r in found),
                     "suspicious": sum(r["level"] == "suspicious" for r in found)},
        "by_reason": reasons.most_common(40),
        "by_combination": combos.most_common(40),
        "scanned_by_ext": by_ext.most_common(15),
    }
    out.write_text(json.dumps({"summary": summary, "found": found}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
