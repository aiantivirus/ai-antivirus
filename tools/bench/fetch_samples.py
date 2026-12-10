# -*- coding: utf-8 -*-
"""Загрузка свежих образцов MalwareBazaar для замера обнаружения. ТОЛЬКО для изолированной тестовой машины.

  python fetch_samples.py <папка> <файл с ключом abuse.ch> [--types exe,dll,ps1,…] [--per-type N] [--days D] [--max-mb M]
                          [--since "ГГГГ-ММ-ДД ЧЧ:ММ:СС"] [--exclude <meta.json другого набора>] [--refill]

--since и --exclude собирают отложенный набор: только образцы, появившиеся после прошлого набора и не вошедшие в него
(правила и модель их не видели).

Образцы остаются в архивах с паролем (как их отдаёт сервер) в <папка>/zips — в таком виде они не запускаются и не
читаются антивирусами. Распаковка — отдельным шагом (extract_samples.ps1), когда сеть машины уже выключена.
Файл с ключом удаляется сразу после чтения; ключ не печатается и в meta.json не попадает. Только стандартная
библиотека: скрипт работает на чистой машине. Запускать образцы нельзя — стенд их только сканирует.
"""
import datetime
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://mb-api.abuse.ch/api/v1/"
TYPES = "exe,dll,msi,ps1,js,vbs,bat,lnk,hta,docx,xlsx,doc,xls,iso,zip"


def call(key, fields, timeout=120):
    req = urllib.request.Request(API, data=urllib.parse.urlencode(fields).encode(),
                                 headers={"Auth-Key": key, "User-Agent": "sample-bench/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def opt(args, name, default):
    if name in args:
        i = args.index(name)
        v = args[i + 1]
        del args[i:i + 2]
        return v
    return default


def main():
    args = sys.argv[1:]
    types = opt(args, "--types", TYPES).split(",")
    per_type = int(opt(args, "--per-type", "60"))
    days = float(opt(args, "--days", "14"))
    max_mb = float(opt(args, "--max-mb", "25"))
    after = opt(args, "--since", "")
    exclude = opt(args, "--exclude", "")
    if len([x for x in args if x != "--refill"]) != 2:
        sys.exit(__doc__)
    root, key_file = Path(args[0]), Path(args[1])
    key = key_file.read_text(encoding="utf-8").strip()
    key_file.unlink()
    zips = root / "zips"
    zips.mkdir(parents=True, exist_ok=True)
    meta_path = root / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig")) if meta_path.exists() else []
    have = {m["sha256"] for m in meta}
    if exclude:
        have |= {m["sha256"] for m in json.loads(Path(exclude).read_text(encoding="utf-8-sig"))}
    if "--refill" in args:
        # rebuild a set from its meta.json on a fresh machine: download every listed sample that has no archive yet
        args.remove("--refill")
        miss = [m for m in meta if not (zips / f"{m['sha256']}.zip").exists()]
        for m in miss:
            try:
                blob = call(key, {"query": "get_file", "sha256_hash": m["sha256"]}, timeout=300)
            except Exception as e:
                print(f"{m['sha256'][:12]} не скачан: {type(e).__name__}")
                continue
            if blob[:2] == b"PK":
                (zips / f"{m['sha256']}.zip").write_bytes(blob)
            time.sleep(0.2)
        print(f"дозагрузка по meta.json: {sum((zips / (m['sha256'] + '.zip')).exists() for m in meta)} из {len(meta)}")
    since = datetime.datetime.utcnow() - datetime.timedelta(days=days)
    if after:
        since = max(since, datetime.datetime.strptime(after, "%Y-%m-%d %H:%M:%S") + datetime.timedelta(seconds=1))
    for ft in types:
        try:
            listing = json.loads(call(key, {"query": "get_file_type", "file_type": ft, "limit": "1000"}))
        except Exception as e:
            print(f"{ft}: список не получен: {type(e).__name__}")
            continue
        rows = listing.get("data") or []
        if not isinstance(rows, list):
            print(f"{ft}: {listing.get('query_status')}")
            continue
        got = 0
        for row in rows:
            if got >= per_type:
                break
            sha = (row.get("sha256_hash") or "").lower()
            try:
                seen = datetime.datetime.strptime(row.get("first_seen", ""), "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            if not sha or sha in have or seen < since or int(row.get("file_size") or 0) > max_mb * (1 << 20):
                continue
            try:
                blob = call(key, {"query": "get_file", "sha256_hash": sha}, timeout=300)
            except Exception as e:
                print(f"{ft}: {sha[:12]} не скачан: {type(e).__name__}")
                continue
            if blob[:2] != b"PK":
                continue
            (zips / f"{sha}.zip").write_bytes(blob)
            meta.append({"sha256": sha, "file_type": ft, "first_seen": row.get("first_seen"),
                         "signature": row.get("signature"), "file_name": row.get("file_name"),
                         "file_size": row.get("file_size"), "tags": row.get("tags")})
            have.add(sha)
            got += 1
            time.sleep(0.2)
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{ft}: скачано {got} из {len(rows)} в списке")
    print(f"всего в наборе: {len(meta)}")


if __name__ == "__main__":
    main()
