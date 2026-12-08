# -*- coding: utf-8 -*-
"""Сводка находок службы для разбора шума: что она наловила, по каким причинам и что повторяется.

  python noise_report.py [часов]   — по умолчанию за 24 часа

Читает находки по каналу службы (как окно), ничего не меняет. Учебные файлы собственных проверок не считаются.
"""
import collections
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # корень репозитория: пакет aiav
from aiav.core import svcclient  # noqa: E402

LAB = ("selftest", "aiav-test-", "aiav-click-", "aiav-lab-", "link-test-")


def main():
    hours = float(sys.argv[1]) if len(sys.argv) > 1 else 24
    since_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - hours * 3600))
    st = svcclient.call("status")
    rows, since = [], 0
    while True:
        r = svcclient.call("findings", since=since)
        if not r["rows"]:
            break
        rows += r["rows"]
        since = r["last"]
    total = len(rows)
    rows = [x for x in rows if x.get("time", "") >= since_time]
    # метка учебного случая бывает в пути файла или в командной строке процесса (запуски PowerShell из проверок)
    lab = [x for x in rows if any(m in (str(x.get("path", "")) + " " + str(x.get("text", ""))).lower() for m in LAB)]
    real = [x for x in rows if x not in lab]
    print(f"Служба {st['version']}, работает с {st['started']}; слежение {'включено' if st['watch'] else 'ВЫКЛЮЧЕНО'}; "
          f"датчики: {st['sensors']}")
    print(f"Находок всего в базе службы: {total}; за {hours:g} ч: {len(rows)}, из них учебных {len(lab)}, настоящих {len(real)}.")
    for title, key in (("По источнику", lambda x: x.get("source", "?")), ("По уровню", lambda x: x.get("level", "?"))):
        print(title + ": " + ", ".join(f"{k} — {n}" for k, n in collections.Counter(map(key, real)).most_common()))
    print("По причинам:")
    for reason, n in collections.Counter(t for x in real for t in x.get("reasons", [])).most_common(15):
        print(f"  {n:4}  {reason}")
    print("По папкам (верхние два уровня):")
    for folder, n in collections.Counter("\\".join(x.get("path", "").split("\\")[:3]) for x in real).most_common(12):
        print(f"  {n:4}  {folder}")
    print("Сами находки:")
    for x in real[-60:]:
        print(f"  {x.get('time', '')[5:16]} {x.get('source', '?'):8} {x.get('level', '?'):10} {x.get('score', '')!s:3} "
              f"{x.get('path', '')[:110]} | {'; '.join(x.get('reasons', []))[:140]}")


if __name__ == "__main__":
    try:
        main()
    except OSError as e:
        sys.exit(f"Служба не ответила: {e}")
