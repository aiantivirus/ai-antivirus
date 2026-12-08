# -*- coding: utf-8 -*-
"""Шаги сборки (FR-02): закрыть папки до PyInstaller, после — манифест комплекта службы.

    D:\\ai-antivirus-build\\venv\\Scripts\\python bundle.py --prepare <папка dist> <папка сборки>   (до PyInstaller)
    D:\\ai-antivirus-build\\venv\\Scripts\\python bundle.py [папка dist]                            (после)

Если dist к концу сборки открыта, манифест не пишется: файлы могли подменить, пока шла сборка.

Манифест dist\\AIAntivirusService\\bundle-manifest.json перечисляет каждый файл службы с контрольной суммой SHA-256
и сумму окна dist\\AIAntivirus.exe. Установщик сверяет по нему копию комплекта в защищённой промежуточной папке
до остановки службы: изменённый, лишний или недостающий файл — отказ. Папка dist закрывается так, что менять её
могут только владелец, система и администраторы (раньше — все вошедшие пользователи)."""
import json
import sys
import time
from pathlib import Path

from aiav.core import acl
from aiav.version import VERSION

MANIFEST = "bundle-manifest.json"
SERVICE_DIR, WINDOW_EXE = "AIAntivirusService", "AIAntivirus.exe"


def make_manifest(dist):
    dist = Path(dist)
    svc, window = dist / SERVICE_DIR, dist / WINDOW_EXE
    files = {}
    for p in sorted(svc.rglob("*")):
        if acl.is_link(p):
            raise RuntimeError(f"в комплекте ссылка: {p}")
        rel = p.relative_to(svc).as_posix()
        if p.is_file() and rel != MANIFEST:
            files[rel] = acl.file_sha(p)
    if not files or not window.is_file():
        raise RuntimeError(f"в {dist} нет собранного окна или службы")
    data = {"version": VERSION, "built": time.strftime("%Y-%m-%d %H:%M:%S"), "window": acl.file_sha(window),
            "service": files}
    (svc / MANIFEST).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return data


def prepare(dirs, me):
    """До PyInstaller (рецензия 0.2.7, P2 №9): папка dist и папка сборки (venv, промежуточные файлы, spec) закрыты
    раньше, чем в них появятся файлы комплекта. Иначе, пока идёт сборка, их мог бы подменить любой вошедший
    пользователь, а манифест потом честно записал бы суммы подменённых файлов. Возвращает список отказов."""
    bad = []
    for d in dirs:
        d = Path(d)
        try:
            if not d.exists():
                acl.make_private_dir(d, me)  # сразу закрытой, без промежутка
            why = "" if acl.owner_only(d, me) else acl.close_dir(d, me)
        except Exception as e:
            why = "не создана: " + str(e)[:120]
        if why:
            bad.append(f"{d}: {why}")
    return bad


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    me = acl.current_sid()
    if argv[:1] == ["--prepare"]:
        dirs = argv[1:] or [Path(__file__).resolve().parents[2] / "dist"]
        bad = prepare(dirs, me)
        for line in bad:
            print("НЕ закрыта до сборки: " + line)
        if not bad:
            print("до сборки закрыты: " + ", ".join(str(d) for d in dirs))
        return 1 if bad else 0
    dist = Path(argv[0] if argv else Path(__file__).resolve().parents[2] / "dist").resolve()
    if not acl.owner_only(dist, me):
        # папка была открыта во время сборки: суммам в манифесте верить нельзя, комплект не выпускаем
        print(f"папка {dist} была открыта во время сборки — манифест не записан. "
              "Соберите заново через build.ps1: он закрывает её до PyInstaller (bundle.py --prepare)")
        return 1
    data = make_manifest(dist)
    why = acl.close_dir(dist, me)  # с повторной проверкой: владелец и права после закрытия (FR-01, FR-02)
    print(f"манифест: {len(data['service'])} файлов службы, версия {data['version']}")
    print("папка сборки закрыта: только владелец, система и администраторы" if not why
          else "папка сборки НЕ закрыта: " + why)
    return 1 if why else 0


if __name__ == "__main__":
    sys.exit(main())
