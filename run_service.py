"""Служба AI Antivirus: точка сборки AIAntivirusService.exe (build.ps1) и отладочный запуск из исходников.

    python run_service.py --debug      (нужны переменные AIAV_SERVICE_DIR и AIAV_PIPE; так запускает tools/svc_check.py)
    AIAntivirusService.exe --service | --install [--from <папка>] [--quiet] | --remove | --control <действие>
"""
from aiav.service.svc_main import main

if __name__ == "__main__":
    main()
