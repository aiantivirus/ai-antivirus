"""Окно AI Antivirus: запуск из исходников и точка сборки AIAntivirus.exe (build.ps1).

    python run_window.py [--watch | --selftest | --clicktest | --uitest | --explain <файл> | --update]
"""
from aiav.window.main import main

if __name__ == "__main__":
    main()
