"""Запуск окна: автозапуск при входе, копия в Program Files, один экземпляр, значок."""
import ctypes
import os
import subprocess
import sys
import winreg
from ctypes import wintypes
from pathlib import Path

from aiav.core import journal, signature
from aiav.version import VERSION


def make_icon():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, 62, 62), radius=14, fill=(22, 104, 227, 255))
    d.polygon([(32, 11), (50, 18), (50, 33), (32, 54), (14, 33), (14, 18)], fill=(255, 255, 255, 255))
    d.line([(23, 31), (30, 39), (42, 24)], fill=(22, 104, 227, 255), width=5)
    return img


def single_instance():
    """True, если это единственная запущенная копия окна."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = wintypes.HANDLE
    single_instance.handle = k32.CreateMutexW(None, False, "Local\\AIAntivirusSingleInstance")
    return ctypes.get_last_error() != 183
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def installed_window():
    """Окно, поставленное установщиком службы в Program Files (0.2.11), если оно есть и его папка защищена.
    Иначе None."""
    from aiav.core import svcclient
    folder = svcclient.window_dir()
    if not folder:
        return None
    exe = Path(folder) / "AIAntivirus.exe"
    try:
        from aiav.service import svcsetup
        return exe if exe.is_file() and svcsetup.is_protected(folder) else None
    except Exception:
        return None


def autostart_command():
    """Автозапуск — окно из Program Files, если служба его поставила (сборка в dist не должна быть «живой»);
    иначе — эта программа."""
    if getattr(sys, "frozen", False):
        return f'"{installed_window() or sys.executable}" --watch'
    return f'"{sys.executable}" "{Path(__file__).resolve().parents[2] / "run_window.py"}" --watch'


def installed_version():
    """Версия установленной службы: её пишет установщик в раздел реестра, доступный на запись только администратору."""
    from aiav.core import svcclient
    return svcclient.reg_value("Version")


def older_than_installed():
    """Эта сборка старше установленной службы (0.2.10 из забытой dist при установленной 0.2.16)."""
    from aiav.service import svcsetup
    mine, have = svcsetup.version_tuple(VERSION), svcsetup.version_tuple(installed_version())
    return bool(mine and have and mine < have)


def hand_off_to_installed(argv=None):
    """Окно, запущенное не из Program Files (старая запись автозапуска, ярлык, release.py после сборки), передаёт
    работу поставленному там окну и выходит, если:
    - это та же сборка (та же SHA-256) и запуск со --watch;
    - эта сборка старше установленной службы и запуск обычный — со --watch или вовсе без ключей (ярлык). 08.12 окно
      0.2.10 из забытой dist открылось с ярлыка при службе 0.2.16 и предлагало поставить «свою» службу.
    Другая сборка не старше установленной — например, свежая из dist до установки — работает сама. Режимы проверки
    (--selftest, --clicktest и прочие ключи) не передаются. True — работа передана."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if not getattr(sys, "frozen", False):
        return False
    watch = "--watch" in argv
    plain = watch or not argv
    if not plain:
        return False
    exe = installed_window()
    if not exe or os.path.normcase(str(exe)) == os.path.normcase(sys.executable):
        return False
    try:
        same = signature._sha_file(exe) == signature._sha_file(sys.executable)
    except OSError:
        return False
    try:
        older = not same and older_than_installed()
    except Exception:
        older = False
    if not ((same and watch) or older):
        return False
    if older:
        journal.log("hand_off", why="сборка старше установленной службы", mine=VERSION, installed=installed_version(), to=str(exe))
    # другой запуск PyInstaller-программы из PyInstaller-программы: без унаследованной распаковки родителя
    try:
        subprocess.Popen([str(exe), *argv], cwd=str(exe.parent), close_fds=True,
                         env=dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1"))
    except OSError:  # копию в Program Files как раз меняет установщик, или запуск запрещён — работает эта (0.2.12)
        return False
    return True


def autostart_get():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            return winreg.QueryValueEx(k, "AIAntivirus")[0] == autostart_command()
    except OSError:
        return False


def autostart_set(on):
    """Меняется только по галочке, которую ставит человек."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, "AIAntivirus", 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(k, "AIAntivirus")
            except OSError:
                pass
    journal.log("autostart", on=on)
