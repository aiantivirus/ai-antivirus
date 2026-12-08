# -*- coding: utf-8 -*-
"""Version resource for the PyInstaller builds (PyInstaller --version-file).

    python tools/version_info.py <out file> <exe name without .exe> <description>

Every signed binary must carry the same product name and product version (SignPath Foundation rules, see
CODE_SIGNING_POLICY.md): product name "AI Antivirus", product version = aiav/version.py VERSION.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aiav.version import VERSION  # noqa: E402

PRODUCT = "AI Antivirus"
COMPANY = "AI Antivirus Team"
COPYRIGHT = "Copyright (C) 2026 AI Antivirus Team. License: GPL-3.0"


def numeric(version):
    """'0.3.0' or '0.2.17 beta' -> (0, 3, 0, 0): the fixed part of a version resource takes four numbers."""
    nums = [int(x) for x in re.findall(r"\d+", version)[:4]]
    return tuple(nums + [0] * (4 - len(nums)))


def render(name, description, version=VERSION):
    n = numeric(version)
    strings = [("CompanyName", COMPANY), ("FileDescription", description), ("FileVersion", version),
               ("InternalName", name), ("LegalCopyright", COPYRIGHT), ("OriginalFilename", name + ".exe"),
               ("ProductName", PRODUCT), ("ProductVersion", version)]
    table = ",\n        ".join(f"StringStruct({k!r}, {v!r})" for k, v in strings)
    return f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(filevers={n}, prodvers={n}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1,
                    subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
        {table}])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3:
        print(__doc__)
        return 2
    out, name, description = argv
    Path(out).write_text(render(name, description), encoding="utf-8")
    print(f"{out}: {name}.exe, {PRODUCT} {VERSION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
