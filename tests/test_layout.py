"""Границы пакета aiav (разрез 07.12.2026): кто кого может импортировать. Правила — AGENTS.md, раздел «Слои»."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD_FLAT = {"aiav.py", "webui", "service", "svc_main", "svcsetup", "svcclient", "acl", "bundle", "jsonstore", "labmarks",
            "autorun_admin", "logging_admin", "clicktest", "version"}
FORBIDDEN = {  # слой → чего он не импортирует, даже внутри функции
    "core": ("aiav.service", "aiav.window", "aiav.checks", "aiav.compat"),
    "service": ("aiav.window", "aiav.checks", "aiav.compat"),
    "window": ("aiav.compat",),
    "checks": ("aiav.compat",),
}


def imports(path):
    """Полные имена всего, что импортирует файл: «from aiav.core import scan» → aiav.core.scan."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield node.lineno, a.name
        elif isinstance(node, ast.ImportFrom):
            assert not node.level, f"{path}: относительный импорт — в проекте только полные имена (from aiav.core import …)"
            for a in node.names:
                yield node.lineno, f"{node.module}.{a.name}"


class LayoutTests(unittest.TestCase):
    def test_layers(self):
        bad = []
        for layer, banned in FORBIDDEN.items():
            for path in sorted((ROOT / "aiav" / layer).glob("*.py")):
                for line, name in imports(path):
                    if any(name == b or name.startswith(b + ".") for b in banned):
                        bad.append(f"{path.relative_to(ROOT)}:{line}: {layer} импортирует {name}")
        self.assertEqual(bad, [])

    def test_no_old_flat_modules(self):
        # старые имена верхнего уровня (import svcclient, import webui) после разреза не существуют
        bad = []
        for path in sorted(list((ROOT / "aiav").rglob("*.py")) + list((ROOT / "tools").glob("*.py"))):
            for line, name in imports(path):
                if name.split(".")[0] in OLD_FLAT:
                    bad.append(f"{path.relative_to(ROOT)}:{line}: {name}")
        self.assertEqual(bad, [])

    def test_installer_does_not_load_engine(self):
        # установщик и --control работают с правами администратора: движок (aiav.core.paths при импорте создаёт и
        # закрывает папку данных) в них не загружается
        code = ("import sys\nimport aiav.version, aiav.service.svc_main, aiav.service.svcsetup, aiav.service.bundle\n"
                "bad = sorted(m for m in sys.modules if m in ('aiav.core.paths', 'aiav.core.journal', 'aiav.core.scan'))\n"
                "sys.exit(', '.join(bad) or 0)")
        done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr.strip()), (0, ""))

    def test_entry_points_exist(self):
        for name in ("run_window.py", "run_service.py", "build.ps1", "AGENTS.md", "aiav/window/ui/index.html"):
            self.assertTrue((ROOT / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
