"""A10: в clicktest.run нет вложенного «import winreg» — иначе имя winreg локально для всей функции и блок finally
падает с UnboundLocalError, если сбой случился до импорта. Сама проверка окна здесь не запускается."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import ast
import unittest
from pathlib import Path

from aiav.checks import clicktest

SRC = Path(clicktest.__file__)


class ClicktestStaticTests(unittest.TestCase):
    def test_winreg_imported_at_module_level_only(self):
        tree = ast.parse(SRC.read_text(encoding="utf-8-sig"))
        top = [n for n in tree.body if isinstance(n, ast.Import) and any(a.name == "winreg" for a in n.names)]
        self.assertTrue(top, "winreg не импортирован на верхнем уровне clicktest.py")
        run = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run")
        nested = [n.lineno for n in ast.walk(run)
                  if isinstance(n, ast.Import) and any(a.name == "winreg" for a in n.names)
                  or isinstance(n, ast.ImportFrom) and n.module == "winreg"]
        self.assertEqual(nested, [], f"вложенный import winreg в run, строки {nested}")


if __name__ == "__main__":
    unittest.main()
