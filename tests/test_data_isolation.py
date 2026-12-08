"""A13: тесты не пишут в настоящую папку данных окна (журнал, настройки, карантин)."""
import ast
import os
from pathlib import Path
import unittest

import tests  # noqa: F401  обвязка: папка данных — временная
from aiav.core import paths

HERE = Path(__file__).resolve().parent


def real_dirs():
    out = [Path("D:/ai-antivirus-data"), Path(os.environ.get("LOCALAPPDATA", ".")) / "ai-antivirus"]
    return [p.resolve() for p in out]


class DataIsolationTests(unittest.TestCase):
    def test_engine_data_is_not_the_real_folder(self):
        data = Path(paths.DATA).resolve()
        for real in real_dirs():
            self.assertNotEqual(data, real, "paths.DATA указывает на настоящую папку данных")
            self.assertNotIn(real, data.parents, "paths.DATA лежит внутри настоящей папки данных")

    def test_every_test_module_imports_the_harness(self):
        """Без «import tests» первым в файле движок при запуске одного файла или через discover может
        загрузиться с настоящей папкой данных."""
        for f in sorted(HERE.glob("test_*.py")):
            tree = ast.parse(f.read_text(encoding="utf-8-sig"))
            names = {a.name for n in tree.body if isinstance(n, ast.Import) for a in n.names}
            names |= {n.module for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "tests"}
            self.assertIn("tests", names, f"{f.name}: нет «import tests» на верхнем уровне")


if __name__ == "__main__":
    unittest.main()
