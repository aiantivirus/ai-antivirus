"""FR-08: рабочее окно не включает демо при запаздывании моста. Сама проверка — tests/ui_boot_check.js (Node)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
from pathlib import Path
import shutil
import subprocess
import unittest

NODE = shutil.which("node")


@unittest.skipUnless(NODE, "нет Node.js")
class UiBootTests(unittest.TestCase):
    def test_boot_lifecycle(self):
        script = Path(__file__).with_name("ui_boot_check.js")
        r = subprocess.run([NODE, str(script)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ui_boot: 7 из 7", r.stdout)


if __name__ == "__main__":
    unittest.main()
