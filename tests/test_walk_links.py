import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import itertools
import subprocess
import tempfile
import unittest
from pathlib import Path

from aiav.core import scan


class WalkLinksTests(unittest.TestCase):
    """Обход папок не идёт по junction: «Application Data» в профиле указывает на свою же папку, и замер 3 на чистой
    машине нашёл одни и те же два файла OneDrive по восемь раз."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "Local" / "App").mkdir(parents=True)
        (self.root / "Local" / "App" / "a.js").write_text("x")
        (self.root / "Local" / "b.txt").write_text("y")

    def _junction(self, link, target):
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        if r.returncode:
            self.skipTest("junction не создать")

    def test_junction_loop_is_walked_once(self):
        self._junction(self.root / "Local" / "Application Data", self.root / "Local")
        files = list(itertools.islice(scan.iter_files([self.root]), 500))
        self.assertEqual(sorted(p.name for p in files), ["a.js", "b.txt"])

    def test_junction_to_other_folder_is_not_followed(self):
        other = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (other / "c.exe").write_text("z")
        self._junction(self.root / "Local" / "link", other)
        self.assertEqual(sorted(p.name for p in scan.iter_files([self.root])), ["a.js", "b.txt"])

    def test_target_given_as_junction_is_still_checked(self):
        self._junction(self.root / "entry", self.root / "Local" / "App")
        self.assertEqual([p.name for p in scan.iter_files([self.root / "entry"])], ["a.js"])


if __name__ == "__main__":
    unittest.main()
