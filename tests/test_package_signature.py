import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import base64
import ctypes
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiav.core import places, signature


def _store_package():
    """Папка установленного приложения из Магазина с файлами подписи и программой из карты блоков, или None."""
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "(Get-AppxPackage -PackageTypeFilter Main | ? { $_.SignatureKind -eq 'Store' })"
                              ".InstallLocation"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        root = line.strip()
        if "\\windowsapps\\" not in root.lower():
            continue
        try:
            xml = Path(root, "AppxBlockMap.xml").read_bytes()
            Path(root, "AppxSignature.p7x").stat()
        except OSError:
            continue
        for name, (size, hashes) in signature.blockmap_files(xml).items():
            path = os.path.join(root, name)
            if name.endswith((".dll", ".exe")) and len(hashes) >= 2 and os.path.isfile(path) and not _own_signature(path):
                return root, name
    return None


def _own_signature(path):
    """Встроенная подпись или каталог Windows: такой файл подписан и без пакета, для проверки он не годится."""
    info = signature._FILEINFO(ctypes.sizeof(signature._FILEINFO), path, None, None)
    return signature._verify_trust(1, info) or signature._catalog_signed(path)


class PackageSignatureTests(unittest.TestCase):
    """Файлы приложений из Магазина в WindowsApps подписаны пакетом: ложные тревоги «нет цифровой подписи» на GetHelp
    и Clipchamp (чистая машина, замер 3)."""

    @classmethod
    def setUpClass(cls):
        cls.found = _store_package()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.progs = self.root / "program files"
        signature._pkg_cache.clear()
        self.enterContext(mock.patch.object(places, "windows_dirs", lambda: {
            "win": "c:\\windows", "progs": (str(self.progs).lower(),), "pf": str(self.progs)}))

    def _copy_package(self):
        if not self.found:
            self.skipTest("на этой машине нет приложения из Магазина")
        src, name = self.found
        dst = self.progs / "WindowsApps" / Path(src).name
        (dst / name).parent.mkdir(parents=True, exist_ok=True)
        for part in ("AppxBlockMap.xml", "AppxSignature.p7x", name):
            shutil.copyfile(os.path.join(src, part), dst / part)
        return dst, dst / name

    def test_blockmap_and_blocks(self):
        data = os.urandom(150000)
        hashes = [hashlib.sha256(data[i:i + 65536]).digest() for i in range(0, len(data), 65536)]
        xml = ('<BlockMap><File Name="sub\\a.dll" Size="%d" LfhSize="40">%s'
               '<b4:FileHash Hash="AAAA"/></File><File Name="empty.txt" Size="0" LfhSize="40"/></BlockMap>' % (
                   len(data), "".join('<Block Hash="%s" Size="10"/>' % base64.b64encode(h).decode() for h in hashes)))
        files = signature.blockmap_files(xml.encode())
        self.assertEqual(files["sub\\a.dll"], (len(data), hashes))
        self.assertEqual(files["empty.txt"], (0, []))
        f = self.root / "a.dll"
        f.write_bytes(data)
        self.assertTrue(signature.file_matches_blocks(f, *files["sub\\a.dll"]))
        f.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.assertFalse(signature.file_matches_blocks(f, *files["sub\\a.dll"]))

    def test_package_root_only_inside_windowsapps(self):
        inside = self.progs / "WindowsApps" / "Pkg_1.0_x64__abc" / "x" / "a.dll"
        self.assertEqual(signature.package_root(inside),
                         (str(self.progs / "WindowsApps" / "Pkg_1.0_x64__abc"), "x\\a.dll"))
        self.assertIsNone(signature.package_root(self.root / "WindowsApps" / "Pkg" / "a.dll"))
        self.assertIsNone(signature.package_root(self.progs / "WindowsApps" / "a.dll"))

    def test_store_app_file_is_signed_by_package(self):
        _, f = self._copy_package()
        info = signature.signature_info(f)
        self.assertEqual((info["signed"], info["kind"]), (True, "package"))
        self.assertTrue(info["signer"])

    def test_changed_file_is_not_signed(self):
        _, f = self._copy_package()
        data = bytearray(f.read_bytes())
        data[70000] ^= 0xFF
        f.write_bytes(bytes(data))
        self.assertIs(signature.signature_info(f)["signed"], False)

    def test_changed_blockmap_breaks_signature(self):
        pkg, f = self._copy_package()
        bm = pkg / "AppxBlockMap.xml"
        bm.write_bytes(bm.read_bytes() + b" ")
        self.assertIs(signature.signature_info(f)["signed"], False)

    def test_broken_signature_is_not_trusted(self):
        pkg, f = self._copy_package()
        sig = pkg / "AppxSignature.p7x"
        data = bytearray(sig.read_bytes())
        # подписанное содержимое: хэш записей zip («AXPC»), сама карта блоков («AXBM») не тронута
        i = bytes(data).find(b"AXPC")
        self.assertGreater(i, 0)
        data[i + 4] ^= 0xFF
        sig.write_bytes(bytes(data))
        self.assertIs(signature.signature_info(f)["signed"], False)

    def test_same_package_outside_windowsapps_is_not_signed(self):
        pkg, f = self._copy_package()
        other = self.root / "elsewhere" / pkg.name
        shutil.copytree(pkg, other)
        self.assertIs(signature.signature_info(other / f.relative_to(pkg))["signed"], False)


if __name__ == "__main__":
    unittest.main()
