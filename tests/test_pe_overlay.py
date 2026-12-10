"""Энтропия программы считается по её образу PE, а не по архиву, приложенному установщиком."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
import struct
import tempfile
import unittest

from aiav.core import scan

PACKED = "упакован или зашифрован (высокая энтропия)"


def _pe(section, overlay=b""):
    """Минимальная программа: заголовок DOS, PE, одна секция с сырыми данными с 0x200, затем приложенные данные."""
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0x22)
    sec = struct.pack("<8sIIIIIIHHI", b".text", len(section), 0x1000, len(section), 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = bytes(dos) + pe + sec
    return hdr + b"\0" * (0x200 - len(hdr)) + section + overlay


class PeOverlayTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="aiav-overlay-")

    def _scan(self, data):
        path = os.path.join(self.dir, "lab-setup.exe")
        with open(path, "wb") as f:
            f.write(data)
        return scan.scan_file(path)

    def test_image_end_from_section_table(self):
        self.assertEqual(scan.pe_image_end(_pe(b"\x90" * 0x1000, os.urandom(5000))), 0x1200)
        self.assertIsNone(scan.pe_image_end(b"MZ" + b"\0" * 100))

    def test_installer_archive_overlay_is_not_packing(self):
        code = bytes(range(64)) * 128                       # 8 КБ кода с энтропией 6
        r = self._scan(_pe(code, b"7z\xbc\xaf\x27\x1c" + os.urandom(300000)))
        self.assertNotIn(PACKED, r["reasons"])

    def test_packed_image_still_reported(self):
        r = self._scan(_pe(os.urandom(64 * 1024), b"7z\xbc\xaf\x27\x1c" + os.urandom(1000)))
        self.assertIn(PACKED, r["reasons"])


if __name__ == "__main__":
    unittest.main()
