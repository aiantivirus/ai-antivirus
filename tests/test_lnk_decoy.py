# -*- coding: utf-8 -*-
"""Ярлык «фото.jpg.lnk» из «Недавних» ведёт на сам документ и не считается маскировкой. Ярлык с тем же именем,
внутри которого программа, команда, другая цель или аргументы, — по-прежнему «двойное расширение»
(рецензия 0.2.7, P1 №1–2: разбор структуры ярлыка, только папка Recent; NGen — только в настоящей папке Windows)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiav import compat as aiav

DECOY = "двойное расширение: программа выдаёт себя за документ"


def build_lnk(target, name=None, rel=None, args=None, env=None, pad=0):
    """Ярлык по MS-SHLLINK: IDList с одним элементом (длинное имя), LinkInfo с локальным путём, строки и блоки."""
    name = target.rsplit("\\", 1)[-1] if name is None else name
    flags = 0x1 | 0x2 | 0x80
    body = b"\x32\x00" + b"\x00" * 12 + name.encode("utf-16-le") + b"\x00\x00"
    item = struct.pack("<H", len(body) + 2) + body
    idlist = struct.pack("<H", len(item) + 2) + item + b"\x00\x00"
    base = target.encode("cp1251") + b"\x00"
    hsize = 0x1C
    info = struct.pack("<7I", hsize + len(base) + 1, hsize, 1, 0, hsize, 0, hsize + len(base)) + base + b"\x00"
    strings = b""
    if rel is not None:
        flags |= 0x8
        strings += struct.pack("<H", len(rel)) + rel.encode("utf-16-le")
    if args is not None:
        flags |= 0x20
        strings += struct.pack("<H", len(args)) + args.encode("utf-16-le")
    extra = b""
    if pad:
        extra += struct.pack("<2I", 8 + pad, 0xA0000009) + b"\x00" * pad  # блок свойств с отступом
    if env is not None:
        a = env.encode("cp1251")[:259].ljust(260, b"\x00")
        u = env.encode("utf-16-le")[:518].ljust(520, b"\x00")
        extra += struct.pack("<2I", 0x314, 0xA0000001) + a + u
    head = b"L\x00\x00\x00" + b"\x01\x14\x02\x00" + b"\x00" * 12 + struct.pack("<I", flags) + b"\x00" * 52
    return head + idlist + info + strings + extra + b"\x00\x00\x00\x00"


class LnkDecoyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name) / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
        self.d.mkdir(parents=True)
        self.excl = mock.patch.object(aiav, "is_excluded", return_value=False)
        self.excl.start()

    def tearDown(self):
        self.excl.stop()
        self.tmp.cleanup()

    def put(self, name, body, where=None):
        p = (where or self.d) / name
        p.write_bytes(body)
        return p

    def test_recent_shortcut_to_document_is_not_decoy(self):
        p = self.put("photo.jpg.lnk", build_lnk("C:\\Users\\u\\Downloads\\photo.jpg",
                                                rel="..\\..\\..\\..\\..\\Downloads\\photo.jpg"))
        self.assertTrue(aiav.lnk_to_document(p))
        self.assertNotIn(DECOY, aiav.scan_file(p)["reasons"])

    def test_cyrillic_document_name(self):
        p = self.put("Лекция 1.docx.lnk", build_lnk("C:\\Users\\u\\Documents\\Лекция 1.docx"))
        self.assertTrue(aiav.lnk_to_document(p))

    def test_shortcut_running_a_program_stays_decoy(self):
        for kw in (dict(target="C:\\Windows\\System32\\cmd.exe", name="invoice.pdf"),
                   dict(target="C:\\Users\\u\\invoice.pdf", args="/c powershell -w hidden"),
                   dict(target="C:\\Users\\u\\invoice.pdf", args="x"),
                   dict(target="C:\\Users\\u\\invoice.pdf", env="%COMSPEC%")):
            p = self.put("invoice.pdf.lnk", build_lnk(**kw))
            self.assertFalse(aiav.lnk_to_document(p), kw)
            self.assertIn(DECOY, aiav.scan_file(p)["reasons"])

    def test_targets_outside_the_list_stay_decoy(self):
        """.chm, .msc, .docm, .xll, .url, второй .lnk рядом с именем документа — не документ."""
        for ext in (".chm", ".msc", ".docm", ".xll", ".url", ".appref-ms", ".settingcontent-ms", ".iso", ".lnk"):
            p = self.put("invoice.pdf.lnk", build_lnk("C:\\Users\\u\\invoice.pdf" + ext))
            self.assertFalse(aiav.lnk_to_document(p), ext)
            p = self.put("invoice.pdf.lnk", build_lnk("C:\\Users\\u\\invoice.pdf", name="invoice.pdf" + ext))
            self.assertFalse(aiav.lnk_to_document(p), "IDList " + ext)

    def test_hidden_target_and_padding(self):
        """Цель в блоке переменных окружения и ярлык больше 64 КБ — находка."""
        p = self.put("invoice.pdf.lnk", build_lnk("C:\\Users\\u\\invoice.pdf", env="C:\\Windows\\System32\\x.pdf.exe"))
        self.assertFalse(aiav.lnk_to_document(p))
        p = self.put("invoice.pdf.lnk", build_lnk("C:\\Users\\u\\invoice.pdf", pad=70000))
        self.assertFalse(aiav.lnk_to_document(p))

    def test_only_in_recent(self):
        down = Path(self.tmp.name) / "Downloads"
        down.mkdir()
        p = self.put("photo.jpg.lnk", build_lnk("C:\\Users\\u\\Downloads\\photo.jpg"), where=down)
        self.assertFalse(aiav.lnk_to_document(p))
        self.assertIn(DECOY, aiav.scan_file(p)["reasons"])

    def test_shortcut_without_document_name_stays_decoy(self):
        p = self.put("photo.jpg.lnk", build_lnk("C:\\Users\\u\\Downloads\\other.jpg"))
        self.assertFalse(aiav.lnk_to_document(p))

    def test_not_a_real_shortcut_stays_decoy(self):
        p = self.put("photo.jpg.lnk", b"MZ" + b"\x00" * 70 + "C:\\Users\\u\\photo.jpg".encode("utf-16-le"))
        self.assertFalse(aiav.lnk_to_document(p))
        self.assertIn(DECOY, aiav.scan_file(p)["reasons"])

    def test_empty_shortcut_runs_nothing(self):
        p = self.put("note.txt.lnk", b"")
        self.assertTrue(aiav.lnk_to_document(p))
        self.assertNotIn(DECOY, aiav.scan_file(p)["reasons"])

    def test_other_extensions_untouched(self):
        p = self.put("photo.jpg.exe", b"MZ" + b"\x00" * 100)
        self.assertFalse(aiav.lnk_to_document(p))


class NgenTests(unittest.TestCase):
    TAIL = "assembly\\NativeImages_v4.0.30319_64\\System.Textdf40403d#\\5c253f5402391511ff03410347599038\\" \
           "System.Text.Encoding.CodePages.ni.dll"

    def setUp(self):
        self.enterContext(mock.patch.dict(aiav._sysdirs, win="c:\\windows", progs=("c:\\program files",),
                                          pf="C:\\Program Files"))

    def test_ngen_path_and_owner(self):
        from aiav.core import acl
        with mock.patch.object(acl, "owner", return_value="S-1-5-18"):
            self.assertTrue(aiav.is_ngen("C:\\Windows\\" + self.TAIL))
            for bad in ("C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\x\\evil.dll",
                        "C:\\Users\\u\\Windows\\" + self.TAIL,
                        "E:\\Windows\\" + self.TAIL,  # смонтированный ISO или флешка
                        "D:\\Windows\\" + self.TAIL,
                        "C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\a\\" + "0" * 32 + "\\a.exe",
                        "C:\\Windows\\Temp\\NativeImages_v4.0.30319_64\\a\\" + "0" * 32 + "\\a.ni.dll"):
                self.assertFalse(aiav.is_ngen(bad), bad)
        with mock.patch.object(acl, "owner", return_value="S-1-5-21-1-2-3-1001"):  # файл обычного пользователя
            self.assertFalse(aiav.is_ngen("C:\\Windows\\" + self.TAIL))

    def test_system_folder_only_on_real_windows(self):
        self.assertEqual(aiav.place_of("C:\\Windows\\System32\\a.exe"), "системная папка Windows")
        self.assertNotEqual(aiav.place_of("E:\\Windows\\System32\\evil.exe"), "системная папка Windows")
        self.assertEqual(aiav.place_of("E:\\Program Files\\x.exe"), "другая папка")
        self.assertEqual(aiav.place_of("C:\\Program Files\\x.exe"), "Program Files")


if __name__ == "__main__":
    unittest.main()
