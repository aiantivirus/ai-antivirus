"""FR-03: возврат автозагрузки по проверенной квитанции. Реестр и Планировщик подменены: проверяется, что
чужая, изменённая, конфликтующая и повреждённая квитанция отклоняется до обращения к ним."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aiav.core import autorun_admin as aa


class Fake:
    """Подменный реестр HKLM и Планировщик с журналом обращений на запись."""

    def __init__(self):
        self.reg = {}
        self.tasks = {"\\Vendor\\Update": [False, b"<Actions><Exec>a.exe</Exec></Actions>"]}
        self.writes = []

    def reg_read(self, view, sub, name):
        return self.reg.get((view, sub, name))

    def set_value(self, view, sub, name, data, typ):
        self.writes.append(("reg", name))
        self.reg[(view, sub, name)] = (data, typ)

    def schtasks(self, *args):
        tn = args[2]
        if tn not in self.tasks:
            return 1, b""
        if args[0] == "/query":
            on, actions = self.tasks[tn]
            body = b"<Settings><Enabled>" + (b"true" if on else b"false") + b"</Enabled></Settings>" + actions
            return 0, body
        self.writes.append(("task", tn))
        self.tasks[tn][0] = args[3] == "/enable"
        return 0, b""


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fake = Fake()
        self.enterContext(patch.object(aa, "reg_read", side_effect=self.fake.reg_read))

    def receipt(self, **over):
        ident = aa.reg_ident(64, "Run", "Vendor")
        rec = {"id": "20261203-230000-" + hashlib.sha256(ident.encode()).hexdigest()[:8], "kind": "reg", "view": 64,
               "sub": "Run", "name": "Vendor", "data": '"C:\\Program Files\\Vendor\\v.exe" /tray',
               "type": 1, "ident": ident, "time": "2026-12-03 23:00:00"}
        rec.update(over)
        folder = aa.receipts(self.root)
        (folder / (rec["id"] + ".json")).write_text(json.dumps(rec), encoding="utf-8")
        return rec

    def restore(self, rid):
        """aa.on с подменённой записью в реестр; возвращает текст отказа или None."""
        class Key:
            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

        with patch.object(aa, "_key", return_value=Key()), \
                patch.object(aa.winreg, "SetValueEx",
                             side_effect=lambda k, name, _, typ, data: self.fake.set_value(64, "Run", name, data, typ)):
            try:
                aa.on(self.root, rid, run=self.fake.schtasks)
            except OSError as e:
                return str(e)

    def test_own_receipt_restores_exact_value(self):
        rec = self.receipt()
        self.assertIsNone(self.restore(rec["id"]))
        self.assertEqual(self.fake.reg[(64, "Run", "Vendor")], (rec["data"], 1))
        self.assertFalse((self.root / aa.FOLDER / (rec["id"] + ".json")).exists())

    def test_rejected_before_any_write(self):
        cases = {
            "чужая (номер от другой записи)": dict(id="20261203-230000-deadbeef"),
            "изменена цель": dict(name="Evil"),
            "изменён раздел": dict(sub="Winlogon"),
            "неизвестный вид": dict(kind="service"),
            "необычный тип": dict(type=7),
            "Защитник": dict(data="C:\\Program Files\\Windows Defender\\MSASCuiL.exe"),
        }
        for label, over in cases.items():
            rec = self.receipt(**over)
            self.assertIsNotNone(self.restore(rec["id"]), label)
        self.assertEqual(self.fake.writes, [])

    def test_damaged_and_missing_receipt(self):
        rec = self.receipt()
        (self.root / aa.FOLDER / (rec["id"] + ".json")).write_text("{не json", encoding="utf-8")
        self.assertIn("не читается", self.restore(rec["id"]))
        self.assertIn("нет", self.restore("20261203-230001-00000000"))
        self.assertIn("номер", self.restore("..\\..\\x"))
        self.assertEqual(self.fake.writes, [])

    def test_conflict_keeps_present_value(self):
        rec = self.receipt()
        self.fake.reg[(64, "Run", "Vendor")] = ("other.exe", 1)
        self.assertIn("другая запись", self.restore(rec["id"]))
        self.assertEqual(self.fake.reg[(64, "Run", "Vendor")], ("other.exe", 1))
        self.assertTrue((self.root / aa.FOLDER / (rec["id"] + ".json")).exists())

    def test_task_changed_while_off_is_refused(self):
        tn = "\\Vendor\\Update"
        on, sha = aa.task_state(tn, self.fake.schtasks)
        ident = aa.task_ident(tn)
        rid = "20261203-230000-" + hashlib.sha256(ident.encode()).hexdigest()[:8]
        rec = {"id": rid, "kind": "task", "tn": tn, "actions": sha, "ident": ident}
        (aa.receipts(self.root) / (rid + ".json")).write_text(json.dumps(rec), encoding="utf-8")
        self.fake.tasks[tn][1] = b"<Actions><Exec>evil.exe</Exec></Actions>"
        self.assertIn("изменили", self.restore(rid))
        self.assertEqual(self.fake.writes, [])
        self.fake.tasks[tn][1] = b"<Actions><Exec>a.exe</Exec></Actions>"
        self.assertIsNone(self.restore(rid))
        self.assertEqual(self.fake.tasks[tn][0], True)

    def test_partial_disable_keeps_receipt(self):
        # Kimi FR-03: schtasks вернул ошибку, но задача фактически выключена — квитанция остаётся, возврат работает
        tn = "\\Vendor\\Update"
        self.fake.tasks[tn][0] = True

        def noisy(*args):
            code, out = self.fake.schtasks(*args)
            return (1 if args[0] == "/change" else code), out
        rec = aa.off_task(self.root, tn, run=noisy)
        self.assertFalse(self.fake.tasks[tn][0])
        self.assertTrue((self.root / aa.FOLDER / (rec["id"] + ".json")).exists())
        aa.on(self.root, rec["id"], run=noisy)  # и включение решает по факту, а не по коду schtasks
        self.assertTrue(self.fake.tasks[tn][0])

    def test_results_are_per_operation(self):
        aa.write_result(self.root, "aaaaaaaaaaaaaaaa", {"id": "20261203-230000-00000000"})
        aa.write_result(self.root, "bbbbbbbbbbbbbbbb", error="отказ")
        self.assertTrue(aa.read_result(self.root, "aaaaaaaaaaaaaaaa")["ok"])
        self.assertFalse(aa.read_result(self.root, "bbbbbbbbbbbbbbbb")["ok"])
        self.assertEqual(list((self.root / aa.FOLDER).glob("*.tmp")), [])

    def test_windows_task_never_touched(self):
        with self.assertRaises(OSError):
            aa.off_task(self.root, "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", run=self.fake.schtasks)
        with self.assertRaises(OSError):
            aa.control(self.root, ["autorun-off", "reg", "64", "Winlogon", "Shell"])
        self.assertEqual(self.fake.writes, [])


class WindowListTests(unittest.TestCase):
    """Окно перепроверяет запись списка убранных так же строго, как при отключении."""

    def test_window_rejects_forged_rows(self):
        from aiav import compat as aiav
        ident = "reg|hklm|run|vendor"
        base = {"id": "20261203-230000-" + hashlib.sha256(ident.encode()).hexdigest()[:8], "kind": "reg",
                "root": "HKLM", "view": 64, "sub": "Run", "name": "Vendor", "ident": ident,
                "key": "Реестр HKLM\\Run\\Vendor", "value": "v.exe"}
        with self.assertRaisesRegex(OSError, "квитанции"):
            aiav._autorun_check(dict(base, data="evil.exe", type=1))
        with self.assertRaisesRegex(OSError, "изменена"):
            aiav._autorun_check(dict(base, receipt=base["id"], key="Реестр HKLM\\Run\\Other"))
        with self.assertRaisesRegex(OSError, "неизвестный"):
            aiav._autorun_check(dict(base, kind="service"))
        self.assertEqual(aiav._autorun_check(dict(base, receipt=base["id"]))["name"], "Vendor")


if __name__ == "__main__":
    unittest.main()
