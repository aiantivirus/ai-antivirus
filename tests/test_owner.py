import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ME = "S-1-5-21-1-2-3-1001"


class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(self.root / "data")}):
            from aiav import compat as aiav
        self.app = aiav
        self.enterContext(patch.object(aiav, "profiles",
                                       return_value=({ME: Path("C:/Users/alex")}, Path("C:/Users"))))

    def test_paths_and_registry_map_to_profile_owner(self):
        o = self.app.owner_of
        self.assertEqual(o("C:\\Users\\alex\\AppData\\x.ps1"), ME)
        self.assertEqual(o("Запуск: C:\\Users\\alex\\t.exe"), ME)
        self.assertEqual(o("Реестр HKU\\alex\\Run\\a"), ME)
        self.assertEqual(o("C:\\Users\\alexander\\x.ps1"), "?alexander")
        self.assertEqual(o("C:\\Users\\Public\\x.ps1"), "")
        self.assertEqual(o("C:\\ProgramData\\x.ps1"), "")
        self.assertEqual(o("Реестр HKLM\\Run\\a"), "")

    def test_event_owner_prefers_user_accounts(self):
        e = self.app.event_owner
        self.assertEqual(e({"SubjectUserSid": ME, "TargetUserSid": "S-1-0-0"}), ME)
        self.assertEqual(e({"SubjectUserSid": "S-1-5-18", "TargetUserSid": ME}), ME)
        self.assertEqual(e({"SubjectUserSid": "S-1-5-18", "TargetUserSid": "S-1-0-0"}), "")
        self.assertEqual(e({"_UserID": ME}), ME)

    def test_scriptblock_user_is_read_from_event_xml(self):
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
               "<TimeCreated SystemTime='2026-12-03T03:20:41.6030341Z'/><Security UserID='" + ME + "'/></System>"
               "<EventData><Data Name='ScriptBlockText'>x</Data></EventData></Event>")
        self.assertEqual(self.app.parse_events(xml)[0][1]["_UserID"], ME)
