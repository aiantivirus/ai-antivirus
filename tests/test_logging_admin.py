"""FR-04: полная запись событий Windows — строго определённая операция службы. Реестр, auditpol и группа
подменены: проверяется, что именно будет сделано, без запроса Windows (UAC)."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aiav.core import logging_admin as la

GOOD = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def user_lookup(sid):
    return "ПК\\Иван", la.SID_TYPE_USER


class Ops:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail
        self.ops = {k: self._make(k) for k in ("reg", "run", "group")}

    def _make(self, kind):
        def op(*args):
            self.calls.append((kind, *args))
            if kind in self.fail:
                raise OSError("отказ " + kind)
        return op


class SidTests(unittest.TestCase):
    def test_only_plain_accounts(self):
        for bad in ("S-1-5-32-544", "S-1-5-18", "S-1-1-0", "", None, "Иван", f"{GOOD} & calc",
                    f'{GOOD}"; Add-LocalGroupMember', GOOD + "\n", "S-1-5-21-1-2-3"):
            with self.subTest(sid=bad), self.assertRaises(OSError):
                la.check_sid(bad, user_lookup)

    def test_group_sid_with_user_shape_refused(self):
        with self.assertRaises(OSError):
            la.check_sid(GOOD, lambda s: ("ПК\\группа", 4))  # SidTypeAlias

    def test_good_sid(self):
        self.assertEqual(la.check_sid(GOOD, user_lookup), "ПК\\Иван")

    def test_current_sid_from_token(self):
        sid = la.current_sid()
        self.assertRegex(sid, r"^S-1-5-")


class PlanTests(unittest.TestCase):
    def test_fixed_steps_no_shell_no_environment(self):
        env = {"USERNAME": "x' ; calc", "USERDOMAIN": "evil", "WINDIR": r"C:\evil", "SystemRoot": r"C:\evil",
               "PATH": r"C:\evil"}
        with patch.dict(os.environ, env):
            steps = la.plan(GOOD)
        self.assertEqual([s[0] for s in steps], ["reg", "reg", "run", "group"])
        self.assertEqual(steps[0][1:], (la.SBL_KEY, "EnableScriptBlockLogging"))
        self.assertEqual(steps[1][1:], (la.AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled"))
        argv = steps[2][1]
        self.assertEqual(Path(argv[0]).name.lower(), "auditpol.exe")
        self.assertEqual(Path(argv[0]).parent, Path(la.system32()))
        self.assertNotIn("evil", argv[0].lower())
        self.assertEqual(argv[1:], ["/set", f"/subcategory:{la.AUDIT_PROCESS_GUID}", "/success:enable"])
        self.assertEqual(steps[3], ("group", la.READERS_SID, GOOD))
        self.assertFalse(any("evil" in str(s) or "calc" in str(s) for s in steps))

    def test_enable_runs_exactly_the_plan(self):
        fake = Ops()
        rec = la.enable(GOOD, fake.ops, user_lookup)
        self.assertEqual(rec["account"], "ПК\\Иван")
        self.assertTrue(all(s["ok"] for s in rec["steps"]))
        self.assertEqual(fake.calls[0], ("reg", la.SBL_KEY, "EnableScriptBlockLogging"))
        self.assertEqual(fake.calls[2][0], "run")
        self.assertEqual(fake.calls[3], ("group", la.READERS_SID, GOOD))
        self.assertEqual(len(fake.calls), 4)

    def test_bad_sid_touches_nothing(self):
        fake = Ops()
        with self.assertRaises(OSError):
            la.control(["enable-logging", "S-1-5-32-544"], fake.ops, user_lookup)
        self.assertEqual(fake.calls, [])

    def test_one_failed_step_is_visible_and_others_run(self):
        fake = Ops(fail=("run",))
        rec = la.enable(GOOD, fake.ops, user_lookup)
        self.assertEqual(len(fake.calls), 4)
        self.assertEqual([s["ok"] for s in rec["steps"]], [True, True, False, True])
        with tempfile.TemporaryDirectory() as root:
            la.write_result(root, "ab" * 8, rec)
            self.assertFalse(la.read_result(root, "ab" * 8)["ok"])

    def test_unknown_or_extra_args_refused(self):
        fake = Ops()
        for args in (["enable-logging"], ["enable-logging", GOOD, "x"], ["disable-logging", GOOD], []):
            with self.subTest(args=args), self.assertRaises(OSError):
                la.control(args, fake.ops, user_lookup)
        self.assertEqual(fake.calls, [])


class ResultTests(unittest.TestCase):
    def test_round_trip_and_foreign_token(self):
        fake = Ops()
        rec = la.enable(GOOD, fake.ops, user_lookup)
        with tempfile.TemporaryDirectory() as root:
            la.write_result(root, "0123456789abcdef", rec)
            self.assertTrue(la.read_result(root, "0123456789abcdef")["ok"])
            self.assertIsNone(la.read_result(root, "fedcba9876543210"))
            la.write_result(root, "1111111111111111", error="папка данных небезопасна")
            res = la.read_result(root, "1111111111111111")
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "папка данных небезопасна")

    def test_concurrent_operations_keep_own_results(self):
        # Kimi: две операции с правами администратора одновременно — итог каждой в своём файле
        rec = la.enable(GOOD, Ops().ops, user_lookup)
        with tempfile.TemporaryDirectory() as root:
            la.write_result(root, "aaaaaaaaaaaaaaaa", rec)
            la.write_result(root, "bbbbbbbbbbbbbbbb", error="второе действие отказало")
            self.assertTrue(la.read_result(root, "aaaaaaaaaaaaaaaa")["ok"])
            self.assertFalse(la.read_result(root, "bbbbbbbbbbbbbbbb")["ok"])
            self.assertIsNone(la.read_result(root, "..\\..\\x"))
            with self.assertRaises(OSError):
                la.write_result(root, "..\\evil", rec)

    def test_auditpol_timeout_is_step_failure(self):
        # Kimi FR-04: зависший auditpol — отказ шага, остальные шаги выполняются, итог записывается
        import subprocess
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("auditpol", 60)):
            with self.assertRaises(OSError):
                la._run(["auditpol.exe"])
        fake = Ops()
        ops = dict(fake.ops, run=lambda argv: (_ for _ in ()).throw(subprocess.TimeoutExpired("auditpol", 60)))
        rec = la.enable(GOOD, ops, user_lookup)
        self.assertEqual([s["ok"] for s in rec["steps"]], [True, True, False, True])

    def test_window_no_longer_builds_shell_command(self):
        from aiav import compat as aiav
        self.assertFalse(hasattr(aiav, "enable_logging_command"))


if __name__ == "__main__":
    unittest.main()
