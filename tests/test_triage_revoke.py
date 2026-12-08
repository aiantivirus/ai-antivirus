"""FR-10: выключение сортировки отзывает находки, отправка которых в облако ещё не началась. Фиктивный провайдер
задержан на первой находке; после выключения он не получает ни одного нового запроса, а отозванные находки сразу
показываются человеку без модели."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


class TriageRevokeTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.dict(os.environ, {"AIAV_DATA": str(root / "data")}):
            from aiav import compat as aiav
            from aiav.window import webui
        self.aiav = aiav
        self.real_explain = aiav.ai_explain
        self.provider = "openai"
        self.calls, self.records = [], []
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)
        self.enterContext(patch.object(aiav, "SETTINGS", root / "settings.json"))
        self.enterContext(patch.object(aiav, "ai_config", lambda: {"provider": self.provider}))
        self.enterContext(patch.object(aiav, "ai_explain", self.fake_provider))
        self.enterContext(patch.object(aiav, "log", lambda event, _time=None, **f: self.records.append((event, f))))
        aiav.save_settings(ai_triage=True)
        self.api = webui.Api()

    def fake_provider(self, finding, auto=False, gate=None):
        self.calls.append(finding["path"])
        self.gate.wait(10)  # медленный облачный провайдер: первая находка висит, пока тест не отпустит
        return {"verdict": "подозрительно", "risk": 3, "explain": "проверено моделью", "provider": "fake"}

    def found(self, n):
        return {"level": "suspicious", "path": f"C:/t/file{n}.ps1", "reasons": ["x"], "sha256": str(n) * 64}

    def shown(self):
        return [e["finding"] for e in list(self.api._events.queue) if e.get("type") == "watch_found"]

    def wait(self, cond, timeout=5):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.01)
        return False

    def test_turning_off_revokes_queued_findings(self):
        for n in range(3):
            self.assertEqual(self.api.deliver(self.found(n)), "triage")
        self.assertTrue(self.wait(lambda: len(self.calls) == 1))
        self.assertEqual(self.api.triage_set(False), {"triage": False})
        shown = self.shown()  # отозванные показаны сразу, не дожидаясь модели
        self.assertEqual([f["path"] for f in shown], ["C:/t/file1.ps1", "C:/t/file2.ps1"])
        self.assertTrue(all("ai" not in f for f in shown))
        self.gate.set()
        self.assertTrue(self.wait(lambda: len(self.shown()) == 3))
        time.sleep(0.1)
        self.assertEqual(self.calls, ["C:/t/file0.ps1"])  # после выключения провайдер не получил ни одного запроса
        revoked = [f["path"] for e, f in self.records if e == "triage" and f.get("level") == "revoked"]
        self.assertEqual(revoked, ["C:/t/file1.ps1", "C:/t/file2.ps1"])
        self.assertEqual(self.api.deliver(self.found(9)), "alert")  # новые находки идут человеку напрямую

    def test_consent_checked_before_each_send(self):
        self.api.deliver(self.found(0))
        self.assertTrue(self.wait(lambda: len(self.calls) == 1))
        self.api.deliver(self.found(1))
        self.provider = "local"  # облачный провайдер сменён на локальный, пока находка ждёт в очереди
        self.gate.set()
        self.assertTrue(self.wait(lambda: len(self.shown()) == 2))
        time.sleep(0.1)
        self.assertEqual(self.calls, ["C:/t/file0.ps1"])
        self.assertNotIn("ai", self.shown()[1])

    def test_revoked_between_check_and_send(self):
        # Kimi О10: рабочий поток уже прошёл первую сверку и готовит запрос, тут сортировку выключают —
        # последняя сверка перед сетью (gate) не пускает находку в облако, человек видит её без модели
        sent, ready, go = [], threading.Event(), threading.Event()

        def preparing(finding, auto=False, gate=None):
            ready.set()
            go.wait(10)  # запрос собирается: сверка согласия уже позади, сеть ещё не тронута
            gate()
            sent.append(finding["path"])
            return {"verdict": "подозрительно", "risk": 3, "explain": "x", "provider": "fake"}
        with patch.object(self.aiav, "ai_explain", preparing):
            self.api.deliver(self.found(0))
            self.assertTrue(ready.wait(5))
            self.api.triage_set(False)
            go.set()
            self.assertTrue(self.wait(lambda: len(self.shown()) == 1))
        time.sleep(0.1)
        self.assertEqual(sent, [])
        self.assertNotIn("ai", self.shown()[0])
        revoked = [f["path"] for e, f in self.records if e == "triage" and f.get("level") == "revoked"]
        self.assertEqual(revoked, ["C:/t/file0.ps1"])

    def test_gate_reaches_real_sender(self):
        # gate действительно вызывается в отправителе перед сетью: без согласия urlopen не вызывается
        aiav = self.aiav
        # локальный адрес: облачному без ключа запрос не уходит ещё до сверки (test_private_data), здесь нужна сама сверка
        cfg = {"provider": "openai", "openai_url": "http://127.0.0.1:11434/v1", "openai_model": "m",
               "openai_key_env": "", "model": "x", "daily_limit": 10, "triage_limit": 100}

        def refuse():
            raise aiav.SendRevoked()
        with patch.object(aiav, "ai_config", lambda: dict(cfg)), patch.object(aiav, "_ai_cache", lambda: {}), \
                patch("urllib.request.urlopen", side_effect=AssertionError("ушло в сеть")):
            with self.assertRaises(aiav.SendRevoked):
                self.real_explain(self.found(5), auto=True, gate=refuse)

    def test_off_by_default(self):
        # Без явного согласия человека находки модели не уходят (CODE_SIGNING_POLICY.md, политика приватности)
        self.aiav.SETTINGS.unlink()
        self.assertFalse(self.api.triage_on())
        self.assertEqual(self.api.deliver(self.found(7)), "alert")
        self.assertEqual(self.calls, [])

    def test_turning_on_keeps_queue(self):
        for n in range(2):
            self.api.deliver(self.found(n))
        self.assertTrue(self.wait(lambda: len(self.calls) == 1))
        self.assertEqual(self.api.triage_set(True), {"triage": True})
        self.assertEqual(self.shown(), [])
        self.gate.set()
        self.assertTrue(self.wait(lambda: len(self.calls) == 2 and len(self.shown()) == 2))
        self.assertTrue(all(f["ai"]["verdict"] == "подозрительно" for f in self.shown()))


if __name__ == "__main__":
    unittest.main()
