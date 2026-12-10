"""Собранный webpack-бандл с длинными таблицами кодов символов — не «спрятанный» скрипт."""
import tests  # noqa: F401  обвязка: папка данных — временная (A13)
import unittest

from aiav.core import scripts

HIDDEN = "текст скрипта спрятан в кодах символов"


def _escapes(n):
    return "".join("\\u%04x" % (0x400 + i % 64) for i in range(n))


class JsBundleTests(unittest.TestCase):
    def test_webpack_chunk_bundle_is_not_hidden_text(self):
        text = ('"use strict";(self.webpackChunkpreview=self.webpackChunkpreview||[]).push([[3354],{8812:function(e,t,n){'
                'var r="' + _escapes(400) + '";t.A=r}}]);')
        reasons = [why for _, why in scripts.script_rules(".js", text)]
        self.assertNotIn(HIDDEN, reasons)

    def test_webpack_runtime_bundle_is_not_hidden_text(self):
        text = '!function(){var __webpack_require__=function(e){};var s="' + _escapes(400) + '";}();'
        reasons = [why for _, why in scripts.script_rules(".js", text)]
        self.assertNotIn(HIDDEN, reasons)

    def test_plain_script_with_many_escapes_still_flagged(self):
        text = 'var s="' + _escapes(400) + '";var o=new ActiveXObject("x");'
        reasons = [why for _, why in scripts.script_rules(".js", text)]
        self.assertIn(HIDDEN, reasons)

    def test_bundle_marker_does_not_hide_wsh_launcher(self):
        text = ('(self.webpackChunkx=self.webpackChunkx||[]).push([]);'
                'var sh=WScript.CreateObject("WScript.Shell");sh.Run("powershell -c 1");')
        weights = [w for w, _ in scripts.script_rules(".js", text)]
        self.assertIn(6, weights)


if __name__ == "__main__":
    unittest.main()
