"""Exercise the post-login activity gate with an isolated account and a fake opener."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock


SCRIPT = (Path(__file__).resolve().parents[1] / "login.sh").read_text(encoding="utf-8")
START = SCRIPT.index("import json, os, sys, tempfile")
STORAGE = compile(SCRIPT[START:SCRIPT.index("\nPYEOF", START)], "login-storage", "exec")


class LoginActivityTest(unittest.TestCase):
    def exercise(self, status, *, realm="cn", disabled=False, changed=False, result=200):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "workbuddy-test.json"
            if disabled:
                path.with_suffix(".json.disabled").write_text('{"uid":"test"}', encoding="utf-8")
            start = time.time_ns()
            env = {"TOKEN": "fixture-private", "REFRESH": "fixture-only",
                   "STARTED_AT_NS": str(start), "SUCCEEDED_AT": str(start // 10**9),
                   "EXPIRES_AT": str(start // 10**9 + 3600),
                   "DOMAIN": "www.codebuddy.cn" if realm == "cn" else "www.workbuddy.ai",
                   "USER_ID": "test", "ENT_ID": "",
                   "NICKNAME": "account", "REALM": realm, "AUTH_FILE": str(path)}
            calls = []

            def reply(request, timeout):
                self.assertGreater(timeout, 0)
                self.assertEqual(request.method, "POST")
                self.assertEqual(request.data, b"{}")
                self.assertTrue(request.full_url.startswith("https://www.codebuddy.cn/v2/billing/meter/"))
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["account"]["uid"], "test")
                calls.append(request.full_url.split("/")[-1])
                if changed:
                    path.write_text('{"uid":"new-owner"}', encoding="utf-8")
                data = status if len(calls) == 1 else {"code": 0}
                response = io.BytesIO(json.dumps(data).encode())
                response.status, response.headers = result, {}
                return response

            output = io.StringIO()
            with mock.patch.dict(os.environ, {"WB2A_LOGIN_" + k: v for k, v in env.items()}), \
                    mock.patch.object(sys, "argv", ["-", "--checkin-after-save"]), \
                    mock.patch("urllib.request.build_opener") as opener, \
                    mock.patch("socket.socket.connect", side_effect=AssertionError("network disabled")), \
                    contextlib.redirect_stdout(output):
                opener.return_value.open.side_effect = reply
                exec(STORAGE, {"__name__": "__main__"})
            self.assertNotIn("fixture-private", output.getvalue())
            self.assertNotIn("fixture-secret", output.getvalue())
            if not disabled:
                self.assertTrue(path.exists())
            return calls

    def test_open_only(self):
        ready = {"code": 0, "data": {"todayCheckedIn": False}}
        self.assertEqual(self.exercise(ready), ["checkin-activity-status", "daily-checkin"])
        self.assertEqual(self.exercise(ready, changed=True), ["checkin-activity-status"])
        self.assertEqual(self.exercise(ready, disabled=True), [])
        self.assertEqual(self.exercise(ready, realm="global"), [])

    def test_denied_or_uncertain(self):
        for state in ({"todayCheckedIn": True}, {"today_checked_in": False, "active": False}, {},
                      {"todayCheckedIn": False, "today_checked_in": True}, {"todayCheckedIn": 0}):
            self.assertEqual(self.exercise({"code": 200, "data": state}), ["checkin-activity-status"])
        for code in (401, 403, 404, 405, 429, 503):
            self.assertEqual(self.exercise({"code": 0, "data": {"todayCheckedIn": False}}, result=code),
                             ["checkin-activity-status"])
        self.assertEqual(self.exercise({"code": 12153, "msg": "fixture-secret"}), ["checkin-activity-status"])
