"""Exercise the login.sh storage stage with synthetic credentials only."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = (Path(__file__).resolve().parents[1] / "login.sh").read_text(encoding="utf-8")
START = SCRIPT.index("import json, os, sys, tempfile")
STORAGE = SCRIPT[START:SCRIPT.index("\nPYEOF", START)]


class LoginStorageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.target = self.directory / "workbuddy-user_123.json"

    def save(self, success=True, prelude="", **overrides):
        start = time.time_ns()
        values = {
            "TOKEN": "new-credential-SENTINEL",
            "REFRESH": "new-refresh-SENTINEL",
            "STARTED_AT_NS": str(start),
            "SUCCEEDED_AT": str(start // 10**9),
            "EXPIRES_AT": str(start // 10**9 + 3600),
            "DOMAIN": "www.codebuddy.cn",
            "USER_ID": "user_123",
            "ENT_ID": "",
            "NICKNAME": "测试昵称",
            "REALM": "cn",
            "AUTH_FILE": str(self.target),
        }
        values.update(overrides)
        env = os.environ.copy()
        env.update({"WB2A_LOGIN_" + k: v for k, v in values.items()})
        result = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", "-c", prelude + STORAGE], cwd=self.directory,
            env=env, capture_output=True, timeout=10, encoding="utf-8",
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(list(self.directory.glob(".workbuddy-auth-*")))
        return result

    def test_new_then_update(self):
        self.save()
        first = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(first["account"]["uid"], "user_123")
        if os.name != "nt":
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        first["auth"]["extra"] = "retain"
        first["account"]["tag"] = "keep"
        preferences = dict(proxy="line-A", weight=3, credit_reserve=50,
                           device_token="device-SENTINEL", skip_tasks=True)
        first.update(preferences)
        self.target.write_text(json.dumps(first), encoding="utf-8")
        self.save(TOKEN="rotated-SENTINEL", REFRESH="")
        saved = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(saved["auth"]["accessToken"], "rotated-SENTINEL")
        self.assertEqual(saved["auth"]["refreshToken"], "")
        self.assertEqual(saved["auth"]["extra"], "retain")
        self.assertEqual(saved["account"]["tag"], "keep")
        for key, value in preferences.items():
            self.assertEqual(saved[key], value)

    def test_legacy_custom_path_preserves_disabled(self):
        custom = self.directory / "workbuddy-custom.json.disabled"
        custom.write_text(json.dumps({
            "uid": "user_123", "accessToken": "old-SENTINEL", "refreshToken": "old-rt",
            "domain": "old", "realm": "cn", "credit_reserve": 90, "weight": 2,
        }), encoding="utf-8")
        self.save()
        raw = custom.read_text(encoding="utf-8")
        self.assertNotIn("old-SENTINEL", raw)
        self.assertNotIn("old-rt", raw)
        saved = json.loads(raw)
        self.assertEqual(saved["credit_reserve"], 90)
        self.assertEqual(saved["weight"], 2)
        self.assertFalse(self.target.exists())
        self.assertFalse(list(self.directory.glob("*.json")))

    def test_unknown_expiry_preserves_grant_time_and_removes_stale_timing(self):
        issued = int(time.time()) - 25
        self.save(EXPIRES_AT="0", SUCCEEDED_AT=str(issued),
                  STARTED_AT_NS=str((issued - 5) * 10**9))
        doc = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(doc["auth"]["expiresAt"], 0)
        self.assertEqual(doc["refresh_succeeded_at"], issued)
        doc["auth"].update(expires_in=86400, refreshExpiresAt=2100000000,
                           refresh_succeeded_at=issued, lastRefreshTime=issued * 1000)
        self.target.write_text(json.dumps(doc), encoding="utf-8")
        expires = int(time.time()) + 400
        self.save(EXPIRES_AT=str(expires))
        doc = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(doc["auth"]["expiresAt"], expires)
        self.assertGreater(doc["refresh_succeeded_at"], issued)
        for field in ("expires_in", "refreshExpiresAt", "refresh_succeeded_at", "lastRefreshTime"):
            self.assertNotIn(field, doc["auth"])

    def test_invalid_or_old_grant_cannot_overwrite_newer_file(self):
        self.save()
        original = self.target.read_bytes()
        now = int(time.time())
        for invalid in (
                {"EXPIRES_AT": str(now - 1)}, {"EXPIRES_AT": str((now + 3600) * 1000)},
                {"EXPIRES_AT": "-1"}, {"EXPIRES_AT": "unknown"}, {"SUCCEEDED_AT": "0"},
                {"SUCCEEDED_AT": str(now + 600)}, {"STARTED_AT_NS": str((now - 930) * 10**9)},
                {"STARTED_AT_NS": str((now - 20) * 10**9)},
                {"STARTED_AT_NS": str((now + 600) * 10**9)}):
            with self.subTest(invalid=invalid):
                self.save(False, TOKEN="stale-SENTINEL", **invalid)
                self.assertEqual(self.target.read_bytes(), original)

    def test_conflicting_identity_or_refresh_stamp_never_merges(self):
        for raw in (
                '{"account":{"uid":"user_123"},"uid":"other"}',
                '{"uid":"other","uid":"user_123"}',
                '{"account":{"uid":"user_123","enterprise_id":"team"}}',
                '{"uid":"user_123","domain":"www.workbuddy.ai"}',
                '{"uid":"user_123","auth":{"realm":"cn"},"realm":"global"}',
                '{"uid":"user_123","refresh_succeeded_at":9999999999}',
                '{"uid":"user_123","refresh_succeeded_at":true}'):
            with self.subTest(raw=raw):
                self.target.write_text(raw, encoding="utf-8")
                self.save(False)
                self.assertEqual(self.target.read_text(encoding="utf-8"), raw)
        self.target.write_text('{"uid":"user_123","enterpriseId":"team","proxy":"line-Z"}', encoding="utf-8")
        self.save(ENT_ID="team")
        original = self.target.read_bytes()
        self.assertEqual(json.loads(original)["proxy"], "line-Z")
        self.save(False, ENT_ID="different")
        self.save(False, REALM="global", DOMAIN="www.workbuddy.ai", ENT_ID="team")
        self.assertEqual(self.target.read_bytes(), original)

    def test_busy_shared_lock_for_renamed_disabled_account(self):
        path = self.directory / "workbuddy-Case.json.disabled"
        original = b'{"uid":"user_123","proxy":"line-Q","skip_tasks":true}'
        path.write_bytes(original)
        digest = hashlib.sha256(b"workbuddy-case.json").hexdigest()[:24]
        lock = self.directory / (".wb-refresh-" + digest + ".lock")
        with lock.open("w+b") as f:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.save(False)
            self.assertEqual(path.read_bytes(), original)
            self.assertFalse(self.target.exists())
        self.save()
        updated = json.loads(path.read_bytes())
        self.assertTrue(updated["skip_tasks"])
        self.assertEqual(updated["proxy"], "line-Q")
        self.assertFalse(self.target.exists())

    def test_unsafe_lock_is_never_modified(self):
        digest = hashlib.sha256(self.target.name.encode()).hexdigest()[:24]
        lock = self.directory / (".wb-refresh-" + digest + ".lock")
        lock.write_bytes(b"unexpected")
        self.save(False)
        self.assertFalse(self.target.exists())
        self.assertEqual(lock.read_bytes(), b"unexpected")

    def test_disabling_or_duplicating_during_save_keeps_new_state(self):
        self.save()
        original = self.target.read_bytes()
        self.save(False, prelude="""import os
def change(*args):
    path = os.environ["WB2A_LOGIN_AUTH_FILE"]
    os.replace(path, path + ".disabled")
os.fsync = change
""")
        inactive = Path(str(self.target) + ".disabled")
        self.assertFalse(self.target.exists())
        self.assertEqual(inactive.read_bytes(), original)
        self.save(False, prelude="""import os
def duplicate(*args):
    with open(os.environ["WB2A_LOGIN_AUTH_FILE"], "w", encoding="utf-8") as f:
        f.write('{"uid":"user_123"}')
os.fsync = duplicate
""")
        self.assertEqual(inactive.read_bytes(), original)
        self.assertEqual(self.target.read_text(encoding="utf-8"), '{"uid":"user_123"}')

    def test_refuse_invalid_inputs_and_conflicts(self):
        for bad in ({"USER_ID": "../escape"}, {"TOKEN": ""}, {"REFRESH": "private\nvalue"},
                    {"DOMAIN": "x\ry"}, {"ENT_ID": "x y"}):
            with self.subTest(bad=bad):
                self.save(False, **bad)
                self.assertFalse(self.target.exists())
        for raw in ("not json", '{"uid":"other"}', '{"uid":"user_123","realm":"global"}'):
            with self.subTest(raw=raw):
                self.target.write_text(raw, encoding="utf-8")
                self.save(False)
                self.assertEqual(self.target.read_text(encoding="utf-8"), raw)
        raw = '{"account":{"uid":"user_123"},"credit_reserve":40}'
        duplicate = self.directory / "workbuddy-custom.json"
        for path in (duplicate, self.target):
            path.write_text(raw, encoding="utf-8")
        self.save(False)
        for path in (duplicate, self.target):
            self.assertEqual(path.read_text(encoding="utf-8"), raw)

    def test_refuse_symlink(self):
        original = self.directory / "other.json"
        original.write_text("untouched", encoding="utf-8")
        try:
            self.target.symlink_to(original)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc.errno}")
        self.save(False)
        self.assertEqual(original.read_text(encoding="utf-8"), "untouched")
        self.assertTrue(self.target.is_symlink())

    def test_refuse_non_regular_target(self):
        self.target.mkdir()
        self.save(False)
        self.assertTrue(self.target.is_dir())

    def test_permissions_diagnostic_is_sanitized(self):
        deny = """import os, tempfile
def deny_write(*args, **kwargs):
    raise PermissionError('private SENTINEL')
tempfile.mkstemp = deny_write
os.access = lambda *args: False
"""
        result = self.save(False, prelude=deny)
        self.assertIn("不可写", result.stderr)
        self.assertIn("凭证未保存", result.stderr)
        self.assertIn("chown -R 10001:10001", result.stderr)
        self.assertFalse(self.target.exists())

    def test_concurrent_file_change_is_preserved(self):
        self.save()
        change = """import os
def changed(*args):
    with open(os.environ["WB2A_LOGIN_AUTH_FILE"], "w", encoding="utf-8") as f:
        f.write("updated elsewhere")
os.fsync = changed
"""
        self.save(False, prelude=change)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "updated elsewhere")

    def test_no_secret_preview(self):
        self.assertNotIn("TOKEN:0:", SCRIPT)
        self.assertNotIn("echo \"$TOKEN\"", SCRIPT)
        self.assertNotIn('curl -s http://127.0.0.1:7863/status -H "Authorization:', SCRIPT)

    @unittest.skipUnless(shutil.which("bash"), "bash unavailable")
    def test_shell_poll_to_storage_with_fake_login_and_no_tasks(self):
        # No account requests, clipboard, container or activity service. A
        # synthetic enterprise grant exercises the real storage boundary.
        script = self.directory / "login.sh"
        stubs = """python3() { "$TEST_PYTHON" "$@"; }
xclip() { cat >/dev/null; }
xsel() { cat >/dev/null; }
docker() { return 1; }
curl() { return 1; }
"""
        script.write_bytes((stubs + SCRIPT).encode())
        helper = self.directory / "login"
        helper.write_bytes(b"""#!/usr/bin/env bash
set -eu
case "$2" in
  url)
    touch "$TMPDIR/wb2api-login-state.json"
    printf 'https://example.invalid/offline\\n' ;;
  poll)
    test -f "$TMPDIR/wb2api-login-state.json"
    printf '%s\\n' "$TEST_GRANT" ;;
  *) exit 2 ;;
esac
""")
        helper.chmod(0o700)
        started = time.time_ns()
        grant = dict(access_token="SENTINEL-A", refresh_token="SENTINEL-R", realm="cn",
                     uid="user_123", nickname="test", domain="www.codebuddy.cn",
                     enterprise_id="offline", refresh_succeeded_at=started // 10**9,
                     expires_at=0, expires_in=0, started_at_ns=started)
        env = dict(os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), TEST_GRANT=json.dumps(grant))
        result = subprocess.run([shutil.which("bash"), "login.sh", "--realm=cn"],
                                cwd=self.directory, env=env, input="y\n", timeout=30,
                                capture_output=True, encoding="utf-8")
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("有效期: 未提供", result.stdout)
        saved = json.loads((self.directory / "auths" / self.target.name).read_bytes())
        self.assertEqual(saved["auth"]["expiresAt"], 0)
        self.assertEqual(saved["refresh_succeeded_at"], grant["refresh_succeeded_at"])


if __name__ == "__main__":
    unittest.main()
