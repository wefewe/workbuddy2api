"""Windows launch script exit codes and PID tracking."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(os.name == 'nt', 'requires cmd.exe and Windows PowerShell')
class WindowsStartTest(unittest.TestCase):
    def test_invalid_executable_does_not_report_started(self):
        with tempfile.TemporaryDirectory(prefix='wb launch ') as tmp:
            root = Path(tmp)
            script = Path(__file__).resolve().parents[1] / 'start-workbuddy2api.cmd'
            shutil.copyfile(script, root / script.name)
            (root / 'config.json').write_text('{}')
            (root / 'wb2api.exe').write_bytes(b'invalid executable\n')
            proc = subprocess.run(['cmd.exe', '/d', '/c', script.name], cwd=root,
                                  capture_output=True, timeout=20)
            self.assertIn(b'Start-Process', proc.stderr)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertNotIn(b'WorkBuddy2API started', proc.stdout)
            self.assertFalse((root / 'wb2api.pid').exists())
