"""Offline test-fixture helpers. No real feed or event logs are read."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
# Each CLI child refuses every socket audit event before loading the tool.
# Keep socket.socket a class, so offline SSL module imports still work.
OFFLINE_BOOTSTRAP = """
import runpy
import sys
sys.excepthook = sys.__excepthook__
def denied(event, args):
    if event.startswith('socket.'):
        raise AssertionError('network forbidden: synthetic local test fixtures only')
sys.addaudithook(denied)
script = sys.argv.pop(1)
runpy.run_path(script, run_name='__main__')
"""


class OfflineFixtures(unittest.TestCase):
    def setUp(self):
        self.fixture_directory = tempfile.TemporaryDirectory(
            prefix="bear-test-fixture-"
        )
        self.addCleanup(self.fixture_directory.cleanup)
        self.fixture_root = Path(self.fixture_directory.name)
        for attribute in ("socket", "getaddrinfo", "create_connection"):
            patcher = mock.patch.object(
                socket, attribute,
                side_effect=AssertionError("network forbidden in local test fixtures"),
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_cli(self, tool, *args):
        return subprocess.run(
            [sys.executable, "-B", "-I", "-c", OFFLINE_BOOTSTRAP,
             str(ROOT / "tools" / tool), *map(str, args)],
            cwd=self.fixture_root,
            capture_output=True, text=True, encoding="utf-8", timeout=30,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
