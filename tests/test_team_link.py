"""Portable team kit regressions. No SSH, credentials or root privileges required."""
from contextlib import redirect_stdout
from hashlib import sha256
from importlib import import_module
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile


kit = import_module("dashboard.team-link.build_kit")
connect = import_module("dashboard.team-link.connect")


class TeamLinkTests(TestCase):
    def test_address(self):
        self.assertEqual(connect.address("192.0.2.1"), "https://192.0.2.1:18766")
        self.assertEqual(connect.address("https://192.0.2.2:19766/"), "https://192.0.2.2:19766")
        for bad in ("http://192.0.2.1", "0.0.0.0", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1/path"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                connect.address(bad)

    def test_explicit_inputs_only(self):
        with TemporaryDirectory() as tmp, patch.object(kit.subprocess, "check_output",
                                                       return_value="osmedic-agent.x86_64"):
            state = Path(tmp)
            authority = state / "authority"
            authority.mkdir()
            ca = authority / "ca.crt"
            ca.write_bytes(b"-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n")
            (authority / "ca.key").write_text("excluded")
            (state / "team.local.json").write_text("excluded")
            rpm = state / "osmedic-agent-1-1.x86_64.rpm"
            rpm.write_bytes(b"test module")
            with redirect_stdout(StringIO()):
                kit.build(state, str(rpm))
            with ZipFile(state / "OSMedic-Team.zip") as archive:
                self.assertCountEqual(archive.namelist(),
                                      [rpm.name, "team-ca.crt", "connect.py", "join.sh", "README.txt"])
                self.assertEqual(archive.read("team-ca.crt"), ca.read_bytes())
                self.assertIn(sha256(rpm.read_bytes()).hexdigest(), archive.read("join.sh").decode())
            ca.write_bytes(ca.read_bytes() + b"unexpected appended material")
            with self.assertRaises(SystemExit):
                kit.build(state, str(rpm))
