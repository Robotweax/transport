"""T06 matrix coverage and failure handling without network or build dependencies."""

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_t06_interop as t06  # noqa: E402


class T06Tests(unittest.TestCase):
    def test_fixture_change_stops_qualification(self):
        with patch.object(t06, "git", side_effect=[b"old", b"changed"]):
            with self.assertRaisesRegex(RuntimeError, "T01 fixture changed"):
                t06.fixtures("development")

    def test_missing_wire_output_cannot_match_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            fixture = work / "old-src/tests/peer_authentication_peer"
            fixture.mkdir(parents=True)
            (fixture / "legacy-wire.sha256").write_text(hashlib.sha256(b"expected").hexdigest())
            with patch.object(t06.subprocess, "run"), patch.object(
                    t06.subprocess, "check_output", side_effect=["-lcrypto", b"expected", b""]):
                with self.assertRaisesRegex(RuntimeError, "new legacy handshake encoding changed"):
                    t06.legacy_wire(work)

    def test_role_coverage(self):
        def transfer(case, options, work, env, minimum_packets):
            self.assertEqual(options.byte_count, 1200 * minimum_packets)
            self.assertNotEqual(case.caller, case.listener)
            if case.name.startswith("gcm"):
                self.assertEqual(options.expected_crypto_mode, "gcm")
            (work / (case.name + ".output")).write_bytes(b"fixture")

        def send(work, caller, listener, suite, refuse):
            return {"refused": True, "bytes": 0} if refuse else {"bytes": 13160}

        with tempfile.TemporaryDirectory() as tmp, patch.object(
                t06, "bridge", side_effect=send), patch.object(
                t06, "run_scenario", side_effect=transfer), patch("builtins.print"):
            rows = t06.matrix(Path(tmp))
        self.assertEqual(len(rows), 18)
        passed = {(r["caller"], r["listener"], r["profile"])
                  for r in rows if r["bytes"] > 0}
        for profile in ("x25519-mlkem768", "p384-mlkem1024", "hybrid-psk",
                        "passwordless", "ctr", "gcm"):
            self.assertIn(("old", "new", profile), passed)
            self.assertIn(("new", "old", profile), passed)
        for profile in ("ctr", "gcm"):
            self.assertIn(("new", profile, profile), passed)
            self.assertIn((profile, "new", profile), passed)
        self.assertEqual({r["profile"] for r in rows if r.get("refused")
                          and r["listener_profile"] == "standard" and r["bytes"] == 0},
                         {"x25519-mlkem768", "p384-mlkem1024"})
