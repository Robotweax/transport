"""T06 matrix coverage and failure handling without network or build dependencies."""

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock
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

    def run_main(self, connected):
        """Run main() with builds and peers replaced. `connected` answers a CONNECTED wait."""
        class FakePeer:
            lines = []

            def __init__(self, command, environment):
                pass

            def wait_for(self, prefix, contains=""):
                return "READY" if prefix == "READY" else connected()

        def git(repo, *args):
            if args[0] == "rev-parse":
                return b"a" * 40
            return (b"env:\n  REFERENCE_SRT_COMMIT: " + b"b" * 40
                    + b"\n  REFERENCE_SRT_AEAD_COMMIT: " + b"c" * 40 + b"\n")

        port = unittest.mock.MagicMock()
        port.getsockname.return_value = ("127.0.0.1", 9)
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                sys, "argv", ["run_t06_interop.py", "--haivision", tmp,
                              "--output", str(Path(tmp) / "t06.json")]), patch.object(
                t06, "git", side_effect=git), patch.object(
                t06, "fixtures", return_value={}), patch.object(
                t06, "build", return_value={}), patch.object(
                t06, "legacy_wire", return_value={}), patch.object(
                t06, "credentials", return_value={"tx": "1" * 64, "rx": "2" * 64}), patch.object(
                t06, "reserve_port", return_value=port), patch.object(
                t06, "close_peers"), patch.object(
                t06, "Peer", FakePeer), patch("builtins.print"):
            t06.main()

    def test_runner_check_reports_its_reason(self):
        with self.assertRaisesRegex(RuntimeError, "T06 peer matrix failed: profile mismatch"):
            self.run_main(lambda: "CONNECTED peer_auth=another-profile")

    def test_child_diagnostics_stay_redacted(self):
        def missing():
            raise AssertionError("missing CONNECTED: program=/private/build/bridge, pid=1\n"
                                 "ERROR key /private/keys/tx.key")

        with self.assertRaises(RuntimeError) as failure:
            self.run_main(missing)
        self.assertEqual(str(failure.exception), "T06 peer matrix failed (AssertionError)")
        self.assertIsNone(failure.exception.__cause__)
        self.assertTrue(failure.exception.__suppress_context__)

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

    def test_compatible_recovery_matrix(self):
        expected = set()
        for mode in ("ctr", "gcm"):
            for line in ("new", "stable"):
                expected.update(((line, mode, mode), (mode, line, mode)))
            expected.update((("stable", "new", mode), ("new", "stable", mode)))
        self.assertCountEqual(t06.compatible_pairs(), expected)

    def test_unapproved_pair_never_starts_peers(self):
        with patch.object(t06, "run_scenario") as run:
            for pair in (("new", "ctr", "gcm"), ("gcm", "stable", "ctr"),
                         ("unknown", "new", "ctr"), ("new", "stable", "auto")):
                with self.subTest(pair=pair), self.assertRaises(t06.CheckFailed):
                    t06.compatible_recovery(Path("."), *pair)
            run.assert_not_called()

    def test_recovery_requires_rotation_and_encrypted_retransmission(self):
        relay = unittest.mock.Mock()
        relay.error.return_value = None
        relay.arq_trace_complete.return_value = True
        trace = dict(complete=True, packets=800, unencrypted_packets=0,
                     destination_socket_ids=[1], transitions=3, selectors=[1, 2, 1, 2])
        fault = dict(action="drop", packet_kind="data", occurrence=384,
                     retransmission_observed=True, retransmission_flag=True,
                     key_selection=2, retransmission_key_selection=2)
        relay.data_key_observation.return_value = trace
        relay.fault_observations.return_value = [fault]
        self.assertEqual(t06.recovery_summary(relay, 384),
                         {"transitions": 3, "recovered_packet": 384})
        for change in (dict(complete=False), dict(packets=799), dict(transitions=0),
                       dict(unencrypted_packets=1), dict(destination_socket_ids=[1, 2]),
                       dict(selectors=[1, 2, 2, 1])):
            relay.data_key_observation.return_value = trace | change
            with self.subTest(change=change), self.assertRaises(t06.CheckFailed):
                t06.recovery_summary(relay, 384)
        relay.data_key_observation.return_value = trace
        for faults in ([], [fault, fault], [fault | dict(occurrence=383)],
                       [fault | dict(retransmission_observed=False)],
                       [fault | dict(retransmission_key_selection=1)]):
            relay.fault_observations.return_value = faults
            with self.subTest(faults=faults), self.assertRaises(t06.CheckFailed):
                t06.recovery_summary(relay, 384)
