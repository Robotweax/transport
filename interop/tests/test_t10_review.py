# SPDX-License-Identifier: MIT
"""Disposable evidence only. These tests do not qualify a release."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import qualify_t10 as gate  # noqa: E402


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.staging = self.root / "staging.json"
        self.staging.write_text(
            json.dumps(
                dict(
                    schema="transport-t09-staging-v1",
                    staging_verified=True,
                    tag="v1.1.0-rc.1",
                    commit="a" * 40,
                    tag_object="b" * 40,
                    declared_profile="fixture",
                    mldsa_spki="c" * 64,
                    slhdsa_spki="d" * 64,
                    manifest_sha384="e" * 96,
                    verified_artifacts=3,
                )
            )
        )
        self.record = gate.draft(self.root)
        for name in (*gate.GATES, *gate.DOCUMENTS):
            data = f"Synthetic {name}".encode()
            (self.root / f"{name}.md").write_bytes(data)
            digest = hashlib.sha384(data).hexdigest()
            if name in gate.GATES:
                self.record["gates"][name].update(
                    accepted=True,
                    candidate_sha384=self.record["staging_sha384"],
                    evidence_sha384=digest,
                )
            else:
                self.record["documents"][name] = digest
        self.record.update(
            open_critical=0,
            open_high=0,
            external_review="cleared",
            guide_tested_and_published=True,
        )
        self.record["rollback"].update(
            dict.fromkeys(gate.STEPS, True), maintainers=["one", "two"]
        )

    def cli(self, code, command="review"):
        proc = subprocess.run(
            [sys.executable, gate.__file__, command, str(self.root)],
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertNotIn(str(self.root), proc.stdout + proc.stderr)
        if code == 2:
            self.assertEqual(proc.stdout, "")
            return None
        return json.loads(proc.stdout)

    def test_unsigned_only(self):
        (self.root / "review.json").write_text(json.dumps(self.record))
        report = self.cli(0)
        self.assertEqual(report["status"], "awaiting_owner_signatures")
        self.assertEqual(report["unsigned_review"], self.record)
        self.assertFalse(report["deployment_authorized"])
        self.assertFalse(report["release_authorized"])

    def test_draft_blocks(self):
        draft = self.cli(0, "draft")
        (self.root / "review.json").write_text(json.dumps(draft))
        result = self.cli(1)
        self.assertTrue(set(gate.GATES) <= set(result["blockers"]))
        self.assertNotIn("unsigned_review", result)

    def test_gate_and_scope_binding(self):
        for name in gate.GATES:
            entry = self.record["gates"][name]
            entry["candidate_sha384"] = "0" * 96
            self.assertIn(name, gate.review(self.root, self.record)["blockers"])
        (self.root / "scope.md").write_text("changed")
        (self.root / "T04.md").write_text("changed")
        self.record["gates"]["T04"]["candidate_sha384"] = self.record["staging_sha384"]
        blocked = gate.review(self.root, self.record)["blockers"]
        self.assertIn("scope", blocked)
        self.assertIn("T04", blocked)

    def test_superseded_profile(self):
        data = json.loads(self.staging.read_bytes())
        data["declared_profile"] = "other"
        self.staging.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            gate.review(self.root, self.record)

    def test_incomplete_rollback_and_open_findings(self):
        self.record["rollback"].update(maintainers=["one", "one"], reconnect_passed=1)
        self.record.update(
            open_high=1,
            open_critical=False,
            external_review="pending",
            guide_tested_and_published=False,
        )
        result = gate.review(self.root, self.record)
        self.assertTrue(result["external_claims_restricted"])
        self.assertFalse(result["deployment_authorized"])
        self.assertCountEqual(
            result["blockers"],
            [
                "two_maintainers",
                "reconnect_passed",
                "open_high",
                "open_critical",
                "external_review",
                "guide_tested_and_published",
            ],
        )

    def test_invalid_inputs(self):
        path = self.root / "review.json"
        path.write_text('{"schema":"x","schema":"y"}')
        self.cli(2)
        path.write_text(json.dumps(self.record))
        (self.root / "rollback-log.md").unlink()
        self.cli(2)
        self.staging.write_text("{}")
        self.cli(2, "draft")

    def test_missing_transitive_gate(self):
        del self.record["gates"]["T01"]
        with self.assertRaises(ValueError):
            gate.review(self.root, self.record)
