# SPDX-License-Identifier: MIT
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import qualify_t09 as gate  # noqa: E402

signer = gate.signer


class StagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.openssl = signer.find_openssl()
        except RuntimeError as error:
            raise unittest.SkipTest(str(error)) from error
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = Path(tmp.name) / "keys"
        signer.cmd_keygen(cls.openssl, cls.keys, enable_slh=True)
        cls.public = [cls.keys / name for name, _ in gate.github.EXPECTED_PUBLIC_KEYS]
        cls.pins = [
            signer.inspect_public_key(cls.openssl, key)["spki_der_sha256"]
            for key in cls.public
        ]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name)
        provenance = dict(tag="v1.1.0-rc.1", commit="a" * 40, object="b" * 40)
        (self.stage / "tag-provenance.json").write_text(json.dumps(provenance))
        (self.stage / "SDK.zip").write_bytes(b"fixture")
        (self.stage / "SHA256SUMS").write_bytes(b"existing platform manifest\n")
        signer.cmd_sign(
            self.openssl,
            self.stage,
            self.keys / "release-mldsa87.key.pem",
            self.keys / "release-slhdsa256f.key.pem",
            "SHA256SUMS-all",
        )
        self.args = [
            "--release-dir",
            str(self.stage),
            "--keys-dir",
            str(self.keys),
            "--tag",
            provenance["tag"],
            "--commit",
            provenance["commit"],
            "--tag-object",
            provenance["object"],
            "--profile",
            "synthetic",
            "--manifest-sha384",
            hashlib.sha384((self.stage / "SHA384SUMS").read_bytes()).hexdigest(),
            "--mldsa-spki",
            self.pins[0],
            "--slhdsa-spki",
            self.pins[1],
        ]

    def run_gate(self, *extra, success=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main(self.args + list(extra))
        self.assertEqual(code, 0 if success else 1, err.getvalue())
        self.assertNotIn(str(self.stage), out.getvalue() + err.getvalue())
        if success:
            return json.loads(out.getvalue())
        self.assertEqual(out.getvalue(), "")

    def test_exact_candidate(self):
        report = self.run_gate(success=True)
        self.assertEqual(report["verified_artifacts"], 3)
        self.assertTrue(report["staging_verified"])
        self.assertEqual(report["commit"], "a" * 40)

    def test_wrong_trust_or_superseded_release(self):
        for flag, value in [
            ("--tag", "v1.1.0-rc.2"),
            ("--commit", "c" * 40),
            ("--tag-object", "d" * 40),
            ("--manifest-sha384", "0" * 96),
            ("--mldsa-spki", self.pins[1]),
            ("--slhdsa-spki", self.pins[0]),
        ]:
            with self.subTest(flag=flag):
                self.run_gate(flag, value)

    def test_signatures_before_artifact_reads(self):
        with patch.object(
            signer, "_hash_file", side_effect=AssertionError("early read")
        ):
            for name in ("SHA384SUMS.mldsa87.sig", "SHA384SUMS.slhdsa256f.sig"):
                path = self.stage / name
                original = path.read_bytes()
                path.unlink()
                self.run_gate()
                path.write_bytes(b"invalid")
                self.run_gate()
                path.write_bytes(original)
            manifest = self.stage / "SHA384SUMS"
            manifest.write_bytes(manifest.read_bytes().replace(b"\n", b"\r\n"))
            self.assertFalse(
                signer.cmd_verify(
                    self.openssl,
                    self.stage,
                    *self.public,
                    sha256sums_name="SHA256SUMS-all",
                )
            )

    def test_requires_signed_provenance(self):
        (self.stage / "tag-provenance.json").unlink()
        signer.cmd_sign(
            self.openssl,
            self.stage,
            self.keys / "release-mldsa87.key.pem",
            self.keys / "release-slhdsa256f.key.pem",
            "SHA256SUMS-all",
        )
        digest = hashlib.sha384((self.stage / "SHA384SUMS").read_bytes()).hexdigest()
        self.run_gate("--manifest-sha384", digest)

    def test_modified_or_extra_files(self):
        for name in (
            "SDK.zip",
            "SHA256SUMS",
            "SHA256SUMS-all",
            "SHA384SUMS",
            "RELEASE_SIGNATURE_MANIFEST.json",
        ):
            with self.subTest(name=name):
                path = self.stage / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                self.run_gate()
                path.write_bytes(original)
        (self.stage / "extra").touch()
        self.run_gate()
