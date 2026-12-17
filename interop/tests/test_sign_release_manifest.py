# SPDX-License-Identifier: MIT
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = ROOT / "tools" / "sign_release_manifest.py"
SPEC = importlib.util.spec_from_file_location("sign_release_manifest", TOOL_PATH)
assert SPEC and SPEC.loader
signer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(signer)


def _available_openssl_35() -> str | None:
    try:
        return signer.find_openssl()
    except RuntimeError:
        return None


OPENSSL_35 = _available_openssl_35()


class OpenSslVersionAndManifestTests(unittest.TestCase):
    def test_parse_openssl_version_accepts_35_and_newer(self) -> None:
        self.assertEqual(
            signer.parse_openssl_version("OpenSSL 3.5.0 8 Apr 2025"), (3, 5, 0)
        )
        self.assertEqual(
            signer.parse_openssl_version("OpenSSL 3.5.9-dev 1 Jan 2026"), (3, 5, 9)
        )
        self.assertEqual(
            signer.parse_openssl_version("OpenSSL 4.0.3 2026"), (4, 0, 3)
        )
        self.assertIsNone(signer.parse_openssl_version("LibreSSL 3.3.6"))
        self.assertIsNone(signer.parse_openssl_version(""))

    def test_find_openssl_rejects_pre_35_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = Path(tmpdir) / "openssl"
            fake.write_text("#!/bin/sh\necho 'OpenSSL 3.0.15 3 Sep 2024'\n")
            fake.chmod(0o755)
            with self.assertRaises(RuntimeError):
                signer.find_openssl(str(fake))

    def test_find_openssl_rejects_missing_binary(self) -> None:
        with patch.dict(os.environ, {}, clear=False), patch.object(
            signer.shutil, "which", return_value=None
        ):
            with self.assertRaises(RuntimeError):
                signer.find_openssl("/nonexistent/openssl-3.5")

    def test_compute_manifests_sorts_and_excludes_meta_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "b.tar.gz").write_bytes(b"beta")
            sub = root / "sub"
            sub.mkdir()
            (sub / "a.bin").write_bytes(b"alpha")
            (root / "SHA256SUMS").write_text("stale\n")
            (root / "SHA384SUMS").write_text("stale\n")
            (root / "SHA384SUMS.mldsa87.sig").write_bytes(b"sig")
            (root / "RELEASE_SIGNATURE_MANIFEST.json").write_text("{}\n")

            s256, s384, rel_names = signer.compute_manifests(root)
            self.assertEqual(rel_names, ["b.tar.gz", "sub/a.bin"])
            self.assertEqual(len(s256.strip().splitlines()), 2)
            self.assertEqual(len(s384.strip().splitlines()), 2)
            self.assertNotIn("SHA256SUMS", s256)
            self.assertNotIn("RELEASE_SIGNATURE_MANIFEST.json", s384)

    def test_manifest_order_uses_relative_posix_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "pkg").mkdir()
            names = ["README.md", "lib.tar.gz", "pkg.zip", "pkg/a.bin"]
            for name in reversed(names):
                (root / name).write_bytes(b"artifact")
            self.assertEqual(signer.compute_manifests(root)[2], names)

    def test_failed_backup_signing_preserves_previous_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "app.zip").write_bytes(b"updated")
            for name in signer.META_FILES:
                (root / name).write_bytes(b"previous")
            before = {p.name: p.read_bytes() for p in root.iterdir()}

            def sign(binary: str, key: Path, payload: bytes, output: Path) -> None:
                if key == Path("backup"):
                    raise RuntimeError("backup signing failed")
                output.write_bytes(b"new primary signature")

            with patch.object(signer, "_pkeyutl_sign", side_effect=sign):
                with self.assertRaisesRegex(RuntimeError, "backup signing failed"):
                    signer.cmd_sign("openssl", root, Path("primary"), Path("backup"))
            self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, before)

    def test_compute_manifests_rejects_empty_dir_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            with self.assertRaises(RuntimeError):
                signer.compute_manifests(root)

            real = root / "artifact.bin"
            real.write_bytes(b"payload")
            link = root / "link.bin"
            link.symlink_to(real)
            with self.assertRaises(RuntimeError):
                signer.compute_manifests(root)

    def test_validate_sha256sums_name_rejects_unsafe_and_meta_names(self) -> None:
        self.assertEqual(signer.validate_sha256sums_name("SHA256SUMS"), "SHA256SUMS")
        self.assertEqual(
            signer.validate_sha256sums_name("SHA256SUMS-all"), "SHA256SUMS-all"
        )
        for bad in (
            "",
            ".hidden",
            "..",
            "../escape",
            "sub/SHA256SUMS",
            "SHA384SUMS",
            "RELEASE_SIGNATURE_MANIFEST.json",
            "bad name",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    signer.validate_sha256sums_name(bad)


@unittest.skipIf(OPENSSL_35 is None, "OpenSSL >= 3.5 is not available on this host")
class PqcReleaseSigningCryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        assert OPENSSL_35 is not None
        self.openssl = OPENSSL_35
        self._tmp = tempfile.TemporaryDirectory(prefix="rwsrt-pqc-test-")
        self.root = Path(self._tmp.name)
        self.keys = self.root / "keys"
        self.dist = self.root / "dist"
        self.dist.mkdir()
        (self.dist / "robotweax-srt-0.5.0-src.tar.gz").write_bytes(
            b"synthetic-source-archive-v0.5.0\n"
        )
        (self.dist / "robotweax-srt-0.5.0-linux-amd64.deb").write_bytes(
            b"synthetic-deb-package-v0.5.0\n"
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_keygen_sets_owner_only_permissions_and_refuses_overwrite(self) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        for name in ("release-mldsa87.key.pem", "release-slhdsa256f.key.pem"):
            key_path = self.keys / name
            self.assertTrue(key_path.is_file())
            if os.name == "posix":
                mode = stat.S_IMODE(key_path.stat().st_mode)
                self.assertEqual(mode, 0o600)

        with self.assertRaises(FileExistsError):
            signer.cmd_keygen(self.openssl, self.keys, enable_slh=False, force=False)

        signer.cmd_keygen(self.openssl, self.keys, enable_slh=False, force=True)

    def test_dual_sign_verify_and_fail_closed_tamper_checks(self) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        mldsa_sk = self.keys / "release-mldsa87.key.pem"
        mldsa_pk = self.keys / "release-mldsa87.pub.pem"
        slh_sk = self.keys / "release-slhdsa256f.key.pem"
        slh_pk = self.keys / "release-slhdsa256f.pub.pem"

        signer.cmd_sign(self.openssl, self.dist, mldsa_sk, slh_sk)

        # Dual verification and primary-only verification both succeed.
        self.assertTrue(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        self.assertTrue(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, None))

        # 1. Tampered artifact byte fails closed.
        tarball = self.dist / "robotweax-srt-0.5.0-src.tar.gz"
        orig = tarball.read_bytes()
        tarball.write_bytes(orig + b"x")
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        tarball.write_bytes(orig)

        # 2. Extra unrecorded file fails closed.
        extra = self.dist / "untracked.bin"
        extra.write_bytes(b"extra")
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        extra.unlink()

        # 3. Tampered SHA256SUMS fails closed.
        s256_path = self.dist / "SHA256SUMS"
        orig_s256 = s256_path.read_text(encoding="utf-8")
        s256_path.write_text(orig_s256.replace("a", "b", 1), encoding="utf-8")
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        s256_path.write_text(orig_s256, encoding="utf-8")

        # 4. Tampered RELEASE_SIGNATURE_MANIFEST.json fails closed.
        meta_path = self.dist / "RELEASE_SIGNATURE_MANIFEST.json"
        orig_meta = meta_path.read_text(encoding="utf-8")
        bad_meta = json.loads(orig_meta)
        bad_meta["artifact_count"] = 99
        meta_path.write_text(json.dumps(bad_meta) + "\n", encoding="utf-8")
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        meta_path.write_text(orig_meta, encoding="utf-8")

        # 5. Corrupted ML-DSA-87 signature fails closed.
        mldsa_sig = self.dist / "SHA384SUMS.mldsa87.sig"
        orig_mldsa_sig = mldsa_sig.read_bytes()
        corrupted = bytearray(orig_mldsa_sig)
        corrupted[16] ^= 0x01
        mldsa_sig.write_bytes(bytes(corrupted))
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        mldsa_sig.write_bytes(orig_mldsa_sig)

        # 6. Corrupted SLH-DSA signature fails closed when SLH-DSA pubkey is required.
        slh_sig = self.dist / "SHA384SUMS.slhdsa256f.sig"
        orig_slh_sig = slh_sig.read_bytes()
        corrupted_slh = bytearray(orig_slh_sig)
        corrupted_slh[16] ^= 0x01
        slh_sig.write_bytes(bytes(corrupted_slh))
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        slh_sig.write_bytes(orig_slh_sig)

        # 7. Wrong public key fails closed.
        other_keys = self.root / "other-keys"
        signer.cmd_keygen(self.openssl, other_keys, enable_slh=False)
        self.assertFalse(
            signer.cmd_verify(
                self.openssl,
                self.dist,
                other_keys / "release-mldsa87.pub.pem",
                slh_pk,
            )
        )

    def test_primary_only_resign_removes_old_backup(self) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        primary = self.keys / "release-mldsa87.key.pem"
        backup = self.keys / "release-slhdsa256f.key.pem"
        signature = self.dist / "SHA384SUMS.slhdsa256f.sig"
        signer.cmd_sign(self.openssl, self.dist, primary, backup)
        self.assertTrue(signature.is_file())
        (self.dist / "README.md").write_bytes(b"updated release")
        signer.cmd_sign(self.openssl, self.dist, primary, None)
        self.assertFalse(signature.exists())
        public = self.keys / "release-mldsa87.pub.pem"
        self.assertTrue(signer.cmd_verify(self.openssl, self.dist, public, None))

    def test_primary_only_signature_rejects_required_slh_pubkey(self) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        signer.cmd_sign(
            self.openssl,
            self.dist,
            self.keys / "release-mldsa87.key.pem",
            None,
        )
        self.assertTrue(
            signer.cmd_verify(
                self.openssl,
                self.dist,
                self.keys / "release-mldsa87.pub.pem",
                None,
            )
        )
        self.assertFalse(
            signer.cmd_verify(
                self.openssl,
                self.dist,
                self.keys / "release-mldsa87.pub.pem",
                self.keys / "release-slhdsa256f.pub.pem",
            )
        )

    def test_additive_sha256sums_all_preserves_existing_sha256sums_and_auto_verifies(
        self,
    ) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        mldsa_sk = self.keys / "release-mldsa87.key.pem"
        mldsa_pk = self.keys / "release-mldsa87.pub.pem"
        slh_sk = self.keys / "release-slhdsa256f.key.pem"
        slh_pk = self.keys / "release-slhdsa256f.pub.pem"

        windows_sums = (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  installer-openssl.exe\n"
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  installer-bcrypt.exe\n"
        )
        (self.dist / "SHA256SUMS").write_text(windows_sums, encoding="utf-8")

        signer.cmd_sign(
            self.openssl,
            self.dist,
            mldsa_sk,
            slh_sk,
            sha256sums_name="SHA256SUMS-all",
        )

        # Original Windows SHA256SUMS is untouched and hashed inside SHA256SUMS-all and SHA384SUMS.
        self.assertEqual((self.dist / "SHA256SUMS").read_text(encoding="utf-8"), windows_sums)
        self.assertIn("SHA256SUMS", (self.dist / "SHA256SUMS-all").read_text(encoding="utf-8"))
        self.assertIn("SHA256SUMS", (self.dist / "SHA384SUMS").read_text(encoding="utf-8"))
        meta = json.loads(
            (self.dist / "RELEASE_SIGNATURE_MANIFEST.json").read_text(encoding="utf-8")
        )
        self.assertEqual(meta["sha256sums_file"], "SHA256SUMS-all")

        # Verify succeeds automatically without passing --sha256sums-name.
        self.assertTrue(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))

        # Tampering with the preserved Windows SHA256SUMS fails closed.
        (self.dist / "SHA256SUMS").write_text(windows_sums + "extra\n", encoding="utf-8")
        self.assertFalse(signer.cmd_verify(self.openssl, self.dist, mldsa_pk, slh_pk))
        (self.dist / "SHA256SUMS").write_text(windows_sums, encoding="utf-8")

        # Passing a mismatched explicit sha256sums_name fails closed.
        self.assertFalse(
            signer.cmd_verify(
                self.openssl,
                self.dist,
                mldsa_pk,
                slh_pk,
                sha256sums_name="SHA256SUMS",
            )
        )

    def test_inspect_public_key_validates_and_rejects_private_key(self) -> None:
        signer.cmd_keygen(self.openssl, self.keys, enable_slh=True)
        mldsa_info = signer.inspect_public_key(
            self.openssl, self.keys / "release-mldsa87.pub.pem"
        )
        self.assertEqual(mldsa_info["algorithm"], "ML-DSA-87")
        slh_info = signer.inspect_public_key(
            self.openssl, self.keys / "release-slhdsa256f.pub.pem"
        )
        self.assertEqual(slh_info["algorithm"], "SLH-DSA-SHA2-256f")

        with self.assertRaisesRegex(RuntimeError, "private key"):
            signer.inspect_public_key(
                self.openssl, self.keys / "release-mldsa87.key.pem"
            )

    def test_cli_self_test_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(TOOL_PATH), "--openssl", self.openssl, "--self-test"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("ML-DSA-87 + SLH-DSA-SHA2-256f", proc.stdout)


if __name__ == "__main__":
    unittest.main()
