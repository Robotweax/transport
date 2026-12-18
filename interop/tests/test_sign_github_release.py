# SPDX-License-Identifier: MIT
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = ROOT / "tools" / "sign_github_release.py"
SPEC = importlib.util.spec_from_file_location("sign_github_release", TOOL_PATH)
assert SPEC and SPEC.loader
rel_signer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rel_signer)


def _available_openssl_35() -> str | None:
    try:
        return rel_signer.pqc.find_openssl()
    except RuntimeError:
        return None


OPENSSL_35 = _available_openssl_35()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ChecksumAndGuardrailTests(unittest.TestCase):
    def test_verify_local_checksum_file_valid_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            payload = b"signed-installer-bytes\n"
            (root / "installer.exe").write_bytes(payload)
            digest = _sha256_bytes(payload)
            (root / "SHA256SUMS").write_text(f"{digest}  installer.exe\n", encoding="utf-8")

            self.assertEqual(rel_signer.verify_local_checksum_file(root, "SHA256SUMS"), 1)

            # Mutated payload fails closed.
            (root / "installer.exe").write_bytes(payload + b"!")
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                rel_signer.verify_local_checksum_file(root, "SHA256SUMS")
            (root / "installer.exe").write_bytes(payload)

            # Path traversal entry fails closed.
            (root / "SHA256SUMS").write_text(
                f"{digest}  ../escape.exe\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(RuntimeError, "unsafe target filename"):
                rel_signer.verify_local_checksum_file(root, "SHA256SUMS")

    def test_verify_github_asset_digests_checks_exact_set_size_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            data = b"deb-package"
            (root / "pkg.deb").write_bytes(data)
            assets = [
                {
                    "name": "pkg.deb",
                    "state": "uploaded",
                    "size": len(data),
                    "digest": "sha256:" + _sha256_bytes(data),
                }
            ]
            rel_signer.verify_github_asset_digests(root, assets)

            # Extra unrecorded local file fails closed.
            (root / "rogue.bin").write_bytes(b"x")
            with self.assertRaisesRegex(RuntimeError, "do not match GitHub metadata"):
                rel_signer.verify_github_asset_digests(root, assets)
            (root / "rogue.bin").unlink()

            # Digest mismatch fails closed.
            bad_assets = [dict(assets[0], digest="sha256:" + ("0" * 64))]
            with self.assertRaisesRegex(RuntimeError, "GitHub digest mismatch"):
                rel_signer.verify_github_asset_digests(root, bad_assets)

            # Missing size or missing digest metadata fails closed.
            no_size = [{k: v for k, v in assets[0].items() if k != "size"}]
            with self.assertRaisesRegex(RuntimeError, "missing or invalid GitHub size"):
                rel_signer.verify_github_asset_digests(root, no_size)
            no_digest = [{k: v for k, v in assets[0].items() if k != "digest"}]
            with self.assertRaisesRegex(RuntimeError, "missing GitHub digest"):
                rel_signer.verify_github_asset_digests(root, no_digest)

    def test_workflow_checks_out_default_branch_on_release_events(self) -> None:
        workflow = (ROOT / ".github/workflows/verify-release-signatures.yml").read_text()
        tooling_job, verify_job = workflow.split("  verify_release:\n", 1)
        self.assertIn(
            "ref: ${{ github.event_name == 'release' && github.event.repository.default_branch || '' }}",
            tooling_job,
        )
        self.assertIn(
            "ref: ${{ github.event.repository.default_branch }}",
            verify_job,
        )
        self.assertEqual(workflow.count("persist-credentials: false"), 2)

    def test_sign_fails_clearly_when_commit_and_source_manifest_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            fake_key = base / "release-mldsa87.key.pem"
            fake_key.write_text("-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n")
            if os.name == "posix":
                fake_key.chmod(0o600)
            out_dir = base / "out"
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=False), patch.object(
                rel_signer.pqc, "inspect_public_key", return_value={"algorithm": "ML-DSA-87"}
            ), patch.object(
                rel_signer,
                "fetch_release_and_assets",
                return_value=({"isDraft": True, "isPrerelease": False}, [{"name": "a.zip"}]),
            ), patch.object(rel_signer, "resolve_source_manifest_commit", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "--commit"):
                    rel_signer.cmd_sign_release(
                        repo_root=ROOT,
                        repo="Robotweax/transport",
                        tag="v0.5.99",
                        keys_dir=base,
                        pub_keys_dir=ROOT / "keys",
                        openssl_bin="openssl",
                        gh_bin="gh",
                        include_slhdsa=False,
                        out_dir=out_dir,
                    )

    def test_workflow_verify_command_parses(self) -> None:
        workflow = ROOT / ".github/workflows/verify-release-signatures.yml"
        command = next(
            line.strip() for line in workflow.read_text().splitlines()
            if "output=$(python3 tools/sign_github_release.py" in line
        )
        argv = shlex.split(command.removeprefix("output=$(").removesuffix(")"))[2:]
        self.assertEqual(argv[-1], "${args[@]}")
        argv[-1:] = ["--tag", "v0.5.2", "--require-signed"]
        argv = ["test/repo" if arg == "$GH_REPO" else arg for arg in argv]
        with patch.object(rel_signer.pqc, "find_openssl", return_value="openssl"), patch.object(
            rel_signer, "find_gh", return_value="gh"
        ), patch.object(rel_signer, "cmd_verify_release", return_value="verified:v0.5.2") as verify:
            with patch("builtins.print"):
                self.assertEqual(rel_signer.main(argv), 0)
        self.assertEqual(verify.call_args.kwargs["repo"], "test/repo")
        self.assertEqual(verify.call_args.kwargs["tag"], "v0.5.2")
        self.assertTrue(verify.call_args.kwargs["require_signed"])

    def test_unsigned_published_release_cutoff(self) -> None:
        def verify(tag: str | None, require_signed: bool = False) -> str:
            return rel_signer.cmd_verify_release(
                repo="test/repo", tag=tag, pub_keys_dir=ROOT / "keys",
                openssl_bin="openssl", gh_bin="gh", require_signed=require_signed,
            )

        with patch.object(
            rel_signer, "fetch_release_and_assets", return_value=({"isDraft": False}, [])
        ), patch.object(rel_signer, "resolve_latest_tag", return_value="v0.5.2"):
            for tag in ("v0.4.0", "v0.5.1"):
                self.assertEqual(verify(tag), f"skipped:{tag}")
                with self.assertRaisesRegex(RuntimeError, "RELEASE_SIGNATURE_MANIFEST"):
                    verify(tag, require_signed=True)
            for tag in ("v0.5.2", "v0.5.10", "v0.6.0", "v1.0.0", None):
                with self.subTest(tag=tag), self.assertRaisesRegex(
                    RuntimeError, "RELEASE_SIGNATURE_MANIFEST"
                ):
                    verify(tag)

    def test_local_sign_requires_output_directory(self) -> None:
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            with self.assertRaisesRegex(ValueError, "--out-dir"):
                rel_signer.cmd_sign_release(
                    repo_root=ROOT, repo="test/repo", tag="v0.5.2",
                    keys_dir=Path("/nonexistent"), pub_keys_dir=ROOT / "keys",
                    openssl_bin="openssl", gh_bin="gh",
                )

    def test_sign_refuses_to_run_inside_github_actions(self) -> None:
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "GitHub Actions"):
                rel_signer.cmd_sign_release(
                    repo_root=ROOT,
                    repo="Robotweax/transport",
                    tag="v0.5.2",
                    keys_dir=Path("/nonexistent"),
                    pub_keys_dir=ROOT / "keys",
                    openssl_bin="openssl",
                    gh_bin="gh",
                )

    def test_sign_refuses_overwriting_windows_sha256sums_name(self) -> None:
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=False):
            with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                rel_signer.cmd_sign_release(
                    repo_root=ROOT,
                    repo="Robotweax/transport",
                    tag="v0.5.2",
                    keys_dir=Path("/nonexistent"),
                    pub_keys_dir=ROOT / "keys",
                    openssl_bin="openssl",
                    gh_bin="gh",
                    sha256sums_name="SHA256SUMS",
                )

    def test_validate_private_key_rejects_group_readable_permissions(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX permissions check")
        with tempfile.TemporaryDirectory() as tmpdir:
            key = Path(tmpdir) / "release-mldsa87.key.pem"
            key.write_text("-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n")
            key.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "permissions are too open"):
                rel_signer.validate_private_key(key)
            key.chmod(0o600)
            rel_signer.validate_private_key(key)


@unittest.skipIf(OPENSSL_35 is None, "OpenSSL >= 3.5 is not available on this host")
class PqcGitHubReleaseWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        assert OPENSSL_35 is not None
        self.openssl = OPENSSL_35

    def test_committed_repository_keys_match_security_and_readme_fingerprints(self) -> None:
        results = rel_signer.cmd_check_keys(ROOT, ROOT / "keys", self.openssl, check_docs=True)
        self.assertEqual([r["algorithm"] for r in results], ["ML-DSA-87", "SLH-DSA-SHA2-256f"])

    def test_check_keys_rejects_private_key_material_in_keys_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            keys_copy = Path(tmpdir) / "keys"
            shutil.copytree(ROOT / "keys", keys_copy)
            (keys_copy / "leaked.pem").write_text(
                "-----BEGIN PRIVATE KEY-----\nNEVER\n-----END PRIVATE KEY-----\n",
                encoding="ascii",
            )
            with self.assertRaisesRegex(RuntimeError, "private key material forbidden"):
                rel_signer.cmd_check_keys(ROOT, keys_copy, self.openssl, check_docs=False)

    def test_end_to_end_draft_sign_upload_and_verify_with_ephemeral_keys(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rwsrt-gh-sign-") as tmpdir:
            base = Path(tmpdir)
            offline_keys = base / "offline-keys"
            pub_keys = base / "repo-keys"
            remote_store = base / "remote-release"
            pub_keys.mkdir()
            remote_store.mkdir()

            rel_signer.pqc.cmd_keygen(self.openssl, offline_keys, enable_slh=True)
            for name in ("release-mldsa87.pub.pem", "release-slhdsa256f.pub.pem"):
                shutil.copy2(offline_keys / name, pub_keys / name)

            # Populate a synthetic Draft release matching Robotweax's real layout.
            win_ssl = b"signed-windows-openssl-exe\n"
            win_bc = b"signed-windows-bcrypt-exe\n"
            deb_pkg = b"debian-package-bytes\n"
            (remote_store / "robotweax-srt-0.5.2-windows-sdk-openssl.exe").write_bytes(win_ssl)
            (remote_store / "robotweax-srt-0.5.2-windows-sdk-bcrypt.exe").write_bytes(win_bc)
            (remote_store / "librobotweax-srt0.5_0.5.2-1.debian13_amd64.deb").write_bytes(deb_pkg)
            orig_win_sums = (
                f"{_sha256_bytes(win_ssl)}  robotweax-srt-0.5.2-windows-sdk-openssl.exe\n"
                f"{_sha256_bytes(win_bc)}  robotweax-srt-0.5.2-windows-sdk-bcrypt.exe\n"
            )
            (remote_store / "SHA256SUMS").write_text(orig_win_sums, encoding="utf-8")
            (remote_store / "SHA256SUMS-packages").write_text(
                f"{_sha256_bytes(deb_pkg)}  librobotweax-srt0.5_0.5.2-1.debian13_amd64.deb\n",
                encoding="utf-8",
            )
            commit_sha = "a" * 40
            tag_obj_sha = "b" * 40
            (remote_store / "tag-provenance.json").write_text(
                json.dumps({"tag": "v0.5.2", "object": tag_obj_sha, "commit": commit_sha}) + "\n",
                encoding="utf-8",
            )

            release_state = {
                "databaseId": 42,
                "isDraft": True,
                "isPrerelease": False,
                "tagName": "v0.5.2",
                "name": "Robotweax Transport 0.5.2",
                "url": "https://example.invalid/releases/v0.5.2",
            }

            def fake_fetch(_gh: str, _repo: str, _tag: str):
                assets = []
                for f in sorted(remote_store.iterdir()):
                    data = f.read_bytes()
                    assets.append(
                        {
                            "name": f.name,
                            "state": "uploaded",
                            "size": len(data),
                            "digest": "sha256:" + _sha256_bytes(data),
                        }
                    )
                return dict(release_state), assets

            def fake_download(_gh: str, _repo: str, _tag: str, dest: Path):
                for f in remote_store.iterdir():
                    shutil.copy2(f, dest / f.name)

            def fake_upload(_gh: str, _root: Path, _repo: str, _tag: str, files: list[Path], *, allow_published: bool):
                self.assertFalse(allow_published)
                for f in files:
                    target = remote_store / f.name
                    self.assertFalse(target.exists(), f"refusing to overwrite {f.name}")
                    shutil.copy2(f, target)

            def fake_verify_tag(_gh: str, _root: Path, _repo: str, tag: str, commit: str | None, obj: str | None):
                return {"tag": tag, "commit": commit or commit_sha, "object": obj or tag_obj_sha}

            with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=False), patch.object(
                rel_signer, "fetch_release_and_assets", side_effect=fake_fetch
            ), patch.object(
                rel_signer, "_download_release_assets", side_effect=fake_download
            ), patch.object(
                rel_signer, "_upload_pqc_assets", side_effect=fake_upload
            ), patch.object(
                rel_signer, "_run_verify_release_tag", side_effect=fake_verify_tag
            ):
                # Before signing, verify skips when require_signed=False and fails when True.
                self.assertEqual(
                    rel_signer.cmd_verify_release(
                        repo="Robotweax/transport",
                        tag="v0.5.2",
                        pub_keys_dir=pub_keys,
                        openssl_bin=self.openssl,
                        gh_bin="gh",
                        require_signed=False,
                    ),
                    "skipped:v0.5.2",
                )
                with self.assertRaisesRegex(RuntimeError, "RELEASE_SIGNATURE_MANIFEST.json"):
                    rel_signer.cmd_verify_release(
                        repo="Robotweax/transport",
                        tag="v0.5.2",
                        pub_keys_dir=pub_keys,
                        openssl_bin=self.openssl,
                        gh_bin="gh",
                        require_signed=True,
                    )

                local_dir = base / "local"
                local = rel_signer.cmd_sign_release(
                    repo_root=ROOT, repo="Robotweax/transport", tag="v0.5.2",
                    keys_dir=offline_keys, pub_keys_dir=pub_keys,
                    openssl_bin=self.openssl, gh_bin="gh", out_dir=local_dir,
                    expected_commit=commit_sha, expected_object=tag_obj_sha,
                )
                self.assertEqual(len(local), 5)
                for path in local:
                    self.assertEqual(path.parent, local_dir)
                    self.assertTrue(path.is_file())
                    self.assertFalse((remote_store / path.name).exists())

                def sign_and_upload():
                    return rel_signer.cmd_sign_release(
                        repo_root=ROOT,
                        repo="Robotweax/transport",
                        tag="v0.5.2",
                        keys_dir=offline_keys,
                        pub_keys_dir=pub_keys,
                        openssl_bin=self.openssl,
                        gh_bin="gh",
                        upload=True,
                        expected_commit=commit_sha,
                        expected_object=tag_obj_sha,
                    )

                # Simulate changes between the initial download and GitHub's
                # post-upload listing. Restore the draft after each attempt.
                for fault, error in (
                    ("late package", "do not match GitHub metadata"),
                    ("changed package", "GitHub digest mismatch for librobotweax"),
                    ("missing digest", "missing GitHub digest metadata for SHA384SUMS"),
                    ("wrong size", "size mismatch for SHA384SUMS"),
                ):
                    def changed_listing(*args):
                        release, assets = fake_fetch(*args)
                        sums = next((a for a in assets if a["name"] == "SHA384SUMS"), None)
                        if sums is not None:
                            if fault == "late package":
                                assets.append(dict(sums, name="late-package.deb"))
                            elif fault == "changed package":
                                package = next(a for a in assets if a["name"].endswith(".deb"))
                                package["digest"] = "sha256:" + "0" * 64
                            elif fault == "missing digest":
                                del sums["digest"]
                            else:
                                sums["size"] += 1
                        return release, assets

                    with self.subTest(fault=fault), patch.object(
                        rel_signer, "fetch_release_and_assets", side_effect=changed_listing
                    ):
                        with self.assertRaisesRegex(RuntimeError, error):
                            sign_and_upload()
                    for path in local:
                        (remote_store / path.name).unlink(missing_ok=True)

                uploaded = sign_and_upload()
                self.assertEqual(
                    [p.name for p in uploaded],
                    [
                        "SHA256SUMS-all",
                        "SHA384SUMS",
                        "SHA384SUMS.mldsa87.sig",
                        "SHA384SUMS.slhdsa256f.sig",
                        "RELEASE_SIGNATURE_MANIFEST.json",
                    ],
                )
                # Windows 2-line SHA256SUMS stayed untouched.
                self.assertEqual(
                    (remote_store / "SHA256SUMS").read_text(encoding="utf-8"),
                    orig_win_sums,
                )

                # Publish release and run automated verify.
                release_state["isDraft"] = False
                self.assertEqual(
                    rel_signer.cmd_verify_release(
                        repo="Robotweax/transport",
                        tag="v0.5.2",
                        pub_keys_dir=pub_keys,
                        openssl_bin=self.openssl,
                        gh_bin="gh",
                        require_signed=True,
                    ),
                    "verified:v0.5.2",
                )

                # Tampering with a published release asset fails closed.
                (remote_store / "librobotweax-srt0.5_0.5.2-1.debian13_amd64.deb").write_bytes(
                    deb_pkg + b"tampered"
                )
                with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                    rel_signer.cmd_verify_release(
                        repo="Robotweax/transport",
                        tag="v0.5.2",
                        pub_keys_dir=pub_keys,
                        openssl_bin=self.openssl,
                        gh_bin="gh",
                        require_signed=True,
                    )


if __name__ == "__main__":
    unittest.main()
