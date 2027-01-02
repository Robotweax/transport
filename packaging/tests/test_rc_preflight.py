# SPDX-License-Identifier: MIT
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(ROOT / "packaging"), *sys.path]):
    import rc_preflight as rc


class CandidateChecks(unittest.TestCase):
    def test_require_approved_identity(self):
        with patch.object(rc, "github") as api:
            for commit, tag in [("HEAD", "a" * 40), ("a" * 40, ""), ("b" * 40, "short")]:
                with self.assertRaises(ValueError):
                    rc.check(ROOT, commit, "a" * 40, tag, True, True)
            api.assert_not_called()
            api.return_value = {"object": {"sha": "c" * 40}}
            with self.assertRaisesRegex(ValueError, "superseded"):
                rc.check(ROOT, "b" * 40, "a" * 40, "", False, True)

    def test_export_comparison(self):
        def bundle(name="file", data=b"ok", mode=0o644, kind=tarfile.REGTYPE, count=1):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as archive:
                entry = tarfile.TarInfo("root/" + name)
                entry.mode, entry.type, entry.size = mode, kind, len(data)
                for _ in range(count):
                    archive.addfile(entry, io.BytesIO(data))
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "test.tar"
                path.write_bytes(stream.getvalue())
                return rc.inventory(path, "root/")

        self.assertNotEqual(bundle(), bundle(data=b"no"))
        self.assertNotEqual(bundle(), bundle(mode=0o755))
        for args in (dict(name="../file"), dict(count=2), dict(count=0),
                     dict(kind=tarfile.SYMTYPE, data=b"")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                bundle(**args)

    def test_rehearsal_checks_real_git_export_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args])
            git("init", "-q")
            (directory / "CMakeLists.txt").write_text(
                "project(robotweax_srt VERSION 1.1.0 LANGUAGES C CXX)\n", encoding="utf-8")
            git("add", "CMakeLists.txt")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            commit = git("rev-parse", "HEAD").decode().strip()
            archive = git("archive", "--format=tar.gz", f"--prefix=transport-{commit}/", commit)
            pin = dict(commit=commit, tag=rc.TAG, version=rc.TAG[1:], abi="1",
                       url=f"https://github.com/Robotweax/transport/archive/{commit}.tar.gz",
                       sha256=hashlib.sha256(archive).hexdigest())
            (directory / "candidate.json").write_text(json.dumps(pin), encoding="utf-8")
            with patch.dict("os.environ", GIT_DIR=str(directory / ".git")), patch.object(
                rc, "github", return_value={"object": {"sha": commit}}
            ), patch.object(rc.urllib.request, "urlopen", return_value=io.BytesIO(archive)):
                evidence = rc.check(directory, commit, commit, "", False, True)
            self.assertTrue(evidence["tree_compared"])
            self.assertEqual(evidence["sha256"], pin["sha256"])
            self.assertNotIn("tag_object", evidence)

    def test_workflow_boundaries(self):
        workflows = ROOT / ".github/workflows"
        text = (workflows / "rc-packaging.yml").read_text()
        self.assertIn("  workflow_dispatch:", text)
        for forbidden in ("  push:", "  pull_request:", "contents: write", "packages: write",
                          "gh release", "upload_draft_assets", "overwrite: true"):
            self.assertNotIn(forbidden, text)
        for stable in ("packaging.yml", "windows-sdk.yml"):
            self.assertIn("'!v*-rc.*'", (workflows / stable).read_text())
        before, sign = text.split("\n  sign:\n")
        self.assertNotIn("id-token: write", before)
        self.assertIn("--compare-tree", before)
        self.assertIn("GITHUB_RUN_ATTEMPT", before)
        self.assertIn("needs: [validate, rebuild, rebuild-arm64-runtime]", sign)
        self.assertIn("if: inputs.sign &&", sign)
        self.assertEqual(text.count("environment: windows-release-signing"), 2)
        sequence = ["artifact-ids: ${{ needs.rebuild.outputs.artifact-id }}",
                    "Assert-SdkInstallerProvenance", "rc_preflight.py --signing",
                    "azure/login@", "azure/artifact-signing-action@", "-WriteManifest",
                    "test-installers.ps1", "-RequireManifest", "rc_preflight.py --signing",
                    "provenance.json", "actions/upload-artifact@"]
        for marker in sequence:
            self.assertIn(marker, sign)
            sign = sign.split(marker, 1)[1]
