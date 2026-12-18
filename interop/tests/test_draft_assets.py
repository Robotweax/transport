"""Regression coverage for retries of the Windows SDK release upload."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "upload_draft_assets", Path(__file__).resolve().parents[2] / "packaging/windows/upload_draft_assets.py"
)
assert SPEC and SPEC.loader
assets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assets)


class DraftAssetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.paths = [Path(directory.name) / name for name in ("installer.exe", "SHA256SUMS")]
        for path in self.paths:
            path.write_bytes(path.name.encode())
        self.draft = {"databaseId": 123, "isDraft": True}

    def uploaded(self, path):
        return {"name": path.name, "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}

    def test_partial_retry_uploads_only_missing_files(self):
        with patch.object(assets, "gh_json", side_effect=[self.draft, [[], [self.uploaded(self.paths[1])]]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v1", self.paths)
            run.assert_called_once_with(["gh", "release", "upload", "v1", "--repo", "org/repo",
                                         str(self.paths[0])], check=True)

    def test_completed_retry_skips_upload(self):
        with patch.object(assets, "gh_json", side_effect=[self.draft, [[self.uploaded(p) for p in self.paths]]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v1", self.paths)
            run.assert_not_called()

    def test_conflict_checked_before_any_upload(self):
        matching = self.uploaded(self.paths[1])
        for change in ({"digest": "sha256:wrong"}, {"digest": None}, {"state": "starter"}):
            with self.subTest(change=change), \
                    patch.object(assets, "gh_json", side_effect=[self.draft, [[matching | change]]]), \
                    patch.object(assets.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                    assets.upload("org/repo", "v1", self.paths)
                run.assert_not_called()

    def test_published_release_is_refused(self):
        with patch.object(assets, "gh_json", return_value={"isDraft": False}), \
                patch.object(assets.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "published"):
                assets.upload("org/repo", "v1", self.paths)
            run.assert_not_called()

    def test_published_release_accepts_only_missing_files_when_allowed(self):
        published = {"databaseId": 123, "isDraft": False}
        with patch.object(assets, "gh_json", side_effect=[published, [[self.uploaded(self.paths[1])]]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v1", self.paths, allow_published=True)
            run.assert_called_once_with(["gh", "release", "upload", "v1", "--repo", "org/repo",
                                         str(self.paths[0])], check=True)

    def test_published_release_conflict_is_refused_when_allowed(self):
        published = {"databaseId": 123, "isDraft": False}
        conflict = self.uploaded(self.paths[1]) | {"digest": "sha256:wrong"}
        with patch.object(assets, "gh_json", side_effect=[published, [[conflict]]]), \
                patch.object(assets.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                assets.upload("org/repo", "v1", self.paths, allow_published=True)
            run.assert_not_called()

    def test_adding_new_assets_to_pqc_signed_release_is_refused(self):
        for marker in assets.PQC_SIGNATURE_ASSETS:
            for is_draft in (True, False):
                release = {"databaseId": 123, "isDraft": is_draft}
                existing = [
                    self.uploaded(self.paths[1]),
                    {"name": marker, "state": "uploaded", "digest": "sha256:" + ("a" * 64)},
                ]
                with self.subTest(marker=marker, is_draft=is_draft), \
                        patch.object(assets, "gh_json", side_effect=[release, [existing]]), \
                        patch.object(assets.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "PQC-signed release"):
                        assets.upload("org/repo", "v0.5.2", self.paths, allow_published=not is_draft)
                    run.assert_not_called()

    def test_idempotent_retry_on_pqc_signed_release_with_no_missing_files_succeeds(self):
        published = {"databaseId": 123, "isDraft": False}
        existing = [
            self.uploaded(self.paths[0]),
            self.uploaded(self.paths[1]),
            {"name": "RELEASE_SIGNATURE_MANIFEST.json", "state": "uploaded",
             "digest": "sha256:" + ("a" * 64)},
        ]
        with patch.object(assets, "gh_json", side_effect=[published, [existing]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v0.5.2", self.paths, allow_published=True)
            run.assert_not_called()
