import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch


SELECT_SOURCE = Path(__file__).resolve().parents[1] / "select_source.py"


class PackagingSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def manifest(self, version, commit, *, data_overrides=None):
        url = f"https://github.com/Robotweax/transport/archive/{commit}.tar.gz"
        digest = "f" * 64
        data = {"version": version, "tag": f"v{version}", "commit": commit,
                "url": url, "sha256": digest}
        data.update(data_overrides or {})
        (self.directory / f"source-{version}.json").write_text(
            json.dumps(data), encoding="utf-8",
        )
        return f"{url} {digest}\n"

    def run_selector(self, *args):
        return subprocess.run(
            [sys.executable, SELECT_SOURCE, "--directory", self.directory, *args],
            text=True, capture_output=True, check=False,
        )

    def test_matching_tag_selects_active_manifest(self):
        self.manifest("1.2.9", "a" * 40)
        expected = self.manifest("1.2.10", "b" * 40)
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "b" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

    def candidate(self):
        archive = self.directory / "fixture.tar.gz"
        archive.write_bytes(b"synthetic release archive")
        self.manifest("1.1.0-rc.1", "c" * 40, data_overrides={
            "abi": "1", "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        })
        (self.directory / "source-1.1.0-rc.1.json").replace(self.directory / "candidate.json")
        return archive

    def test_candidate_annotation_binds_live_ref_and_archive(self):
        with patch.object(sys, "path", [str(SELECT_SOURCE.parent), *sys.path]):
            import verify_candidate_tag as verifier

        archive = self.candidate()
        tag, commit, oid = "v1.1.0-rc.1", "c" * 40, "a" * 40
        ref = {"ref": f"refs/tags/{tag}", "object": {"type": "tag", "sha": oid}}
        annotation = {"tag": tag, "sha": oid, "object": {"type": "commit", "sha": commit}}
        args = (self.directory, archive, tag, commit, oid)
        with patch.object(verifier, "github", side_effect=[ref, annotation, ref]) as api:
            result = verifier.verify(*args)
            self.assertEqual(result["channel"], "candidate")
            self.assertEqual(result["tag_object"], oid)
            self.assertEqual(result["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertEqual(api.call_args_list, [
                call(f"ref/tags/{tag}"), call(f"tags/{oid}"), call(f"ref/tags/{tag}"),
            ])

        moved = dict(ref, object={"type": "tag", "sha": "b" * 40})
        for responses in (
            [moved], [dict(ref, ref="refs/tags/v1.1.0")],
            [dict(ref, object={"type": "commit", "sha": commit})],
            [ref, dict(annotation, tag="v1.1.0-rc.2")],
            [ref, dict(annotation, sha="d" * 40)],
            [ref, dict(annotation, object={"type": "tag", "sha": commit})],
            [ref, dict(annotation, object={"type": "commit", "sha": "d" * 40})],
            [ref, annotation, moved],
        ):
            with self.subTest(responses=responses), patch.object(
                verifier, "github", side_effect=responses
            ), self.assertRaises(ValueError):
                verifier.verify(*args)

        with patch.object(verifier, "github") as api:
            for bad in ((tag, commit, "short"), ("v1.1.0", commit, oid),
                        ("v1.1.0-rc.2", commit, oid), (tag, "e" * 40, oid)):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    verifier.verify(self.directory, archive, *bad)
            archive.write_bytes(b"replaced")
            with self.assertRaises(ValueError):
                verifier.verify(*args)
            api.assert_not_called()

    def test_candidate_archive_is_explicit_and_isolated_from_stable_selection(self):
        stable = self.manifest("1.0.1", "a" * 40)
        archive = self.candidate()
        args = ["--tag", "v1.1.0-rc.1", "--tagged-commit", "c" * 40]
        result = self.run_selector("--json", "--candidate-archive", archive, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        selected = json.loads(result.stdout)
        self.assertEqual(selected["channel"], "candidate")
        self.assertEqual(selected["version"], "1.1.0-rc.1")
        self.assertEqual(selected["product_version"], "1.1.0")
        self.assertEqual(selected["commit"], "c" * 40)
        self.assertEqual(self.run_selector().stdout, stable)
        for invalid in (args, ["--candidate-archive", archive, *args],
                        ["--candidate-archive", archive, "--json"]):
            with self.subTest(invalid=invalid):
                result = self.run_selector(*invalid)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_candidate_rejects_stale_or_altered_inputs(self):
        archive = self.candidate()
        manifest = self.directory / "candidate.json"
        original = json.loads(manifest.read_text())

        def reject(tag="v1.1.0-rc.1", commit="c" * 40):
            result = self.run_selector("--json", "--candidate-archive", archive,
                                       "--tag", tag, "--tagged-commit", commit)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

        reject(tag="v1.1.0")
        reject(tag="v1.1.0-rc.2")
        reject(commit="b" * 40)
        for field, value in (("abi", "2"), ("abi", ""), ("version", "1.1.0"),
                             ("tag", "v1.1.0-rc.2"), ("url", "invalid")):
            with self.subTest(field=field):
                manifest.write_text(json.dumps({**original, field: value}))
                reject()
        manifest.write_text(json.dumps({k: v for k, v in original.items() if k != "abi"}))
        reject()
        manifest.write_text(json.dumps(original))
        archive.write_bytes(b"modified")
        reject()
        self.candidate()
        manifest.unlink()
        reject()

    def test_new_tag_with_only_previous_manifest_fails(self):
        self.manifest("1.2.9", "a" * 40)
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "b" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("does not match release tag v1.2.10", result.stderr)

    def test_historical_tag_cannot_qualify_newer_recipes(self):
        self.manifest("1.2.9", "a" * 40)
        self.manifest("1.2.10", "b" * 40)
        result = self.run_selector("--tag", "v1.2.9", "--tagged-commit", "a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("does not match release tag v1.2.9", result.stderr)

    def test_wrong_tag_version_or_commit_fails(self):
        for overrides in ({"tag": "v1.2.9"}, {"version": "1.2.9"}, {"commit": "b" * 40}):
            with self.subTest(overrides=overrides):
                self.manifest("1.2.10", "a" * 40, data_overrides=overrides)
                result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "a" * 40)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("does not match release tag", result.stderr)

    def test_tag_manifest_cannot_point_to_previous_archive(self):
        self.manifest("1.2.10", "a" * 40, data_overrides={
            "url": "https://github.com/Robotweax/transport/archive/" + "b" * 40 + ".tar.gz",
        })
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("URL does not pin", result.stderr)

    def test_untagged_run_uses_latest_numeric_version(self):
        self.manifest("1.2.9", "a" * 40)
        expected = self.manifest("1.2.10", "b" * 40)
        result = self.run_selector()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

    def test_json_output_includes_version_and_abi(self):
        self.manifest("1.2.10", "b" * 40, data_overrides={"abi": "1.2"})
        result = self.run_selector("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["version"], "1.2.10")
        self.assertEqual(parsed["abi"], "1.2")
        self.assertEqual(parsed["commit"], "b" * 40)
        self.assertEqual(parsed["sha256"], "f" * 64)

    def test_major_release_accepts_and_defaults_to_major_abi(self):
        self.manifest("1.0.0", "c" * 40)
        result = self.run_selector("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["abi"], "1")

        self.manifest("1.0.0", "c" * 40, data_overrides={"abi": "1"})
        result = self.run_selector("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["abi"], "1")
