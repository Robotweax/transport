"""Unit tests for tools/run_proverif.py manifest enforcement and mutant diff contracts."""
from __future__ import annotations

import difflib
import importlib.util
import io
import json
from pathlib import Path
import re
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "run_proverif", ROOT / "tools" / "run_proverif.py"
)
assert SPEC is not None and SPEC.loader is not None
run_proverif = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_proverif)


def strip_leading_comments(text: str) -> list[str]:
    lines = text.splitlines()
    idx = 0
    while idx < len(lines) and (
        not lines[idx].strip() or lines[idx].lstrip().startswith("(*")
    ):
        idx += 1
    return lines[idx:]


class RunProverifManifestTests(unittest.TestCase):
    def test_repository_manifest_matches_disk_and_queries(self) -> None:
        manifest_path = ROOT / "formal" / "manifest.json"
        self.assertTrue(manifest_path.is_file())
        errors = run_proverif.validate_manifest(manifest_path, ROOT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_every_mutant_is_a_minimal_diff_of_its_base_model(self) -> None:
        manifest = json.loads(
            (ROOT / "formal" / "manifest.json").read_text(encoding="utf-8")
        )
        for mutant_rel, spec in manifest["mutants"].items():
            base_rel = spec["base_model"]
            base_lines = strip_leading_comments(
                (ROOT / base_rel).read_text(encoding="utf-8")
            )
            mutant_lines = strip_leading_comments(
                (ROOT / mutant_rel).read_text(encoding="utf-8")
            )
            diff = [
                line
                for line in difflib.unified_diff(
                    base_lines, mutant_lines, lineterm=""
                )
                if (line.startswith("+") or line.startswith("-"))
                and not line.startswith(("+++", "---"))
            ]
            with self.subTest(mutant=mutant_rel, base=base_rel):
                self.assertGreater(len(diff), 0, "mutant is identical to base")
                self.assertLessEqual(
                    len(diff),
                    12,
                    f"mutant {mutant_rel} diverges too far from {base_rel}:\n"
                    + "\n".join(diff),
                )

    def test_positive_model_spec_enforces_exact_query_count_and_true(self) -> None:
        spec = {"expected_queries": 2}
        ok_results = [
            {"query": "not attacker(s[])", "verdict": "true"},
            {"query": "event(A) ==> event(B)", "verdict": "true"},
        ]
        passed, reason = run_proverif.check_results_against_spec(
            ok_results, expect_failure=False, spec=spec
        )
        self.assertTrue(passed, reason)

        # Wrong query count fails closed.
        passed, _ = run_proverif.check_results_against_spec(
            ok_results[:1], expect_failure=False, spec=spec
        )
        self.assertFalse(passed)

        # Cannot be proved or false fails closed.
        for bad_verdict in ("false", "cannot be proved"):
            passed, _ = run_proverif.check_results_against_spec(
                [ok_results[0], {"query": "event(A) ==> event(B)", "verdict": bad_verdict}],
                expect_failure=False,
                spec=spec,
            )
            self.assertFalse(passed)

    def test_mutant_spec_enforces_exact_false_and_true_partition(self) -> None:
        spec = {
            "expected_queries": 3,
            "expected_false": [
                r"event\(ListenerAdmittedFlag\([^)]*\)\)\s*==>\s*event\(AllowedFlag\([^)]*\)\)"
            ],
        }
        q_allow = "event(ListenerAdmittedFlag(c,l,f)) ==> event(AllowedFlag(f))"
        q_c = "inj-event(CallerConfirmedM1(c,l,f,t1,t2)) ==> inj-event(ListenerChallengedM1(c,l,f,t1))"
        q_l = "inj-event(ListenerConfirmedM1(c,l,f,t1,t2)) ==> inj-event(CallerConfirmedM1(c,l,f,t1,t2))"

        # Exact expected partition passes.
        passed, reason = run_proverif.check_results_against_spec(
            [
                {"query": q_allow, "verdict": "false"},
                {"query": q_c, "verdict": "true"},
                {"query": q_l, "verdict": "true"},
            ],
            expect_failure=True,
            spec=spec,
        )
        self.assertTrue(passed, reason)

        # Wrong query failing must be rejected (no "any false passes").
        passed, _ = run_proverif.check_results_against_spec(
            [
                {"query": q_allow, "verdict": "true"},
                {"query": q_c, "verdict": "false"},
                {"query": q_l, "verdict": "true"},
            ],
            expect_failure=True,
            spec=spec,
        )
        self.assertFalse(passed)

        # Unexpected extra false query must be rejected.
        passed, _ = run_proverif.check_results_against_spec(
            [
                {"query": q_allow, "verdict": "false"},
                {"query": q_c, "verdict": "false"},
                {"query": q_l, "verdict": "true"},
            ],
            expect_failure=True,
            spec=spec,
        )
        self.assertFalse(passed)

        # Wrong query count must be rejected.
        passed, _ = run_proverif.check_results_against_spec(
            [
                {"query": q_allow, "verdict": "false"},
                {"query": q_c, "verdict": "true"},
            ],
            expect_failure=True,
            spec=spec,
        )
        self.assertFalse(passed)

    def test_manifest_lookup_requires_registered_path(self) -> None:
        manifest = json.loads((ROOT / "formal/manifest.json").read_text(encoding="utf-8"))
        for section in ("models", "mutants"):
            entry = next(iter(manifest[section]))
            registered = ROOT / entry
            with self.subTest(section=section):
                options = dict(expect_failure=section == "mutants", repo_root=ROOT)
                self.assertEqual(
                    run_proverif.lookup_manifest_spec(manifest, registered, **options),
                    manifest[section][entry],
                )
                for other in (ROOT / "other" / registered.name, ROOT.parent / entry):
                    with self.assertRaises(KeyError):
                        run_proverif.lookup_manifest_spec(manifest, other, **options)

    def test_missing_manifest_entry_raises(self) -> None:
        manifest = {"models": {}, "mutants": {}}
        with self.assertRaises(KeyError):
            run_proverif.lookup_manifest_spec(
                manifest, Path("formal/unknown.pv"), expect_failure=False
            )

    def test_parse_proverif_results_handles_real_proverif_205_outputs(self) -> None:
        # Real ProVerif 2.05 output emits "cannot be proved." WITHOUT "is",
        # while true/false queries emit "is true." / "is false." and weaksecret
        # emits "RESULT Weak secret <name> is true.".
        captured_stdout = "\n".join(
            [
                "Linear part:",
                "Completing equations...",
                "--------------------------------------------------------------",
                "Verification summary:",
                "RESULT not attacker(secret_payload_initial[]) is true.",
                "RESULT Weak secret weak_passphrase is true.",
                "RESULT event(A(x_1)) ==> event(B(x_1)) is false.",
                "RESULT not attacker(s[]) cannot be proved.",
                "--------------------------------------------------------------",
            ]
        )
        parsed = run_proverif.parse_proverif_results(captured_stdout)
        self.assertEqual(
            parsed,
            [
                {"query": "not attacker(secret_payload_initial[])", "verdict": "true"},
                {"query": "Weak secret weak_passphrase", "verdict": "true"},
                {"query": "event(A(x_1)) ==> event(B(x_1))", "verdict": "false"},
                {"query": "not attacker(s[])", "verdict": "cannot be proved"},
            ],
        )
        # Ensure check_results_against_spec reports the explicit unproved
        # reason rather than a misleading result-count mismatch.
        passed, reason = run_proverif.check_results_against_spec(
            parsed, expect_failure=False, spec={"expected_queries": 4}
        )
        self.assertFalse(passed)
        self.assertIn("could not be proved", reason)
        self.assertIn("not attacker(s[])", reason)

    def test_manifest_flag_is_mandatory_and_all_is_exclusive(self) -> None:
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
            with self.assertRaises(SystemExit) as ctx:
                run_proverif.main(["--check-manifest"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--manifest", stderr.getvalue())

        with self.assertRaises(SystemExit) as ctx2:
            run_proverif.main(
                [
                    "--manifest",
                    str(ROOT / "formal" / "manifest.json"),
                    "--all",
                    "--model",
                    str(ROOT / "formal" / "acp1_session_auth.pv"),
                ]
            )
        self.assertIn("--all", str(ctx2.exception))

    def test_ci_workflow_runs_exact_manifest_models_and_mutants(self) -> None:
        manifest = json.loads(
            (ROOT / "formal" / "manifest.json").read_text(encoding="utf-8")
        )
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        ci_models = re.findall(r"--model\s+(formal/[^\s\\]+)", workflow)
        ci_mutants = re.findall(r"--mutant\s+(formal/[^\s\\]+)", workflow)
        self.assertEqual(
            len(ci_models),
            len(set(ci_models)),
            f"duplicate --model entries in ci.yml: {ci_models}",
        )
        self.assertEqual(
            len(ci_mutants),
            len(set(ci_mutants)),
            f"duplicate --mutant entries in ci.yml: {ci_mutants}",
        )
        self.assertEqual(set(ci_models), set(manifest["models"].keys()))
        self.assertEqual(set(ci_mutants), set(manifest["mutants"].keys()))

    def test_timeout_and_manifest_miss_still_write_summary(self) -> None:
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_proverif = tmp_path / "proverif"
            fake_proverif.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            out_timeout = tmp_path / "timeout-summary.json"
            model_path = ROOT / "formal" / "acp1_session_auth.pv"
            timeout_exc = subprocess.TimeoutExpired(
                cmd=[str(fake_proverif), str(model_path)],
                timeout=1,
                output="RESULT not attacker(x[]) is true.\n",
                stderr="timed out",
            )
            with mock.patch("subprocess.run", side_effect=timeout_exc):
                rc = run_proverif.main(
                    [
                        "--proverif",
                        str(fake_proverif),
                        "--manifest",
                        str(ROOT / "formal" / "manifest.json"),
                        "--timeout",
                        "1",
                        "--model",
                        str(model_path),
                        "--output",
                        str(out_timeout),
                    ]
                )
            self.assertEqual(rc, 1)
            data = json.loads(out_timeout.read_text(encoding="utf-8"))
            self.assertFalse(data["all_passed"])
            self.assertEqual(len(data["runs"]), 1)
            self.assertTrue(data["runs"][0]["timed_out"])
            self.assertFalse(data["runs"][0]["passed"])
            self.assertIn("timed out", data["runs"][0]["failure_reason"])

            out_miss = tmp_path / "miss-summary.json"
            rc_miss = run_proverif.main(
                [
                    "--proverif",
                    str(fake_proverif),
                    "--manifest",
                    str(ROOT / "formal" / "manifest.json"),
                    "--model",
                    str(ROOT / "formal" / "does_not_exist.pv"),
                    "--output",
                    str(out_miss),
                ]
            )
            self.assertEqual(rc_miss, 1)
            miss_data = json.loads(out_miss.read_text(encoding="utf-8"))
            self.assertFalse(miss_data["all_passed"])
            self.assertEqual(len(miss_data["runs"]), 1)
            self.assertFalse(miss_data["runs"][0]["passed"])
            self.assertIn("missing from manifest", miss_data["runs"][0]["failure_reason"])


if __name__ == "__main__":
    unittest.main()
