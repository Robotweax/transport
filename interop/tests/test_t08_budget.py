"""Synthetic T08 evidence only. No timing or network measurements."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import qualify_t08 as gate  # noqa: E402


def inputs():
    plan = gate.draft()
    plan["candidate_revision"] = "a" * 40
    runner = plan["runner"]
    runner.update(dict.fromkeys(runner, "synthetic"))
    runner.update(payload_bytes=1000, bitrate_bps=1000000, memory_ceiling_bytes=5000,
                  max_setup_contexts=64, network_seed=100)
    for index, artifact in enumerate(plan["artifacts"].values()):
        artifact.update(library_sha256=str(index) * 64, executable_sha256=str(index + 2) * 64)
    return plan


def completed(row):
    return dict(row, status="completed", elapsed_us=100, cpu_us=20, peak_rss_bytes=4000,
                peak_setups=1, setup_bytes=12000, verified_media=True, observed_suite=row["suite"],
                **dict.fromkeys(gate.SAFETY, False))


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.plan = inputs()
        self.digest = gate.fingerprint(self.plan)

    def test_incomplete_or_edited_limits(self):
        with self.assertRaises(ValueError):
            gate.fingerprint(gate.draft())
        self.plan["runner"]["memory_ceiling_bytes"] = None
        with self.assertRaisesRegex(ValueError, "memory_ceiling"):
            gate.fingerprint(self.plan)
        with self.assertRaises(ValueError):
            gate.fingerprint(dict(inputs(), attempts=1))

    def test_candidate_library_must_differ_from_baseline(self):
        artifacts = self.plan["artifacts"]
        artifacts["candidate"]["library_sha256"] = artifacts["baseline"]["library_sha256"]
        with self.assertRaisesRegex(ValueError, "distinct candidate library"):
            gate.fingerprint(self.plan)

    def test_one_consumer_may_run_against_both_libraries(self):
        artifacts = self.plan["artifacts"]
        artifacts["candidate"]["executable_sha256"] = artifacts["baseline"]["executable_sha256"]
        self.assertRegex(gate.fingerprint(self.plan), "^[0-9a-f]{64}$")

    def test_changed_runner_cannot_use_previous_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            self.plan["runner"]["memory_ceiling_bytes"] += 1
            path.write_text(json.dumps(self.plan))
            result = subprocess.run([sys.executable, gate.__file__, "schedule", "--plan", path,
                                     "--approved-sha256", self.digest], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            self.assertIn(b"previously approved", result.stderr)

    def test_complete_matrix_and_isolated_failure(self):
        def samples():
            for n, row in enumerate(gate.schedule(self.plan, self.digest)):
                sample = completed(row)
                if n == 1:
                    sample["early_publication"] = True
                yield sample

        report = gate.score(self.plan, self.digest, samples())
        self.assertEqual(len(report["cells"]), 24)
        self.assertEqual(report["blocked_cells"], 1)
        self.assertEqual(report["cells"][0]["blocked_by"], ["candidate.early_publication"])
        self.assertEqual(sum(c["candidate"]["attempted"] for c in report["cells"]), 24000)

    def test_pairing_and_provenance(self):
        rows = gate.schedule(self.plan, self.digest)
        a, b = next(rows), next(rows)
        self.assertEqual(a["seed"], b["seed"])
        self.assertNotEqual(a["build"], b["build"])
        self.assertEqual(next(rows)["build"], b["build"])
        for bad in ([a], [a, a], [dict(b, seed=3)], [dict(a, plan_sha256="changed")],
                    [dict(b, library_sha256=a["library_sha256"])]):
            with self.assertRaises(ValueError):
                gate.score(self.plan, self.digest, bad)

    def test_cutoffs_and_outcome_counts(self):
        good = completed({"suite": "0x0002"})
        refused = dict(good, status="refused", observed_suite=None, verified_media=False)
        timeout = dict(refused, status="timed_out", elapsed_us=gate.TIMEOUT_US)
        baseline = gate.summarize([good] * 1000, self.plan["runner"])
        for path, target in (("clean", 1000), ("loss", 990), ("reorder", 950)):
            for n in (target, target - 1):
                rows = [good] * n + [timeout] * ((1000 - n) // 2)
                rows += [refused] * (1000 - len(rows))
                summary = gate.summarize(rows, self.plan["runner"])
                self.assertEqual(summary["refused"] + summary["timed_out"], 1000 - n)
                low, high = summary["completion_wilson_95"]
                self.assertLess(low, n / 1000)
                self.assertGreaterEqual(high, n / 1000 - 1e-12)
                result = gate.compare(("0x0002", 4, 1280, path), baseline, summary)
                self.assertEqual(result["blocked_by"], [] if n == target else ["completion"])

    def test_regression_and_resource_boundaries(self):
        good = completed({"suite": "0x0003"})
        def reasons(**changes):
            original = gate.summarize([good] * 1000, self.plan["runner"])
            candidate = gate.summarize([dict(good, **changes)] * 1000, self.plan["runner"])
            return gate.compare(gate.CELLS[-1], original, candidate)["blocked_by"]

        self.assertEqual(reasons(elapsed_us=115, cpu_us=23, peak_rss_bytes=5000, peak_setups=64), [])
        self.assertEqual(reasons(elapsed_us=116, cpu_us=24), ["p95_regression", "cpu_regression"])
        self.assertIn("candidate.setup_bound", reasons(peak_setups=65))
        self.assertIn("candidate.memory_ceiling", reasons(peak_rss_bytes=5001))
        self.assertIn("candidate.invalid_completion", reasons(observed_suite="0x0002"))
        self.assertIn("candidate.invalid_completion", reasons(elapsed_us=gate.TIMEOUT_US + 1))
        self.assertIn("candidate.timeout_accounting",
                      reasons(status="timed_out", verified_media=False, elapsed_us=5))
        for flag in gate.SAFETY:
            self.assertIn("candidate." + flag, reasons(**{flag: True}))

    def test_percentiles_and_failed_attempt_costs(self):
        good = completed({"suite": "0x0002"})
        rows = [dict(good, elapsed_us=i) for i in range(1, 101)]
        rows.append(dict(good, status="failed", verified_media=False, cpu_us=100))
        stats = gate.summarize(rows, self.plan["runner"])
        self.assertEqual(stats["first_verified_media_us"], {"p50": 50, "p95": 95, "p99": 99})
        self.assertEqual(stats["cpu_us_per_completion"], 21)
        self.assertEqual(stats["setup_bytes"], 101 * 12000)
        self.assertAlmostEqual(stats["setup_bps"], 101 * 12000 * 8000000 / 5150)
        self.assertEqual(stats["failed"], 1)
