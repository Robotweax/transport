# SPDX-License-Identifier: MIT
"""Regression checks for the installed-runtime evidence, using synthetic events."""

import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("t07_installed", ROOT / "tests/package_consumer/t07/run.py")
runner = importlib.util.module_from_spec(SPEC)
with patch.dict(sys.modules, {SPEC.name: runner}), patch.object(sys, "path", sys.path.copy()):
    SPEC.loader.exec_module(runner)


def events(suite):
    rows = [
        dict(case="setup-drop", outcome="served-after-setup-drops", setup_refusals=3, delivered=1),
        dict(case="no-stream-valid", outcome="ungranted-refused-then-authorized", attempt=2, delivered=1),
    ]
    rows.extend(dict(case="no-stream-" + reason, outcome="terminal-local-denial", delivered=0)
                for reason in ("missing", "malformed", "operation"))
    return [dict(row, suite=suite) for row in rows]


class InstalledControls(unittest.TestCase):
    def test_summary_separates_departures_from_observed_setup_refusals(self):
        for suite in runner.SUITES.values():
            for count in (0, 3, 6):
                rows = events(suite)
                rows[0].update(setup_refusals=count, unrelated="private")
                rows.insert(0, dict(case="setup-drop", suite=suite, outcome="authorized", delivered=1))
                summary = runner.control_summary(suite, rows)
                self.assertEqual(len(summary), 5)
                self.assertEqual(summary["setup-drop"]["setup_refusals"], count)
                self.assertEqual(summary["setup-drop"]["departures"], 6)
                self.assertEqual(sum(r["delivered_datagrams"] for r in summary.values()), 2)
                self.assertNotIn("private", json.dumps(summary))

    def test_reject_incomplete_or_inconsistent_evidence(self):
        for suite in runner.SUITES.values():
            rows = events(suite)
            for bad in (rows[:-1], rows + rows[:1]):
                with self.assertRaises(RuntimeError):
                    runner.control_summary(suite, bad)
            for index, changes in (
                (0, dict(setup_refusals=7)), (0, dict(setup_refusals=False)),
                (0, dict(suite="wrong")), (1, dict(attempt=1)),
                (2, dict(delivered=1)), (3, dict(outcome="authorized")), (4, dict(delivered=False)),
            ):
                rows = events(suite)
                rows[index].update(changes)
                with self.subTest(suite=suite, changes=changes), self.assertRaises(RuntimeError):
                    runner.control_summary(suite, rows)

    def test_cases_use_installed_executable_and_runtime_environment(self):
        vectors = json.loads((ROOT / "tests/vectors/peerauth_v2_test_vectors.json").read_text(
            encoding="utf-8"))["positive_kat_suites"]
        package = runner.Package(Path("app"), Path("prefix/lib/transport"), True)
        for vector in vectors:
            suite = runner.SUITES[vector["suite_id"]]
            with patch.object(runner, "run_cases", return_value=events(suite)) as run:
                runner.installed_controls(package, vector)
                app, root, profile, ids, env = run.call_args.args
                self.assertEqual((app, profile), (package.app, suite))
                self.assertEqual(env["T07_LIBRARY"], str(package.library))
                self.assertTrue(run.call_args.kwargs["installed"])
                self.assertNotEqual(ids["other"], ids["listener"])
                self.assertFalse(root.exists())
