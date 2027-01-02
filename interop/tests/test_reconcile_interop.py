# SPDX-License-Identifier: MIT
"""Only synthetic inputs. No case identifiers or paths belong in public totals."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import reconcile_interop as review  # noqa: E402

DATA = (",".join(review.FIELDS) + """
1,secret-a,live,FAIL,a.json,repeated ID,
2,secret-a,live,PASS,b.json,repeated ID,
3,secret-b,live,PASS,c.json,,
4,secret-c,abi,BLOCKED,,blank outcome,
5,secret-d,abi,NOT-TESTED,,,
6,secret-e,live,PASS,e.json,literal None,
""").encode()


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.rows = review.inventory(DATA)
        self.keys = list(self.rows)

    def decision(self, i, scope="rerun", prior=None):
        return dict(attempt=self.keys[i], scope=scope,
                    supersedes=None if prior is None else self.keys[prior])

    def test_inventory_is_source_bound_and_no_retry_is_implicit(self):
        self.assertEqual(self.rows, review.inventory(DATA))
        self.assertTrue(self.rows.keys().isdisjoint(review.inventory(DATA.replace(b"a.json", b"x.json"))))
        summary = review.summarize(self.rows, [])
        self.assertEqual(summary["attempts"], 6)
        self.assertEqual(summary["distinct_case_ids"], 5)
        self.assertEqual(summary["repeated_case_ids"], 1)
        self.assertEqual(sum(summary["reported_by_scope"]["pending"].values()), 6)

    def test_scopes_are_disjoint_and_order_independent(self):
        decisions = [self.decision(0), self.decision(1, prior=0),
                     self.decision(2, "reused"), self.decision(3, "excluded")]
        summary = review.summarize(self.rows, decisions)
        self.assertEqual(summary, review.summarize(self.rows, reversed(decisions)))
        totals = summary["reported_by_scope"]
        self.assertEqual(totals["rerun"]["PASS"], 1)
        self.assertEqual(totals["reused"]["PASS"], 1)
        self.assertEqual(totals["superseded"]["FAIL"], 1)
        self.assertEqual(totals["excluded"]["BLOCKED"], 1)
        self.assertEqual(sum(sum(row.values()) for row in totals.values()), 6)

    def test_reject_ambiguous_decisions(self):
        for decisions in ([self.decision(1), self.decision(1)],
                          [self.decision(0), self.decision(1)],
                          [self.decision(1, prior=2)], [self.decision(2, prior=0)],
                          [self.decision(0, prior=1)], [self.decision(1, prior=1)],
                          [self.decision(0, "excluded"), self.decision(1, prior=0)],
                          [self.decision(3)], [self.decision(4)], [self.decision(5)],
                          [self.decision(2) | {"attempt": "unknown"}]):
            with self.subTest(decisions=decisions), self.assertRaises(ValueError):
                review.summarize(self.rows, decisions)

    def test_reject_malformed_input(self):
        for bad in (b"", DATA.replace(b"2,secret", b"1,secret"),
                    DATA.replace(b"PASS", b"OK"), DATA.replace(b"e.json", b"e.json,extra")):
            with self.assertRaises(ValueError):
                review.inventory(bad)
        with self.assertRaises(ValueError):
            json.loads('{"scope":"pending","scope":"rerun"}', object_pairs_hook=review.unique_fields)

    def test_export_is_private_exclusive_and_summary_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            index, ledger = Path(tmp) / "index.csv", Path(tmp) / "ledger.json"
            index.write_bytes(DATA)
            cmd = [sys.executable, review.__file__, str(index), "--ledger", str(ledger)]
            result = subprocess.run(cmd, capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout), review.summarize(self.rows, []))
            self.assertEqual(json.loads(ledger.read_bytes())["attempts"], self.rows)
            again = subprocess.run(cmd, capture_output=True)
            self.assertNotEqual(again.returncode, 0)
            for value in (b"secret-a", b"a.json", str(index).encode()):
                self.assertNotIn(value, result.stdout + result.stderr + again.stdout + again.stderr)
