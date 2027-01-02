#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Inventory a private qualification index without promoting reported results."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import sys

FIELDS = ("matrix_record_1_based", "case_id", "group", "reported_status",
          "evidence_path", "review_flags", "review_note")
STATUSES = ("PASS", "FAIL", "BLOCKED", "NOT-TESTED")
SCOPES = ("rerun", "reused", "excluded", "pending")


def inventory(data):
    """Bind each original row to its immutable index, including repeated trials."""
    source = hashlib.sha256(data).hexdigest()
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise ValueError("unexpected index header")
    attempts = {}
    for number, row in enumerate(reader, 1):
        if (None in row or None in row.values()
                or row["matrix_record_1_based"] != str(number)
                or row["reported_status"] not in STATUSES
                or not row["case_id"].strip() or not row["group"].strip()):
            raise ValueError(f"invalid record at position {number}")
        attempts[f"{source}:{number}"] = row
    if not attempts:
        raise ValueError("empty index")
    return attempts


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate decision field")
    return result


def summarize(attempts, decisions):
    """Apply explicit review decisions. Source order alone never selects a winner."""
    scopes = dict.fromkeys(attempts, "pending")
    reviewed = set()
    superseded = set()
    for entry in decisions:
        if not isinstance(entry, dict) or set(entry) != {"attempt", "scope", "supersedes"}:
            raise ValueError("invalid review fields")
        key, scope, prior = entry["attempt"], entry["scope"], entry["supersedes"]
        if (not isinstance(key, str) or key not in attempts or key in reviewed
                or scope not in SCOPES):
            raise ValueError("invalid or duplicate decision")
        if scope in ("rerun", "reused") and (
                attempts[key]["reported_status"] not in ("PASS", "FAIL")
                or not attempts[key]["evidence_path"].strip()
                or attempts[key]["review_flags"].strip() not in ("", "repeated ID")):
            raise ValueError("unresolved evidence cannot enter reviewed totals")
        if prior is not None:
            if (not isinstance(prior, str) or prior not in attempts or prior in superseded
                    or scope != "rerun"
                    or int(attempts[prior]["matrix_record_1_based"]) >= int(attempts[key]["matrix_record_1_based"])
                    or any(attempts[prior][k] != attempts[key][k] for k in ("case_id", "group"))):
                raise ValueError("invalid supersession")
            superseded.add(prior)
        reviewed.add(key)
        scopes[key] = scope

    if any(scopes[key] == "excluded" for key in superseded):
        raise ValueError("conflicting exclusion and supersession")
    scopes.update(dict.fromkeys(superseded, "superseded"))
    active = set()
    totals = {s: Counter() for s in (*SCOPES, "superseded")}
    for key, row in attempts.items():
        scope = scopes[key]
        if scope in ("rerun", "reused"):
            case = (row["group"], row["case_id"])
            if case in active:
                raise ValueError("multiple active results for one case")
            active.add(case)
        totals[scope][row["reported_status"]] += 1
    counts = Counter(row["case_id"] for row in attempts.values())
    return {
        "attempts": len(attempts),
        "distinct_case_ids": len(counts),
        "repeated_case_ids": sum(n > 1 for n in counts.values()),
        "flagged_attempts": sum(bool(r["review_flags"].strip()) for r in attempts.values()),
        "reported_by_scope": {s: {k: c[k] for k in STATUSES} for s, c in totals.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("--decisions", type=Path, help="Private JSON array of review decisions")
    parser.add_argument("--ledger", type=Path, help="Create a new private attempt ledger")
    args = parser.parse_args()
    try:
        attempts = inventory(args.index.read_bytes())
        decisions = json.loads(args.decisions.read_bytes(), object_pairs_hook=unique_fields) if args.decisions else []
        if not isinstance(decisions, list):
            raise ValueError("invalid decisions")
        summary = summarize(attempts, decisions)
        if args.ledger:
            with os.fdopen(os.open(args.ledger, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                           "w", encoding="utf-8") as output:
                json.dump({"attempts": attempts, "decisions": decisions}, output, indent=2)
                output.write("\n")
    except (ValueError, OSError, csv.Error):
        print("Cannot reconcile index. Check input, decisions and output destination.", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
