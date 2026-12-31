#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare an unsigned Transport 1.1 release review from sanitized evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

GATES = tuple(f"T{i:02}" for i in range(1, 10))
DOCUMENTS = (
    "scope",
    "exclusions",
    "support-runbook",
    "dependencies",
    "external-review",
    "shipping-findings",
    "migration-guide",
    "rollback-log",
    "notes",
)
STEPS = (
    "standby_qualified",
    "candidate_stopped",
    "same_policy_restored",
    "peer_and_grants_verified",
    "unauthorized_media_rejected",
    "reconnect_passed",
)
SCHEMA = "transport-t10-review-v1"


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular evidence file")
    return path.read_bytes()


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def fields(obj, expected):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise ValueError("unexpected record structure")


def candidate(data):
    report = parse(data)
    patterns = {
        "tag": r"v1\.1\.[0-9]+(?:-rc[.-]?[0-9]+)?",
        "commit": "[0-9a-f]{40}",
        "tag_object": "[0-9a-f]{40}",
        "declared_profile": "[A-Za-z0-9_.-]{1,80}",
        "manifest_sha384": "[0-9a-f]{96}",
        "mldsa_spki": "[0-9a-f]{64}",
        "slhdsa_spki": "[0-9a-f]{64}",
    }
    fields(report, (*patterns, "schema", "staging_verified", "verified_artifacts"))
    if (
        report["schema"] != "transport-t09-staging-v1"
        or report["staging_verified"] is not True
        or type(report["verified_artifacts"]) is not int
        or report["verified_artifacts"] < 2
    ):
        raise ValueError("invalid T09 staging result")
    for key, pattern in patterns.items():
        if not isinstance(report[key], str) or not re.fullmatch(pattern, report[key]):
            raise ValueError("invalid T09 candidate field")
    return report


def draft(root):
    data = read(root / "staging.json")
    return {
        "schema": SCHEMA,
        "candidate": candidate(data),
        "staging_sha384": hashlib.sha384(data).hexdigest(),
        "gates": {
            gate: {"accepted": None, "candidate_sha384": None, "evidence_sha384": None}
            for gate in GATES
        },
        "documents": dict.fromkeys(DOCUMENTS),
        "rollback": {"maintainers": [None, None], **dict.fromkeys(STEPS)},
        "open_critical": None,
        "open_high": None,
        "external_review": None,
        "guide_tested_and_published": None,
    }


def digest(path):
    data = read(path)
    if not data.strip():
        raise ValueError("empty evidence")
    return hashlib.sha384(data).hexdigest()


def review(root, record):
    template = draft(root)
    fields(record, template)
    if (
        record["schema"] != SCHEMA
        or record["staging_sha384"] != template["staging_sha384"]
        or json.dumps(record["candidate"], sort_keys=True)
        != json.dumps(template["candidate"], sort_keys=True)
    ):
        raise ValueError("candidate mismatch")
    fields(record["gates"], GATES)
    fields(record["documents"], DOCUMENTS)
    rollback = record["rollback"]
    fields(rollback, template["rollback"])
    blocked = []
    for gate, entry in record["gates"].items():
        fields(entry, template["gates"][gate])
        if (
            entry["accepted"] is not True
            or entry["candidate_sha384"] != template["staging_sha384"]
            or entry["evidence_sha384"] != digest(root / f"{gate}.md")
        ):
            blocked.append(gate)
    for name in DOCUMENTS:
        if record["documents"][name] != digest(root / f"{name}.md"):
            blocked.append(name)
    people = rollback["maintainers"]
    if (
        not isinstance(people, list)
        or len(people) != 2
        or not all(
            isinstance(p, str) and re.fullmatch("[a-z0-9_-]{1,40}", p) for p in people
        )
        or people[0] == people[1]
    ):
        blocked.append("two_maintainers")
    blocked.extend(step for step in STEPS if rollback[step] is not True)
    for count in ("open_critical", "open_high"):
        if type(record[count]) is not int or record[count] != 0:
            blocked.append(count)
    if record["guide_tested_and_published"] is not True:
        blocked.append("guide_tested_and_published")
    if record["external_review"] != "cleared":
        blocked.append("external_review")
    result = {
        "status": "blocked" if blocked else "awaiting_owner_signatures",
        "blockers": sorted(blocked),
        "deployment_authorized": False,
        "release_authorized": False,
        "external_claims_restricted": record["external_review"] != "cleared",
    }
    if not blocked:
        result["unsigned_review"] = record
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("draft", "review"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "draft":
            result = draft(args.directory)
        else:
            result = review(args.directory, parse(read(args.directory / "review.json")))
    except (OSError, ValueError, RecursionError):
        print("Invalid or missing T10 evidence", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return int(result.get("status") == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
