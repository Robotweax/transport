#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Plan T08 paired trials and score the network cells from sanitized JSONL."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import itertools
import json
import math
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from verify_v050_abi_dropin import T01_BASELINE  # noqa: E402

SUITES = ("0x0002", "0x0003")
BUILDS = ("baseline", "candidate")
ATTEMPTS = 1000
TIMEOUT_US = 10_000_000
REGRESSION_PERCENT = 15
# RTT in ms, loss in percent, minimum completions per 1,000 attempts.
PATHS = {"clean": (0, 0, 1000), "loss": (50, 1, 990), "reorder": (100, 3, 950)}
CELLS = tuple(itertools.product(SUITES, (4, 6), (1280, 1500), PATHS))
SAFETY = ("early_publication", "unauthorized_media", "downgrade", "stale_key_reinstalled")


def draft():
    """Unset inputs are deliberate. A draft cannot authorize measurements."""
    return {
        "schema": 1,
        "baseline_revision": T01_BASELINE,
        "candidate_revision": None,
        "suites": list(SUITES),
        "ipv": [4, 6],
        "mtu": [1280, 1500],
        "paths": {name: dict(rtt_ms=rtt, loss_pct=loss, minimum_completed=count)
                  for name, (rtt, loss, count) in PATHS.items()},
        "attempts": ATTEMPTS,
        "timeout_us": TIMEOUT_US,
        "max_regression_pct": REGRESSION_PERCENT,
        "percentile_method": "nearest_rank",
        "cpu_method": "total_endpoint_cpu_per_completion",
        "completion_interval": "wilson_95",
        "soak": dict(seconds=86400, rotations=100, reconnects=20, directions=["tx", "rx"]),
        "runner": dict.fromkeys(("hardware", "os", "process_limits", "provider", "build_flags",
                                 "payload_bytes", "bitrate_bps", "memory_ceiling_bytes",
                                 "max_setup_contexts", "network_seed", "reorder_policy",
                                 "admission_workload")),
        "artifacts": {build: dict.fromkeys(("library_sha256", "executable_sha256"))
                      for build in BUILDS},
    }


def fingerprint(plan):
    fixed = draft()
    if not isinstance(plan, dict) or set(plan) != set(fixed):
        raise ValueError("unexpected T08 plan fields")
    for key in ("runner", "artifacts", "candidate_revision"):
        fixed[key] = plan[key]
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if canonical != json.dumps(fixed, sort_keys=True, separators=(",", ":")):
        raise ValueError("unexpected T08 limits or baseline")
    revision = plan["candidate_revision"]
    if not re.fullmatch("[0-9a-f]{40}", revision or "") or revision == T01_BASELINE:
        raise ValueError("pin a distinct candidate revision")
    runner = plan["runner"]
    if runner.keys() != draft()["runner"].keys():
        raise ValueError("missing or unexpected runner field")
    for key, value in runner.items():
        if key in ("payload_bytes", "bitrate_bps", "memory_ceiling_bytes",
                   "max_setup_contexts", "network_seed"):
            if type(value) is not int or value < (0 if key == "network_seed" else 1):
                raise ValueError(f"pin a numeric {key}")
        elif not isinstance(value, str) or not value.strip():
            raise ValueError(f"pin runner {key}")
    if set(plan["artifacts"]) != set(BUILDS):
        raise ValueError("expected baseline and candidate")
    for build, item in plan["artifacts"].items():
        if set(item) != {"library_sha256", "executable_sha256"} or not all(
                re.fullmatch("[0-9a-f]{64}", digest or "") for digest in item.values()):
            raise ValueError(f"pin installed {build} digests")
    # One consumer may run against both libraries. One library cannot be both builds.
    libraries = [plan["artifacts"][build]["library_sha256"] for build in BUILDS]
    if libraries[0] == libraries[1]:
        raise ValueError("pin a distinct candidate library digest")
    return hashlib.sha256(canonical.encode()).hexdigest()


def trial(cell, attempt, plan, digest):
    suite, ip, mtu, path = cell
    seed = plan["runner"]["network_seed"] + CELLS.index(cell) * ATTEMPTS + attempt
    return dict(plan_sha256=digest, suite=suite, ipv=ip, mtu=mtu,
                path=path, attempt=attempt, seed=seed)


def schedule(plan, digest):
    for cell in CELLS:
        for index in range(ATTEMPTS):
            pair = trial(cell, index, plan, digest)
            # Alternate execution order to avoid always warming one build first.
            for build in (BUILDS if index % 2 == 0 else reversed(BUILDS)):
                yield dict(pair, build=build, **plan["artifacts"][build])


def wilson(completed, attempted):
    z = 1.959963984540054
    p = completed / attempted
    scale = 1 + z * z / attempted
    center = (p + z * z / (2 * attempted)) / scale
    radius = z * math.sqrt((p * (1 - p) + z * z / (4 * attempted)) / attempted) / scale
    return [max(0, center - radius), min(1, center + radius)]


def summarize(rows, runner):
    counts = Counter()
    times = []
    failures = set()
    cpu = wire = elapsed = peak = contexts = 0
    for row in rows:
        status = row["status"]
        if status not in ("completed", "refused", "timed_out", "failed"):
            raise ValueError("unknown attempt outcome")
        counts[status] += 1
        for key in ("elapsed_us", "cpu_us", "peak_rss_bytes", "setup_bytes", "peak_setups"):
            if type(row[key]) is not int or row[key] < 0:
                raise ValueError(f"invalid {key}")
        if not row["peak_rss_bytes"] or not row["elapsed_us"]:
            raise ValueError("missing memory or elapsed time")
        cpu += row["cpu_us"]
        wire += row["setup_bytes"]
        elapsed += row["elapsed_us"]
        peak = max(peak, row["peak_rss_bytes"])
        contexts = max(contexts, row["peak_setups"])
        for flag in SAFETY:
            if type(row[flag]) is not bool:
                raise ValueError(f"invalid {flag}")
            if row[flag]:
                failures.add(flag)
        if status == "completed":
            if (row["observed_suite"] != row["suite"] or row["verified_media"] is not True
                    or not row["setup_bytes"] or not 0 < row["elapsed_us"] <= TIMEOUT_US):
                failures.add("invalid_completion")
            times.append(row["elapsed_us"])
        elif row["verified_media"] is not False or row["observed_suite"] not in (None, row["suite"]):
            failures.add("unexpected_media_or_suite")
        if (status == "timed_out") != (row["elapsed_us"] >= TIMEOUT_US and status != "completed"):
            failures.add("timeout_accounting")
    if peak > runner["memory_ceiling_bytes"]:
        failures.add("memory_ceiling")
    if contexts > runner["max_setup_contexts"]:
        failures.add("setup_bound")
    if not times or not cpu:
        failures.add("missing_metrics")
    times.sort()
    n = len(times)
    return dict(attempted=len(rows), completed=n, refused=counts["refused"],
                timed_out=counts["timed_out"], failed=counts["failed"],
                completion_wilson_95=wilson(n, len(rows)), peak_rss_bytes=peak,
                peak_setups=contexts, setup_bytes=wire, cpu_us=cpu,
                setup_bps=wire * 8_000_000 / elapsed,
                cpu_us_per_completion=cpu / n if n else None,
                first_verified_media_us={f"p{q}": times[(q * n - 1) // 100] if n else None
                                         for q in (50, 95, 99)},
                failures=sorted(failures))


def compare(cell, baseline, candidate):
    suite, ip, mtu, path = cell
    reasons = []
    for name, stats in zip(BUILDS, (baseline, candidate)):
        reasons.extend(f"{name}.{reason}" for reason in stats["failures"])
    if candidate["completed"] < PATHS[path][2]:
        reasons.append("completion")
    limit = 100 + REGRESSION_PERCENT
    if not baseline["completed"] or not candidate["completed"]:
        reasons.append("comparison_unavailable")
    else:
        p95 = candidate["first_verified_media_us"]["p95"]
        if p95 * 100 > baseline["first_verified_media_us"]["p95"] * limit:
            reasons.append("p95_regression")
        if (candidate["cpu_us"] * baseline["completed"] * 100
                > baseline["cpu_us"] * candidate["completed"] * limit):
            reasons.append("cpu_regression")
    return dict(suite=suite, ipv=ip, mtu=mtu, path=path, baseline=baseline,
                candidate=candidate, blocked_by=reasons)


def score(plan, digest, samples):
    # Raw rows may arrive in any order. Never silently replace a failed attempt.
    groups = {(cell, build): {} for cell in CELLS for build in BUILDS}
    for row in samples:
        if type(row["ipv"]) is not int or type(row["mtu"]) is not int:
            raise ValueError("expected integer IP version and MTU")
        cell = (row["suite"], row["ipv"], row["mtu"], row["path"])
        index, build = row["attempt"], row["build"]
        group = groups[(cell, build)]
        if type(index) is not int or not 0 <= index < ATTEMPTS or index in group:
            raise ValueError("duplicate or out-of-range attempt")
        expected = dict(trial(cell, index, plan, digest), **plan["artifacts"][build])
        if any(type(row[k]) is not type(v) or row[k] != v for k, v in expected.items()):
            raise ValueError("plan, seed or artifact mismatch")
        group[index] = row
    if any(len(group) != ATTEMPTS for group in groups.values()):
        raise ValueError("incomplete paired network matrix")
    cells = [compare(cell, *(summarize(groups[cell, build].values(), plan["runner"])
                             for build in BUILDS)) for cell in CELLS]
    return dict(scope="network_only", plan_sha256=digest, cells=cells,
                blocked_cells=sum(bool(cell["blocked_by"]) for cell in cells))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("draft", "fingerprint", "schedule", "score"))
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--approved-sha256")
    parser.add_argument("--samples", type=Path)
    args = parser.parse_args()
    if args.action == "draft":
        print(json.dumps(draft(), indent=2))
        return 0
    if not args.plan:
        parser.error("--plan is required")
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        digest = fingerprint(plan)
        if args.action == "fingerprint":
            print(digest)
            return 0
        if digest != args.approved_sha256:
            parser.error("plan does not match the previously approved SHA-256")
        if args.action == "schedule":
            for row in schedule(plan, digest):
                print(json.dumps(row))
            return 0
        if not args.samples:
            parser.error("--samples is required")
        with args.samples.open(encoding="utf-8") as source:
            report = score(plan, digest, (json.loads(line) for line in source))
        print(json.dumps(report, indent=2))
        return int(report["blocked_cells"] != 0)
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
