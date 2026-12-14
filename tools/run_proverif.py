#!/usr/bin/env python3
"""Run ProVerif models and negative mutants and record machine-checked results."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

RESULT_PATTERN = re.compile(r"^RESULT\s+(.+?)\s+is\s+(true|false|cannot be proved)\.$")
QUERY_DECL_PATTERN = re.compile(r"^\s*(?:query\b[^.]+\.|weaksecret\s+\w+\.)", re.MULTILINE)


def rendezvous_mutant_passed(results: list[dict[str, str]]) -> bool:
    expected = {
        ("InitiatorConfirmed", "ResponderChallenged"),
        ("ResponderConfirmed", "InitiatorConfirmed"),
    }
    # ProVerif renames bound variables. Match the event names and require
    # both sides to use the same arguments, irrespective of those names.
    agreement = re.compile(
        r"inj-event\((\w+)\(([^()]*)\)\)\s*==>\s*inj-event\((\w+)\(\2\)\)"
    )
    for entry in results:
        match = agreement.fullmatch(entry["query"])
        if match and (match[1], match[3]) in expected:
            if entry["verdict"] != "false":
                return False
            expected.remove((match[1], match[3]))
        elif entry["verdict"] != "true":
            return False
    return not expected


def check_results_against_spec(
    results: list[dict[str, str]],
    *,
    expect_failure: bool,
    spec: dict[str, Any],
) -> tuple[bool, str]:
    expected_queries = spec.get("expected_queries")
    if not isinstance(expected_queries, int) or expected_queries <= 0:
        return False, f"invalid manifest expected_queries={expected_queries!r}"
    if len(results) != expected_queries:
        return (
            False,
            f"expected {expected_queries} ProVerif RESULT lines, got {len(results)}",
        )
    for entry in results:
        if entry["verdict"] == "cannot be proved":
            return False, f"query could not be proved: {entry['query']}"

    if not expect_failure:
        bad = [e for e in results if e["verdict"] != "true"]
        if bad:
            return (
                False,
                f"positive model had non-true verdict: {bad[0]['query']} -> {bad[0]['verdict']}",
            )
        return True, ""

    expected_false = spec.get("expected_false")
    if not isinstance(expected_false, list) or not expected_false:
        return False, "mutant manifest entry must declare non-empty expected_false"

    matched_false_indices: set[int] = set()
    for pattern_text in expected_false:
        pattern = re.compile(pattern_text)
        found_idx: int | None = None
        for idx, entry in enumerate(results):
            if idx in matched_false_indices:
                continue
            if pattern.search(entry["query"]):
                if entry["verdict"] != "false":
                    return (
                        False,
                        f"expected false for {pattern_text!r}, got {entry['verdict']} ({entry['query']})",
                    )
                found_idx = idx
                break
        if found_idx is None:
            return (
                False,
                f"no false query matched expected_false pattern {pattern_text!r}",
            )
        matched_false_indices.add(found_idx)

    for idx, entry in enumerate(results):
        if idx in matched_false_indices:
            continue
        if entry["verdict"] != "true":
            return (
                False,
                f"unexpected non-true verdict on unmutated query: {entry['query']} -> {entry['verdict']}",
            )
    return True, ""


def lookup_manifest_spec(
    manifest: dict[str, Any],
    path: Path,
    *,
    expect_failure: bool,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    section = manifest["mutants" if expect_failure else "models"]
    candidates = [path.as_posix()]
    resolved = path.resolve()
    if repo_root is not None:
        try:
            candidates.insert(0, resolved.relative_to(repo_root.resolve()).as_posix())
        except ValueError:
            pass
    for key in candidates:
        if key in section:
            return section[key]
    by_name = [val for key, val in section.items() if Path(key).name == path.name]
    if len(by_name) == 1:
        return by_name[0]
    raise KeyError(
        f"{'mutant' if expect_failure else 'model'} {path} is missing from manifest"
    )


def extract_query_declarations(source: str) -> list[str]:
    normalized: list[str] = []
    for match in QUERY_DECL_PATTERN.finditer(source):
        normalized.append(" ".join(match.group(0).split()))
    return normalized


def validate_manifest(manifest_path: Path, repo_root: Path) -> list[str]:
    errors: list[str] = []
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    models: dict[str, Any] = data.get("models", {})
    mutants: dict[str, Any] = data.get("mutants", {})
    formal_dir = repo_root / "formal"
    actual_models = sorted(
        p.relative_to(repo_root).as_posix() for p in formal_dir.glob("*.pv")
    )
    actual_mutants = sorted(
        p.relative_to(repo_root).as_posix()
        for p in (formal_dir / "mutants").glob("*.pv")
    )
    if sorted(models.keys()) != actual_models:
        errors.append(
            f"manifest models mismatch: manifest={sorted(models.keys())} disk={actual_models}"
        )
    if sorted(mutants.keys()) != actual_mutants:
        errors.append(
            f"manifest mutants mismatch: manifest={sorted(mutants.keys())} disk={actual_mutants}"
        )

    for rel, spec in models.items():
        if not isinstance(spec.get("expected_queries"), int) or spec["expected_queries"] <= 0:
            errors.append(f"{rel}: expected_queries must be a positive integer")
        model_path = repo_root / rel
        if not model_path.is_file():
            errors.append(f"{rel}: file does not exist")
            continue
        decls = extract_query_declarations(model_path.read_text(encoding="utf-8"))
        if len(decls) != spec.get("expected_queries"):
            errors.append(
                f"{rel}: declared {len(decls)} queries, manifest expects {spec.get('expected_queries')}"
            )

    for rel, spec in mutants.items():
        base_rel = spec.get("base_model")
        if base_rel not in models:
            errors.append(f"{rel}: base_model {base_rel!r} not in manifest models")
            continue
        if spec.get("expected_queries") != models[base_rel].get("expected_queries"):
            errors.append(
                f"{rel}: expected_queries ({spec.get('expected_queries')}) != base_model ({models[base_rel].get('expected_queries')})"
            )
        expected_false = spec.get("expected_false")
        if not isinstance(expected_false, list) or not expected_false:
            errors.append(f"{rel}: expected_false must be a non-empty list")
        else:
            for pat in expected_false:
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"{rel}: invalid regex {pat!r}: {exc}")
        mutant_path = repo_root / rel
        base_path = repo_root / base_rel
        if mutant_path.is_file() and base_path.is_file():
            m_decls = extract_query_declarations(mutant_path.read_text(encoding="utf-8"))
            b_decls = extract_query_declarations(base_path.read_text(encoding="utf-8"))
            if m_decls != b_decls:
                errors.append(
                    f"{rel}: query declarations differ from base_model {base_rel}"
                )
    return errors


def evaluate_file(
    proverif: Path,
    model: Path,
    expect_failure: bool,
    timeout_seconds: int,
    *,
    spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    completed = subprocess.run(
        [str(proverif), str(model)],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    elapsed = round(time.monotonic() - started, 4)
    results: list[dict[str, str]] = []
    for raw_line in completed.stdout.splitlines():
        line = raw_line.strip()
        match = RESULT_PATTERN.match(line)
        if match:
            results.append({"query": match.group(1), "verdict": match.group(2)})

    failure_reason = ""
    passed = completed.returncode == 0 and len(results) > 0
    if not passed:
        failure_reason = (
            f"proverif exited with code {completed.returncode}"
            if completed.returncode != 0
            else "no ProVerif RESULT lines parsed"
        )
    elif spec is not None:
        passed, failure_reason = check_results_against_spec(
            results, expect_failure=expect_failure, spec=spec
        )
    else:
        verdicts = [entry["verdict"] for entry in results]
        if "cannot be proved" in verdicts:
            passed = False
            failure_reason = "at least one query returned 'cannot be proved'"
        elif (
            expect_failure
            and model.name == "acp1_rendezvous_unauthenticated_transcript_mutant.pv"
        ):
            passed = rendezvous_mutant_passed(results)
            if not passed:
                failure_reason = "rendezvous mutant did not refute both agreement queries"
        elif expect_failure:
            passed = "false" in verdicts
            if not passed:
                failure_reason = "mutant produced no false verdict"
        else:
            passed = all(v == "true" for v in verdicts)
            if not passed:
                failure_reason = "positive model produced non-true verdict"

    record: dict[str, Any] = {
        "file": str(model),
        "kind": "mutant" if expect_failure else "model",
        "exit_code": completed.returncode,
        "elapsed_seconds": elapsed,
        "results": results,
        "passed": passed,
        "stderr": completed.stderr.strip(),
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-30:]),
    }
    if failure_reason:
        record["failure_reason"] = failure_reason
    if spec is not None:
        record["expected_queries"] = spec.get("expected_queries")
        if expect_failure:
            record["base_model"] = spec.get("base_model")
            record["expected_false"] = spec.get("expected_false")
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proverif", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--check-manifest", action="store_true")
    parser.add_argument("--model", type=Path, action="append", default=[])
    parser.add_argument("--mutant", type=Path, action="append", default=[])
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    manifest: dict[str, Any] | None = None
    if args.manifest is not None:
        manifest_path = args.manifest.resolve()
        if not manifest_path.is_file():
            raise SystemExit(f"ProVerif manifest not found: {manifest_path}")
        errors = validate_manifest(manifest_path, repo_root)
        if errors:
            for err in errors:
                print(f"MANIFEST ERROR: {err}", file=sys.stderr, flush=True)
            return 1
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if args.check_manifest and not args.model and not args.mutant:
            print(
                f"Manifest valid: {len(manifest['models'])} models, "
                f"{len(manifest['mutants'])} mutants",
                flush=True,
            )
            return 0

    if not args.model and not args.mutant:
        raise SystemExit("at least one --model or --mutant is required")
    if args.proverif is None:
        raise SystemExit("--proverif is required when running models or mutants")
    proverif = args.proverif.resolve()
    if not proverif.is_file():
        raise SystemExit(f"ProVerif executable not found: {proverif}")

    runs: list[dict[str, Any]] = []
    overall_pass = True
    for model in args.model:
        spec = (
            lookup_manifest_spec(
                manifest, model, expect_failure=False, repo_root=repo_root
            )
            if manifest is not None
            else None
        )
        record = evaluate_file(
            proverif, model.resolve(), False, args.timeout, spec=spec
        )
        runs.append(record)
        status = "PASS" if record["passed"] else "FAIL"
        print(
            f"[{status}] model {model} ({len(record['results'])} queries, {record['elapsed_seconds']}s)",
            flush=True,
        )
        for item in record["results"]:
            print(f"  RESULT {item['query']} -> {item['verdict']}", flush=True)
        if not record["passed"]:
            overall_pass = False
            if record.get("failure_reason"):
                print(
                    f"  REASON: {record['failure_reason']}",
                    file=sys.stderr,
                    flush=True,
                )
            if record["stderr"]:
                print(record["stderr"], file=sys.stderr, flush=True)
            print(record["stdout_tail"], file=sys.stderr, flush=True)

    for mutant in args.mutant:
        spec = (
            lookup_manifest_spec(
                manifest, mutant, expect_failure=True, repo_root=repo_root
            )
            if manifest is not None
            else None
        )
        record = evaluate_file(
            proverif, mutant.resolve(), True, args.timeout, spec=spec
        )
        runs.append(record)
        status = "PASS" if record["passed"] else "FAIL"
        print(
            f"[{status}] mutant {mutant} (caught attack={record['passed']}, {record['elapsed_seconds']}s)",
            flush=True,
        )
        for item in record["results"]:
            print(f"  RESULT {item['query']} -> {item['verdict']}", flush=True)
        if not record["passed"]:
            overall_pass = False
            if record.get("failure_reason"):
                print(
                    f"  REASON: {record['failure_reason']}",
                    file=sys.stderr,
                    flush=True,
                )
            print(record["stdout_tail"], file=sys.stderr, flush=True)

    summary = {
        "proverif": str(proverif),
        "manifest": str(args.manifest) if args.manifest else None,
        "models_checked": len(args.model),
        "mutants_checked": len(args.mutant),
        "all_passed": overall_pass,
        "runs": runs,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
