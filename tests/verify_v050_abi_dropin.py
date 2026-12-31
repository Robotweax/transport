#!/usr/bin/env python3
"""REG-ABI-01: PR-gating shared-library ABI binary drop-in verifier.

Verifies the PR-built shared library's exact SONAME, exported C symbol table,
and 10-stage C11 lifecycle probe (`tests/abi_v050_dropin_probe.c`). When the
baseline release tag for the active ABI line (such as `v1.0.0` for ABI `1` or
`v0.5.0` for ABI `0.5`) exists in git history, builds that frozen baseline
library, compiles the C11 probe strictly against the baseline headers and
shared library, and runs that unchanged binary against both the baseline and
PR-built shared libraries.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


T01_BASELINE = "87144bd010f2f678ea4d9b5254e816c0e9e7f133"  # v1.0.1
T01_HEADERS = (
    "robotweax_srt.h", "srt.h", "srt/srt.h", "srt/version.h",
    "srt/access_control.h", "srt/logging_api.h",
)
T01_FIXTURES = (
    "cmake/public-symbols.txt",
    "compat/robotweax-0.2-aead-fixtures.json",
    "tests/peer_authentication_peer/legacy-wire.sha256",
    "tests/vectors/peerauth_v2_test_vectors.json",
)


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def find_shared_library(install_dir: Path) -> Path:
    system = platform.system()
    lib_dir = install_dir / "lib"
    if not lib_dir.is_dir():
        lib_dir = install_dir / "lib64"
    if system == "Darwin":
        candidate = lib_dir / "librobotweax-srt.dylib"
    else:
        candidate = lib_dir / "librobotweax-srt.so"
    if not candidate.exists():
        raise FileNotFoundError(f"shared library not found at {candidate}")
    return candidate


def read_soname(library_path: Path) -> str:
    system = platform.system()
    if system == "Darwin":
        out = run(["otool", "-D", str(library_path)]).stdout
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if len(lines) < 2:
            raise RuntimeError(f"unexpected otool -D output:\n{out}")
        return os.path.basename(lines[-1])
    out = run(["readelf", "-d", str(library_path)]).stdout
    for line in out.splitlines():
        if "SONAME" in line and "[" in line and "]" in line:
            return line.split("[", 1)[1].split("]", 1)[0].strip()
    raise RuntimeError(f"SONAME not found in readelf -d output:\n{out}")


def find_include_dir(install_dir: Path) -> Path:
    namespaced = install_dir / "include" / "robotweax-srt"
    if (namespaced / "srt" / "srt.h").is_file():
        return namespaced
    legacy = install_dir / "include"
    if (legacy / "srt" / "srt.h").is_file():
        return legacy
    raise FileNotFoundError(f"public srt/srt.h not found under {install_dir}")


def public_declarations(cc: str, include: Path, header: str, flags: list[str]) -> list[str]:
    # Keep macro definitions as well as declarations. Only the implementation
    # release may differ, never the compatible SRT version or the ABI major.
    output = run(
        [cc, "-std=c11", "-E", "-P", "-dD", "-x", "c", "-I.", *flags, header],
        cwd=include,
    ).stdout
    return [
        line for line in output.splitlines()
        if line.strip() and not re.match(
            r"^#define ROBOTWEAX_SRT_VERSION_(MINOR|PATCH|STRING)\s", line
        )
    ]


def verify_t01_contract(
    cc: str, baseline: Path, candidate: Path, frozen_source: Path, repo_root: Path
) -> dict:
    old, new = find_include_dir(baseline), find_include_dir(candidate)
    headers = {}
    for header in T01_HEADERS:
        profiles = [[], ["-DENABLE_MAXREXMITBW"]] if header == "srt/srt.h" else [[]]
        for flags in profiles:
            before = public_declarations(cc, old, header, flags)
            after = public_declarations(cc, new, header, flags)
            if before != after:
                diff = "\n".join(difflib.unified_diff(
                    before, after, f"v1.0.1/{header}", f"candidate/{header}", lineterm=""
                ))
                raise RuntimeError(f"T01 installed header drift {flags}:\n{diff}")
        headers[header] = {
            "baseline": hashlib.sha256((old / header).read_bytes()).hexdigest(),
            "candidate": hashlib.sha256((new / header).read_bytes()).hexdigest(),
        }

    fixtures = {}
    for name in T01_FIXTURES:
        expected = (frozen_source / name).read_bytes()
        if expected != (repo_root / name).read_bytes():
            raise RuntimeError(f"T01 fixture differs from v1.0.1: {name}")
        fixtures[name] = hashlib.sha256(expected).hexdigest()
    return {"installed_header_sha256": headers, "fixture_sha256": fixtures}


def compile_probe(
    cc: str,
    probe_source: Path,
    include_dir: Path,
    lib_dir: Path,
    output_binary: Path,
) -> None:
    cmd = [
        cc,
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{include_dir}",
        str(probe_source),
        f"-L{lib_dir}",
        "-lrobotweax-srt",
        "-lpthread",
    ]
    if platform.system() == "Linux":
        cmd.append("-ldl")
    cmd.extend(["-o", str(output_binary)])
    run(cmd)


def run_probe(binary: Path, lib_dir: Path) -> dict:
    env = os.environ.copy()
    env_var = "DYLD_LIBRARY_PATH" if platform.system() == "Darwin" else "LD_LIBRARY_PATH"
    existing = env.get(env_var)
    env[env_var] = f"{lib_dir}{os.pathsep}{existing}" if existing else str(lib_dir)
    proc = run([str(binary)], env=env, timeout=60)
    data = json.loads(proc.stdout)
    if not data.get("overall_pass"):
        raise RuntimeError(f"ABI probe reported overall_pass=false:\n{proc.stdout}")
    return data


def parse_project_version(cmake_text: str) -> tuple[int, int, int]:
    match = re.search(
        r"project\(\s*robotweax_srt\s+VERSION\s+(\d+)\.(\d+)\.(\d+)\b",
        cmake_text,
    )
    if match is None:
        raise RuntimeError("could not parse project(robotweax_srt VERSION ...) from CMakeLists.txt")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def expected_soname_for_version(major: int, minor: int) -> str:
    abi = str(major) if major >= 1 else f"{major}.{minor}"
    if platform.system() == "Darwin":
        return f"librobotweax-srt.{abi}.dylib"
    return f"librobotweax-srt.so.{abi}"


def git_ref_exists(repo_root: Path, ref: str) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return result.returncode == 0


def build_and_install_baseline(
    repo_root: Path,
    baseline_ref: str,
    work_dir: Path,
    jobs: int,
    cmake_bin: str,
) -> tuple[Path, str]:
    # Confirm baseline ref is present in git history.
    run(["git", "-C", str(repo_root), "rev-parse", "--verify", f"{baseline_ref}^{{commit}}"])

    src_dir = work_dir / "src-baseline"
    build_dir = work_dir / "build-baseline"
    install_dir = work_dir / "install-baseline"
    src_dir.mkdir(parents=True, exist_ok=True)

    archive_proc = subprocess.run(
        ["git", "-C", str(repo_root), "archive", "--format=tar", baseline_ref],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if archive_proc.returncode != 0:
        raise RuntimeError(
            f"git archive {baseline_ref} failed: {archive_proc.stderr.decode('utf-8', 'replace')}"
        )
    with tarfile.open(fileobj=io.BytesIO(archive_proc.stdout), mode="r:") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(src_dir, filter="data")
        else:
            tar.extractall(src_dir)

    b_major, b_minor, b_patch = parse_project_version(
        (src_dir / "CMakeLists.txt").read_text(encoding="utf-8")
    )
    baseline_version = f"{b_major}.{b_minor}.{b_patch}"

    run(
        [
            cmake_bin,
            "-S",
            str(src_dir),
            "-B",
            str(build_dir),
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_SHARED_LIBS=ON",
            "-DROBOTWEAX_SRT_BUILD_TESTS=OFF",
            "-DROBOTWEAX_SRT_BUILD_TOOLS=OFF",
            "-DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF",
            "-DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF",
        ]
    )
    run(
        [
            cmake_bin,
            "--build",
            str(build_dir),
            "--config",
            "Release",
            "--parallel",
            str(jobs),
            "--target",
            "robotweax_srt",
        ]
    )
    run([cmake_bin, "--install", str(build_dir), "--prefix", str(install_dir)])
    return install_dir, baseline_version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument(
        "--pr-install-dir",
        type=Path,
        required=True,
        help="Install prefix containing the PR-built shared librobotweax-srt",
    )
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--baseline-ref", default="v1.0.0")
    baseline.add_argument(
        "--t01", action="store_true",
        help="Use pinned v1.0.1 and compare installed C declarations and stable fixtures",
    )
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--cc", default=None)
    parser.add_argument("--cmake", default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args()
    if args.t01:
        args.baseline_ref = T01_BASELINE

    repo_root = args.repo_root.resolve()
    pr_install = args.pr_install_dir.resolve()
    probe_source = repo_root / "tests" / "abi_v050_dropin_probe.c"
    if not probe_source.is_file():
        raise FileNotFoundError(probe_source)

    major, minor, patch = parse_project_version(
        (repo_root / "CMakeLists.txt").read_text(encoding="utf-8")
    )
    project_version = f"{major}.{minor}.{patch}"
    expected_runtime_hex = f"0x{major:02x}{minor:02x}{patch:02x}"
    expected_soname = expected_soname_for_version(major, minor)

    cc = args.cc or os.environ.get("CC") or ("clang" if platform.system() == "Darwin" else "cc")
    cmake_bin = args.cmake or shutil.which("cmake") or "cmake"

    temp_ctx = None
    if args.work_dir is not None:
        work_dir = args.work_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="robotweax-abi-dropin-")
        work_dir = Path(temp_ctx.name)

    try:
        pr_lib = find_shared_library(pr_install)
        pr_lib_dir = pr_lib.parent

        # 1. Exact SONAME check for the active ABI line.
        pr_soname = read_soname(pr_lib)
        if pr_soname != expected_soname:
            raise RuntimeError(
                f"SONAME mismatch: expected={expected_soname!r} pr={pr_soname!r}"
            )

        # 2. Exact 97 exported C symbols check against current, release, and v0.5.0 manifests.
        export_script = repo_root / "tests" / "verify_shared_library_exports.py"
        manifests = [
            repo_root / "cmake" / "public-symbols.txt",
            repo_root / "cmake" / "abi" / f"robotweax-srt-{project_version}.txt",
            repo_root / "cmake" / "abi" / "robotweax-srt-0.5.0.txt",
        ]
        for manifest in manifests:
            run(
                [
                    sys.executable,
                    str(export_script),
                    "--library",
                    str(pr_lib.resolve()),
                    "--manifest",
                    str(manifest),
                    "--header",
                    str(repo_root / "include" / "robotweax_srt.h"),
                    "--header",
                    str(repo_root / "include" / "srt" / "srt.h"),
                    "--tool",
                    "nm",
                ]
            )

        baseline_soname: str | None = None
        res_baseline_on_baseline: dict | None = None
        res_baseline_on_pr: dict | None = None
        loaded_pr: Path | None = None
        dropin_mode = "binary_dropin"
        contract = {}

        if git_ref_exists(repo_root, args.baseline_ref):
            baseline_install, baseline_version = build_and_install_baseline(
                repo_root, args.baseline_ref, work_dir, args.jobs, cmake_bin
            )
            baseline_lib = find_shared_library(baseline_install)
            if args.t01:
                contract = verify_t01_contract(
                    cc, baseline_install, pr_install, work_dir / "src-baseline", repo_root
                )
            baseline_lib_dir = baseline_lib.parent
            baseline_soname = read_soname(baseline_lib)
            if baseline_soname != pr_soname:
                raise RuntimeError(
                    f"SONAME mismatch: baseline={baseline_soname!r} pr={pr_soname!r}"
                )

            # 3. Compile probe strictly against frozen baseline headers & shared library.
            baseline_probe_bin = work_dir / "abi_dropin_probe_baseline"
            compile_probe(
                cc,
                probe_source,
                find_include_dir(baseline_install),
                baseline_lib_dir,
                baseline_probe_bin,
            )

            # 4. Run unmodified baseline binary against baseline library.
            res_baseline_on_baseline = run_probe(baseline_probe_bin, baseline_lib_dir)
            if res_baseline_on_baseline.get("compiled_rw_version") != baseline_version:
                raise RuntimeError(
                    f"expected baseline compiled_rw_version={baseline_version}, got {res_baseline_on_baseline}"
                )
            loaded_baseline = Path(res_baseline_on_baseline["loaded_shared_lib"]).resolve()
            if not loaded_baseline.is_relative_to(baseline_install.resolve()):
                raise RuntimeError(
                    f"baseline run loaded unexpected library: {loaded_baseline}"
                )

            # 5. Run the EXACT SAME unmodified baseline binary against PR-built library.
            res_baseline_on_pr = run_probe(baseline_probe_bin, pr_lib_dir)
            loaded_pr = Path(res_baseline_on_pr["loaded_shared_lib"]).resolve()
            if not loaded_pr.is_relative_to(pr_install.resolve()):
                raise RuntimeError(
                    f"drop-in run did NOT load PR library: loaded={loaded_pr}, expected under {pr_install}"
                )
            if res_baseline_on_pr.get("compiled_rw_version") != baseline_version:
                raise RuntimeError("binary unexpectedly changed compiled_rw_version")
            if res_baseline_on_pr.get("runtime_rw_version_hex") != expected_runtime_hex:
                raise RuntimeError("baseline binary did not report the candidate runtime version")
        elif major >= 1 and (minor, patch) == (0, 0) and args.baseline_ref == f"v{major}.0.0":
            # Initial .0.0 release of a new major ABI line before its tag exists.
            dropin_mode = "initial_major_abi_bootstrap"
        else:
            raise RuntimeError(
                f"baseline ref {args.baseline_ref!r} not found in git history "
                f"(required for {project_version})"
            )

        # 6. Source compatibility & lifecycle: compile and run probe against PR headers & library.
        pr_probe_bin = work_dir / "abi_dropin_probe_pr"
        compile_probe(
            cc,
            probe_source,
            find_include_dir(pr_install),
            pr_lib_dir,
            pr_probe_bin,
        )
        res_pr_on_pr = run_probe(pr_probe_bin, pr_lib_dir)
        loaded_src_pr = Path(res_pr_on_pr["loaded_shared_lib"]).resolve()
        if not loaded_src_pr.is_relative_to(pr_install.resolve()):
            raise RuntimeError(
                f"source-compat run did NOT load PR library: {loaded_src_pr}"
            )
        if res_pr_on_pr.get("compiled_rw_version") != project_version:
            raise RuntimeError(
                f"expected PR compiled_rw_version={project_version}, got {res_pr_on_pr}"
            )
        if res_pr_on_pr.get("runtime_rw_version_hex") != expected_runtime_hex:
            raise RuntimeError(
                f"expected PR runtime_rw_version_hex={expected_runtime_hex}, got {res_pr_on_pr}"
            )

        summary = {
            **contract,
            "mode": dropin_mode,
            "project_version": project_version,
            "baseline_ref": args.baseline_ref,
            "platform": platform.system(),
            "soname_baseline": baseline_soname,
            "soname_pr": pr_soname,
            "symbols_verified": 97,
            "baseline_binary_on_baseline": res_baseline_on_baseline,
            "baseline_binary_on_pr": res_baseline_on_pr,
            "pr_source_on_pr": res_pr_on_pr,
            "overall_pass": True,
        }
        if args.output_json is not None:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(json.dumps(summary, indent=2) + "\n")
        print(
            json.dumps(
                {
                    "mode": dropin_mode,
                    "project_version": project_version,
                    "baseline_ref": args.baseline_ref,
                    "soname": pr_soname,
                    "symbols_verified": 97,
                    "baseline_on_baseline_pass": res_baseline_on_baseline is not None,
                    "baseline_on_pr_pass": res_baseline_on_pr is not None,
                    "baseline_on_pr_loaded": str(loaded_pr) if loaded_pr is not None else None,
                    "pr_source_on_pr_pass": True,
                    "pr_source_on_pr_loaded": str(loaded_src_pr),
                },
                indent=2,
            )
        )
        return 0
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
