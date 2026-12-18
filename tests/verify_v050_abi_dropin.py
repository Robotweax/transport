#!/usr/bin/env python3
"""REG-ABI-01: PR-gating ABI 0.5 binary drop-in compatibility verifier.

Builds the frozen v0.5.0 shared library from git tag `v0.5.0`, compiles the
10-stage C11 lifecycle probe (`tests/abi_v050_dropin_probe.c`) strictly against
the v0.5.0 headers and shared library, and executes that unchanged binary
against both the v0.5.0 baseline and the PR-built shared library while also
verifying SONAME 0.5 preservation, source compatibility, and the exact 97
exported C symbols.
"""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile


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


def build_and_install_baseline(
    repo_root: Path,
    baseline_ref: str,
    work_dir: Path,
    jobs: int,
    cmake_bin: str,
) -> Path:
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
    return install_dir


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument(
        "--pr-install-dir",
        type=Path,
        required=True,
        help="Install prefix containing the PR-built shared librobotweax-srt",
    )
    parser.add_argument("--baseline-ref", default="v0.5.0")
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--cc", default=None)
    parser.add_argument("--cmake", default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    pr_install = args.pr_install_dir.resolve()
    probe_source = repo_root / "tests" / "abi_v050_dropin_probe.c"
    if not probe_source.is_file():
        raise FileNotFoundError(probe_source)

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
        baseline_install = build_and_install_baseline(
            repo_root, args.baseline_ref, work_dir, args.jobs, cmake_bin
        )

        baseline_lib = find_shared_library(baseline_install)
        pr_lib = find_shared_library(pr_install)
        baseline_lib_dir = baseline_lib.parent
        pr_lib_dir = pr_lib.parent

        # 1. SONAME 0.5 preservation check.
        baseline_soname = read_soname(baseline_lib)
        pr_soname = read_soname(pr_lib)
        if "0.5" not in baseline_soname or baseline_soname != pr_soname:
            raise RuntimeError(
                f"SONAME mismatch: baseline={baseline_soname!r} pr={pr_soname!r}"
            )

        # 2. Exact 97 exported C symbols check against both current manifest and v0.5.0 baseline.
        export_script = repo_root / "tests" / "verify_shared_library_exports.py"
        for manifest in (
            repo_root / "cmake" / "public-symbols.txt",
            repo_root / "cmake" / "abi" / "robotweax-srt-0.5.0.txt",
        ):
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

        # 3. Compile probe strictly against frozen v0.5.0 headers & shared library.
        baseline_probe_bin = work_dir / "abi_v050_dropin_probe_baseline"
        compile_probe(
            cc,
            probe_source,
            find_include_dir(baseline_install),
            baseline_lib_dir,
            baseline_probe_bin,
        )

        # 4. Run unmodified v0.5.0 binary against v0.5.0 baseline library.
        res_v050_on_v050 = run_probe(baseline_probe_bin, baseline_lib_dir)
        if res_v050_on_v050.get("compiled_rw_version") != "0.5.0":
            raise RuntimeError(
                f"expected baseline compiled_rw_version=0.5.0, got {res_v050_on_v050}"
            )
        loaded_baseline = Path(res_v050_on_v050["loaded_shared_lib"]).resolve()
        if not loaded_baseline.is_relative_to(baseline_install.resolve()):
            raise RuntimeError(
                f"baseline run loaded unexpected library: {loaded_baseline}"
            )

        # 5. Run the EXACT SAME unmodified v0.5.0 binary against PR-built library.
        res_v050_on_pr = run_probe(baseline_probe_bin, pr_lib_dir)
        loaded_pr = Path(res_v050_on_pr["loaded_shared_lib"]).resolve()
        if not loaded_pr.is_relative_to(pr_install.resolve()):
            raise RuntimeError(
                f"drop-in run did NOT load PR library: loaded={loaded_pr}, expected under {pr_install}"
            )
        if res_v050_on_pr.get("compiled_rw_version") != "0.5.0":
            raise RuntimeError("binary unexpectedly changed compiled_rw_version")

        # 6. Source compatibility: recompile and run probe against PR headers & library.
        pr_probe_bin = work_dir / "abi_v050_dropin_probe_pr"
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

        summary = {
            "baseline_ref": args.baseline_ref,
            "platform": platform.system(),
            "soname_baseline": baseline_soname,
            "soname_pr": pr_soname,
            "symbols_verified": 97,
            "v050_binary_on_v050": res_v050_on_v050,
            "v050_binary_on_pr": res_v050_on_pr,
            "pr_source_on_pr": res_pr_on_pr,
            "overall_pass": True,
        }
        if args.output_json is not None:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(json.dumps(summary, indent=2) + "\n")
        print(
            json.dumps(
                {
                    "baseline_ref": args.baseline_ref,
                    "soname": pr_soname,
                    "symbols_verified": 97,
                    "v050_on_v050_pass": True,
                    "v050_on_pr_pass": True,
                    "v050_on_pr_loaded": str(loaded_pr),
                    "pr_source_on_pr_pass": True,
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
