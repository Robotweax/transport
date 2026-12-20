#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Automated offline PQC GitHub release signing, verification, and key audit.

Orchestrates tools/sign_release_manifest.py with GitHub release assets while
keeping private signing keys strictly offline on the maintainer's host:

  - `check-keys`: verifies committed public keys in keys/ with OpenSSL >= 3.5,
    rejects any private key material, and verifies documented fingerprints in
    SECURITY.md and keys/README.md.
  - `sign`: downloads all assets from a Draft release, verifies tag provenance,
    GitHub asset digests, and existing CI checksum manifests (SHA256SUMS,
    SHA256SUMS-portable, SHA256SUMS-packages), signs offline with the
    maintainer's ML-DSA-87 (+ SLH-DSA-SHA2-256f) keys into an additive
    SHA256SUMS-all / SHA384SUMS manifest (preserving the Windows 2-line
    SHA256SUMS untouched), verifies against committed keys/*.pub.pem, and
    optionally uploads only the new PQC manifest/signature assets.
  - `verify`: downloads a GitHub release's assets and verifies the PQC
    manifest and detached signatures against committed keys/*.pub.pem.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import sign_release_manifest as pqc  # noqa: E402

DEFAULT_REPO = "Robotweax/transport"
LAST_UNSIGNED_RELEASE = (0, 5, 1)
DEFAULT_GITHUB_SHA256SUMS_NAME = "SHA256SUMS-all"
TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")
EXPECTED_PUBLIC_KEYS: tuple[tuple[str, str], ...] = (
    ("release-mldsa87.pub.pem", "ML-DSA-87"),
    ("release-slhdsa256f.pub.pem", "SLH-DSA-SHA2-256f"),
)
PREEXISTING_CHECKSUM_FILES = (
    "SHA256SUMS",
    "SHA256SUMS-portable",
    "SHA256SUMS-packages",
)
TRUSTED_RELEASE_WORKFLOWS: dict[str, dict[str, object]] = {
    ".github/workflows/windows-sdk.yml": {
        "allowed_events": ("push", "workflow_dispatch"),
        "required_jobs": ("rebuild", "sign", "release-draft"),
        "required_artifacts": ("windows-sdk-signed-installers",),
        "optional_artifacts": ("windows-sdk-rebuilt-portable",),
    },
    ".github/workflows/packaging.yml": {
        "allowed_events": ("workflow_dispatch", "push"),
        "required_jobs": (
            "Select packaging source",
            "Preserve qualified binary packages",
            "Attach packages to the release",
        ),
        "attempt_artifact_prefix": "qualified-release-bundle-",
    },
    ".github/workflows/windows-portable-backfill.yml": {
        "allowed_events": ("workflow_dispatch",),
        "required_jobs": (
            "Build and test portable zips from the signed installers",
            "Add the portable zips to the release",
        ),
        "required_artifacts": ("windows-sdk-portable-backfill",),
    },
}


def find_gh(explicit: str | None = None) -> str:
    """Locate the GitHub CLI binary."""
    candidates: list[str | None] = (
        [explicit]
        if explicit
        else [
            os.environ.get("GH_BIN"),
            shutil.which("gh"),
            "/opt/homebrew/bin/gh",
            "/usr/local/bin/gh",
            "/usr/bin/gh",
        ]
    )
    for candidate in candidates:
        if candidate and pathlib.Path(candidate).is_file():
            return candidate
    raise RuntimeError("GitHub CLI (`gh`) is required")


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _gh_env(gh_bin: str) -> dict[str, str]:
    env = dict(os.environ)
    gh_dir = str(pathlib.Path(gh_bin).resolve().parent)
    existing_path = env.get("PATH", "")
    parts = existing_path.split(os.pathsep) if existing_path else []
    if gh_dir not in parts:
        env["PATH"] = os.pathsep.join([gh_dir, *parts]) if parts else gh_dir
    return env


def _gh_json(gh_bin: str, *args: str):
    out = subprocess.check_output([gh_bin, *args], text=True, timeout=60)
    return json.loads(out)


def fetch_release_and_assets(
    gh_bin: str, repo: str, tag: str
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Fetch GitHub release metadata and full paginated asset list."""
    release = _gh_json(
        gh_bin,
        "release",
        "view",
        tag,
        "--repo",
        repo,
        "--json",
        "databaseId,isDraft,isPrerelease,tagName,name,url",
    )
    pages = _gh_json(
        gh_bin,
        "api",
        "--paginate",
        "--slurp",
        f"repos/{repo}/releases/{release['databaseId']}/assets?per_page=100",
    )
    assets = [asset for page in pages for asset in page]
    return release, assets


def resolve_latest_tag(gh_bin: str, repo: str) -> str:
    """Resolve the latest published release tag on GitHub."""
    release = _gh_json(gh_bin, "release", "view", "--repo", repo, "--json", "tagName")
    tag = release.get("tagName")
    if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
        raise RuntimeError(f"unexpected latest release tag: {tag!r}")
    return tag


def resolve_source_manifest_commit(repo_root: pathlib.Path, tag: str) -> str | None:
    """Read the pinned commit SHA from packaging/source-<version>.json if present."""
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ValueError(f"invalid release tag: {tag!r} (expected vX.Y.Z)")
    version = match.group(1)
    manifest_path = repo_root / "packaging" / f"source-{version}.json"
    if not manifest_path.is_file():
        return None
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if data.get("tag") != tag or data.get("version") != version:
        raise RuntimeError(
            f"{manifest_path} tag/version mismatch for {tag}: {data.get('tag')!r}/{data.get('version')!r}"
        )
    commit = data.get("commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError(f"{manifest_path} has invalid commit SHA: {commit!r}")
    return commit


def _parse_checksum_entries(manifest_path: pathlib.Path, label: str) -> list[tuple[str, str]]:
    """Parse sha256sum lines and reject malformed entries or unsafe filenames."""
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise RuntimeError(f"checksum file must be a regular file: {manifest_path}")
    lines = [
        line
        for line in manifest_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not lines:
        raise RuntimeError(f"checksum file is empty: {label}")
    entries: list[tuple[str, str]] = []
    for line in lines:
        match = CHECKSUM_LINE_RE.fullmatch(line)
        if not match:
            raise RuntimeError(f"malformed checksum line in {label}: {line!r}")
        expected_digest = match.group(1).lower()
        target_name = match.group(2)
        if (
            "/" in target_name
            or "\\" in target_name
            or target_name in (".", "..")
            or ".." in target_name
        ):
            raise RuntimeError(f"unsafe target filename in {label}: {target_name!r}")
        entries.append((expected_digest, target_name))
    return entries


def verify_local_checksum_file(release_dir: pathlib.Path, manifest_name: str) -> int:
    """Verify every SHA-256 entry in a release checksum file against files in release_dir."""
    manifest_path = release_dir / manifest_name
    entries = _parse_checksum_entries(manifest_path, manifest_name)
    checked = 0
    for expected_digest, target_name in entries:
        target_path = release_dir / target_name
        if target_path.is_symlink() or not target_path.is_file():
            raise RuntimeError(
                f"missing artifact referenced by {manifest_name}: {target_name}"
            )
        actual_digest = _sha256_file(target_path)
        if actual_digest != expected_digest:
            raise RuntimeError(
                f"SHA-256 mismatch in {manifest_name} for {target_name}: "
                f"expected {expected_digest}, got {actual_digest}"
            )
        checked += 1
    return checked


def _record_expected_digest(
    digests: dict[str, str], filename: str, digest: str, source: str
) -> None:
    existing = digests.get(filename)
    if existing is not None and existing != digest:
        raise RuntimeError(
            f"conflicting expected SHA-256 for {filename} from {source}: "
            f"{existing} vs {digest}"
        )
    digests[filename] = digest


def load_expected_checksums_file(
    path: pathlib.Path, digests: dict[str, str]
) -> int:
    """Load trusted SHA-256 asset digests from an explicit checksum manifest."""
    entries = _parse_checksum_entries(path, str(path))
    for digest, filename in entries:
        _record_expected_digest(digests, filename, digest, str(path))
    return len(entries)


def _fetch_workflow_run_metadata(
    gh_bin: str, repo: str, run_id: int
) -> tuple[dict[str, object], list[dict[str, object]], list[dict[str, object]]]:
    run = _gh_json(gh_bin, "api", f"repos/{repo}/actions/runs/{run_id}")
    run_attempt = run.get("run_attempt")
    jobs_endpoint = (
        f"repos/{repo}/actions/runs/{run_id}/attempts/{run_attempt}/jobs?per_page=100"
        if isinstance(run_attempt, int) and not isinstance(run_attempt, bool) and run_attempt >= 1
        else f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
    )
    job_pages = _gh_json(gh_bin, "api", "--paginate", "--slurp", jobs_endpoint)
    jobs: list[dict[str, object]] = []
    for page in job_pages:
        page_jobs = page.get("jobs", []) if isinstance(page, dict) else []
        jobs.extend(page_jobs)
    artifact_pages = _gh_json(
        gh_bin,
        "api",
        "--paginate",
        "--slurp",
        f"repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100",
    )
    artifacts: list[dict[str, object]] = []
    for page in artifact_pages:
        page_artifacts = page.get("artifacts", []) if isinstance(page, dict) else []
        artifacts.extend(page_artifacts)
    return run, jobs, artifacts


def _download_run_artifact(
    gh_bin: str, repo: str, run_id: int, artifact_name: str, dest_dir: pathlib.Path
) -> None:
    subprocess.run(
        [
            gh_bin,
            "run",
            "download",
            str(run_id),
            "--repo",
            repo,
            "--name",
            artifact_name,
            "--dir",
            str(dest_dir),
        ],
        check=True,
        timeout=300,
    )


def collect_ci_run_digests(
    gh_bin: str,
    repo: str,
    run_id: int,
    *,
    tag: str,
    expected_commit: str,
    digests: dict[str, str],
) -> list[str]:
    """Verify a protected CI workflow run and record SHA-256 digests of its built artifacts."""
    if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
        raise ValueError(f"invalid CI workflow run ID: {run_id!r}")

    run, jobs, artifacts = _fetch_workflow_run_metadata(gh_bin, repo, run_id)
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise RuntimeError(
            f"CI run {run_id} did not succeed "
            f"(status={run.get('status')!r}, conclusion={run.get('conclusion')!r})"
        )

    workflow_path = run.get("path")
    if not isinstance(workflow_path, str) or workflow_path not in TRUSTED_RELEASE_WORKFLOWS:
        raise RuntimeError(
            f"CI run {run_id} is from untrusted workflow {workflow_path!r}"
        )
    spec = TRUSTED_RELEASE_WORKFLOWS[workflow_path]

    event = run.get("event")
    head_branch = run.get("head_branch")
    head_sha = run.get("head_sha")
    allowed_events = spec["allowed_events"]
    assert isinstance(allowed_events, tuple)
    if event not in allowed_events:
        raise RuntimeError(
            f"CI run {run_id} ({workflow_path}) used disallowed trigger event {event!r}"
        )
    if event == "push":
        if head_branch != tag:
            raise RuntimeError(
                f"CI run {run_id} ({workflow_path}) push ref mismatch: "
                f"expected tag {tag!r}, got {head_branch!r}"
            )
        if head_sha != expected_commit:
            raise RuntimeError(
                f"CI run {run_id} ({workflow_path}) commit mismatch: "
                f"expected {expected_commit!r}, got {head_sha!r}"
            )
    elif event == "workflow_dispatch":
        if head_branch != "main":
            raise RuntimeError(
                f"CI run {run_id} ({workflow_path}) must be dispatched from 'main', "
                f"got {head_branch!r}"
            )

    jobs_by_name: dict[str, dict[str, object]] = {}
    for job in jobs:
        jname = job.get("name")
        if isinstance(jname, str):
            jobs_by_name[jname] = job
    required_jobs = spec["required_jobs"]
    assert isinstance(required_jobs, tuple)
    for req_job in required_jobs:
        info = jobs_by_name.get(req_job)
        if info is None or info.get("conclusion") != "success":
            raise RuntimeError(
                f"CI run {run_id} ({workflow_path}) missing successful required job {req_job!r}"
            )

    active_artifacts = {
        str(a["name"]): a
        for a in artifacts
        if isinstance(a.get("name"), str) and not a.get("expired")
    }
    selected_names: list[str] = []
    if "attempt_artifact_prefix" in spec:
        run_attempt = run.get("run_attempt")
        if not isinstance(run_attempt, int) or isinstance(run_attempt, bool) or run_attempt < 1:
            raise RuntimeError(f"CI run {run_id} has invalid run_attempt: {run_attempt!r}")
        # A re-run of only the upload job reuses the bundle an earlier attempt
        # built, so take the newest bundle up to the current attempt.
        prefix = str(spec["attempt_artifact_prefix"])
        expected_name = f"{prefix}{run_attempt}"
        built_attempts = sorted(
            int(name[len(prefix):])
            for name in active_artifacts
            if name.startswith(prefix)
            and name[len(prefix):].isascii()
            and name[len(prefix):].isdigit()
            and 1 <= int(name[len(prefix):]) <= run_attempt
        )
        if not built_attempts:
            raise RuntimeError(
                f"CI run {run_id} ({workflow_path}) missing non-expired artifact {expected_name!r}"
            )
        selected_names.append(f"{prefix}{built_attempts[-1]}")
    else:
        req_artifacts = spec.get("required_artifacts", ())
        opt_artifacts = spec.get("optional_artifacts", ())
        assert isinstance(req_artifacts, tuple) and isinstance(opt_artifacts, tuple)
        for req_name in req_artifacts:
            if req_name not in active_artifacts:
                raise RuntimeError(
                    f"CI run {run_id} ({workflow_path}) missing non-expired artifact {req_name!r}"
                )
            selected_names.append(req_name)
        for opt_name in opt_artifacts:
            if opt_name in active_artifacts:
                selected_names.append(opt_name)

    recorded_files: list[str] = []
    with tempfile.TemporaryDirectory(prefix=f"rwsrt-ci-run-{run_id}-") as tmpdir:
        tmp_root = pathlib.Path(tmpdir)
        for idx, artifact_name in enumerate(selected_names):
            art_dir = tmp_root / f"artifact-{idx}"
            art_dir.mkdir(parents=True, exist_ok=True)
            _download_run_artifact(gh_bin, repo, run_id, artifact_name, art_dir)
            entries = sorted(art_dir.iterdir())
            if not entries:
                raise RuntimeError(
                    f"CI run {run_id} artifact {artifact_name!r} is empty"
                )
            for entry in entries:
                if entry.is_symlink() or not entry.is_file():
                    raise RuntimeError(
                        f"CI run {run_id} artifact {artifact_name!r} contains non-regular entry: {entry.name}"
                    )
            for checksum_file in PREEXISTING_CHECKSUM_FILES:
                if (art_dir / checksum_file).exists():
                    verify_local_checksum_file(art_dir, checksum_file)
            for entry in entries:
                _record_expected_digest(
                    digests,
                    entry.name,
                    _sha256_file(entry),
                    f"CI run {run_id} ({artifact_name})",
                )
                recorded_files.append(entry.name)
    return recorded_files


def verify_expected_asset_digests(
    release_dir: pathlib.Path, expected_digests: dict[str, str]
) -> int:
    """Verify every draft release asset against trusted CI/expected SHA-256 digests."""
    if not expected_digests:
        raise RuntimeError(
            "no trusted expected asset digests were collected; provide --ci-run-id "
            "or --expected-checksums"
        )
    verified = 0
    for entry in sorted(release_dir.iterdir()):
        if entry.name.startswith(".sign-"):
            continue
        if entry.is_symlink() or not entry.is_file():
            raise RuntimeError(f"release asset must be a regular file: {entry.name}")
        if entry.name == "tag-provenance.json":
            continue
        if entry.name in PREEXISTING_CHECKSUM_FILES:
            if entry.name in expected_digests:
                actual = _sha256_file(entry)
                if actual != expected_digests[entry.name]:
                    raise RuntimeError(
                        f"trusted CI digest mismatch for {entry.name}: "
                        f"expected {expected_digests[entry.name]}, got {actual}"
                    )
            else:
                for line_digest, target_name in _parse_checksum_entries(entry, entry.name):
                    if target_name not in expected_digests:
                        raise RuntimeError(
                            f"checksum file {entry.name} references unprovenanced asset {target_name!r}"
                        )
                    if line_digest != expected_digests[target_name]:
                        raise RuntimeError(
                            f"checksum file {entry.name} disagrees with trusted CI digest "
                            f"for {target_name}: expected {expected_digests[target_name]}, got {line_digest}"
                        )
            verified += 1
            continue
        expected = expected_digests.get(entry.name)
        if expected is None:
            raise RuntimeError(
                f"draft release asset {entry.name!r} is missing from trusted CI digests; "
                f"refusing to sign unprovenanced asset"
            )
        actual = _sha256_file(entry)
        if actual != expected:
            raise RuntimeError(
                f"trusted CI digest mismatch for {entry.name}: "
                f"expected {expected}, got {actual}"
            )
        verified += 1
    return verified


def verify_github_asset_digests(
    release_dir: pathlib.Path, assets: list[dict[str, object]]
) -> None:
    """Verify downloaded directory contents match GitHub's release asset metadata."""
    expected_by_name: dict[str, dict[str, object]] = {}
    for asset in assets:
        name = asset.get("name")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise RuntimeError(f"invalid GitHub release asset name: {name!r}")
        if name in expected_by_name:
            raise RuntimeError(f"duplicate GitHub release asset name: {name}")
        if asset.get("state") != "uploaded":
            raise RuntimeError(
                f"GitHub release asset {name} is not uploaded (state={asset.get('state')!r})"
            )
        expected_by_name[name] = asset

    actual_files = {
        entry.name: entry
        for entry in release_dir.iterdir()
        if not entry.name.startswith(".sign-")
    }
    if set(actual_files) != set(expected_by_name):
        missing = sorted(set(expected_by_name) - set(actual_files))
        extra = sorted(set(actual_files) - set(expected_by_name))
        raise RuntimeError(
            f"downloaded release assets do not match GitHub metadata "
            f"(missing={missing}, extra={extra})"
        )

    for name, asset in sorted(expected_by_name.items()):
        path = actual_files[name]
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"downloaded asset must be a regular file: {name}")
        expected_size = asset.get("size")
        if (
            not isinstance(expected_size, int)
            or isinstance(expected_size, bool)
            or expected_size < 0
        ):
            raise RuntimeError(
                f"missing or invalid GitHub size metadata for {name}: {expected_size!r}"
            )
        actual_size = path.stat().st_size
        if actual_size != expected_size:
            raise RuntimeError(
                f"size mismatch for {name}: expected {expected_size}, got {actual_size}"
            )
        expected_digest = asset.get("digest")
        if not isinstance(expected_digest, str) or not expected_digest:
            raise RuntimeError(f"missing GitHub digest metadata for {name}")
        if not expected_digest.startswith("sha256:"):
            raise RuntimeError(
                f"unsupported GitHub asset digest format for {name}: {expected_digest!r}"
            )
        actual_digest = "sha256:" + _sha256_file(path)
        if actual_digest != expected_digest.lower():
            raise RuntimeError(
                f"GitHub digest mismatch for {name}: "
                f"expected {expected_digest}, got {actual_digest}"
            )


def verify_tag_provenance_file(
    release_dir: pathlib.Path,
    tag: str,
    expected_commit: str | None = None,
    expected_object: str | None = None,
) -> None:
    """Verify tag-provenance.json when present in the release."""
    prov_path = release_dir / "tag-provenance.json"
    if not prov_path.exists():
        return
    if prov_path.is_symlink() or not prov_path.is_file():
        raise RuntimeError("tag-provenance.json must be a regular file")
    data = json.loads(prov_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data.keys()) != {"tag", "object", "commit"}:
        raise RuntimeError(
            f"tag-provenance.json has unexpected schema: {sorted(data.keys()) if isinstance(data, dict) else type(data).__name__}"
        )
    if data.get("tag") != tag:
        raise RuntimeError(
            f"tag-provenance.json tag mismatch: expected {tag!r}, got {data.get('tag')!r}"
        )
    if expected_commit and data.get("commit") != expected_commit:
        raise RuntimeError(
            f"tag-provenance.json commit mismatch: "
            f"expected {expected_commit!r}, got {data.get('commit')!r}"
        )
    if expected_object and data.get("object") != expected_object:
        raise RuntimeError(
            f"tag-provenance.json object mismatch: "
            f"expected {expected_object!r}, got {data.get('object')!r}"
        )


def validate_private_key(path: pathlib.Path) -> None:
    """Ensure an offline private key file is regular, private PEM, and owner-only."""
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"private key must be a regular file: {path}")
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise RuntimeError(
                f"private key permissions are too open ({oct(mode)}): {path}; run chmod 600"
            )
    text = path.read_text(encoding="ascii")
    if "PRIVATE KEY" not in text:
        raise RuntimeError(f"file does not contain a PEM private key: {path}")


def cmd_check_keys(
    repo_root: pathlib.Path,
    keys_dir: pathlib.Path,
    openssl_bin: str,
    *,
    check_docs: bool = True,
) -> list[dict[str, object]]:
    """Audit committed public keys, forbid private key material, and verify doc fingerprints."""
    if keys_dir.is_symlink() or not keys_dir.is_dir():
        raise RuntimeError(f"keys directory must be a real directory: {keys_dir}")

    for entry in sorted(keys_dir.rglob("*")):
        if entry.is_symlink():
            raise RuntimeError(f"symlinks are forbidden in keys directory: {entry}")
        if not entry.is_file():
            continue
        if entry.name.endswith(".key.pem") or ".key." in entry.name:
            raise RuntimeError(f"private key filename forbidden in repository: {entry}")
        raw = entry.read_bytes()
        if b"PRIVATE KEY" in raw:
            raise RuntimeError(f"private key material forbidden in repository: {entry}")

    results: list[dict[str, object]] = []
    for filename, expected_alg in EXPECTED_PUBLIC_KEYS:
        key_path = keys_dir / filename
        info = pqc.inspect_public_key(openssl_bin, key_path)
        if info["algorithm"] != expected_alg:
            raise RuntimeError(
                f"unexpected algorithm for {filename}: "
                f"expected {expected_alg!r}, got {info['algorithm']!r}"
            )
        results.append(info)

    if check_docs:
        doc_paths = (repo_root / "SECURITY.md", keys_dir / "README.md")
        for doc_path in doc_paths:
            if not doc_path.is_file():
                raise RuntimeError(f"missing key fingerprint documentation: {doc_path}")
            doc_text = doc_path.read_text(encoding="utf-8")
            for info in results:
                name = pathlib.Path(str(info["path"])).name
                for label in ("pem_sha256", "spki_der_sha256"):
                    digest = str(info[label])
                    if digest not in doc_text:
                        raise RuntimeError(
                            f"{doc_path.relative_to(repo_root)} is missing {label} "
                            f"for {name} ({digest})"
                        )
    return results


def _run_verify_release_tag(
    gh_bin: str,
    repo_root: pathlib.Path,
    repo: str,
    tag: str,
    commit: str | None,
    tag_object: str | None,
) -> dict[str, str]:
    cmd = [
        sys.executable,
        str(repo_root / "tools" / "verify_release_tag.py"),
        "--repo",
        repo,
        "--tag",
        tag,
    ]
    if commit:
        cmd.extend(["--commit", commit])
    if tag_object:
        cmd.extend(["--object", tag_object])
    out = subprocess.check_output(cmd, text=True, env=_gh_env(gh_bin), timeout=60)
    return json.loads(out)


def _download_release_assets(
    gh_bin: str, repo: str, tag: str, dest_dir: pathlib.Path
) -> None:
    subprocess.run(
        [
            gh_bin,
            "release",
            "download",
            tag,
            "--repo",
            repo,
            "--dir",
            str(dest_dir),
        ],
        check=True,
        timeout=300,
    )


def _upload_pqc_assets(
    gh_bin: str,
    repo_root: pathlib.Path,
    repo: str,
    tag: str,
    files: list[pathlib.Path],
    *,
    allow_published: bool,
) -> None:
    cmd = [
        sys.executable,
        str(repo_root / "packaging" / "windows" / "upload_draft_assets.py"),
        "--repo",
        repo,
        "--tag",
        tag,
    ]
    if allow_published:
        cmd.append("--allow-published")
    cmd.extend(str(f) for f in files)
    subprocess.run(cmd, check=True, env=_gh_env(gh_bin), timeout=300)


def cmd_sign_release(
    *,
    repo_root: pathlib.Path,
    repo: str,
    tag: str,
    keys_dir: pathlib.Path,
    pub_keys_dir: pathlib.Path,
    openssl_bin: str,
    gh_bin: str,
    sha256sums_name: str = DEFAULT_GITHUB_SHA256SUMS_NAME,
    include_slhdsa: bool = True,
    upload: bool = False,
    allow_published: bool = False,
    expected_commit: str | None = None,
    expected_object: str | None = None,
    ci_run_ids: list[int] | None = None,
    expected_checksums: list[pathlib.Path] | None = None,
    allow_unverified_draft: bool = False,
    out_dir: pathlib.Path | None = None,
) -> list[pathlib.Path]:
    """Download a GitHub release, verify all assets, sign offline, verify, and optionally upload."""
    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        raise RuntimeError(
            "Refusing to run offline release signing inside GitHub Actions; "
            "private signing keys must remain strictly offline"
        )
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f"invalid release tag: {tag!r} (expected vX.Y.Z)")
    sha256sums_name = pqc.validate_sha256sums_name(sha256sums_name)
    if sha256sums_name == "SHA256SUMS":
        raise ValueError(
            "Use an additive SHA-256 manifest name (such as SHA256SUMS-all) for GitHub "
            "releases so the Windows 2-line SHA256SUMS asset is preserved untouched"
        )

    if not upload and out_dir is None:
        raise ValueError("sign requires --out-dir when --upload is omitted")
    if not ci_run_ids and not expected_checksums and not allow_unverified_draft:
        raise ValueError(
            "sign requires trusted build provenance (--ci-run-id and/or --expected-checksums); "
            "pass --allow-unverified-draft only as an explicit break-glass override"
        )

    mldsa_key = keys_dir / "release-mldsa87.key.pem"
    validate_private_key(mldsa_key)
    slhdsa_key: pathlib.Path | None = None
    if include_slhdsa:
        slhdsa_key = keys_dir / "release-slhdsa256f.key.pem"
        validate_private_key(slhdsa_key)

    mldsa_pub = pub_keys_dir / "release-mldsa87.pub.pem"
    pqc.inspect_public_key(openssl_bin, mldsa_pub)
    slhdsa_pub: pathlib.Path | None = None
    if include_slhdsa:
        slhdsa_pub = pub_keys_dir / "release-slhdsa256f.pub.pem"
        pqc.inspect_public_key(openssl_bin, slhdsa_pub)

    release, assets = fetch_release_and_assets(gh_bin, repo, tag)
    if release.get("isPrerelease"):
        raise RuntimeError(f"refusing to sign prerelease {tag}")
    if not release.get("isDraft") and not allow_published:
        raise RuntimeError(
            f"release {tag} is already published; sign while Draft or pass --allow-published"
        )
    if not assets:
        raise RuntimeError(f"release {tag} has no assets to sign")

    pqc_outputs = pqc.output_files_for(sha256sums_name, include_slhdsa=include_slhdsa)
    existing_names = {str(a["name"]) for a in assets}
    collisions = sorted(set(pqc_outputs) & existing_names)
    if collisions:
        raise RuntimeError(
            f"release {tag} already contains PQC signature assets: {', '.join(collisions)}"
        )

    manifest_commit = expected_commit or resolve_source_manifest_commit(repo_root, tag)
    if not manifest_commit:
        version = tag.removeprefix("v")
        raise RuntimeError(
            f"cannot determine expected commit for {tag}: "
            f"packaging/source-{version}.json was not found; "
            f"pass --commit <40-hex-sha> explicitly"
        )
    tag_info = _run_verify_release_tag(
        gh_bin, repo_root, repo, tag, manifest_commit, expected_object
    )

    expected_digests: dict[str, str] = {}
    if expected_checksums or ci_run_ids:
        for checksum_path in expected_checksums or []:
            load_expected_checksums_file(checksum_path, expected_digests)
        for run_id in ci_run_ids or []:
            collect_ci_run_digests(
                gh_bin,
                repo,
                run_id,
                tag=tag,
                expected_commit=tag_info["commit"],
                digests=expected_digests,
            )

    temp_ctx = None
    if out_dir is not None:
        if out_dir.exists() and any(out_dir.iterdir()):
            raise RuntimeError(f"--out-dir must be empty or non-existent: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
        work_dir = out_dir
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix=f"rwsrt-sign-{tag}-")
        work_dir = pathlib.Path(temp_ctx.name)

    try:
        _download_release_assets(gh_bin, repo, tag, work_dir)
        verify_github_asset_digests(work_dir, assets)
        verify_tag_provenance_file(
            work_dir,
            tag,
            expected_commit=tag_info.get("commit"),
            expected_object=tag_info.get("object"),
        )
        for checksum_file in PREEXISTING_CHECKSUM_FILES:
            if (work_dir / checksum_file).exists():
                verify_local_checksum_file(work_dir, checksum_file)
        if expected_checksums or ci_run_ids or not allow_unverified_draft:
            verify_expected_asset_digests(work_dir, expected_digests)

        orig_windows_sums = (
            (work_dir / "SHA256SUMS").read_bytes()
            if (work_dir / "SHA256SUMS").is_file()
            else None
        )

        pqc.cmd_sign(
            openssl_bin,
            work_dir,
            mldsa_key,
            slhdsa_key,
            sha256sums_name=sha256sums_name,
        )

        if orig_windows_sums is not None:
            if (work_dir / "SHA256SUMS").read_bytes() != orig_windows_sums:
                raise RuntimeError("existing SHA256SUMS file was unexpectedly modified")

        if not pqc.cmd_verify(
            openssl_bin,
            work_dir,
            mldsa_pub,
            slhdsa_pub,
            sha256sums_name=sha256sums_name,
        ):
            raise RuntimeError(
                "offline signature failed verification against committed public keys in "
                f"{pub_keys_dir}"
            )

        output_paths = [work_dir / name for name in pqc_outputs]
        if upload:
            _upload_pqc_assets(
                gh_bin,
                repo_root,
                repo,
                tag,
                output_paths,
                allow_published=allow_published,
            )
            _, updated_assets = fetch_release_and_assets(gh_bin, repo, tag)
            # A package may have changed while signing. Check the entire
            # signed inventory, including the freshly uploaded metadata.
            verify_github_asset_digests(work_dir, updated_assets)
        return output_paths
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def cmd_verify_release(
    *,
    repo: str,
    tag: str | None,
    pub_keys_dir: pathlib.Path,
    openssl_bin: str,
    gh_bin: str,
    require_signed: bool = False,
    require_slhdsa: bool = True,
) -> str:
    """Download a GitHub release and verify its PQC manifest and signatures."""
    effective_tag = tag or resolve_latest_tag(gh_bin, repo)
    match = TAG_RE.fullmatch(effective_tag)
    if not match:
        raise ValueError(f"invalid release tag: {effective_tag!r} (expected vX.Y.Z)")

    release, assets = fetch_release_and_assets(gh_bin, repo, effective_tag)
    if release.get("isPrerelease"):
        raise RuntimeError(f"refusing to verify prerelease {effective_tag}")

    asset_names = {str(a["name"]) for a in assets}
    if "RELEASE_SIGNATURE_MANIFEST.json" not in asset_names:
        version = tuple(map(int, match.group(1).split(".")))
        if require_signed or (not release.get("isDraft") and version > LAST_UNSIGNED_RELEASE):
            raise RuntimeError(
                f"release {effective_tag} has no RELEASE_SIGNATURE_MANIFEST.json"
            )
        return f"skipped:{effective_tag}"

    mldsa_pub = pub_keys_dir / "release-mldsa87.pub.pem"
    pqc.inspect_public_key(openssl_bin, mldsa_pub)
    slhdsa_pub: pathlib.Path | None = None
    if require_slhdsa or "SHA384SUMS.slhdsa256f.sig" in asset_names:
        slhdsa_pub = pub_keys_dir / "release-slhdsa256f.pub.pem"
        pqc.inspect_public_key(openssl_bin, slhdsa_pub)

    with tempfile.TemporaryDirectory(prefix=f"rwsrt-verify-{effective_tag}-") as tmpdir:
        work_dir = pathlib.Path(tmpdir)
        _download_release_assets(gh_bin, repo, effective_tag, work_dir)
        verify_github_asset_digests(work_dir, assets)
        verify_tag_provenance_file(work_dir, effective_tag)
        for checksum_file in PREEXISTING_CHECKSUM_FILES:
            if (work_dir / checksum_file).exists():
                verify_local_checksum_file(work_dir, checksum_file)
        if not pqc.cmd_verify(openssl_bin, work_dir, mldsa_pub, slhdsa_pub):
            raise RuntimeError(
                f"PQC manifest or signature verification failed for {effective_tag}"
            )
    return f"verified:{effective_tag}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repository (owner/name)")
    parser.add_argument("--openssl", help="Path to OpenSSL >= 3.5 binary")
    parser.add_argument("--gh", help="Path to GitHub CLI (`gh`) binary")
    parser.add_argument(
        "--pub-keys-dir",
        type=pathlib.Path,
        default=REPO_ROOT / "keys",
        help="Directory holding committed release-*.pub.pem public keys",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    ck = sub.add_parser(
        "check-keys",
        help="Validate committed PQC public keys and documented fingerprints",
    )
    ck.add_argument(
        "--skip-doc-check",
        action="store_true",
        help="Validate key files without checking SECURITY.md / keys/README.md",
    )

    sg = sub.add_parser(
        "sign",
        help="Download a Draft release, sign offline with local keys, verify, and optionally upload",
    )
    sg.add_argument("--tag", required=True, help="Release tag (e.g. v0.5.2)")
    sg.add_argument(
        "--keys-dir",
        type=pathlib.Path,
        required=True,
        help="Local offline directory holding release-mldsa87.key.pem (+ release-slhdsa256f.key.pem)",
    )
    sg.add_argument(
        "--sha256sums-name",
        default=DEFAULT_GITHUB_SHA256SUMS_NAME,
        help=f"Additive full-release SHA-256 manifest filename (default: {DEFAULT_GITHUB_SHA256SUMS_NAME})",
    )
    sg.add_argument(
        "--no-slh-dsa",
        action="store_true",
        help="Sign with ML-DSA-87 only (omit backup SLH-DSA-SHA2-256f signature)",
    )
    sg.add_argument(
        "--upload",
        action="store_true",
        help="Upload the verified PQC manifest and signature assets to the GitHub release",
    )
    sg.add_argument(
        "--allow-published",
        action="store_true",
        help="Allow signing/uploading missing PQC files on an already published release",
    )
    sg.add_argument("--commit", help="Expected 40-char release commit SHA (defaults to packaging/source-<v>.json)")
    sg.add_argument("--object", help="Expected 40-char annotated tag object SHA")
    sg.add_argument(
        "--ci-run-id",
        type=int,
        action="append",
        default=[],
        help="Protected GitHub Actions workflow run ID whose artifacts supply trusted asset digests (repeatable)",
    )
    sg.add_argument(
        "--expected-checksums",
        type=pathlib.Path,
        action="append",
        default=[],
        help="Local SHA-256 checksum manifest from trusted build outputs (repeatable)",
    )
    sg.add_argument(
        "--allow-unverified-draft",
        action="store_true",
        help="Break-glass override: sign draft assets without --ci-run-id or --expected-checksums",
    )
    sg.add_argument(
        "--out-dir",
        type=pathlib.Path,
        help="Empty directory for downloaded and signed files (required without --upload)",
    )

    vf = sub.add_parser(
        "verify",
        help="Download a GitHub release and verify its PQC manifest and signatures",
    )
    vf.add_argument("--tag", default="", help="Release tag to verify (empty: latest published)")
    vf.add_argument(
        "--require-signed",
        action="store_true",
        help="Require signatures even for drafts and releases through v0.5.1",
    )
    vf.add_argument(
        "--allow-mldsa-only",
        action="store_true",
        help="Do not require a backup SLH-DSA-SHA2-256f signature when absent",
    )

    args = parser.parse_args(argv)
    openssl_bin = pqc.find_openssl(args.openssl)

    if args.cmd == "check-keys":
        results = cmd_check_keys(
            REPO_ROOT,
            args.pub_keys_dir,
            openssl_bin,
            check_docs=not args.skip_doc_check,
        )
        print(json.dumps(results, indent=2))
        return 0

    gh_bin = find_gh(args.gh)
    if args.cmd == "sign":
        paths = cmd_sign_release(
            repo_root=REPO_ROOT,
            repo=args.repo,
            tag=args.tag,
            keys_dir=args.keys_dir,
            pub_keys_dir=args.pub_keys_dir,
            openssl_bin=openssl_bin,
            gh_bin=gh_bin,
            sha256sums_name=args.sha256sums_name,
            include_slhdsa=not args.no_slh_dsa,
            upload=args.upload,
            allow_published=args.allow_published,
            expected_commit=args.commit,
            expected_object=args.object,
            ci_run_ids=args.ci_run_id,
            expected_checksums=args.expected_checksums,
            allow_unverified_draft=args.allow_unverified_draft,
            out_dir=args.out_dir,
        )
        action = "signed, verified, and uploaded" if args.upload else "signed and verified locally"
        print(f"[ok] {action} {len(paths)} PQC manifest/signature files for {args.tag}")
        return 0

    if args.cmd == "verify":
        status = cmd_verify_release(
            repo=args.repo,
            tag=args.tag or None,
            pub_keys_dir=args.pub_keys_dir,
            openssl_bin=openssl_bin,
            gh_bin=gh_bin,
            require_signed=args.require_signed,
            require_slhdsa=not args.allow_mldsa_only,
        )
        if status.startswith("skipped:"):
            print(f"[skip] {status.split(':', 1)[1]} has no PQC release signature manifest")
        else:
            print(f"[ok] verified PQC release signatures for {status.split(':', 1)[1]}")
        return 0

    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, ValueError, FileExistsError, subprocess.SubprocessError) as err:
        print(f"[FAIL] {err}", file=sys.stderr)
        raise SystemExit(1) from err
