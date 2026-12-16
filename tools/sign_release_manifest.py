#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline post-quantum release manifest signer and verifier.

Uses OpenSSL >= 3.5 (FIPS 204 ML-DSA-87 primary signature plus optional
FIPS 205 SLH-DSA-SHA2-256f stateless hash-based backup signature) to sign
and verify canonical SHA256SUMS and SHA384SUMS release manifests with
explicit domain separation. Uses the Python standard library only.

Private signing keys must remain strictly offline and must never be stored
in CI secrets or workflow runners.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

DOMAIN_HEADER = b"Robotweax Release Manifest Signature v1\n"
MANIFEST_SCHEMA = "robotweax-pqc-release-signature-v1"
META_FILES = frozenset(
    {
        "SHA256SUMS",
        "SHA384SUMS",
        "SHA384SUMS.mldsa87.sig",
        "SHA384SUMS.slhdsa256f.sig",
        "RELEASE_SIGNATURE_MANIFEST.json",
    }
)
OPENSSL_VERSION_RE = re.compile(r"^OpenSSL\s+(\d+)\.(\d+)\.(\d+)")
CHUNK_SIZE = 65536


def parse_openssl_version(version_output: str) -> tuple[int, int, int] | None:
    """Return (major, minor, patch) for an OpenSSL version string, or None."""
    match = OPENSSL_VERSION_RE.match(version_output.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def find_openssl(explicit: str | None = None) -> str:
    """Locate an OpenSSL >= 3.5 executable or raise RuntimeError."""
    if explicit:
        candidates: list[str | None] = [explicit]
    else:
        candidates = [
            os.environ.get("OPENSSL_BIN"),
            shutil.which("openssl"),
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl@4/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ]
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        if not pathlib.Path(candidate).is_file():
            continue
        try:
            proc = subprocess.run(
                [candidate, "version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        parsed = parse_openssl_version(proc.stdout)
        if parsed is not None and parsed[:2] >= (3, 5):
            return candidate
    raise RuntimeError(
        "OpenSSL >= 3.5 binary required for FIPS 204 ML-DSA-87 / FIPS 205 SLH-DSA"
    )


def _hash_file(path: pathlib.Path) -> tuple[str, str]:
    h256 = hashlib.sha256()
    h384 = hashlib.sha384()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            h256.update(chunk)
            h384.update(chunk)
    return h256.hexdigest(), h384.hexdigest()


def compute_manifests(release_dir: pathlib.Path) -> tuple[str, str, list[str]]:
    """Compute canonical SHA256SUMS and SHA384SUMS for all regular artifacts."""
    if not release_dir.is_dir() or release_dir.is_symlink():
        raise RuntimeError(f"release directory must be a real directory: {release_dir}")

    files: list[pathlib.Path] = []
    for entry in release_dir.rglob("*"):
        if entry.is_symlink():
            raise RuntimeError(f"symlinks are forbidden in release directory: {entry.name}")
        if not entry.is_file():
            continue
        rel = entry.relative_to(release_dir).as_posix()
        if "\n" in rel or "\r" in rel:
            raise RuntimeError(f"invalid control character in artifact path: {rel!r}")
        if rel in META_FILES:
            continue
        files.append(entry)

    if not files:
        raise RuntimeError(f"no release artifacts found in {release_dir}")

    s256_lines: list[str] = []
    s384_lines: list[str] = []
    rel_names: list[str] = []
    # Native paths compare components and fold case on Windows.
    for path in sorted(files, key=lambda p: p.relative_to(release_dir).as_posix()):
        rel = path.relative_to(release_dir).as_posix()
        digest256, digest384 = _hash_file(path)
        s256_lines.append(f"{digest256}  {rel}")
        s384_lines.append(f"{digest384}  {rel}")
        rel_names.append(rel)

    return "\n".join(s256_lines) + "\n", "\n".join(s384_lines) + "\n", rel_names


def _atomic_write_bytes(target: pathlib.Path, content: bytes, mode: int | None = None) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    tmp_path = pathlib.Path(tmp_name)
    try:
        if mode is not None and os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _generate_keypair(
    openssl_bin: str,
    algorithm: str,
    priv_path: pathlib.Path,
    pub_path: pathlib.Path,
    force: bool,
) -> None:
    for path in (priv_path, pub_path):
        if path.exists() and not force:
            raise FileExistsError(f"refusing to overwrite existing key file: {path}")

    priv_proc = subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", algorithm],
        check=True,
        capture_output=True,
        timeout=60,
    )
    _atomic_write_bytes(priv_path, priv_proc.stdout, mode=0o600)

    pub_proc = subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv_path), "-pubout"],
        check=True,
        capture_output=True,
        timeout=60,
    )
    _atomic_write_bytes(pub_path, pub_proc.stdout, mode=0o644)


def _pkeyutl_sign(
    openssl_bin: str, key_pem: pathlib.Path, payload: bytes, sig_out: pathlib.Path
) -> None:
    with tempfile.TemporaryDirectory(prefix="rwsrt-pqc-sign-") as tmpdir:
        tmp_root = pathlib.Path(tmpdir)
        tmp_in = tmp_root / "payload.bin"
        tmp_sig = tmp_root / "payload.sig"
        tmp_in.write_bytes(payload)
        subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-sign",
                "-inkey",
                str(key_pem),
                "-rawin",
                "-in",
                str(tmp_in),
                "-out",
                str(tmp_sig),
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
        _atomic_write_bytes(sig_out, tmp_sig.read_bytes())


def _pkeyutl_verify(
    openssl_bin: str, pub_pem: pathlib.Path, payload: bytes, sig_file: pathlib.Path
) -> bool:
    if not pub_pem.is_file() or not sig_file.is_file() or sig_file.is_symlink():
        return False
    with tempfile.TemporaryDirectory(prefix="rwsrt-pqc-verify-") as tmpdir:
        tmp_in = pathlib.Path(tmpdir) / "payload.bin"
        tmp_in.write_bytes(payload)
        result = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem),
                "-rawin",
                "-in",
                str(tmp_in),
                "-sigfile",
                str(sig_file),
            ],
            capture_output=True,
            timeout=60,
        )
        return result.returncode == 0


def cmd_keygen(
    openssl_bin: str, out_dir: pathlib.Path, enable_slh: bool, force: bool = False
) -> None:
    """Generate offline ML-DSA-87 (and optional SLH-DSA-SHA2-256f) release keys."""
    out_dir.mkdir(parents=True, exist_ok=True)
    _generate_keypair(
        openssl_bin,
        "ML-DSA-87",
        out_dir / "release-mldsa87.key.pem",
        out_dir / "release-mldsa87.pub.pem",
        force=force,
    )
    if enable_slh:
        _generate_keypair(
            openssl_bin,
            "SLH-DSA-SHA2-256f",
            out_dir / "release-slhdsa256f.key.pem",
            out_dir / "release-slhdsa256f.pub.pem",
            force=force,
        )


def cmd_sign(
    openssl_bin: str,
    release_dir: pathlib.Path,
    mldsa_key: pathlib.Path,
    slhdsa_key: pathlib.Path | None,
) -> None:
    """Generate SHA256SUMS, SHA384SUMS, detached PQC signatures, and manifest JSON."""
    s256, s384, rel_names = compute_manifests(release_dir)
    # Stage on the destination filesystem after enumerating the artifacts.
    # A failed signing operation must leave the previous release untouched.
    with tempfile.TemporaryDirectory(dir=release_dir, prefix=".sign-") as tmpdir:
        stage = pathlib.Path(tmpdir)
        _atomic_write_bytes(stage / "SHA256SUMS", s256.encode("utf-8"))
        _atomic_write_bytes(stage / "SHA384SUMS", s384.encode("utf-8"))

        payload = DOMAIN_HEADER + s384.encode("utf-8")
        _pkeyutl_sign(openssl_bin, mldsa_key, payload, stage / "SHA384SUMS.mldsa87.sig")

        algorithms = ["ML-DSA-87"]
        if slhdsa_key is not None:
            _pkeyutl_sign(
                openssl_bin,
                slhdsa_key,
                payload,
                stage / "SHA384SUMS.slhdsa256f.sig",
            )
            algorithms.append("SLH-DSA-SHA2-256f")

        meta = {
            "schema": MANIFEST_SCHEMA,
            "domain_header": DOMAIN_HEADER.decode("ascii").strip(),
            "artifact_count": len(rel_names),
            "sha256sums_sha384": hashlib.sha384(s256.encode("utf-8")).hexdigest(),
            "sha384sums_sha384": hashlib.sha384(s384.encode("utf-8")).hexdigest(),
            "algorithms": algorithms,
        }
        _atomic_write_bytes(
            stage / "RELEASE_SIGNATURE_MANIFEST.json",
            (json.dumps(meta, indent=2) + "\n").encode("utf-8"),
        )

        for name in META_FILES:
            target = release_dir / name
            if target.exists() and not target.is_file():
                raise RuntimeError(f"expected a regular file: {target}")

        for name in ("SHA256SUMS", "SHA384SUMS", "SHA384SUMS.mldsa87.sig"):
            os.replace(stage / name, release_dir / name)
        backup = "SHA384SUMS.slhdsa256f.sig"
        if slhdsa_key is None:
            (release_dir / backup).unlink(missing_ok=True)
        else:
            os.replace(stage / backup, release_dir / backup)
        metadata = "RELEASE_SIGNATURE_MANIFEST.json"
        os.replace(stage / metadata, release_dir / metadata)


def cmd_verify(
    openssl_bin: str,
    release_dir: pathlib.Path,
    mldsa_pub: pathlib.Path,
    slhdsa_pub: pathlib.Path | None,
) -> bool:
    """Verify SHA256SUMS, SHA384SUMS, manifest metadata, and PQC signature(s)."""
    s256_path = release_dir / "SHA256SUMS"
    s384_path = release_dir / "SHA384SUMS"
    meta_path = release_dir / "RELEASE_SIGNATURE_MANIFEST.json"
    if (
        not s256_path.is_file()
        or s256_path.is_symlink()
        or not s384_path.is_file()
        or s384_path.is_symlink()
    ):
        return False

    try:
        calc_s256, calc_s384, rel_names = compute_manifests(release_dir)
    except RuntimeError:
        return False

    if (
        s256_path.read_text(encoding="utf-8") != calc_s256
        or s384_path.read_text(encoding="utf-8") != calc_s384
    ):
        return False

    if meta_path.exists():
        if meta_path.is_symlink() or not meta_path.is_file():
            return False
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return False
        if not isinstance(meta, dict):
            return False
        expected_s256_digest = hashlib.sha384(calc_s256.encode("utf-8")).hexdigest()
        expected_s384_digest = hashlib.sha384(calc_s384.encode("utf-8")).hexdigest()
        if (
            meta.get("schema") != MANIFEST_SCHEMA
            or meta.get("domain_header") != DOMAIN_HEADER.decode("ascii").strip()
            or meta.get("artifact_count") != len(rel_names)
            or meta.get("sha384sums_sha384") != expected_s384_digest
            or (
                "sha256sums_sha384" in meta
                and meta.get("sha256sums_sha384") != expected_s256_digest
            )
        ):
            return False
        algs = meta.get("algorithms")
        if not isinstance(algs, list) or "ML-DSA-87" not in algs:
            return False
        if slhdsa_pub is not None and "SLH-DSA-SHA2-256f" not in algs:
            return False

    payload = DOMAIN_HEADER + calc_s384.encode("utf-8")
    if not _pkeyutl_verify(
        openssl_bin, mldsa_pub, payload, release_dir / "SHA384SUMS.mldsa87.sig"
    ):
        return False
    if slhdsa_pub is not None:
        if not _pkeyutl_verify(
            openssl_bin, slhdsa_pub, payload, release_dir / "SHA384SUMS.slhdsa256f.sig"
        ):
            return False
    return True


def run_self_test(openssl_bin: str) -> int:
    """Run an ephemeral-key dual-signature sign/verify/tamper self-test."""
    with tempfile.TemporaryDirectory(prefix="rwsrt-pqc-selftest-") as tmpdir:
        root = pathlib.Path(tmpdir)
        keys = root / "keys"
        dist = root / "dist"
        dist.mkdir()
        (dist / "robotweax-srt-0.5.0-linux-x86_64.tar.gz").write_bytes(
            b"synthetic-binary-tarball\n"
        )
        (dist / "robotweax-srt-0.5.0-src.tar.gz").write_bytes(
            b"synthetic-source-archive\n"
        )

        cmd_keygen(openssl_bin, keys, enable_slh=True)
        cmd_sign(
            openssl_bin,
            dist,
            keys / "release-mldsa87.key.pem",
            keys / "release-slhdsa256f.key.pem",
        )
        if not cmd_verify(
            openssl_bin,
            dist,
            keys / "release-mldsa87.pub.pem",
            keys / "release-slhdsa256f.pub.pem",
        ):
            raise RuntimeError("valid dual-signed release failed verification")

        # Tamper 1: mutate 1 byte in artifact
        src_archive = dist / "robotweax-srt-0.5.0-src.tar.gz"
        orig = src_archive.read_bytes()
        src_archive.write_bytes(orig + b"!")
        if cmd_verify(
            openssl_bin,
            dist,
            keys / "release-mldsa87.pub.pem",
            keys / "release-slhdsa256f.pub.pem",
        ):
            raise RuntimeError("tampered artifact was not rejected")
        src_archive.write_bytes(orig)

        # Tamper 2: inject unrecorded extra file
        rogue = dist / "rogue-extra.bin"
        rogue.write_bytes(b"untracked")
        if cmd_verify(
            openssl_bin,
            dist,
            keys / "release-mldsa87.pub.pem",
            keys / "release-slhdsa256f.pub.pem",
        ):
            raise RuntimeError("unrecorded artifact was not rejected")
        rogue.unlink()

        # Tamper 3: flip 1 bit in ML-DSA-87 signature
        sig_path = dist / "SHA384SUMS.mldsa87.sig"
        sig_bytes = bytearray(sig_path.read_bytes())
        sig_bytes[10] ^= 0x01
        sig_path.write_bytes(bytes(sig_bytes))
        if cmd_verify(
            openssl_bin,
            dist,
            keys / "release-mldsa87.pub.pem",
            keys / "release-slhdsa256f.pub.pem",
        ):
            raise RuntimeError("corrupted ML-DSA-87 signature was not rejected")

    ver_str = subprocess.check_output([openssl_bin, "version"], text=True).strip()
    print(
        f"[ok] sign_release_manifest self-test passed "
        f"(ML-DSA-87 + SLH-DSA-SHA2-256f on {ver_str})"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", help="Path to OpenSSL >= 3.5 binary")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run an ephemeral-key sign/verify/tamper self-test",
    )
    sub = parser.add_subparsers(dest="cmd")

    kg = sub.add_parser("keygen", help="Generate offline PQC release signing keys")
    kg.add_argument("--out-dir", type=pathlib.Path, required=True)
    kg.add_argument(
        "--enable-slh-dsa",
        action="store_true",
        help="Also generate a backup SLH-DSA-SHA2-256f key pair",
    )
    kg.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key files in --out-dir",
    )

    sg = sub.add_parser("sign", help="Sign a release artifact directory offline")
    sg.add_argument("--release-dir", type=pathlib.Path, required=True)
    sg.add_argument("--mldsa-key", type=pathlib.Path, required=True)
    sg.add_argument("--slhdsa-key", type=pathlib.Path)

    vf = sub.add_parser("verify", help="Verify a signed release artifact directory")
    vf.add_argument("--release-dir", type=pathlib.Path, required=True)
    vf.add_argument("--mldsa-pub", type=pathlib.Path, required=True)
    vf.add_argument("--slhdsa-pub", type=pathlib.Path)

    args = parser.parse_args(argv)
    if not args.self_test and args.cmd is None:
        parser.print_help()
        return 2

    openssl_bin = find_openssl(args.openssl)

    if args.self_test:
        return run_self_test(openssl_bin)
    if args.cmd == "keygen":
        cmd_keygen(openssl_bin, args.out_dir, args.enable_slh_dsa, force=args.force)
        print(f"[ok] generated PQC release signing keys in {args.out_dir}")
        return 0
    if args.cmd == "sign":
        cmd_sign(openssl_bin, args.release_dir, args.mldsa_key, args.slhdsa_key)
        print(f"[ok] signed release manifest in {args.release_dir}")
        return 0
    if args.cmd == "verify":
        if not cmd_verify(openssl_bin, args.release_dir, args.mldsa_pub, args.slhdsa_pub):
            print(
                "[FAIL] release manifest or post-quantum signature verification failed",
                file=sys.stderr,
            )
            return 1
        print(f"[ok] verified release manifest and PQC signature(s) in {args.release_dir}")
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
