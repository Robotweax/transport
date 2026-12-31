#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verification of an immutable, flat Transport 1.1 release staging set."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import sign_github_release as github
import sign_release_manifest as signer


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def verify(args: argparse.Namespace) -> dict[str, object]:
    stage = args.release_dir
    require(stage.is_dir() and not stage.is_symlink(), "invalid staging directory")
    require(
        bool(re.fullmatch(r"v1\.1\.\d+(?:-rc[.-]?\d+)?", args.tag, re.ASCII)),
        "invalid tag",
    )
    for revision in (args.commit, args.tag_object):
        require(bool(re.fullmatch("[0-9a-f]{40}", revision)), "invalid revision")
    require(bool(re.fullmatch("[A-Za-z0-9_.-]{1,80}", args.profile)), "invalid profile")

    names = set()
    for entry in stage.iterdir():
        require(
            entry.is_file() and not entry.is_symlink(), "expected flat regular assets"
        )
        names.add(entry.name)
    checksum = github.DEFAULT_GITHUB_SHA256SUMS_NAME
    required = signer.meta_files_for(checksum)
    require(required <= names, "missing signature or manifest")
    artifacts = names - required
    require(
        "tag-provenance.json" in artifacts and len(artifacts) > 1, "incomplete release"
    )

    openssl = signer.find_openssl(args.openssl)
    keys = []
    for (filename, algorithm), pin in zip(
        github.EXPECTED_PUBLIC_KEYS, (args.mldsa_spki, args.slhdsa_spki), strict=True
    ):
        key = args.keys_dir / filename
        require(not key.resolve().is_relative_to(stage.resolve()), "in-band public key")
        info = signer.inspect_public_key(openssl, key)
        require(
            info["algorithm"] == algorithm and info["spki_der_sha256"] == pin,
            "unexpected signing key",
        )
        keys.append(key)

    require(
        signer.cmd_verify(
            openssl,
            stage,
            keys[0],
            keys[1],
            checksum,
            pinned_manifest_sha384=args.manifest_sha384,
        ),
        "unexpected release, signature or artifact mismatch",
    )
    github.verify_tag_provenance_file(stage, args.tag, args.commit, args.tag_object)
    return {
        "schema": "transport-t09-staging-v1",
        "tag": args.tag,
        "commit": args.commit,
        "tag_object": args.tag_object,
        "declared_profile": args.profile,
        "manifest_sha384": args.manifest_sha384,
        "mldsa_spki": args.mldsa_spki,
        "slhdsa_spki": args.slhdsa_spki,
        "verified_artifacts": len(artifacts),
        "staging_verified": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl")
    parser.add_argument("--release-dir", type=Path, required=True)
    parser.add_argument("--keys-dir", type=Path, required=True)
    for field in (
        "tag",
        "commit",
        "tag-object",
        "profile",
        "manifest-sha384",
        "mldsa-spki",
        "slhdsa-spki",
    ):
        parser.add_argument("--" + field, required=True)
    try:
        report = verify(parser.parse_args(argv))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print("T09 staging verification failed", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
