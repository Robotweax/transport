#!/usr/bin/env python3
"""Add release assets without replacing existing ones.

Drafts only, unless --allow-published is given: that adds files missing from a
published release (packages built after it was published) and still refuses to
replace or touch any asset already there.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def gh_json(*args: str):
    return json.loads(subprocess.check_output(["gh", *args], text=True))


PQC_SIGNATURE_ASSETS = (
    "RELEASE_SIGNATURE_MANIFEST.json",
    "SHA384SUMS.mldsa87.sig",
    "SHA384SUMS.slhdsa256f.sig",
)


def upload(repo: str, tag: str, files: list[Path], allow_published: bool = False) -> None:
    release = gh_json("release", "view", tag, "--repo", repo, "--json", "databaseId,isDraft")
    if not release["isDraft"] and not allow_published:
        raise ValueError(f"Refusing to modify published release {tag}")
    pages = gh_json("api", "--paginate", "--slurp",
                    f"repos/{repo}/releases/{release['databaseId']}/assets?per_page=100")
    existing = {asset["name"]: asset for page in pages for asset in page}
    missing = []
    for path in files:
        asset = existing.get(path.name)
        if asset is None:
            missing.append(str(path))
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if asset["state"] != "uploaded" or asset.get("digest") != "sha256:" + digest.hexdigest():
            raise ValueError(f"Existing release asset {path.name} is incomplete or its digest differs")
    if missing:
        signed_markers = sorted(set(PQC_SIGNATURE_ASSETS) & set(existing))
        if signed_markers:
            raise ValueError(
                f"Refusing to add new assets to PQC-signed release {tag} "
                f"(present: {', '.join(signed_markers)}); adding assets after signing "
                f"invalidates SHA384SUMS verification. Delete the PQC manifest/signature "
                f"assets first, upload the missing assets, and re-sign."
            )
        subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *missing], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--allow-published", action="store_true",
                        help="add missing assets to a published release; existing assets are never replaced")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    upload(args.repo, args.tag, args.files, args.allow_published)
