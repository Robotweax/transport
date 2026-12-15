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
