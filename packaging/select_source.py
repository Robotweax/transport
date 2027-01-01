"""Select the pinned source archive for packaging qualification."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re


VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def select_source_metadata(
    directory: Path, tag: str | None, tagged_commit: str | None,
) -> dict[str, str]:
    manifests = [
        path for path in directory.glob("source-*.json")
        if re.fullmatch(VERSION, path.stem.removeprefix("source-"))
    ]
    if not manifests:
        raise ValueError(f"no source manifests in {directory}")
    manifest = max(
        manifests,
        key=lambda path: tuple(int(part) for part in path.stem.removeprefix("source-").split(".")),
    )
    version = manifest.stem.removeprefix("source-")
    return read_manifest(manifest, version, tag, tagged_commit)


def read_manifest(
    manifest: Path, version: str, tag: str | None, tagged_commit: str | None,
) -> dict[str, str]:
    data = json.loads(manifest.read_text(encoding="utf-8"))
    revision = data["commit"]
    if tag is not None and (
        tag != f"v{version}" or data.get("tag") != tag
        or data["version"] != version or revision != tagged_commit
    ):
        raise ValueError(f"active manifest {manifest} does not match release tag {tag} at {tagged_commit}")
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError(f"{manifest} has an invalid source commit")
    url = f"https://github.com/Robotweax/transport/archive/{revision}.tar.gz"
    if data["url"] != url:
        raise ValueError(f"{manifest} URL does not pin the declared source commit")
    if not re.fullmatch(r"[a-f0-9]{64}", data["sha256"]):
        raise ValueError(f"{manifest} has an invalid SHA-256 digest")
    major = int(version.split(".", 1)[0])
    default_abi = str(major) if major >= 1 else ".".join(version.split(".")[:2])
    abi = data["abi"] if "-rc." in version else (data.get("abi") or default_abi)
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", abi):
        raise ValueError(f"{manifest} has an invalid ABI version")
    return {
        "version": version,
        "abi": abi,
        "commit": revision,
        "url": url,
        "sha256": data["sha256"],
    }


def verify_candidate(
    directory: Path, tag: str, tagged_commit: str, archive: Path,
) -> dict[str, str]:
    """Verify local RC bytes against a separately reviewed, single active pin."""
    if not re.fullmatch(r"v1\.1\.0-rc\.[1-9][0-9]*", tag):
        raise ValueError("expected a Transport 1.1.0 RC tag")
    manifest = directory / "candidate.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("expected a regular candidate.json")
    selected = read_manifest(manifest, tag[1:], tag, tagged_commit)
    if selected["abi"] != "1":
        raise ValueError("expected ABI 1 for Transport 1.1")
    if archive.is_symlink() or not archive.is_file():
        raise ValueError("expected a regular candidate archive")
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != selected["sha256"]:
        raise ValueError("candidate archive SHA-256 mismatch")
    return dict(selected, channel="candidate", tag=tag, product_version="1.1.0")


def select_source(
    directory: Path, tag: str | None, tagged_commit: str | None,
) -> tuple[str, str]:
    selected = select_source_metadata(directory, tag, tagged_commit)
    return selected["url"], selected["sha256"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).parent)
    parser.add_argument("--tag")
    parser.add_argument("--tagged-commit")
    parser.add_argument("--candidate-archive", type=Path,
                        help="Check a local RC archive against candidate.json (JSON only)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if (args.tag is None) != (args.tagged_commit is None):
        parser.error("--tag and --tagged-commit must be supplied together")
    try:
        if args.candidate_archive is not None:
            if not args.json or not args.tag:
                parser.error("--candidate-archive requires --json, --tag and --tagged-commit")
            selected = verify_candidate(
                args.directory, args.tag, args.tagged_commit, args.candidate_archive,
            )
        else:
            selected = select_source_metadata(args.directory, args.tag, args.tagged_commit)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(selected))
    else:
        print(selected["url"], selected["sha256"])


if __name__ == "__main__":
    main()
