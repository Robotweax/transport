"""Verify the RC1 source before a rehearsal or a protected signing handoff."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import urllib.request

from select_source import verify_candidate
from verify_candidate_tag import github, verify

TAG = "v1.1.0-rc.1"


def inventory(path, prefix):
    """Match exported Git files, including executable bits, without extraction."""
    files = {}
    with tarfile.open(path, "r:*") as archive:
        for entry in archive:
            if entry.isdir():
                continue
            if not entry.isfile() or not entry.name.startswith(prefix):
                raise ValueError("unexpected archive member")
            name = entry.name[len(prefix):]
            if name in files or any(p in ("", ".", "..") for p in name.split("/")):
                raise ValueError("ambiguous archive path")
            digest = hashlib.sha256()
            with archive.extractfile(entry) as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            files[name] = (bool(entry.mode & 0o111), digest.hexdigest())
    if not files:
        raise ValueError("empty archive")
    return files


def check(directory, commit, main, tag_object, signing, compare_tree):
    if not all(re.fullmatch("[0-9a-f]{40}", value) for value in (commit, main)):
        raise ValueError("full product and main revisions required")
    if signing and not re.fullmatch("[0-9a-f]{40}", tag_object):
        raise ValueError("signing requires an independent tag object pin")
    if github("ref/heads/main")["object"]["sha"] != main:
        raise ValueError("superseded workflow revision")
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, main], check=True)
    cmake = subprocess.check_output(["git", "show", f"{commit}:CMakeLists.txt"], text=True)
    if not re.search(r"^project\(robotweax_srt VERSION 1\.1\.0 LANGUAGES C CXX\)$", cmake, re.M):
        raise ValueError("unexpected product version")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "product.tar.gz"
        url = f"https://github.com/Robotweax/transport/archive/{commit}.tar.gz"
        with urllib.request.urlopen(url, timeout=60) as response, archive.open("xb") as output:
            for block in iter(lambda: response.read(1024 * 1024), b""):
                output.write(block)
        if tag_object:
            evidence = verify(directory, archive, TAG, commit, tag_object)
        else:
            evidence = verify_candidate(directory, TAG, commit, archive)
        if compare_tree:
            exported = Path(tmp) / "git.tar"
            subprocess.run(["git", "archive", "--format=tar", "-o", str(exported), commit], check=True)
            if inventory(archive, f"transport-{commit}/") != inventory(exported, ""):
                raise ValueError("archive differs from Git export")
    return dict(evidence, recipe=main, tree_compared=compare_tree)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--main", required=True)
    parser.add_argument("--tag-object", default="")
    parser.add_argument("--signing", action="store_true")
    parser.add_argument("--compare-tree", action="store_true")
    args = parser.parse_args()
    print(json.dumps(check(Path(__file__).parent, args.commit, args.main, args.tag_object,
                           args.signing, args.compare_tree), sort_keys=True))
