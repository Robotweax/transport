"""Check an RC archive and the live annotated tag against independent pins."""

import argparse
import json
from pathlib import Path
import re
import subprocess

from select_source import verify_candidate


def github(path):
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", f"repos/Robotweax/transport/git/{path}"],
        check=True, capture_output=True, timeout=30,
    )
    return json.loads(result.stdout)


def verify(directory, archive, tag, commit, tag_object):
    if not re.fullmatch(r"[a-f0-9]{40}", tag_object):
        raise ValueError("expected a full annotated tag object SHA")
    selected = verify_candidate(directory, tag, commit, archive)

    def check_ref():
        ref = github(f"ref/tags/{tag}")
        if (ref["ref"] != f"refs/tags/{tag}" or ref["object"]["type"] != "tag"
                or ref["object"]["sha"] != tag_object):
            raise ValueError("candidate ref does not match the pinned annotated tag")

    check_ref()
    annotation = github(f"tags/{tag_object}")
    if (annotation["sha"] != tag_object or annotation["tag"] != tag
            or annotation["object"]["type"] != "commit"
            or annotation["object"]["sha"] != commit):
        raise ValueError("candidate annotation does not directly name the frozen commit")
    check_ref()
    return dict(selected, tag_object=tag_object, repository="Robotweax/transport")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tag-object", required=True)
    args = parser.parse_args()
    try:
        evidence = verify(args.directory, args.archive, args.tag, args.commit, args.tag_object)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
