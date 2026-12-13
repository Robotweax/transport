#!/usr/bin/env python3
"""CLI contract and known-answer tests for robotweax_srt_peer_auth_keygen."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


RFC5903_I_PRIV = (
    "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"
)
RFC5903_I_PUB = (
    "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"
)
RFC5903_R_PRIV = (
    "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53"
)
RFC5903_R_PUB = (
    "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
    "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"
)
P256_ORDER_HEX = (
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
)


def run_cli(
    binary: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    expect_ok: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )
    if expect_ok and result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {args}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    if not expect_ok and result.returncode == 0:
        raise AssertionError(
            f"command unexpectedly succeeded: {args}\nstdout:\n{result.stdout}"
        )
    return result


def parse_kv(stdout: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in stdout.splitlines():
        if not line.strip():
            continue
        key, sep, val = line.partition("=")
        if not sep:
            raise AssertionError(f"malformed output line: {line!r}")
        values[key] = val
    return values


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()

    # 1. --help succeeds and lists subcommands.
    help_res = run_cli(binary, ["--help"])
    for word in ("generate", "derive", "key-id"):
        assert word in help_res.stdout, help_res.stdout

    # 2. generate to stdout (JSON and text) includes private_key, public_key, key_id.
    gen_json = json.loads(run_cli(binary, ["generate", "--json"]).stdout)
    assert len(gen_json["private_key"]) == 64
    assert len(gen_json["public_key"]) == 128
    assert len(gen_json["key_id"]) == 64
    expected_id = hashlib.sha256(bytes.fromhex(gen_json["public_key"])).hexdigest()
    assert gen_json["key_id"] == expected_id

    gen_kv = parse_kv(run_cli(binary, ["generate"]).stdout)
    assert set(gen_kv) == {"private_key", "public_key", "key_id"}
    assert gen_kv["private_key"] != gen_json["private_key"]

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 3. generate with --key-out writes raw 32B/64B files, restricts POSIX
        #    permissions to 0600, omits private_key from stdout, and refuses
        #    silent overwrite without --force.
        key_path = root / "peer.key"
        pub_path = root / "peer.pub"
        out = json.loads(
            run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(key_path),
                    "--pub-out",
                    str(pub_path),
                    "--json",
                ],
            ).stdout
        )
        assert "private_key" not in out, out
        raw_key = key_path.read_bytes()
        raw_pub = pub_path.read_bytes()
        assert len(raw_key) == 32
        assert len(raw_pub) == 64
        assert raw_pub.hex() == out["public_key"]
        assert hashlib.sha256(raw_pub).hexdigest() == out["key_id"]
        if os.name == "posix":
            mode = stat.S_IMODE(key_path.stat().st_mode)
            assert mode == 0o600, oct(mode)

        # Overwrite refused without --force; file unchanged.
        run_cli(
            binary,
            ["generate", "--key-out", str(key_path)],
            expect_ok=False,
        )
        assert key_path.read_bytes() == raw_key

        # Reject aliases before either output is written, even with --force.
        unused = root / "unused.key"
        subdir = root / "subdir"
        subdir.mkdir()
        for flags in ([], ["--force"]):
            result = run_cli(
                binary,
                ["generate", "--key-out", str(unused),
                 "--pub-out", str(subdir / ".." / unused.name), *flags],
                expect_ok=False,
            )
            assert "distinct files" in result.stderr
            assert not unused.exists()

        hardlink = root / "alias.key"
        os.link(key_path, hardlink)
        aliases = [key_path, hardlink]
        if os.name == "posix":
            link = root / "link.key"
            link.symlink_to(key_path)
            aliases.append(link)
        for alias in aliases:
            for command, option in (("generate", "--key-out"), ("derive", "--key-file")):
                result = run_cli(
                    binary,
                    [command, option, str(key_path), "--pub-out", str(alias), "--force"],
                    expect_ok=False,
                )
                assert "distinct files" in result.stderr
                assert key_path.read_bytes() == raw_key
        hardlink.unlink()

        # --force overwrites and keeps mode 0600.
        out2 = json.loads(
            run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(key_path),
                    "--pub-out",
                    str(pub_path),
                    "--force",
                    "--json",
                ],
            ).stdout
        )
        assert "private_key" not in out2
        assert key_path.read_bytes() != raw_key
        if os.name == "posix":
            assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

        # 4. derive from raw file reproduces exact public_key and key_id,
        #    never printing private_key.
        derived_raw = json.loads(
            run_cli(binary, ["derive", "--key-file", str(key_path), "--json"]).stdout
        )
        assert "private_key" not in derived_raw
        assert derived_raw["public_key"] == out2["public_key"]
        assert derived_raw["key_id"] == out2["key_id"]

        # 5. hex format round-trip (generate --format hex -> derive -> key-id).
        hex_key_path = root / "peer_hex.key"
        hex_pub_path = root / "peer_hex.pub"
        out_hex = json.loads(
            run_cli(
                binary,
                [
                    "generate",
                    "--format",
                    "hex",
                    "--key-out",
                    str(hex_key_path),
                    "--pub-out",
                    str(hex_pub_path),
                    "--json",
                ],
            ).stdout
        )
        assert "private_key" not in out_hex
        assert len(hex_key_path.read_text(encoding="ascii").strip()) == 64
        assert hex_pub_path.read_text(encoding="ascii").strip() == out_hex["public_key"]
        derived_hex = json.loads(
            run_cli(
                binary,
                ["derive", "--key-file", str(hex_key_path), "--json"],
            ).stdout
        )
        assert derived_hex == out_hex
        kid_hex_file = json.loads(
            run_cli(
                binary,
                ["key-id", "--pub-file", str(hex_pub_path), "--json"],
            ).stdout
        )
        assert kid_hex_file == out_hex
        kid_raw_file = json.loads(
            run_cli(
                binary,
                ["key-id", "--pub-file", str(pub_path), "--json"],
            ).stdout
        )
        assert kid_raw_file == out2

        # 6. RFC 5903 section 8.1 known-answer vectors via --key-env and --pub-hex.
        for priv_hex, pub_hex in (
            (RFC5903_I_PRIV, RFC5903_I_PUB),
            (RFC5903_R_PRIV, RFC5903_R_PUB),
        ):
            env = os.environ.copy()
            env["ROBOTWEAX_TEST_P256_KEY"] = priv_hex.upper()
            kat_derived = json.loads(
                run_cli(
                    binary,
                    ["derive", "--key-env", "ROBOTWEAX_TEST_P256_KEY", "--json"],
                    env=env,
                ).stdout
            )
            assert "private_key" not in kat_derived
            assert kat_derived["public_key"] == pub_hex
            assert (
                kat_derived["key_id"]
                == hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
            )
            kat_kid = json.loads(
                run_cli(binary, ["key-id", "--pub-hex", pub_hex, "--json"]).stdout
            )
            assert kat_kid == kat_derived

        # 7. Negative rejections: zero scalar, scalar == n, off-curve pubkey,
        #    malformed inputs, missing env var, mutually exclusive options.
        bad_zero_key = root / "zero.key"
        bad_zero_key.write_bytes(b"\x00" * 32)
        run_cli(binary, ["derive", "--key-file", str(bad_zero_key)], expect_ok=False)

        bad_order_key = root / "order.key"
        bad_order_key.write_text(P256_ORDER_HEX + "\n", encoding="ascii")
        run_cli(binary, ["derive", "--key-file", str(bad_order_key)], expect_ok=False)

        bad_pub_zero = "00" * 64
        run_cli(binary, ["key-id", "--pub-hex", bad_pub_zero], expect_ok=False)

        # Flip the last bit of RFC 5903 public key Y coordinate -> off-curve.
        mutated = bytearray(bytes.fromhex(RFC5903_I_PUB))
        mutated[-1] ^= 0x01
        run_cli(binary, ["key-id", "--pub-hex", mutated.hex()], expect_ok=False)

        env_clean = os.environ.copy()
        env_clean.pop("ROBOTWEAX_UNSET_P256_KEY", None)
        run_cli(
            binary,
            ["derive", "--key-env", "ROBOTWEAX_UNSET_P256_KEY"],
            env=env_clean,
            expect_ok=False,
        )
        run_cli(
            binary,
            [
                "derive",
                "--key-file",
                str(key_path),
                "--key-env",
                "ROBOTWEAX_UNSET_P256_KEY",
            ],
            env=env_clean,
            expect_ok=False,
        )
        run_cli(binary, ["key-id"], expect_ok=False)
        run_cli(binary, ["generate", "--format", "pem"], expect_ok=False)
        run_cli(binary, ["unknown-cmd"], expect_ok=False)

    print("PASS peer_auth_keygen: generate, derive, key-id, RFC 5903 KATs, permissions, negative rejections")


if __name__ == "__main__":
    main()
