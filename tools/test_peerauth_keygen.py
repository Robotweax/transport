#!/usr/bin/env python3
"""CLI contract and known-answer tests for robotweax_srt_peer_auth_keygen."""

from __future__ import annotations

import argparse
import ctypes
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
    cwd: Path | None = None,
    expect_ok: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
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


def assert_no_temp_files(directory: Path) -> None:
    leftovers = [
        p.name for p in directory.iterdir() if p.name.startswith(".peerauth_keygen.")
    ]
    assert not leftovers, f"leftover temporary files in {directory}: {leftovers}"


def assert_windows_owner_only_dacl(path: Path) -> None:
    if os.name != "nt":
        return
    from ctypes import wintypes

    TOKEN_QUERY = 0x0008
    TokenUser = 1
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    SE_DACL_PROTECTED = 0x1000
    AclSizeInformation = 2
    ACCESS_ALLOWED_ACE_TYPE = 0
    INHERITED_ACE = 0x10

    class ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("AceType", wintypes.BYTE),
            ("AceFlags", wintypes.BYTE),
            ("AceSize", wintypes.WORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = wintypes.BOOL

    token = ctypes.c_void_p()
    assert advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ), ctypes.get_last_error()
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(
            token, TokenUser, None, 0, ctypes.byref(needed)
        )
        assert needed.value > 0
        token_buf = ctypes.create_string_buffer(needed.value)
        assert advapi32.GetTokenInformation(
            token, TokenUser, token_buf, needed, ctypes.byref(needed)
        ), ctypes.get_last_error()
        current_user_sid = ctypes.c_void_p.from_buffer(token_buf).value
        assert current_user_sid

        owner_sid = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = advapi32.GetNamedSecurityInfoW(
            str(path),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        assert rc == 0, f"GetNamedSecurityInfoW({path}) failed: {rc}"
        try:
            assert owner_sid.value and advapi32.EqualSid(
                owner_sid, current_user_sid
            ), f"owner SID mismatch for {path}"

            control = wintypes.WORD(0)
            revision = wintypes.DWORD(0)
            assert advapi32.GetSecurityDescriptorControl(
                sd, ctypes.byref(control), ctypes.byref(revision)
            ), ctypes.get_last_error()
            assert (control.value & SE_DACL_PROTECTED) != 0, (
                f"expected SE_DACL_PROTECTED on {path}, control=0x{control.value:x}"
            )

            assert dacl.value, f"missing DACL on {path}"
            size_info = ACL_SIZE_INFORMATION()
            assert advapi32.GetAclInformation(
                dacl,
                ctypes.byref(size_info),
                ctypes.sizeof(size_info),
                AclSizeInformation,
            ), ctypes.get_last_error()
            assert size_info.AceCount == 1, (
                f"expected exactly 1 ACE on {path}, got {size_info.AceCount}"
            )

            ace_ptr = ctypes.c_void_p()
            assert advapi32.GetAce(dacl, 0, ctypes.byref(ace_ptr)), (
                ctypes.get_last_error()
            )
            header = ACE_HEADER.from_address(ace_ptr.value)
            assert header.AceType == ACCESS_ALLOWED_ACE_TYPE, header.AceType
            assert (header.AceFlags & INHERITED_ACE) == 0, (
                f"unexpected inherited ACE on {path}: 0x{header.AceFlags:x}"
            )
            # ACCESS_ALLOWED_ACE layout: ACE_HEADER (4B) + ACCESS_MASK (4B) + SidStart
            ace_sid = ctypes.c_void_p(ace_ptr.value + 8)
            assert advapi32.EqualSid(ace_sid, current_user_sid), (
                f"ACE SID does not match current user on {path}"
            )
        finally:
            kernel32.LocalFree(sd)
    finally:
        kernel32.CloseHandle(token)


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
    parser.add_argument("--failure-binary", type=Path)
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
        assert_windows_owner_only_dacl(key_path)
        assert_no_temp_files(root)

        if args.failure_binary:
            # Fail only after public publication, with and without a prior file.
            original = pub_path.stat()
            new_pub = root / "new.pub"
            for target in (pub_path, new_pub):
                result = run_cli(
                    args.failure_binary.resolve(),
                    ["generate", "--force", "--key-out", str(key_path),
                     "--pub-out", str(target)],
                    expect_ok=False,
                )
                assert "injected private output publish failure" in result.stderr
                assert key_path.read_bytes() == raw_key
                assert pub_path.read_bytes() == raw_pub
                assert os.path.samestat(original, pub_path.stat())
                assert not new_pub.exists()
                assert_no_temp_files(root)

        # A successful forced replacement must also retire the rollback link.
        pair_key = root / "replace.key"
        pair_pub = root / "replace.pub"
        pair_key.write_bytes(b"old key")
        pair_pub.write_bytes(b"old public")
        run_cli(binary, ["generate", "--force", "--key-out", str(pair_key),
                         "--pub-out", str(pair_pub)])
        derived = json.loads(run_cli(
            binary, ["derive", "--key-file", str(pair_key), "--json"]
        ).stdout)
        assert pair_pub.read_bytes().hex() == derived["public_key"]
        assert_no_temp_files(root)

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

        # --force atomically replaces with a fresh file (new inode on POSIX,
        # protected owner-only DACL on Windows) and keeps mode 0600.
        prev_ino = key_path.stat().st_ino if os.name == "posix" else None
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
            assert key_path.stat().st_ino != prev_ino
        assert_windows_owner_only_dacl(key_path)
        assert_no_temp_files(root)

        # 3b. M-4 / L-6: --force replaces a pre-existing wide-mode / inherited-ACL
        #     file with a brand-new inode/DACL without exposing the new secret to
        #     an open reader fd or pre-existing hard link.
        pre_key = root / "pre_existing.key"
        sentinel = b"old-secret-placeholder-32-bytes!"
        pre_key.write_bytes(sentinel)
        if os.name == "posix":
            os.chmod(pre_key, 0o644)
            pre_hardlink = root / "pre_existing_hardlink.key"
            os.link(pre_key, pre_hardlink)
            pre_ino = pre_key.stat().st_ino
            with pre_key.open("rb") as open_reader:
                out_pre = json.loads(
                    run_cli(
                        binary,
                        ["generate", "--key-out", str(pre_key), "--force", "--json"],
                    ).stdout
                )
                assert "private_key" not in out_pre
                assert open_reader.read() == sentinel
            assert pre_hardlink.read_bytes() == sentinel
            assert pre_key.stat().st_ino != pre_ino
            assert pre_key.stat().st_nlink == 1
            assert stat.S_IMODE(pre_key.stat().st_mode) == 0o600
            pre_hardlink.unlink()
        else:
            out_pre = json.loads(
                run_cli(
                    binary,
                    ["generate", "--key-out", str(pre_key), "--force", "--json"],
                ).stdout
            )
            assert "private_key" not in out_pre
            assert_windows_owner_only_dacl(pre_key)
        assert pre_key.read_bytes() != sentinel
        assert len(pre_key.read_bytes()) == 32
        assert_no_temp_files(root)

        # 3c. L-6 / M-4: refuse symbolic links (both live and dangling) and
        #     directories on --key-out / --pub-out, even with --force.
        victim = root / "victim.txt"
        victim.write_bytes(b"do-not-touch")
        sym_key = root / "sym_out.key"
        dangling_key = root / "dangling_out.key"
        symlink_supported = False
        if os.name == "posix":
            sym_key.symlink_to(victim)
            dangling_key.symlink_to(root / "never_created.target")
            symlink_supported = True
        else:
            try:
                sym_key.symlink_to(victim)
                dangling_key.symlink_to(root / "never_created.target")
                symlink_supported = True
            except OSError:
                symlink_supported = False
        if symlink_supported:
            run_cli(
                binary,
                ["generate", "--key-out", str(sym_key), "--force"],
                expect_ok=False,
            )
            assert victim.read_bytes() == b"do-not-touch"
            assert sym_key.is_symlink()

            run_cli(
                binary,
                ["generate", "--key-out", str(dangling_key), "--force"],
                expect_ok=False,
            )
            assert not (root / "never_created.target").exists()

            never_key = root / "never_written_due_to_sym_pub.key"
            run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(never_key),
                    "--pub-out",
                    str(sym_key),
                    "--force",
                ],
                expect_ok=False,
            )
            assert victim.read_bytes() == b"do-not-touch"
            assert not never_key.exists()

            # Reading through a symlink remains allowed for derive --key-file.
            mounted_key = root / "mounted_read.key"
            mounted_key.symlink_to(key_path)
            derived_sym = json.loads(
                run_cli(
                    binary, ["derive", "--key-file", str(mounted_key), "--json"]
                ).stdout
            )
            assert derived_sym["public_key"] == out2["public_key"]
            assert derived_sym["key_id"] == out2["key_id"]
            mounted_key.unlink()
            sym_key.unlink()
            dangling_key.unlink()
        assert_no_temp_files(root)

        run_cli(
            binary,
            ["generate", "--key-out", str(subdir), "--force"],
            expect_ok=False,
        )

        # 3d. L-7: failing --pub-out leaves neither an orphaned private key nor
        #     leftover temp files, and preserves an existing key intact under --force.
        orphan_key = root / "orphan_missing_dir.key"
        run_cli(
            binary,
            [
                "generate",
                "--key-out",
                str(orphan_key),
                "--pub-out",
                str(root / "no_such_dir" / "peer.pub"),
                "--force",
            ],
            expect_ok=False,
        )
        assert not orphan_key.exists()
        assert_no_temp_files(root)

        existing_pub = root / "existing_pub.pub"
        existing_pub.write_bytes(b"keep-pub")
        orphan_key2 = root / "orphan_existing_pub.key"
        run_cli(
            binary,
            [
                "generate",
                "--key-out",
                str(orphan_key2),
                "--pub-out",
                str(existing_pub),
            ],
            expect_ok=False,
        )
        assert not orphan_key2.exists()
        assert existing_pub.read_bytes() == b"keep-pub"
        assert_no_temp_files(root)

        saved_key2 = key_path.read_bytes()
        saved_ino2 = key_path.stat().st_ino if os.name == "posix" else None
        run_cli(
            binary,
            [
                "generate",
                "--key-out",
                str(key_path),
                "--pub-out",
                str(subdir),
                "--force",
            ],
            expect_ok=False,
        )
        assert key_path.read_bytes() == saved_key2
        if os.name == "posix":
            assert key_path.stat().st_ino == saved_ino2
        assert_no_temp_files(root)

        # Case-insensitive volume collision guard when neither path exists yet.
        probe_lower = root / "case_probe.tmp"
        probe_lower.write_bytes(b"x")
        is_case_insensitive = (root / "CASE_PROBE.TMP").exists()
        probe_lower.unlink()
        if is_case_insensitive:
            case_a = root / "CaseDistinct.key"
            case_b = root / "casedistinct.key"
            res_case = run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(case_a),
                    "--pub-out",
                    str(case_b),
                    "--force",
                ],
                expect_ok=False,
            )
            assert "distinct files" in res_case.stderr
            assert not case_a.exists()
            assert not case_b.exists()
            assert_no_temp_files(root)

        # Bare filenames (empty parent_path -> ".") publish cleanly.
        bare_dir = root / "bare_cwd"
        bare_dir.mkdir()
        bare_out = json.loads(
            run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    "bare.key",
                    "--pub-out",
                    "bare.pub",
                    "--json",
                ],
                cwd=bare_dir,
            ).stdout
        )
        assert "private_key" not in bare_out
        assert len((bare_dir / "bare.key").read_bytes()) == 32
        assert (bare_dir / "bare.pub").read_bytes().hex() == bare_out["public_key"]
        if os.name == "posix":
            assert stat.S_IMODE((bare_dir / "bare.key").stat().st_mode) == 0o600
        assert_windows_owner_only_dacl(bare_dir / "bare.key")
        assert_no_temp_files(bare_dir)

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
        assert hex_key_path.read_bytes().endswith(b"\n")
        assert hex_pub_path.read_text(encoding="ascii").strip() == out_hex["public_key"]
        if os.name == "posix":
            assert stat.S_IMODE(hex_key_path.stat().st_mode) == 0o600
        assert_windows_owner_only_dacl(hex_key_path)
        assert_no_temp_files(root)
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

        # Oversized files and directories are rejected by bounded raw OS reads.
        oversized_key = root / "oversized.key"
        oversized_key.write_bytes(b"a" * 300)
        run_cli(
            binary,
            ["derive", "--key-file", str(oversized_key)],
            expect_ok=False,
        )
        run_cli(
            binary,
            ["derive", "--key-file", str(subdir)],
            expect_ok=False,
        )
        run_cli(
            binary,
            ["key-id", "--pub-file", str(subdir)],
            expect_ok=False,
        )

        # 8. P2-L5: empty option values (especially --key-out "") and duplicate
        #    options must fail closed with empty stdout and zero files written.
        for empty_args in (
            ["generate", "--key-out", ""],
            ["generate", "--key-out", "", "--json"],
            ["generate", "--pub-out", ""],
            ["generate", "--format", ""],
            ["derive", "--key-file", ""],
            ["derive", "--key-env", ""],
            ["derive", "--key-file", str(key_path), "--pub-out", ""],
            ["derive", "--key-file", str(key_path), "--format", ""],
            ["key-id", "--pub-file", ""],
            ["key-id", "--pub-hex", ""],
        ):
            res_empty = run_cli(binary, empty_args, expect_ok=False)
            assert res_empty.stdout == "", (
                f"empty option must not emit stdout (leaks private key): "
                f"{empty_args} -> {res_empty.stdout!r}"
            )
            assert "non-empty" in res_empty.stderr, res_empty.stderr

        dup_a = root / "dup_a.key"
        dup_b = root / "dup_b.key"
        for dup_args in (
            ["generate", "--key-out", str(dup_a), "--key-out", str(dup_b)],
            ["generate", "--pub-out", str(dup_a), "--pub-out", str(dup_b)],
            ["generate", "--format", "raw", "--format", "hex"],
            ["generate", "--json", "--json"],
            ["generate", "--force", "--force"],
            ["derive", "--key-file", str(key_path), "--key-file", str(key_path)],
            [
                "derive",
                "--key-env",
                "ROBOTWEAX_TEST_P256_KEY",
                "--key-env",
                "ROBOTWEAX_TEST_P256_KEY",
            ],
            [
                "derive",
                "--key-file",
                str(key_path),
                "--pub-out",
                str(dup_a),
                "--pub-out",
                str(dup_b),
            ],
            [
                "derive",
                "--key-file",
                str(key_path),
                "--format",
                "raw",
                "--format",
                "hex",
            ],
            ["derive", "--key-file", str(key_path), "--json", "--json"],
            ["derive", "--key-file", str(key_path), "--force", "--force"],
            ["key-id", "--pub-file", str(pub_path), "--pub-file", str(pub_path)],
            ["key-id", "--pub-hex", RFC5903_I_PUB, "--pub-hex", RFC5903_I_PUB],
            ["key-id", "--pub-file", str(pub_path), "--json", "--json"],
        ):
            res_dup = run_cli(binary, dup_args, expect_ok=False)
            assert res_dup.stdout == "", (
                f"duplicate option must not emit stdout: {dup_args} -> {res_dup.stdout!r}"
            )
            assert "duplicate option" in res_dup.stderr, res_dup.stderr
        assert not dup_a.exists()
        assert not dup_b.exists()
        assert_no_temp_files(root)

    print("PASS peer_auth_keygen: generate, derive, key-id, RFC 5903 KATs, permissions, negative rejections")


if __name__ == "__main__":
    main()
