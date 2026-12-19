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


def check(condition: object, message: str = "") -> None:
    """Explicit invariant check that cannot be disabled by python -O."""
    if not condition:
        raise AssertionError(message or "keygen test invariant failed")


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
    check(not leftovers, f"leftover temporary files in {directory}: {leftovers}")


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
    FILE_ALL_ACCESS = 0x001F01FF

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
    check(
        advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
        ),
        f"OpenProcessToken failed: {ctypes.get_last_error()}",
    )
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(
            token, TokenUser, None, 0, ctypes.byref(needed)
        )
        check(needed.value > 0, "empty TokenUser buffer size")
        token_buf = ctypes.create_string_buffer(needed.value)
        check(
            advapi32.GetTokenInformation(
                token, TokenUser, token_buf, needed, ctypes.byref(needed)
            ),
            f"GetTokenInformation failed: {ctypes.get_last_error()}",
        )
        current_user_sid = ctypes.c_void_p.from_buffer(token_buf).value
        check(bool(current_user_sid), "missing current user SID")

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
        check(rc == 0, f"GetNamedSecurityInfoW({path}) failed: {rc}")
        try:
            check(
                owner_sid.value and advapi32.EqualSid(owner_sid, current_user_sid),
                f"owner SID mismatch for {path}",
            )

            control = wintypes.WORD(0)
            revision = wintypes.DWORD(0)
            check(
                advapi32.GetSecurityDescriptorControl(
                    sd, ctypes.byref(control), ctypes.byref(revision)
                ),
                f"GetSecurityDescriptorControl failed: {ctypes.get_last_error()}",
            )
            check(
                (control.value & SE_DACL_PROTECTED) != 0,
                f"expected SE_DACL_PROTECTED on {path}, control=0x{control.value:x}",
            )

            check(bool(dacl.value), f"missing DACL on {path}")
            size_info = ACL_SIZE_INFORMATION()
            check(
                advapi32.GetAclInformation(
                    dacl,
                    ctypes.byref(size_info),
                    ctypes.sizeof(size_info),
                    AclSizeInformation,
                ),
                f"GetAclInformation failed: {ctypes.get_last_error()}",
            )
            check(
                size_info.AceCount == 1,
                f"expected exactly 1 ACE on {path}, got {size_info.AceCount}",
            )

            ace_ptr = ctypes.c_void_p()
            check(
                advapi32.GetAce(dacl, 0, ctypes.byref(ace_ptr)),
                f"GetAce failed: {ctypes.get_last_error()}",
            )
            header = ACE_HEADER.from_address(ace_ptr.value)
            check(
                header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                f"unexpected ACE type on {path}: {header.AceType}",
            )
            check(
                (header.AceFlags & INHERITED_ACE) == 0,
                f"unexpected inherited ACE on {path}: 0x{header.AceFlags:x}",
            )
            # ACCESS_ALLOWED_ACE layout: ACE_HEADER (4B) + ACCESS_MASK (4B) + SidStart
            ace_mask = ctypes.c_uint32.from_address(ace_ptr.value + 4).value
            check(
                ace_mask == FILE_ALL_ACCESS,
                f"unexpected ACE access mask on {path}: 0x{ace_mask:08x}",
            )
            ace_sid = ctypes.c_void_p(ace_ptr.value + 8)
            check(
                advapi32.EqualSid(ace_sid, current_user_sid),
                f"ACE SID does not match current user on {path}",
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
    parser.add_argument("--enable-v2", action="store_true")
    parser.add_argument("--v2-only", action="store_true")
    parser.add_argument(
        "--vectors", type=Path,
        default=Path(__file__).resolve().parents[1] / "tests/vectors/peerauth_v2_test_vectors.json",
    )
    args = parser.parse_args()
    binary = args.binary.resolve()

    if args.v2_only:
        run_v2_tests(
            binary,
            args.failure_binary.resolve() if args.failure_binary else None,
            args.vectors.resolve(),
        )
        print(
            "PASS peer_auth_keygen v2: X25519+ML-KEM-768, P-384+ML-KEM-1024, Draft-11 KATs, permissions, rollback & negative rejections"
        )
        return

    # 1. --help succeeds and lists subcommands.
    help_res = run_cli(binary, ["--help"])
    for word in ("generate", "derive", "key-id"):
        check(word in help_res.stdout, help_res.stdout)

    # 2. generate to stdout (JSON and text) includes private_key, public_key, key_id.
    gen_json = json.loads(run_cli(binary, ["generate", "--json"]).stdout)
    check(len(gen_json["private_key"]) == 64, "private_key hex length")
    check(len(gen_json["public_key"]) == 128, "public_key hex length")
    check(len(gen_json["key_id"]) == 64, "key_id hex length")
    expected_id = hashlib.sha256(bytes.fromhex(gen_json["public_key"])).hexdigest()
    check(gen_json["key_id"] == expected_id, "key_id matches sha256(public_key)")

    gen_kv = parse_kv(run_cli(binary, ["generate"]).stdout)
    check(set(gen_kv) == {"private_key", "public_key", "key_id"}, f"keys={gen_kv}")
    check(
        gen_kv["private_key"] != gen_json["private_key"],
        "two generated keys must differ",
    )

    # 2b. P2-L6(a): failed stdout writes (broken pipe) must exit non-zero
    #     instead of silently dropping the generated secret with exit 0.
    if os.name == "posix":
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            broken_pipe = subprocess.run(
                [str(binary), "generate", "--json"],
                stdout=write_fd,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
            )
        finally:
            os.close(write_fd)
        check(
            broken_pipe.returncode != 0,
            f"expected non-zero exit on broken stdout pipe, got {broken_pipe.returncode}",
        )
        check(
            "failed writing output to stdout" in broken_pipe.stderr,
            f"unexpected stderr on broken stdout pipe: {broken_pipe.stderr!r}",
        )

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
        check("private_key" not in out, f"unexpected private_key in stdout: {out}")
        raw_key = key_path.read_bytes()
        raw_pub = pub_path.read_bytes()
        check(len(raw_key) == 32, f"raw key length: {len(raw_key)}")
        check(len(raw_pub) == 64, f"raw pub length: {len(raw_pub)}")
        check(raw_pub.hex() == out["public_key"], "pub file matches stdout")
        check(
            hashlib.sha256(raw_pub).hexdigest() == out["key_id"],
            "key_id matches raw pub",
        )
        if os.name == "posix":
            mode = stat.S_IMODE(key_path.stat().st_mode)
            check(mode == 0o600, f"expected mode 0600, got {oct(mode)}")
        assert_windows_owner_only_dacl(key_path)
        assert_no_temp_files(root)

        if args.failure_binary:
            # Fail only after public publication, with and without a prior file.
            original = pub_path.stat()
            new_pub = root / "new.pub"
            for target in (pub_path, new_pub):
                result = run_cli(
                    args.failure_binary.resolve(),
                    [
                        "generate",
                        "--force",
                        "--key-out",
                        str(key_path),
                        "--pub-out",
                        str(target),
                    ],
                    expect_ok=False,
                )
                check(
                    "injected private output publish failure" in result.stderr,
                    result.stderr,
                )
                check(key_path.read_bytes() == raw_key, "private key modified on rollback")
                check(pub_path.read_bytes() == raw_pub, "public key modified on rollback")
                check(
                    os.path.samestat(original, pub_path.stat()),
                    "original public key inode not restored",
                )
                check(not new_pub.exists(), "new public file not removed on rollback")
                assert_no_temp_files(root)

        # A successful forced replacement must also retire the rollback link.
        pair_key = root / "replace.key"
        pair_pub = root / "replace.pub"
        pair_key.write_bytes(b"old key")
        pair_pub.write_bytes(b"old public")
        run_cli(
            binary,
            ["generate", "--force", "--key-out", str(pair_key), "--pub-out", str(pair_pub)],
        )
        derived = json.loads(
            run_cli(binary, ["derive", "--key-file", str(pair_key), "--json"]).stdout
        )
        check(
            pair_pub.read_bytes().hex() == derived["public_key"],
            "replaced key pair mismatch",
        )
        assert_no_temp_files(root)

        # Overwrite refused without --force; file unchanged.
        run_cli(
            binary,
            ["generate", "--key-out", str(key_path)],
            expect_ok=False,
        )
        check(key_path.read_bytes() == raw_key, "overwrite occurred without --force")

        # Reject aliases before either output is written, even with --force.
        unused = root / "unused.key"
        subdir = root / "subdir"
        subdir.mkdir()
        for flags in ([], ["--force"]):
            result = run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(unused),
                    "--pub-out",
                    str(subdir / ".." / unused.name),
                    *flags,
                ],
                expect_ok=False,
            )
            check("distinct files" in result.stderr, result.stderr)
            check(not unused.exists(), "aliased output created")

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
                check("distinct files" in result.stderr, result.stderr)
                check(key_path.read_bytes() == raw_key, "aliased key overwritten")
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
        check("private_key" not in out2, f"unexpected private_key: {out2}")
        check(key_path.read_bytes() != raw_key, "key was not replaced under --force")
        if os.name == "posix":
            check(stat.S_IMODE(key_path.stat().st_mode) == 0o600, "mode != 0600")
            check(key_path.stat().st_ino != prev_ino, "inode was reused under --force")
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
                check("private_key" not in out_pre, f"unexpected private_key: {out_pre}")
                check(
                    open_reader.read() == sentinel,
                    "open reader saw new secret instead of previous inode",
                )
            check(
                pre_hardlink.read_bytes() == sentinel,
                "pre-existing hard link saw new secret",
            )
            check(pre_key.stat().st_ino != pre_ino, "pre-existing inode reused")
            check(pre_key.stat().st_nlink == 1, "expected nlink == 1")
            check(stat.S_IMODE(pre_key.stat().st_mode) == 0o600, "mode != 0600")
            pre_hardlink.unlink()
        else:
            out_pre = json.loads(
                run_cli(
                    binary,
                    ["generate", "--key-out", str(pre_key), "--force", "--json"],
                ).stdout
            )
            check("private_key" not in out_pre, f"unexpected private_key: {out_pre}")
            assert_windows_owner_only_dacl(pre_key)
        check(pre_key.read_bytes() != sentinel, "pre-existing key was not replaced")
        check(len(pre_key.read_bytes()) == 32, "unexpected key length")
        assert_no_temp_files(root)

        # Creating and replacing named files only requires write and search
        # access to the parent. Restore list access for cleanup even on failure.
        if os.name == "posix":
            drop_dir = root / "write-search-only"
            drop_dir.mkdir()
            drop_key = drop_dir / "peer.key"
            drop_pub = drop_dir / "peer.pub"
            try:
                drop_dir.chmod(0o300)
                for flags in ([], ["--force"]):
                    result = run_cli(
                        binary,
                        [
                            "generate", "--key-out", str(drop_key),
                            "--pub-out", str(drop_pub), "--json", *flags,
                        ],
                    )
                    check(
                        drop_pub.read_bytes().hex() == json.loads(result.stdout)["public_key"],
                        "public output mismatch in write/search-only directory",
                    )
                    check(drop_key.stat().st_size == 32, "unexpected key length")
            finally:
                drop_dir.chmod(0o700)
            assert_no_temp_files(drop_dir)

        # 3c. L-6 / M-4 / P2-L7: refuse symbolic links (both live and dangling),
        #     POSIX FIFOs, Windows NTFS directory junctions, and directories on
        #     --key-out / --pub-out, even with --force. Do not silently skip
        #     symlink coverage if symlink creation fails.
        victim = root / "victim.txt"
        victim.write_bytes(b"do-not-touch")
        sym_key = root / "sym_out.key"
        dangling_key = root / "dangling_out.key"
        sym_key.symlink_to(victim)
        dangling_key.symlink_to(root / "never_created.target")

        run_cli(
            binary,
            ["generate", "--key-out", str(sym_key), "--force"],
            expect_ok=False,
        )
        check(victim.read_bytes() == b"do-not-touch", "symlink target modified")
        check(sym_key.is_symlink(), "symlink was replaced")

        run_cli(
            binary,
            ["generate", "--key-out", str(dangling_key), "--force"],
            expect_ok=False,
        )
        check(
            not (root / "never_created.target").exists(),
            "dangling symlink target created",
        )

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
        check(victim.read_bytes() == b"do-not-touch", "pub symlink target modified")
        check(not never_key.exists(), "private key created despite symlink pub-out")

        # Reading through a symlink remains allowed for derive --key-file.
        mounted_key = root / "mounted_read.key"
        mounted_key.symlink_to(key_path)
        derived_sym = json.loads(
            run_cli(
                binary, ["derive", "--key-file", str(mounted_key), "--json"]
            ).stdout
        )
        check(derived_sym["public_key"] == out2["public_key"], "symlink derive pub")
        check(derived_sym["key_id"] == out2["key_id"], "symlink derive key_id")
        mounted_key.unlink()
        sym_key.unlink()
        dangling_key.unlink()

        if os.name == "posix":
            fifo_path = root / "output.fifo"
            os.mkfifo(fifo_path)
            run_cli(
                binary,
                ["generate", "--key-out", str(fifo_path), "--force"],
                expect_ok=False,
            )
            check(stat.S_ISFIFO(fifo_path.lstat().st_mode), "FIFO replaced")
            fifo_path.unlink()
        else:
            # Windows NTFS directory junction (reparse point) works without
            # SeCreateSymbolicLinkPrivilege and must be refused even with --force.
            junction_target = root / "junction_target"
            junction_target.mkdir()
            junction_sentinel = junction_target / "keep.txt"
            junction_sentinel.write_bytes(b"keep-junction-target")
            junction_path = root / "junction_out"
            mklink = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_path), str(junction_target)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            check(
                mklink.returncode == 0,
                f"mklink /J failed ({mklink.returncode}): {mklink.stdout}\n{mklink.stderr}",
            )
            try:
                run_cli(
                    binary,
                    ["generate", "--key-out", str(junction_path), "--force"],
                    expect_ok=False,
                )
                never_junction_key = root / "never_written_due_to_junction.key"
                run_cli(
                    binary,
                    [
                        "generate",
                        "--key-out",
                        str(never_junction_key),
                        "--pub-out",
                        str(junction_path),
                        "--force",
                    ],
                    expect_ok=False,
                )
                check(
                    not never_junction_key.exists(),
                    "private key written despite junction --pub-out",
                )
                check(
                    junction_sentinel.read_bytes() == b"keep-junction-target",
                    "junction target contents modified",
                )
            finally:
                os.rmdir(junction_path)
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
        check(not orphan_key.exists(), "orphaned private key left behind")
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
        check(not orphan_key2.exists(), "orphaned key written when pub exists")
        check(existing_pub.read_bytes() == b"keep-pub", "existing pub overwritten")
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
        check(key_path.read_bytes() == saved_key2, "existing key altered")
        if os.name == "posix":
            check(key_path.stat().st_ino == saved_ino2, "existing key inode altered")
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
            check("distinct files" in res_case.stderr, res_case.stderr)
            check(not case_a.exists(), "case alias A left on disk")
            check(not case_b.exists(), "case alias B left on disk")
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
        check("private_key" not in bare_out, f"unexpected private_key: {bare_out}")
        check(len((bare_dir / "bare.key").read_bytes()) == 32, "bare key length")
        check(
            (bare_dir / "bare.pub").read_bytes().hex() == bare_out["public_key"],
            "bare pub mismatch",
        )
        if os.name == "posix":
            check(
                stat.S_IMODE((bare_dir / "bare.key").stat().st_mode) == 0o600,
                "bare key mode != 0600",
            )
        assert_windows_owner_only_dacl(bare_dir / "bare.key")
        assert_no_temp_files(bare_dir)

        # 3e. P2-I5: Non-ASCII Unicode paths work on both POSIX and Windows wide argv.
        unicode_dir = root / "schluessel_\u00e4\u00f6\u00fc_\u03b1"
        unicode_dir.mkdir()
        unicode_key = unicode_dir / "identit\u00e4t.key"
        unicode_pub = unicode_dir / "identit\u00e4t.pub"
        unicode_out = json.loads(
            run_cli(
                binary,
                [
                    "generate",
                    "--key-out",
                    str(unicode_key),
                    "--pub-out",
                    str(unicode_pub),
                    "--json",
                ],
            ).stdout
        )
        check("private_key" not in unicode_out, "unicode private_key leaked")
        check(len(unicode_key.read_bytes()) == 32, "unicode raw key length")
        check(
            unicode_pub.read_bytes().hex() == unicode_out["public_key"],
            "unicode pub mismatch",
        )
        assert_windows_owner_only_dacl(unicode_key)
        unicode_derived = json.loads(
            run_cli(binary, ["derive", "--key-file", str(unicode_key), "--json"]).stdout
        )
        check(unicode_derived == unicode_out, "unicode derive round-trip")
        unicode_kid = json.loads(
            run_cli(binary, ["key-id", "--pub-file", str(unicode_pub), "--json"]).stdout
        )
        check(unicode_kid == unicode_out, "unicode key-id round-trip")
        assert_no_temp_files(unicode_dir)

        # 4. derive from raw file reproduces exact public_key and key_id,
        #    never printing private_key.
        derived_raw = json.loads(
            run_cli(binary, ["derive", "--key-file", str(key_path), "--json"]).stdout
        )
        check("private_key" not in derived_raw, "derive leaked private_key")
        check(derived_raw["public_key"] == out2["public_key"], "derive pub mismatch")
        check(derived_raw["key_id"] == out2["key_id"], "derive key_id mismatch")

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
        check("private_key" not in out_hex, "hex generate leaked private_key")
        check(
            len(hex_key_path.read_text(encoding="ascii").strip()) == 64,
            "hex key file length",
        )
        check(hex_key_path.read_bytes().endswith(b"\n"), "hex key trailing newline")
        check(
            hex_pub_path.read_text(encoding="ascii").strip() == out_hex["public_key"],
            "hex pub content mismatch",
        )
        if os.name == "posix":
            check(
                stat.S_IMODE(hex_key_path.stat().st_mode) == 0o600,
                "hex key mode != 0600",
            )
        assert_windows_owner_only_dacl(hex_key_path)
        assert_no_temp_files(root)
        derived_hex = json.loads(
            run_cli(
                binary,
                ["derive", "--key-file", str(hex_key_path), "--json"],
            ).stdout
        )
        check(derived_hex == out_hex, "hex derive round-trip")
        kid_hex_file = json.loads(
            run_cli(
                binary,
                ["key-id", "--pub-file", str(hex_pub_path), "--json"],
            ).stdout
        )
        check(kid_hex_file == out_hex, "hex key-id round-trip")
        kid_raw_file = json.loads(
            run_cli(
                binary,
                ["key-id", "--pub-file", str(pub_path), "--json"],
            ).stdout
        )
        check(kid_raw_file == out2, "raw key-id round-trip")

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
            check("private_key" not in kat_derived, "KAT derive leaked private_key")
            check(kat_derived["public_key"] == pub_hex, "RFC 5903 public key KAT")
            check(
                kat_derived["key_id"]
                == hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest(),
                "RFC 5903 key_id KAT",
            )
            kat_kid = json.loads(
                run_cli(binary, ["key-id", "--pub-hex", pub_hex, "--json"]).stdout
            )
            check(kat_kid == kat_derived, "RFC 5903 key-id matches derive")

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
            check(
                res_empty.stdout == "",
                f"empty option must not emit stdout (leaks private key): "
                f"{empty_args} -> {res_empty.stdout!r}",
            )
            check("non-empty" in res_empty.stderr, res_empty.stderr)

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
            check(
                res_dup.stdout == "",
                f"duplicate option must not emit stdout: {dup_args} -> {res_dup.stdout!r}",
            )
            check("duplicate option" in res_dup.stderr, res_dup.stderr)
        check(not dup_a.exists(), "duplicate option wrote dup_a")
        check(not dup_b.exists(), "duplicate option wrote dup_b")
        assert_no_temp_files(root)

    if args.enable_v2:
        run_v2_tests(
            binary,
            args.failure_binary.resolve() if args.failure_binary else None,
            args.vectors.resolve(),
        )
    else:
        # Without PEERAUTH v2 compiled in, v2 suites fail closed with empty stdout.
        res_v2_off = run_cli(
            binary, ["generate", "--suite", "x25519-mlkem768"], expect_ok=False
        )
        check(res_v2_off.stdout == "", f"v2-off must not emit stdout: {res_v2_off.stdout!r}")

    print(
        "PASS peer_auth_keygen: generate, derive, key-id, RFC 5903 KATs, permissions, negative rejections"
        + (" + v2 KEM suites" if args.enable_v2 else "")
    )


def run_v2_tests(
    binary: Path, failure_binary: Path | None, vectors_path: Path
) -> None:
    """Exercise PEERAUTH v2-KEM suites (0x0002 / 0x0003) and Draft-11 KATs."""
    suites = (
        ("x25519-mlkem768", "0x0002", 96, 32, 1184),
        ("p384-mlkem1024", "0x0003", 112, 97, 1568),
    )
    check(vectors_path.is_file(), f"missing Draft-11 vectors: {vectors_path}")
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    entries = vectors.get("positive_kat_suites")
    check(isinstance(entries, list), "missing positive_kat_suites in Draft-11 vectors")
    suite_map = {int(suite_hex, 16): name for name, suite_hex, *_ in suites}
    missing = suite_map.keys() - {entry["suite_id"] for entry in entries}
    check(not missing, f"missing Draft-11 KAT suite IDs: {sorted(missing)}")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for suite_name, suite_hex, priv_len, pk_t_len, ek_pq_len in suites:
            pub_len = pk_t_len + ek_pq_len
            # 1. Generate to stdout (JSON and text)
            gen_j = json.loads(
                run_cli(
                    binary, ["generate", "--suite", suite_name, "--json"]
                ).stdout
            )
            check(gen_j["suite"] == suite_name, f"suite mismatch: {gen_j}")
            check(gen_j["suite_id"] == suite_hex, f"suite_id mismatch: {gen_j}")
            check(len(gen_j["private_key"]) == priv_len * 2, "v2 priv hex len")
            check(len(gen_j["public_key"]) == pub_len * 2, "v2 pub hex len")
            check(
                len(gen_j["classical_public_key"]) == pk_t_len * 2,
                "v2 pk_t hex len",
            )
            check(
                len(gen_j["pq_public_key"]) == ek_pq_len * 2,
                "v2 ek_pq hex len",
            )
            check(
                gen_j["public_key"]
                == gen_j["classical_public_key"] + gen_j["pq_public_key"],
                "v2 public_key concatenation",
            )
            check(len(gen_j["key_id"]) == 64, "v2 key_id hex len")

            # Verify Draft-11 §2 SHA-384 key_id independently in Python.
            pk_t_bytes = bytes.fromhex(gen_j["classical_public_key"])
            ek_pq_bytes = bytes.fromhex(gen_j["pq_public_key"])
            preimage = (
                b"RWSRT-PEERAUTH-V2-KEYID\x00"
                + int(suite_hex, 16).to_bytes(2, "big")
                + len(pk_t_bytes).to_bytes(2, "big")
                + pk_t_bytes
                + len(ek_pq_bytes).to_bytes(2, "big")
                + ek_pq_bytes
            )
            expected_id = hashlib.sha384(preimage).digest()[:32].hex()
            check(
                gen_j["key_id"] == expected_id,
                f"v2 key_id mismatch: {gen_j['key_id']} != {expected_id}",
            )

            # 2. Generate to raw files with 0600 / owner-only DACL and derive/key-id roundtrip.
            key_file = root / f"{suite_name}.key"
            pub_file = root / f"{suite_name}.pub"
            out_file = json.loads(
                run_cli(
                    binary,
                    [
                        "generate",
                        "--suite",
                        suite_hex,
                        "--key-out",
                        str(key_file),
                        "--pub-out",
                        str(pub_file),
                        "--json",
                    ],
                ).stdout
            )
            check(
                "private_key" not in out_file,
                "private_key leaked to stdout with --key-out",
            )
            check(len(key_file.read_bytes()) == priv_len, "raw v2 priv size")
            check(len(pub_file.read_bytes()) == pub_len, "raw v2 pub size")
            if os.name == "posix":
                mode = stat.S_IMODE(key_file.stat().st_mode)
                check(mode == 0o600, f"expected 0600 for {key_file}, got {oct(mode)}")
            else:
                assert_windows_owner_only_dacl(key_file)

            derived = json.loads(
                run_cli(
                    binary,
                    [
                        "derive",
                        "--suite",
                        suite_name,
                        "--key-file",
                        str(key_file),
                        "--json",
                    ],
                ).stdout
            )
            check(derived["public_key"] == out_file["public_key"], "derive pub mismatch")
            check(derived["key_id"] == out_file["key_id"], "derive key_id mismatch")

            kid_res = json.loads(
                run_cli(
                    binary,
                    [
                        "key-id",
                        "--suite",
                        suite_name,
                        "--pub-file",
                        str(pub_file),
                        "--json",
                    ],
                ).stdout
            )
            check(kid_res["key_id"] == out_file["key_id"], "key-id mismatch")

            # 3. Derive via --key-env and hex --pub-out + key-id --pub-hex.
            hex_pub = root / f"{suite_name}.pub.hex"
            env = os.environ.copy()
            env["ROBOTWEAX_TEST_V2_KEY"] = key_file.read_bytes().hex()
            derived_env = json.loads(
                run_cli(
                    binary,
                    [
                        "derive",
                        "--suite",
                        suite_name,
                        "--key-env",
                        "ROBOTWEAX_TEST_V2_KEY",
                        "--pub-out",
                        str(hex_pub),
                        "--format",
                        "hex",
                        "--json",
                    ],
                    env=env,
                ).stdout
            )
            check(derived_env["key_id"] == out_file["key_id"], "env derive mismatch")
            kid_hex = json.loads(
                run_cli(
                    binary,
                    [
                        "key-id",
                        "--suite",
                        suite_name,
                        "--pub-hex",
                        hex_pub.read_text(encoding="utf-8").strip(),
                        "--json",
                    ],
                ).stdout
            )
            check(kid_hex["key_id"] == out_file["key_id"], "pub-hex key-id mismatch")

            # 4. Atomic rollback on injected private publish failure.
            if failure_binary is not None:
                rb_key = root / f"{suite_name}_rb.key"
                rb_pub = root / f"{suite_name}_rb.pub"
                run_cli(
                    failure_binary,
                    [
                        "generate",
                        "--suite",
                        suite_name,
                        "--key-out",
                        str(rb_key),
                        "--pub-out",
                        str(rb_pub),
                    ],
                    expect_ok=False,
                )
                check(not rb_key.exists(), "rollback leaked private key")
                check(not rb_pub.exists(), "rollback leaked public key")

        # 5. Check both roles against the sealed Draft-11 vectors for each suite.
        for entry in entries:
            sname = suite_map.get(entry["suite_id"])
            if sname is None:
                continue
            for role in ("C", "L"):
                priv_hex = (
                    entry[f"static_sk_t_{role}_hex"]
                    + entry[f"static_seed_pq_{role}_hex"]
                )
                expected_pub = (
                    entry[f"static_pk_t_{role}_hex"]
                    + entry[f"static_ek_pq_{role}_hex"]
                )
                expected_kid = entry[f"key_id_{role}_hex"]
                env = os.environ.copy()
                env["ROBOTWEAX_KAT_V2_KEY"] = priv_hex
                kat_out = json.loads(
                    run_cli(
                        binary,
                        [
                            "derive",
                            "--suite",
                            sname,
                            "--key-env",
                            "ROBOTWEAX_KAT_V2_KEY",
                            "--json",
                        ],
                        env=env,
                    ).stdout
                )
                check(
                    kat_out["public_key"] == expected_pub,
                    f"Draft-11 KAT pub mismatch for {sname} {role}",
                )
                check(
                    kat_out["key_id"] == expected_kid,
                    f"Draft-11 KAT key_id mismatch for {sname} {role}",
                )

        # 6. Negative rejections: invalid suite, duplicate --suite, truncated key, low-order X25519.
        for bad_args in (
            ["generate", "--suite", "unknown"],
            ["generate", "--suite", ""],
            ["generate", "--suite", "x25519-mlkem768", "--suite", "p256"],
            ["key-id", "--suite", "x25519-mlkem768", "--pub-hex", "00" * 1216],
            ["key-id", "--suite", "p384-mlkem1024", "--pub-hex", "00" * 1665],
        ):
            res_bad = run_cli(binary, bad_args, expect_ok=False)
            check(res_bad.stdout == "", f"bad v2 args emitted stdout: {bad_args}")

        assert_no_temp_files(root)


if __name__ == "__main__":
    main()
