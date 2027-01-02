#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""T06 mixed-version loopback gate. Build isolated peers from immutable Git trees."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from run_encrypted_interop import PASSPHRASE_ENVIRONMENT, RunOptions, Scenario, run_scenario
from srt_handshake_trace import CallerListenerFaultProxy, RendezvousFault

STABLE = "fdc6715eb6fd4dab72270f6f66959ffffe71c529"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
sys.path.insert(0, str(ROOT / "tests"))
from test_udp_bridge import Peer, close_peers, reserve_port
from verify_v050_abi_dropin import T01_BASELINE, T01_FIXTURES

SUITES = {"x25519-mlkem768": "0x0002", "p384-mlkem1024": "0x0003"}
STREAM = "fixture/live"


class CheckFailed(RuntimeError):
    """A matrix check of this runner failed. The message is fixed text and safe to log."""


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def fixtures(revision):
    hashes = {}
    for name in T01_FIXTURES:
        frozen = git(ROOT, "show", f"{T01_BASELINE}:{name}")
        if git(ROOT, "show", f"{revision}:{name}") != frozen:
            raise RuntimeError(f"T01 fixture changed: {name}")
        hashes[name] = hashlib.sha256(frozen).hexdigest()
    return hashes


def build(repo, revision, work, name, jobs):
    src, dest = work / (name + "-src"), work / name
    src.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", repo, "archive", revision], stdout=archive, check=True)
        archive.seek(0)
        subprocess.run(["tar", "-xf", "-", "-C", src], stdin=archive, check=True)
    reference = name in ("ctr", "gcm")
    flags = ["-DCMAKE_BUILD_TYPE=Release", "-DBUILD_SHARED_LIBS=OFF"]
    targets = []
    if reference:
        flags += ["-DENABLE_ENCRYPTION=ON", "-DENABLE_SHARED=OFF", "-DENABLE_STATIC=ON",
                  "-DENABLE_APPS=OFF", "-DENABLE_TESTING=OFF", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"]
        flags += (["-DENABLE_AEAD_API_PREVIEW=ON", "-DUSE_ENCLIB=openssl-evp"]
                  if name == "gcm" else ["-DENABLE_BONDING=ON"])
    else:
        flags += [f"-DROBOTWEAX_SRT_{option}=ON" for option in
                  ("BUILD_TESTS", "BUILD_EXAMPLES", "BUILD_TOOLS", "ENABLE_PQC")]
        targets = ["--target", "robotweax_srt_udp_bridge", "robotweax_srt_peer_auth_keygen",
                   "robotweax_srt_interop_peer"]
    subprocess.run(["cmake", "-S", src, "-B", dest, *flags], check=True)
    subprocess.run(["cmake", "--build", dest, "--parallel", str(jobs), *targets], check=True)
    crypto = shlex.split(subprocess.check_output(["pkg-config", "--libs", "libcrypto"], text=True))
    if reference:
        preview = ["-DENABLE_AEAD_API_PREVIEW=1"] if name == "gcm" else []
        subprocess.run(["c++", "-std=c++17", "-O2", *preview,
                        "-DROBOTWEAX_SRT_REFERENCE_DIAGNOSTICS=1",
                        work / "new-src/interop/api_peer.cpp", "-I", src / "srtcore",
                        "-I", src / "logging", "-I", dest, dest / "libsrt.a",
                        *crypto, "-lpthread", "-ldl", "-o", dest / "peer"], check=True)
        version = re.search(r"set\s*\(SRT_VERSION\s+([0-9.]+)\)",
                            (src / "CMakeLists.txt").read_text())[1]
    else:
        cache = (dest / "CMakeCache.txt").read_text()
        version = cache.split("CMAKE_PROJECT_VERSION:STATIC=")[1].splitlines()[0]
    return {"implementation": "Haivision" if reference else "Transport",
            "version": version, "revision": revision, "build": name}


def legacy_wire(work):
    source = work / "old-src"
    fixture = source / "tests/peer_authentication_peer"
    expected = (fixture / "legacy-wire.sha256").read_text().split()[0]
    crypto = shlex.split(subprocess.check_output(["pkg-config", "--libs", "libcrypto"], text=True))
    digests = {}
    for name in ("old", "new"):
        dest = work / name
        subprocess.run(["c++", "-std=c++20", fixture / "wire.cpp", "-I", source / "include",
                        dest / "librobotweax-srt.a", *crypto, "-lpthread", "-ldl",
                        "-o", dest / "wire"], check=True)
        digest = hashlib.sha256(subprocess.check_output([dest / "wire"], timeout=10)).hexdigest()
        if digest != expected:
            raise RuntimeError(f"{name} legacy handshake encoding changed")
        digests[name] = digest
    return digests


def credentials(work, root, suite):
    ids = {}
    for role in ("tx", "rx"):
        args = ["--suite", suite] if suite in SUITES else []
        result = subprocess.run([work / "new/robotweax_srt_peer_auth_keygen", "generate",
                                 *args, "--key-out", root / (role + ".key"),
                                 "--pub-out", root / (role + ".pub"), "--json"],
                                capture_output=True, timeout=10, check=True)
        if suite in SUITES:
            ids[role] = json.loads(result.stdout)["key_id"]
    return ids


def bridge(builds, caller, listener, suite, refuse):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ids = credentials(builds, root, suite)
        sink, source, incoming, srt = [reserve_port(stack) for _ in range(4)]
        address = incoming.getsockname()
        env = os.environ.copy()
        env["T06_PSK"] = secrets.token_hex(16)
        mode = "v2-" + suite if suite in SUITES else suite

        def command(name, role, other, port):
            args = [str(builds / name / "robotweax_srt_udp_bridge"),
                    "send" if role == "tx" else "receive", "--udp-port", str(port),
                    "--srt-host", "127.0.0.1", "--srt-port", str(srt.getsockname()[1]),
                    "--latency-ms", "40", "--connect-timeout-ms", "2000"]
            if refuse and role == "rx":
                return args
            args += ["--peer-auth", mode, "--peer-auth-key-file", str(root / (role + ".key")),
                     "--peer-auth-trusted-file", str(root / (other + ".pub"))]
            if role == "tx":
                args += ["--stream-id", STREAM]
            if suite == "hybrid-psk":
                args += ["--passphrase-env", "T06_PSK"]
            if name == "new":
                args += ["--session-report"]
                if suite in SUITES:
                    grant = root / "grant"
                    operation = "subscribe" if role == "tx" else "publish"
                    grant.write_text(f"{ids[other]} {operation} {STREAM}\n", encoding="ascii")
                    args += ["--peer-auth-grant-file", str(grant)]
            return args

        tx = command(caller, "tx", "rx", address[1])
        rx = command(listener, "rx", "tx", sink.getsockname()[1])
        peers = []
        stack.callback(close_peers, peers)
        srt.close()
        receiver = Peer(rx, env)
        peers.append(receiver)
        receiver.wait_for("READY")
        incoming.close()
        sender = Peer(tx, env)
        peers.append(sender)
        candidate = sender if caller == "new" else receiver
        if refuse:
            deadline = time.monotonic() + 6
            sink.settimeout(0.05)
            for attempt in range(120):
                source.sendto(b"\x47" + bytes(187), address)
                try:
                    sink.recv(65536)
                except socket.timeout:
                    if (sender.process.poll() is not None and attempt >= 5) or time.monotonic() >= deadline:
                        break
                else:
                    raise CheckFailed("unexpected media")
            sender.reader.join(timeout=1)
            if (sender.process.poll() != 1 or any(l.startswith("CONNECTED") for l in sender.lines)
                    or not any(l.startswith("ERROR SRT connection setup failed") for l in sender.lines)):
                raise CheckFailed("expected a strict handshake refusal")
            states = [json.loads(l[8:])["state"] for l in sender.lines if l.startswith("SESSION ")]
            if states != ["starting", "refused"]:
                raise CheckFailed("expected refusal without publication")
            return {"bytes": 0, "refused": True}
        for peer in peers:
            line = peer.wait_for("CONNECTED").split()
            if "peer_auth=" + mode not in line:
                raise CheckFailed("profile mismatch")
            if peer is candidate and suite in SUITES and "peer_authorized=true" not in line:
                raise CheckFailed("missing grant")
        events = [json.loads(l[8:]) for l in candidate.lines if l.startswith("SESSION ")]
        if [e["state"] for e in events] != ["starting", "connected"]:
            raise CheckFailed("missing connected observation")
        event = events[-1]
        if (event["connected_suite"] != SUITES.get(suite, "off")
                or event["peer_verified"] is not True or event["acp1_active"] is not True
                or event["required_profile"] != mode
                or event["topology"] != ("caller" if caller == "new" else "listener")):
            raise CheckFailed("unexpected peer observation")
        sink.settimeout(5)
        for i in range(10):
            packet = (b"\x47" + bytes([i]) * 187) * 7
            source.sendto(packet, address)
            if sink.recv(65536) != packet:
                raise CheckFailed("media mismatch")
        return {"bytes": 10 * len(packet), "verified": True, "acp1": True,
                "observed_suite": event["connected_suite"]}


def matrix(work):
    def program(name):
        executable = "peer" if name in ("ctr", "gcm") else "robotweax_srt_interop_peer"
        return work / name / executable

    rows = []
    for caller, listener in (("old", "new"), ("new", "old")):
        for suite in (*SUITES, "hybrid-psk", "passwordless"):
            print(f"T06 {suite} caller={caller} listener={listener}", flush=True)
            result = bridge(work, caller, listener, suite, False)
            rows.append(dict(caller=caller, listener=listener, profile=suite, **result))
    for suite in SUITES:
        print(f"T06 {suite} strict caller to standard listener", flush=True)
        result = bridge(work, "new", "old", suite, True)
        rows.append(dict(caller="new", listener="old", profile=suite,
                         listener_profile="standard", **result))
    for mode in ("ctr", "gcm"):
        for other in ("old", mode):
            for caller, listener in (("new", other), (other, "new")):
                label = f"{mode}-{caller}-to-{listener}"
                print(f"T06 {label}", flush=True)
                case = Scenario(label, program(caller), program(listener), 16, 9001)
                gcm = dict(crypto_mode="gcm", expected_crypto_mode="gcm",
                           maximum_payload_size=1200, expected_maximum_payload_size=1200)
                options = RunOptions(1200 * 191, 30, 256, 64, **(gcm if mode == "gcm" else {}))
                env = {**os.environ, PASSPHRASE_ENVIRONMENT: secrets.token_hex(24)}
                run_scenario(case, options, work, env, minimum_packets=191)
                rows.append(dict(caller=caller, listener=listener, profile=mode,
                                 bytes=options.byte_count,
                                 sha256=hashlib.sha256((work / (label + ".output")).read_bytes()).hexdigest()))
    return rows


def compatible_pairs():
    """Only explicit same-mode Live pairs, never an inferred fallback."""
    for mode in ("ctr", "gcm"):
        for left, right in (("new", "stable"), ("new", mode), ("stable", mode)):
            yield left, right, mode
            yield right, left, mode


def recovery_summary(relay, packet):
    observation = relay.data_key_observation("sender_to_receiver")
    selectors = observation["selectors"]
    if (relay.error() is not None or not relay.arq_trace_complete()
            or observation["complete"] is not True
            or observation["packets"] != 800
            or observation["unencrypted_packets"] != 0
            or len(observation["destination_socket_ids"]) != 1
            or observation["transitions"] != 3
            or len(selectors) != observation["transitions"] + 1
            or any(k not in (1, 2) for k in selectors)
            or any(a == b for a, b in zip(selectors, selectors[1:]))):
        raise CheckFailed("incomplete encrypted rotation evidence")
    faults = relay.fault_observations()
    if len(faults) != 1:
        raise CheckFailed("unexpected recovery fault count")
    fault = faults[0]
    if (fault.get("action") != "drop" or fault.get("packet_kind") != "data"
            or fault.get("occurrence") != packet
            or fault.get("retransmission_observed") is not True
            or fault.get("retransmission_flag") is not True
            or fault.get("key_selection") not in (1, 2)
            or fault.get("retransmission_key_selection") != fault.get("key_selection")):
        raise CheckFailed("missing encrypted recovery evidence")
    return {"transitions": observation["transitions"], "recovered_packet": packet}


def compatible_recovery(work, caller, listener, mode):
    if (caller, listener, mode) not in compatible_pairs():
        raise CheckFailed("unsupported peer profile")
    label = f"{mode}-{caller}-to-{listener}-recovery"

    def peer(name):
        return work / name / ("peer" if name == mode else "robotweax_srt_interop_peer")

    case = Scenario(label, peer(caller), peer(listener), 16, 750)
    extra = dict(crypto_mode="gcm", expected_crypto_mode="gcm",
                 maximum_payload_size=1200, expected_maximum_payload_size=1200)
    options = RunOptions(1200 * 800, 30, 256, 64, **(extra if mode == "gcm" else {}))
    env = {**os.environ, PASSPHRASE_ENVIRONMENT: secrets.token_hex(24)}
    packet = 384
    relay = None
    with ExitStack() as stack:
        def start(port):
            nonlocal relay
            fault = RendezvousFault("drop", "sender_to_receiver", packet)
            relay = stack.enter_context(CallerListenerFaultProxy(port, fault))
            relay.start()
            return relay.port

        run_scenario(case, options, work, env, relay_port=start)
    if relay is None:
        raise CheckFailed("missing recovery relay")
    summary = recovery_summary(relay, packet)
    return dict(caller=caller, listener=listener, profile=mode, bytes=options.byte_count,
                sha256=hashlib.sha256((work / (label + ".output")).read_bytes()).hexdigest(),
                **summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--haivision", type=Path, required=True, help="Local Git repository containing both CI pins")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--compatible-recovery", action="store_true",
                        help="Also test 1.0.2, development and pinned Live peers through rotation and loss")
    args = parser.parse_args()
    revision = git(ROOT, "rev-parse", "HEAD").decode().strip()
    workflow = git(ROOT, "show", revision + ":.github/workflows/ci.yml").decode()
    pins = dict(line.strip().split(": ", 1) for line in workflow.splitlines()
                if line.startswith(("  REFERENCE_SRT_COMMIT:", "  REFERENCE_SRT_AEAD_COMMIT:")))
    revisions = {"new": revision, "old": T01_BASELINE,
                 "ctr": pins["REFERENCE_SRT_COMMIT"], "gcm": pins["REFERENCE_SRT_AEAD_COMMIT"]}
    if args.compatible_recovery:
        revisions["stable"] = STABLE
    evidence = {"fixture_sha256": fixtures(revision), "profile": "static Release, Transport PQC ON",
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "platform": sys.platform,
                "peers": {}, "target": "1.1 development"}
    with tempfile.TemporaryDirectory(prefix="t06-") as tmp:
        work = Path(tmp)
        for name, commit in revisions.items():
            if not re.fullmatch("[0-9a-f]{40}", commit):
                raise ValueError(f"expected a pinned revision for {name}")
            repo = ROOT if name in ("old", "new", "stable") else args.haivision
            evidence["peers"][name] = build(repo, commit, work, name, args.jobs)
        evidence["legacy_wire_sha256"] = legacy_wire(work)
        try:
            evidence["rows"] = matrix(work)
            if args.compatible_recovery:
                evidence["compatible_recovery"] = [
                    compatible_recovery(work, *pair) for pair in compatible_pairs()
                ]
        except CheckFailed as error:
            raise RuntimeError(f"T06 peer matrix failed: {error}") from None
        except Exception as error:
            # Child diagnostics can contain paths, identities and addresses.
            raise RuntimeError(f"T06 peer matrix failed ({type(error).__name__})") from None
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    count = len(evidence["rows"]) + len(evidence.get("compatible_recovery", []))
    print(f"PASS T06 {count} cases")


if __name__ == "__main__":
    main()
