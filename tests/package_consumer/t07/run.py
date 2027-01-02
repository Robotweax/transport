#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Qualify the installed shared Transport package from an external CMake project."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "examples"))
from test_peer_auth_rotation import run_cases  # noqa: E402
from test_udp_bridge import Peer, close_peers, reserve_port  # noqa: E402

SUITES = {2: "x25519-mlkem768", 3: "p384-mlkem1024"}
STREAM = "package/live"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class Package:
    app: Path
    library: Path
    enabled: bool
    provider_bin: Path | None = None

    def env(self):
        env = os.environ.copy()
        variable = {"darwin": "DYLD_LIBRARY_PATH", "win32": "PATH"}.get(sys.platform, "LD_LIBRARY_PATH")
        # Windows runners can also have libcrypto on PATH via Git or other tools.
        search = [str(self.library.parent)]
        if self.provider_bin:
            search.append(str(self.provider_bin))
        if env.get(variable):
            search.append(env[variable])
        env[variable] = os.pathsep.join(search)
        env["T07_LIBRARY"] = str(self.library)
        return env

    def probe(self, consumer):
        # The executable reports its compile-time contract independently of
        # the runtime option checks. The same ON executable must work with OFF.
        result = subprocess.run([consumer.app, "--probe", "ON" if self.enabled else "OFF"],
                                env=self.env(), text=True, capture_output=True, timeout=15)
        flag, _, version = result.stdout.strip().partition(" ")
        if result.returncode or flag != ("ON" if consumer.enabled else "OFF"):
            raise RuntimeError(f"installed library or option contract failed ({result.returncode})")
        return version


def install(work, mode, backend, args, *, reject=False):
    build = work / f"{backend}-{mode}"
    prefix = build / "stage"
    flags = ["-DCMAKE_BUILD_TYPE=Release", *args.define]
    cmd = ["cmake", "-S", ROOT, "-B", build, *flags, "-DBUILD_SHARED_LIBS=ON",
           f"-DCMAKE_INSTALL_PREFIX={prefix}", f"-DROBOTWEAX_SRT_CRYPTO_BACKEND={backend}",
           f"-DROBOTWEAX_SRT_ENABLE_PQC={mode}"]
    cmd.extend(f"-DROBOTWEAX_SRT_BUILD_{name}=OFF" for name in ("TESTS", "TOOLS", "EXAMPLES", "BENCHMARKS"))
    result = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if reject:
        reason = ("requires ROBOTWEAX_SRT_CRYPTO_BACKEND=openssl" if backend == "bcrypt"
                  else 'required is at least "3.5"')
        if result.returncode == 0 or reason not in " ".join(result.stdout.split()):
            raise RuntimeError("expected an unsupported PQC configuration diagnostic")
        return
    if result.returncode:
        raise RuntimeError("package configuration failed\n" + result.stdout[-1500:])
    enabled = mode == "ON"
    cache = (build / "CMakeCache.txt").read_text()
    if f"ROBOTWEAX_SRT_PQC_RESOLVED:INTERNAL={'ON' if enabled else 'OFF'}" not in cache.splitlines():
        raise RuntimeError("unexpected PQC resolution")
    compile_args = ["--config", "Release", "--parallel", str(args.jobs)]
    subprocess.run(["cmake", "--build", build, *compile_args, "--target", "install"], check=True)
    consumer = build / "consumer"
    subprocess.run(["cmake", "-S", HERE, "-B", consumer, *flags,
                    f"-DT07_PREFIX={prefix}"], check=True)
    subprocess.run(["cmake", "--build", consumer, *compile_args], check=True)
    app, library = map(Path, (consumer / "paths-Release.txt").read_text().splitlines())
    if not library.resolve().is_relative_to(prefix.resolve()):
        raise RuntimeError("consumer selected a library outside the installation")
    provider_bin = None
    if sys.platform == "win32" and backend == "openssl":
        include = re.search(r"^OPENSSL_INCLUDE_DIR:PATH=(.+)$", cache, re.MULTILINE)
        if not include:
            raise RuntimeError("missing configured OpenSSL include directory")
        provider_bin = Path(include[1]).parent / "bin"
    package = Package(app, library, enabled, provider_bin)
    provider = package.probe(package)
    if backend == "openssl":
        configured = re.search(r'Found OpenSSL: .*?version "([0-9.]+)"', " ".join(result.stdout.split()))
        if not configured or not provider.startswith("OpenSSL " + configured[1] + " "):
            expected = configured[1] if configured else "unknown"
            raise RuntimeError(f"OpenSSL mismatch: configured {expected}, loaded {provider or 'unknown'}")
    elif provider:
        raise RuntimeError("unexpected OpenSSL runtime in BCrypt package")
    return package, dict(backend=backend, provider=provider or "Windows BCrypt " + platform.version(),
                         requested=mode, pqc=enabled, library_sha256=digest(library),
                         consumer_sha256=digest(app), options="default off" if enabled else "SRT_EINVOP")


def write_identity(vector, role, key, pin):
    key.write_bytes(bytes.fromhex(vector[f"static_sk_t_{role}_hex"]
                                  + vector[f"static_seed_pq_{role}_hex"]))
    pin.write_bytes(bytes.fromhex(vector[f"static_pk_t_{role}_hex"]
                                  + vector[f"static_ek_pq_{role}_hex"]))


def control_summary(suite, events):
    """Keep terminal results only. The authorized event describes the same datagram."""
    expected = {
        "setup-drop": ("served-after-setup-drops", 1),
        "no-stream-missing": ("terminal-local-denial", 0),
        "no-stream-malformed": ("terminal-local-denial", 0),
        "no-stream-operation": ("terminal-local-denial", 0),
        "no-stream-valid": ("ungranted-refused-then-authorized", 1),
    }
    outcomes = {}
    for event in events:
        case = event["case"]
        if event["suite"] != suite or case not in expected:
            raise RuntimeError("unexpected installed control")
        if event["outcome"] == "authorized" and case in ("setup-drop", "no-stream-valid"):
            continue
        if (case in outcomes or type(event["delivered"]) is not int
                or (event["outcome"], event["delivered"]) != expected[case]):
            raise RuntimeError("incorrect or duplicate installed control")
        result = dict(outcome=event["outcome"], delivered_datagrams=event["delivered"])
        if case == "setup-drop":
            count = event.get("setup_refusals")
            if type(count) is not int or not 0 <= count <= 6:
                raise RuntimeError("invalid setup refusal count")
            result.update(departures=6, setup_refusals=count)
        if case == "no-stream-valid":
            if event.get("attempt") != 2:
                raise RuntimeError("missing authorized second attempt")
            result.update(authorized_attempt=2)
        outcomes[case] = result
    if outcomes.keys() != expected.keys():
        raise RuntimeError("incomplete installed controls")
    return outcomes


def installed_controls(package, vector):
    suite = SUITES[vector["suite_id"]]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        ids = {}
        for role, name in (("C", "new"), ("L", "listener")):
            write_identity(vector, role, root / f"{name}.key", root / f"{name}.pub")
            ids[name] = bytes.fromhex(vector[f"key_id_{role}_hex"])
        # Deliberately grant the caller's own ID instead of the listener's
        # during the six setup departures.
        ids["other"] = ids["new"]
        events = run_cases(package.app, root, suite, ids, package.env(), installed=True)
        return control_summary(suite, events)


def exercise(consumer, runtime, vector=None, *, reject=False):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        sink, source, incoming, srt = [reserve_port(stack) for _ in range(4)]
        address = incoming.getsockname()
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt.getsockname()[1]),
                  "--session-report", "--connect-timeout-ms", "2500", "--latency-ms", "40"]

        def command(role, other, port):
            cmd = [str(consumer.app), "send" if role == "C" else "receive",
                   "--udp-port", str(port), *common]
            if vector:
                key, pin, grant = root / f"{role}.key", root / f"{other}.pub", root / f"{role}.grant"
                write_identity(vector, role, key, root / f"{role}.pub")
                operation = "subscribe" if role == "C" else "publish"
                grant.write_text(f"{vector[f'key_id_{other}_hex']} {operation} {STREAM}\n", encoding="ascii")
                cmd += ["--peer-auth", "v2-" + SUITES[vector["suite_id"]],
                        "--peer-auth-key-file", str(key), "--peer-auth-trusted-file", str(pin),
                        "--peer-auth-grant-file", str(grant)]
                if role == "C":
                    cmd += ["--stream-id", STREAM]
            return cmd

        tx = command("C", "L", address[1])
        rx = command("L", "C", sink.getsockname()[1])
        peers = []
        stack.callback(close_peers, peers)
        srt.close()
        receiver = Peer(rx, consumer.env())
        peers.append(receiver)
        receiver.wait_for("READY")
        incoming.close()
        sender = Peer(tx, runtime.env())
        peers.append(sender)
        packet = (b"\x47" + bytes(range(187))) * 7
        if reject:
            source.sendto(packet, address)
            sender.process.wait(timeout=6)
            sender.reader.join(timeout=2)
            events = [json.loads(line[8:]) for line in sender.lines if line.startswith("SESSION ")]
            if (sender.process.returncode != 1
                    or [e["state"] for e in events] != ["starting", "refused"]
                    or events[-1]["refusal"] != "configuration"
                    or not any(line.startswith("ERROR srt_setsockflag:") for line in sender.lines)
                    or any(line.startswith("CONNECTED") for p in peers for line in p.lines)):
                raise RuntimeError("wrong runtime did not refuse strict setup")
            sink.settimeout(0.25)
            try:
                sink.recv(65536)
            except socket.timeout:
                return 0
            raise RuntimeError("unexpected delivery with wrong library")
        for peer in peers:
            line = peer.wait_for("CONNECTED")
            events = [json.loads(line[8:]) for line in peer.lines if line.startswith("SESSION ")]
            live = events[-1]
            if not vector:
                # A library without PQC support still observes a plain session.
                if live["state"] != "connected" or live["connected_suite"] != "off":
                    raise RuntimeError("missing plain session evidence")
            elif (live["state"] != "connected" or live["peer_verified"] is not True
                    or live["acp1_active"] is not True or "peer_authorized=true" not in line.split()
                    or live["connected_suite"] != f"0x{vector['suite_id']:04x}"):
                raise RuntimeError("missing strict session evidence")
        source.sendto(packet, address)
        sink.settimeout(5)
        if sink.recv(65536) != packet:
            raise RuntimeError("installed consumer payload mismatch")
        return len(packet)


def qualify(args, work):
    revision = os.environ.get("GITHUB_SHA") or subprocess.check_output(
        ["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise RuntimeError("expected a full source revision")
    evidence = dict(revision=revision, system=platform.system(), host=platform.machine(),
                    build="Release shared", packages=[], rejected_on=[], sessions=[], installed_controls=[])
    if args.older:
        profiles = [("openssl", "AUTO")]
    else:
        profiles = [("openssl", "ON"), ("openssl", "OFF")]
        if sys.platform == "win32":
            profiles.append(("bcrypt", "AUTO"))
    consumer = None
    vectors = json.loads((ROOT / "tests/vectors/peerauth_v2_test_vectors.json").read_text(
        encoding="utf-8"))["positive_kat_suites"]
    if sorted(v["suite_id"] for v in vectors) != sorted(SUITES):
        raise RuntimeError("expected both public T01 suites")
    for backend, mode in profiles:
        if mode == "AUTO":
            install(work, "ON", backend, args, reject=True)
            evidence["rejected_on"].append(backend)
        package, record = install(work, mode, backend, args)
        record["compatible_bytes"] = exercise(package, package)
        evidence["packages"].append(record)
        print(json.dumps(record), flush=True)
        if package.enabled:
            consumer = package
        if consumer is None:
            continue
        if not package.enabled:
            package.probe(consumer)
            # The ON executable must also report a plain session on this library.
            exercise(consumer, package)
        for vector in vectors:
            delivered = exercise(consumer, package, vector, reject=not package.enabled)
            row = dict(suite=SUITES[vector["suite_id"]], caller_backend=backend,
                       caller_library=record["library_sha256"], caller_mode=mode,
                       listener_mode="ON", listener_library=digest(consumer.library),
                       consumer_sha256=digest(consumer.app),
                       result="verified" if package.enabled else "refused", bytes=delivered)
            if package.enabled:
                controls = installed_controls(package, vector)
                evidence["installed_controls"].append(dict(
                    suite=row["suite"], library_sha256=row["caller_library"],
                    consumer_sha256=row["consumer_sha256"], outcomes=controls))
            evidence["sessions"].append(row)
            print(json.dumps(row), flush=True)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--older", action="store_true", help="Require OpenSSL 3.0 through 3.4")
    parser.add_argument("-D", dest="define", action="append", default=[], metavar="NAME=VALUE")
    args = parser.parse_args()
    args.define = ["-D" + option for option in args.define]
    with tempfile.TemporaryDirectory(prefix="t07-") as directory:
        evidence = qualify(args, Path(directory))
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
