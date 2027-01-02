#!/usr/bin/env python3
"""T04. Rotate synthetic identities and record only local, sanitized outcomes."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from test_peer_auth_grants import HOST, P384, STREAM, X25519, session_records
from test_udp_bridge import Peer, close_peers, reserve_port


def publish(path: Path, data: bytes) -> None:
    staged = path.with_suffix(".pending")
    staged.write_bytes(data)
    staged.replace(path)


def qualify(demo: Path, keygen: Path, root: Path, suite: str) -> None:
    ids = {}
    for role in ("listener", "old", "new", "other"):
        result = subprocess.run(
            [str(keygen), "generate", "--suite", suite, "--key-out",
             str(root / f"{role}.key"), "--pub-out", str(root / f"{role}.pub"),
             "--json"], capture_output=True, check=True, timeout=10,
        )
        ids[role] = bytes.fromhex(json.loads(result.stdout)["key_id"])

    run_cases(demo, root, suite, ids, os.environ.copy())


def run_cases(demo: Path, root: Path, suite: str, ids: dict[str, bytes],
              environment: dict[str, str], *, installed: bool = False) -> list[dict]:
    """Share the setup and grant controls with the installed T07 consumer."""
    observations = []

    def bundle(generation: int, active: tuple[str, ...], *, revoked: tuple[str, ...] = (),
               state: int = 1, lifetime: int = 3600) -> bytes:
        # Independent test encoder for canonical sim-binding-set-2. Use only
        # public pins and key IDs from the fixture or repository key generator.
        def field(value: bytes) -> bytes:
            return struct.pack(">H", len(value)) + value

        suite_id, split = (3, 97) if suite == P384 else (2, 32)
        data = bytearray(b"SIM binding set 2\0")
        data += field(b"sim-binding-set-2") + field(b"test") + field(b"rotation")
        data += struct.pack(">QBQH", generation, state, int(time.time()) + lifetime, len(active))
        for name in sorted(active, key=ids.__getitem__):
            pin = (root / f"{name}.pub").read_bytes()
            data += ids[name] + struct.pack(">H", suite_id)
            data += field(field(pin[:split]) + field(pin[split:]))
        data += struct.pack(">H", len(revoked)) + b"".join(sorted(ids[n] for n in revoked))
        data += struct.pack(">H", 0)  # No retired keys.
        return bytes(data)

    trust = root / "trusted.bin"
    rx_grant = root / "rx.grant"
    tx_grant = root / "tx.grant"

    def grant(path: Path, role: str, operation: str) -> None:
        publish(path, f"{ids[role].hex()} {operation} {STREAM}\n".encode("ascii"))

    def record(case: str, outcome: str, **fields) -> None:
        event = dict(utc=datetime.now(timezone.utc).isoformat(),
                     suite=suite, case=case, outcome=outcome, **fields)
        observations.append(event)
        print(json.dumps(event), flush=True)

    def run(case: str, name: str, pins: bytes) -> None:
        publish(trust, pins)
        grant(rx_grant, name, "publish")
        grant(tx_grant, "listener", "subscribe")
        with ExitStack() as stack:
            sink = reserve_port(stack)
            source = reserve_port(stack)
            incoming = reserve_port(stack)
            address = incoming.getsockname()
            srt = reserve_port(stack)
            common = ["--session-report", "--srt-host", HOST, "--srt-port",
                      str(srt.getsockname()[1]), "--peer-auth", "v2-" + suite,
                      "--latency-ms", "40", "--connect-timeout-ms", "2000",
                      "--peer-idle-timeout-ms", "1000"]
            listener = [str(demo), "receive", "--udp-port", str(sink.getsockname()[1]),
                        *common, "--peer-auth-key-file", str(root / "listener.key"),
                        "--peer-auth-trusted-file", str(trust),
                        "--peer-auth-grant-file", str(rx_grant)]
            if (case in ("refresh", "revoke-rx", "overlap-ungranted", "setup-drop")
                    or case.startswith("no-stream-")):
                listener += ["--reconnect", "on", "--reconnect-delay-ms", "500"]
            peers: list[Peer] = []
            stack.callback(close_peers, peers)

            def start(command: list[str]) -> Peer:
                peer = Peer(command, environment)
                peers.append(peer)
                return peer

            def caller(identity: str, *, with_stream: bool = True) -> Peer:
                options = (["--stream-id", STREAM, "--peer-auth-grant-file", str(tx_grant)]
                           if with_stream else [])
                return start([str(demo), "send", "--udp-port", str(address[1]),
                              *common, *options, "--peer-auth-key-file",
                              str(root / f"{identity}.key"), "--peer-auth-trusted-file",
                              str(root / "listener.pub")])

            def transfer(sender: Peer, marker: int) -> None:
                for peer, role in ((sender, "tx"), (receiver, "rx")):
                    peer.wait_for("CONNECTED", "peer_authorized=true")
                    if installed:
                        live = session_records(peer, role)[-1]
                        expected = "0x0003" if suite == P384 else "0x0002"
                        attempt = 1 if role == "tx" else (7 if case == "setup-drop" else 2)
                        if (live["attempt"] != attempt or live["state"] != "connected"
                                or live["connected_suite"] != expected
                                or live["peer_verified"] is not True or live["acp1_active"] is not True):
                            raise AssertionError("incorrect installed session after recovery")
                check_payload(marker)

            def check_payload(marker: int) -> None:
                packet = b"\x47" + bytes([marker]) * 187
                source.sendto(packet, address)
                sink.settimeout(4)
                if sink.recv(65536) != packet:
                    raise AssertionError("incorrect payload")

            def refused(peer: Peer, role: str, stage: str) -> None:
                if peer.process.wait(timeout=6) != 1:
                    raise AssertionError(f"{case}: expected terminal denial")
                peer.reader.join(timeout=2)
                events = session_records(peer, role)
                if events[-1]["refusal"] != stage or any(
                        line.startswith("RECONNECTING") for line in peer.lines):
                    raise AssertionError(f"{case}: incorrect refusal or retry")
                if stage != "authorization" and any(r["state"] == "connected" for r in events):
                    raise AssertionError(f"{case}: unexpected session")

            def verify_silence(duration: float) -> None:
                sink.settimeout(0.05)
                until = time.monotonic() + duration
                while time.monotonic() < until:
                    source.sendto(b"\x47" + bytes(187), address)
                    try:
                        sink.recv(65536)
                    except socket.timeout:
                        continue
                    raise AssertionError(f"{case}: unexpected delivery")

            srt.close()
            receiver = start(listener)
            if case in ("expired", "inactive"):
                receiver.wait_for("ERROR peer-auth v2 binding set")
                refused(receiver, "rx", "configuration")
                record(case, "library-import-refused")
                return
            receiver.wait_for("READY")
            incoming.close()
            if case.startswith("no-stream-"):
                # The caller uses pins only. Its missing Stream ID must not
                # hide a bad local grant on the reconnecting listener.
                if case == "no-stream-missing":
                    rx_grant.unlink()
                elif case == "no-stream-malformed":
                    publish(rx_grant, b"invalid\n")
                elif case == "no-stream-operation":
                    grant(rx_grant, name, "subscribe")
                leaver = caller(name, with_stream=False)
                if case != "no-stream-valid":
                    refused(receiver, "rx", "authorization")
                    if any(line.startswith("CONNECTED") for line in receiver.lines):
                        raise AssertionError(f"{case}: published a connection")
                    verify_silence(0.2)
                    record(case, "terminal-local-denial", delivered=0)
                    return
                receiver.wait_for("REFUSED")
                leaver.close()
                receiver.wait_for("READY")
            elif case == "overlap-ungranted":
                # Both pins are trusted and only `name` holds the grant. The
                # other publisher may cost one attempt, never the route.
                intruder = caller("old")
                receiver.wait_for("REFUSED")
                intruder.close()
                receiver.wait_for("READY")
                if any(line.startswith(("CONNECTED", "ERROR")) for line in receiver.lines):
                    raise AssertionError("listener admitted or stopped on an ungranted pin")
            elif case == "setup-drop":
                # A caller that denies its own grant leaves right after the
                # handshake. A reconnecting listener must keep serving. Some
                # departures land before the listener verifies the peer and
                # some after. Repeat to cover both.
                for _ in range(6):
                    grant(tx_grant, "other", "subscribe")
                    leaver = caller(name)
                    leaver.wait_for("ERROR peer-auth v2 grant denied")
                    leaver.close()
                    # Start the next attempt during the reconnect delay to
                    # exercise departures on both sides of publication.
                    time.sleep(0.2)
                    if receiver.process.poll() is not None:
                        raise AssertionError("listener stopped after a peer left during setup\n"
                                             + "".join(receiver.lines))
                # Drain all six attempts, including stale CONNECTED events,
                # before accepting evidence from the authorized caller.
                for _ in range(6):
                    receiver.wait_for("READY")
                grant(tx_grant, "listener", "subscribe")
            sender = caller(name)
            if case in ("revoked-pin", "unlisted"):
                # The application grants this identity, but the library must
                # independently require membership in the active set.
                verify_silence(1.0)
                refused(sender, "tx", "setup")
                verify_silence(0.35)
                if receiver.process.poll() is not None or any(
                        line.startswith("CONNECTED") for line in receiver.lines):
                    raise AssertionError("listener failed or admitted a removed pin")
                record(case, "library-setup-refused", delivered=0)
                return

            transfer(sender, 1)
            record(case, "authorized", delivered=1)
            if case == "refresh":
                sender.close()
                receiver.wait_for("RECONNECTING")
                publish(trust, overlap)
                grant(rx_grant, "new", "publish")
                receiver.wait_for("READY")
                transfer(caller("new"), 2)
                live = [r for r in session_records(receiver, "rx") if r["state"] == "connected"]
                if [r["attempt"] for r in live] != [1, 2]:
                    raise AssertionError("listener did not refresh on the next attempt")
                record(case, "replacement-authorized", attempt=2, delivered=1)
            elif case in ("overlap-ungranted", "no-stream-valid"):
                events = session_records(receiver, "rx")
                refusals = [(r["attempt"], r["refusal"]) for r in events
                            if r["state"] == "refused"]
                live = [r["attempt"] for r in events if r["state"] == "connected"]
                if refusals != [(1, "authorization")] or live != [2]:
                    raise AssertionError(f"{case}: expected refusal then admission")
                record(case, "ungranted-refused-then-authorized", attempt=2, delivered=1)
            elif case == "setup-drop":
                events = session_records(receiver, "rx")
                # An observed connection may disconnect normally. If the
                # caller left before observation, only setup can be refused.
                refusals = [r["refusal"] for r in events if r["state"] == "refused"]
                if any(reason != "setup" for reason in refusals):
                    raise AssertionError("setup loss misclassified as a peer refusal")
                if any(line.startswith("ERROR") for line in receiver.lines):
                    raise AssertionError("listener reported a fatal error after a setup drop")
                record(case, "served-after-setup-drops", setup_refusals=len(refusals), delivered=1)
            elif case in ("revoke-rx", "revoke-tx"):
                # Exercise a refresh with unchanged rights before withdrawal.
                grant(rx_grant, name, "publish")
                grant(tx_grant, "listener", "subscribe")
                time.sleep(1.25)
                check_payload(2)
                record(case, "grant-retained", delivered=1)
                # Leave the library pins valid. Revoke only the local grant
                # and require the bridge to close even on an idle media path.
                if case == "revoke-rx":
                    grant(rx_grant, "other", "publish")
                    target, role = receiver, "rx"
                else:
                    tx_grant.unlink()
                    target, role = sender, "tx"
                withdrawn = time.monotonic()
                record(case, "grant-withdrawn")
                refused(target, role, "authorization")
                elapsed = round(1000 * (time.monotonic() - withdrawn))
                record(case, "application-closed", observed_ms=elapsed)
                verify_silence(0.35)
                record(case, "post-close-probe", delivered=0)

    def setup_and_grants(pins: bytes) -> None:
        run("setup-drop", "new", pins)
        for grant_state in ("missing", "malformed", "operation", "valid"):
            run(f"no-stream-{grant_state}", "new", pins)

    if installed:
        # T07 uses only the publisher in the public fixture.
        setup_and_grants(bundle(1, ("new",)))
        return observations

    old = (root / "old.pub").read_bytes()
    overlap = bundle(1, ("old", "new"))
    current = bundle(2, ("new",), revoked=("old",))
    run("refresh", "old", old)
    run("overlap-old", "old", overlap)
    run("overlap-new", "new", overlap)
    run("overlap-ungranted", "new", overlap)
    setup_and_grants(overlap)
    run("revoked-pin", "old", current)
    run("unlisted", "other", current)
    run("restart", "new", current)
    run("expired", "new", bundle(3, ("new",), lifetime=-60))
    run("inactive", "new", bundle(3, ("new",), state=0))
    run("revoke-rx", "new", current)
    run("revoke-tx", "new", current)
    return observations


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", required=True, type=Path)
    parser.add_argument("--keygen", required=True, type=Path)
    args = parser.parse_args()
    for profile in (P384, X25519):
        with tempfile.TemporaryDirectory() as directory:
            qualify(args.demo.resolve(), args.keygen.resolve(), Path(directory), profile)
