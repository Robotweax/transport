#!/usr/bin/env python3
"""T02 loopback matrix. Only case names, suites and datagram counts are public."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from test_udp_bridge import Peer, close_peers, reserve_port


P384 = "p384-mlkem1024"
X25519 = "x25519-mlkem768"
STREAM = "studio/main"
HOST = "127.0.0.1"


def matrix(demo: Path, keygen: Path, root: Path) -> None:
    ids = {}
    for suite in (P384, X25519):
        for role in ("tx", "rx", "other"):
            name = f"{role}-{suite}"
            result = subprocess.run(
                [str(keygen), "generate", "--suite", suite, "--key-out",
                 str(root / f"{name}.key"), "--pub-out", str(root / f"{name}.pub"),
                 "--json"], capture_output=True, check=True, timeout=10,
            )
            ids[name] = json.loads(result.stdout)["key_id"]

    def run(case: str, suite: str) -> None:
        tx = f"tx-{suite}"
        rx = f"rx-{suite}"
        other = f"other-{suite}"
        alternative = X25519 if suite == P384 else P384
        rx_suite = alternative if case == "suite" else suite
        tx_grant = root / "tx.grant"
        rx_grant = root / "rx.grant"
        subscriber = ids[other if case == "subscriber" else rx]
        publisher = ids[other if case == "publisher" else tx]
        operation = "subscribe" if case == "operation" else "publish"
        stream = STREAM + "2" if case == "stream" else STREAM
        tx_grant.write_text(f"{subscriber} subscribe {STREAM}\n", encoding="ascii")
        grant = f"{publisher} {operation} {stream}\n"
        rx_grant.write_text(grant * (2 if case == "extra-line" else 1), encoding="ascii")
        tx_env = os.environ.copy()
        rx_env = os.environ.copy()
        if case == "provider":
            # Only this child sees an OpenSSL configuration with no crypto provider.
            conf = root / "null.cnf"
            conf.write_text("openssl_conf = init\n[init]\nproviders = providers\n"
                            "[providers]\nnull = empty\n[empty]\nactivate = 1\n",
                            encoding="ascii")
            tx_env["OPENSSL_CONF"] = str(conf)
        with ExitStack() as stack:
            sink = reserve_port(stack)
            source = reserve_port(stack)
            incoming = reserve_port(stack)
            address = incoming.getsockname()
            srt = reserve_port(stack)
            common = ["--srt-host", HOST, "--srt-port", str(srt.getsockname()[1]),
                      "--latency-ms", "40", "--connect-timeout-ms", "2000"]
            if case == "psk":
                common += ["--passphrase-env", "BRIDGE_TEST_PSK"]
                tx_env["BRIDGE_TEST_PSK"] = "a" * 32
                rx_env["BRIDGE_TEST_PSK"] = "b" * 32
            pin = tx if case == "self" else rx
            caller = [str(demo), "send", "--udp-port", str(address[1]), *common,
                      "--peer-auth", f"v2-{suite}", "--peer-auth-key-file",
                      str(root / f"{tx}.key"), "--peer-auth-trusted-file",
                      str(root / f"{pin}.pub"), "--peer-auth-grant-file", str(tx_grant)]
            if case == "no-suite":
                caller = [str(demo), "send", "--udp-port", str(address[1]), *common,
                          "--peer-auth-grant-file", str(tx_grant), "--stream-id", STREAM]
            elif case == "rendezvous":
                caller += ["--srt-mode", "rendezvous", "--srt-local-port", "9001"]
            elif case != "empty-stream":
                caller += ["--stream-id", STREAM]
            if case == "subscriber":
                caller += ["--reconnect", "on"]
            listener = [str(demo), "receive", "--udp-port", str(sink.getsockname()[1]),
                        *common]
            if case != "legacy":
                peer = "other" if case == "pin" else "tx"
                listener += ["--peer-auth", f"v2-{rx_suite}", "--peer-auth-key-file",
                             str(root / f"rx-{rx_suite}.key"), "--peer-auth-trusted-file",
                             str(root / f"{peer}-{rx_suite}.pub"),
                             "--peer-auth-grant-file", str(rx_grant)]

            peers: list[Peer] = []
            stack.callback(close_peers, peers)
            srt.close()
            receiver = Peer(listener, rx_env)
            peers.append(receiver)
            receiver.wait_for("READY")
            incoming.close()
            sender = Peer(caller, tx_env)
            peers.append(sender)
            sent = received = 0
            if case == "matched":
                for peer in peers:
                    line = peer.wait_for("CONNECTED")
                    if ("peer_authorized=true" not in line.split()
                            or f"peer_auth=v2-{suite}" not in line.split()):
                        raise AssertionError("missing verified suite or grant")
                sink.settimeout(5)
                for index in range(10):
                    packet = (b"\x47" + bytes([index]) * 187) * 7
                    source.sendto(packet, address)
                    sent += 1
                    if sink.recv(65536) != packet:
                        raise AssertionError("payload mismatch")
                    received += 1
            else:
                # Exercise the actual UDP sink through setup and refusal, even
                # when the other endpoint has already authenticated its peer.
                denied = receiver if case in ("publisher", "stream", "operation",
                                              "extra-line") else sender
                deadline = time.monotonic() + 8
                sink.settimeout(0.05)
                while True:
                    source.sendto(b"\x47" + bytes(187), address)
                    sent += 1
                    try:
                        sink.recv(65536)
                    except socket.timeout:
                        pass
                    else:
                        raise AssertionError(f"{case}: unauthorized UDP output")
                    if denied.process.poll() is not None and sent >= 6:
                        break
                    if time.monotonic() > deadline:
                        raise AssertionError(f"{case}: no refusal")
                denied.reader.join(timeout=2)
                expected = {
                    "empty-stream": ("--peer-auth-grant-file requires v2",),
                    "no-suite": ("--peer-auth-grant-file requires v2",),
                    "rendezvous": ("--peer-auth is unsupported in rendezvous mode",),
                    # A provider-less runtime can reject even the socket RNG.
                    "provider": ("srt_create_socket:", "srt_startup:",
                                 "cannot configure peer-auth v2 credentials"),
                    "self": ("srt_connect:",),
                    "pin": ("SRT connection setup failed",),
                    "legacy": ("SRT connection setup failed",),
                    "suite": ("SRT connection setup failed",),
                    "psk": ("SRT connection setup failed",),
                }.get(case, ("peer-auth v2 grant denied",))
                errors = tuple("ERROR " + reason for reason in expected)
                if denied.process.returncode != 1 or not any(
                        line.startswith(errors) for line in denied.lines):
                    raise AssertionError(f"{case}: expected refusal {expected}")
                if any(line.startswith("CONNECTED") for line in denied.lines):
                    raise AssertionError(f"{case}: denied endpoint announced readiness")
        for peer in peers:
            if any("peer_key_id=" in line or line.startswith("RECONNECTING")
                   or any(key in line for key in ids.values()) for line in peer.lines):
                raise AssertionError(f"{case}: unexpected identity disclosure or retry")
        print(json.dumps(dict(case=case, suite=suite, sent=sent, received=received)),
              flush=True)

    for suite in (P384, X25519):
        for case in ("matched", "subscriber", "publisher", "stream", "operation",
                     "extra-line", "empty-stream", "no-suite", "rendezvous", "self",
                     "provider", "pin", "psk", "suite", "legacy"):
            run(case, suite)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", required=True, type=Path)
    parser.add_argument("--keygen", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        matrix(args.demo.resolve(), args.keygen.resolve(), Path(directory))
