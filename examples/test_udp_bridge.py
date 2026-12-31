#!/usr/bin/env python3
"""Public-API UDP/SRT/UDP datagram-integrity and rejection smoke tests."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Peer:
    def __init__(self, command: list[str], environment: dict[str, str],
                 interruptible: bool = False) -> None:
        self.program = command[0]
        # Windows has no SIGTERM: terminate() kills the process outright.
        # Its console stop request is Ctrl+Break, which can only be addressed
        # to a child that leads its own process group.
        self.console_break = interruptible and os.name == "nt"
        self.process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=environment,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP
                           if self.console_break else 0),
        )
        self.lines: list[str] = []
        self.events: queue.Queue[str] = queue.Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.append(line)
            self.events.put(line)
        self.events.put("EOF")

    def wait_for(self, prefix: str, contains: str = "") -> str:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                line = self.events.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line.startswith(prefix) and contains in line:
                return line
            if line == "EOF":
                break
        raise AssertionError(
            f"missing {prefix}: program={self.program}, "
            f"pid={self.process.pid}, exit_code={self.process.poll()}\n"
            f"{''.join(self.lines)}"
        )

    def close(self) -> None:
        if self.process.poll() is None:
            if self.console_break:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise AssertionError("bridge failed to stop")
        finally:
            self.reader.join(timeout=2)
            if self.process.stdout is not None:
                self.process.stdout.close()


def free_port(excluded: set[int]) -> int:
    for _ in range(30):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as candidate:
            candidate.bind(("127.0.0.1", 0))
            port = candidate.getsockname()[1]
            if port not in excluded:
                return int(port)
    raise RuntimeError("cannot allocate distinct loopback ports")


def reserve_port(stack):
    reservation = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    reservation.bind(("127.0.0.1", 0))
    return reservation


def close_peers(peers):
    original_failure = sys.exc_info()[0] is not None
    errors = []
    for peer in reversed(peers):
        try:
            peer.close()
        except Exception as error:
            errors.append(str(error))
    if errors:
        message = "bridge cleanup: " + "; ".join(errors)
        if original_failure:
            print(message, file=sys.stderr)
        else:
            raise AssertionError(message)


def run_bridge(demo: Path, reverse: bool = False, encrypted: bool = False,
               invalid: bytes | None = None, rendezvous: bool = False,
               multicast: bool = False, restart_sender: bool | None = None,
               arq_first: bool = False) -> None:
    environment = os.environ.copy()
    secret_name = "ROBOTWEAX_BRIDGE_TEST_SECRET"
    environment[secret_name] = "public-loopback-fixture-only"
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, ExitStack() as reservations:
        input_host = "239.255.42.1" if multicast else "127.0.0.1"
        output_host = "239.255.42.2" if multicast else "127.0.0.1"
        sink.bind(("0.0.0.0" if multicast else "127.0.0.1", 0))
        if multicast:
            sink.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(output_host) + socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                              socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_reservation = reserve_port(reservations)
        srt_reservation = reserve_port(reservations)
        input_port = input_reservation.getsockname()[1]
        srt_port = srt_reservation.getsockname()[1]
        common = ["--session-report", "--srt-host", "127.0.0.1",
                  "--latency-ms", "40", "--stats-interval-ms", "200",
                  "--input-idle-ms", "400"]
        if restart_sender is not None or invalid is not None:
            common += ["--reconnect", "on", "--reconnect-delay-ms", "200",
                       "--connect-timeout-ms", "2000", "--peer-idle-timeout-ms", "1000"]
        if encrypted:
            common += ["--passphrase-env", secret_name]
        sender_command = [str(demo), "send", "--udp-port", str(input_port),
                          "--srt-mode", "listener" if reverse else "caller",
                          "--srt-port", str(srt_port), *common]
        receiver_command = [str(demo), "receive", "--udp-port", str(output_port),
                            "--srt-mode", "caller" if reverse else "listener",
                            "--srt-port", str(srt_port), *common]
        if rendezvous:
            second_reservation = reserve_port(reservations)
            second_port = second_reservation.getsockname()[1]
            rv_common = [*common, "--srt-mode", "rendezvous",
                         "--srt-bind-host", "127.0.0.1"]
            sender_command = [str(demo), "send", "--udp-port", str(input_port),
                              "--srt-port", str(second_port), "--srt-local-port",
                              str(srt_port), *rv_common]
            receiver_command = [str(demo), "receive", "--udp-port", str(output_port),
                                "--srt-port", str(srt_port), "--srt-local-port",
                                str(second_port), *rv_common]
        sender_command += ["--udp-host", input_host]
        if arq_first:
            sender_command += ["--arq-first"]
            if reverse:
                receiver_command += ["--packet-filter", "fec,cols:8,rows:8,layout:even,arq:always"]
        receiver_command += ["--udp-host", output_host]
        if multicast:
            sender_command += ["--udp-interface", "127.0.0.1"]
            receiver_command += ["--udp-interface", "127.0.0.1", "--udp-ttl", "3"]
        try:
            # Start the input owner first. Other endpoints stay reserved until
            # their owner launches, so an earlier peer cannot acquire them.
            input_reservation.close()
            if reverse or rendezvous:
                srt_reservation.close()
            sender = Peer(sender_command, environment)
            peers.append(sender)
            sender.wait_for("INPUT RESERVED")
            sender.wait_for("READY" if reverse and not rendezvous else "CONNECTING")
            if rendezvous:
                second_reservation.close()
            elif not reverse:
                srt_reservation.close()
            receiver = Peer(receiver_command, environment)
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            if invalid is not None:
                source.sendto(invalid, (input_host, input_port))
                if sender.process.wait(timeout=5) != 1:
                    raise AssertionError("invalid UDP payload was not rejected")
                sender.reader.join(timeout=2)
                if "invalid MPEG-TS" not in "".join(sender.lines):
                    raise AssertionError(f"wrong rejection: {sender.lines}")
                sink.settimeout(0.15)
                try:
                    sink.recv(65536)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError("invalid payload reached UDP output")
            else:
                # All supported datagram sizes, distinct payloads, exact ordering.
                # Receive each datagram before sending the next: no dependence on
                # host UDP receive-buffer capacity or a fixed startup sleep.
                for index in range(28):
                    ts_packet = b"\x47" + bytes([index]) * 187
                    payload = ts_packet * (1 + index % 7)
                    source.sendto(payload, (input_host, input_port))
                    actual = sink.recv(65536)
                    if actual != payload:
                        raise AssertionError(f"payload/datagram mismatch at {index}")
                # A short paced stream also exercises multiple in-flight messages,
                # unlike the request/receive checks above. This is not a benchmark.
                stream = [(b"\x47" + bytes([index]) * 187) * 7 for index in range(128)]
                errors: queue.Queue[Exception] = queue.Queue()

                def feed() -> None:
                    try:
                        for payload in stream:
                            source.sendto(payload, (input_host, input_port))
                            time.sleep(0.002)
                    except Exception as error:
                        errors.put(error)

                feeder = threading.Thread(target=feed, daemon=True)
                feeder.start()
                try:
                    for index, payload in enumerate(stream):
                        if sink.recv(65536) != payload:
                            raise AssertionError(f"paced stream mismatch at {index}")
                finally:
                    feeder.join(timeout=5)
                if feeder.is_alive() or not errors.empty():
                    raise AssertionError("UDP source thread did not complete successfully")
                sink.settimeout(0.1)
                try:
                    sink.recv(65536)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError("duplicate output datagram")
                if any(peer.process.poll() is not None for peer in peers):
                    raise AssertionError("bridge stopped during live transfer")
                for peer in (sender, receiver):
                    active = peer.wait_for("STATUS", "input=ACTIVE")
                    fields = dict(part.split("=", 1) for part in active.split()[1:])
                    assert fields["stats_available"] == "true", active
                    assert float(fields["output_payload_mbps"]) > 0, active
                    assert int(fields["forwarded_bytes"]) > 0, active
                    assert float(fields["rtt_ms"]) >= 0, active
                    idle = peer.wait_for("STATUS", "input=IDLE")
                    assert "connection=CONNECTED" in idle, idle
                    assert "stats_available=true" in idle, idle
                if restart_sender is not None:
                    retired = sender if restart_sender else receiver
                    survivor = receiver if restart_sender else sender
                    retired.close()
                    peers.remove(retired)
                    survivor.wait_for("RECONNECTING")
                    replacement = Peer(sender_command if restart_sender else receiver_command, environment)
                    peers.append(replacement)
                    recovered = survivor.wait_for("CONNECTED", "generation=2")
                    assert "recovery_ms=" in recovered, recovered
                    records = [json.loads(line[8:]) for line in survivor.lines
                               if line.startswith("SESSION ")]
                    live = [r for r in records if r["state"] == "connected"]
                    assert len(live) == 2 and live[1]["attempt"] > live[0]["attempt"]
                    for record in records:
                        if record["state"] == "connected":
                            assert record["connected_suite"] == "off"
                            assert record["peer_verified"] is False
                            assert record["acp1_active"] is False
                        else:
                            assert record["connected_suite"] == "unknown"
                            assert record["peer_verified"] is record["acp1_active"] is None
                    replacement.wait_for("CONNECTED")
                    payload = (b"\x47" + b"\xab" * 187) * 7
                    source.sendto(payload, (input_host, input_port))
                    sink.settimeout(5)
                    assert sink.recv(65536) == payload, "restart payload mismatch"
        except Exception as error:
            raise AssertionError(
                f"reverse={reverse}, rendezvous={rendezvous}, encrypted={encrypted}, "
                f"invalid={invalid is not None}: "
                f"{error}\n" + "\n".join("".join(peer.lines) for peer in peers)
            ) from error
        finally:
            close_peers(peers)


def run_setup_shutdown(demo: Path) -> None:
    """A stop request (SIGTERM, or Ctrl+Break on Windows) must interrupt a
    real pending rendezvous, not await its timeout."""
    for role in ("send", "receive"):
        with ExitStack() as reservations:
            ports = [reserve_port(reservations) for _ in range(3)]
            udp, local, remote = [p.getsockname()[1] for p in ports]
            ports[0].close()
            ports[1].close()
            peer = Peer([str(demo), role, "--udp-port", str(udp),
                         "--srt-mode", "rendezvous", "--srt-host", "127.0.0.1",
                         "--srt-local-port", str(local), "--srt-port", str(remote),
                         "--connect-timeout-ms", "60000"], os.environ.copy(),
                        interruptible=True)
            try:
                peer.wait_for("CONNECTING SRT rendezvous")
                time.sleep(0.15)
                assert peer.process.poll() is None, "setup was not pending"
                # Probe each port on the exact address the bridge bound: Windows
                # lets a default socket bind a specific address beside a
                # wildcard holder of the same port (and the reverse), so only
                # an identical address proves the port is still held there.
                owned = [("0.0.0.0", local)]
                if role == "send":
                    owned.append(("127.0.0.1", udp))
                for host, port in owned:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        try:
                            probe.bind((host, port))
                        except OSError as error:
                            assert error.errno in (errno.EADDRINUSE, 10048)
                        else:
                            raise AssertionError("setup readiness did not retain its port")
                started = time.monotonic()
                peer.close()
                assert time.monotonic() - started < 2, "setup shutdown exceeded 2 seconds"
                assert peer.process.returncode == 0, ''.join(peer.lines)
                assert "STOPPED connections=0" in ''.join(peer.lines)
                # The aborted setup must release its socket and input reservation.
                for port in (udp, local):
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.bind(("127.0.0.1", port))
            finally:
                close_peers([peer])


def run_input_reservation(demo: Path) -> None:
    """Reserve input before SRT binds, but never replay pre-connect datagrams."""
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_port = free_port({output_port})
        srt_port = free_port({input_port, output_port})
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--connect-timeout-ms", "2000", "--latency-ms", "40"]
        try:
            sender = Peer([str(demo), "send", "--udp-port", str(input_port),
                           "--srt-mode", "listener", *common], os.environ.copy())
            peers.append(sender)
            sender.wait_for("READY")
            # Deterministically try the collision that an ephemeral SRT bind
            # could otherwise cause before the real UDP input socket exists.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as contender:
                try:
                    contender.bind(("127.0.0.1", input_port))
                except OSError as error:
                    if error.errno not in (errno.EADDRINUSE, 10048):
                        raise
                else:
                    raise AssertionError(
                        "UDP input port is not reserved before SRT connects")
            # If the reservation queue is reused, this invalid datagram kills
            # the sender. A fresh relay socket must discard it completely.
            source.sendto(b"pre-connect data must not be replayed",
                          ("127.0.0.1", input_port))
            receiver = Peer([str(demo), "receive", "--udp-port", str(output_port),
                             "--srt-mode", "caller", *common], os.environ.copy())
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            payload = (b"\x47" + b"\x2a" * 187) * 7
            source.sendto(payload, ("127.0.0.1", input_port))
            assert sink.recv(65536) == payload, "post-connect payload mismatch"
            assert sender.process.poll() is None, "sender replayed stale input"
            sink.settimeout(0.1)
            try:
                sink.recv(65536)
            except socket.timeout:
                pass
            else:
                raise AssertionError("unexpected pre-connect or duplicate datagram")
        except Exception as error:
            raise AssertionError(
                f"UDP input reservation: {error}\n"
                + "\n".join("".join(peer.lines) for peer in peers)
            ) from error
        finally:
            close_peers(peers)
    # All reservation and relay sockets must also be released on shutdown.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as released:
        released.bind(("127.0.0.1", input_port))


def run_failure_policy(demo: Path) -> None:
    """No-server retry, default-off disconnect and fatal auth rejection."""
    for scenario in ("late-listener", "reconnect-off", "wrong-passphrase"):
        input_port = free_port(set())
        output_port = free_port({input_port})
        srt_port = free_port({input_port, output_port})
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--connect-timeout-ms", "1000", "--peer-idle-timeout-ms", "1000"]
        sender_command = [str(demo), "send", "--udp-port", str(input_port), *common]
        receiver_command = [str(demo), "receive", "--udp-port", str(output_port), *common]
        sender_env = os.environ.copy()
        receiver_env = os.environ.copy()
        if scenario != "reconnect-off":
            sender_command += ["--reconnect", "on", "--reconnect-delay-ms", "200"]
        if scenario == "wrong-passphrase":
            sender_command += ["--passphrase-env", "BRIDGE_POLICY_TEST_SECRET"]
            receiver_command += ["--passphrase-env", "BRIDGE_POLICY_TEST_SECRET"]
            sender_env["BRIDGE_POLICY_TEST_SECRET"] = "public-wrong-fixture"
            receiver_env["BRIDGE_POLICY_TEST_SECRET"] = "public-right-fixture"
        peers: list[Peer] = []
        try:
            if scenario == "late-listener":
                sender = Peer(sender_command, sender_env)
                peers.append(sender)
                sender.wait_for("RECONNECTING")
            receiver = Peer(receiver_command, receiver_env)
            peers.append(receiver)
            receiver.wait_for("READY")
            if scenario != "late-listener":
                sender = Peer(sender_command, sender_env)
                peers.append(sender)
            if scenario != "wrong-passphrase":
                sender.wait_for("CONNECTED")
                receiver.wait_for("CONNECTED")
            if scenario == "reconnect-off":
                receiver.close()
                peers.remove(receiver)
            if scenario != "late-listener":
                # Abrupt termination can leave peer loss to the SRT response
                # expiration guard (about 5.1 s at loopback RTT).
                timeout = 10 if scenario == "reconnect-off" else 5
                assert sender.process.wait(timeout=timeout) == 1, scenario
                sender.reader.join(timeout=2)
                assert not any(line.startswith("RECONNECTING") for line in sender.lines), sender.lines
            if scenario == "wrong-passphrase":
                assert not any("public-wrong-fixture" in line or "public-right-fixture" in line
                               for peer in peers for line in peer.lines), "secret in logs"
        except Exception as error:
            raise AssertionError(f"{scenario}: {error}\n" + "\n".join("".join(p.lines) for p in peers)) from error
        finally:
            close_peers(peers)


def end_after_handshake(relay: socket.socket, listener: tuple[str, int]) -> None:
    """Relay one caller's SRT handshake, then end the connection for the listener.

    The listener names its new socket in the conclusion response. A SHUTDOWN
    for that socket arrives before the listener's 50 ms accept poll can run.
    """
    caller = None
    relay.settimeout(0.05)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            packet, source = relay.recvfrom(2048)
        except OSError:
            continue  # Timeout, or a Windows reset report for a closed port.
        if source != listener:
            caller = source
            relay.sendto(packet, listener)
            continue
        if caller is not None:
            relay.sendto(packet, caller)
        # Control type 0 is a handshake. Type -1 at offset 36 is a conclusion.
        if len(packet) >= 64 and packet[:2] == b"\x80\x00" and packet[36:40] == b"\xff" * 4:
            relay.sendto(b"\x80\x05" + bytes(10) + packet[40:44] + bytes(4), listener)
            return
    raise AssertionError("no SRT handshake to end")


def run_setup_drop(demo: Path) -> None:
    """A peer that leaves during setup is a lost connection, not a session."""
    input_port = free_port(set())
    output_port = free_port({input_port})
    srt_port = free_port({input_port, output_port})
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
        sink.bind(("127.0.0.1", output_port))
        sink.settimeout(0.1)
        try:
            listener = Peer([str(demo), "send", "--srt-mode", "listener",
                             "--udp-port", str(input_port), "--srt-host", "127.0.0.1",
                             "--srt-port", str(srt_port), "--reconnect", "on",
                             "--reconnect-delay-ms", "100", "--session-report"],
                            os.environ.copy())
            peers.append(listener)
            listener.wait_for("READY")
            for _ in range(3):
                ready = sum(line.startswith("READY") for line in list(listener.lines))
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
                    relay.bind(("127.0.0.1", 0))
                    leaver = Peer([str(demo), "receive", "--srt-mode", "caller",
                                   "--udp-port", str(output_port), "--srt-host", "127.0.0.1",
                                   "--srt-port", str(relay.getsockname()[1])], os.environ.copy())
                    peers.append(leaver)
                    end_after_handshake(relay, ("127.0.0.1", srt_port))
                    leaver.close()
                    peers.remove(leaver)
                # The listener drops the dead connection and listens again.
                deadline = time.monotonic() + 3
                while (sum(line.startswith("READY") for line in list(listener.lines)) == ready
                       and time.monotonic() < deadline):
                    time.sleep(0.01)
            assert listener.process.poll() is None, "listener stopped after a setup drop"
            receiver = Peer([str(demo), "receive", "--srt-mode", "caller",
                             "--udp-port", str(output_port), "--srt-host", "127.0.0.1",
                             "--srt-port", str(srt_port)], os.environ.copy())
            peers.append(receiver)
            receiver.wait_for("CONNECTED")
            packet = (b"\x47" + bytes(range(187))) * 7
            for _ in range(50):
                source.sendto(packet, ("127.0.0.1", input_port))
                try:
                    assert sink.recv(65536) == packet
                    break
                except socket.timeout:
                    continue
            else:
                raise AssertionError("no media after setup drops")
            sessions = [json.loads(line[8:]) for line in listener.lines
                        if line.startswith("SESSION ")]
            published = [s["connected_suite"] for s in sessions if s["state"] == "connected"]
            # Only the last session is known to be live. Every published
            # session must carry the same observation as that one.
            assert published and set(published) == {published[-1]}, published
        except Exception as error:
            raise AssertionError(f"setup-drop: {error}\n"
                                 + "\n".join("".join(p.lines) for p in peers)) from error
        finally:
            close_peers(peers)


def run_rtp_bridge(demo: Path, ts_pkts: int, payload_size: int,
                   dont_fragment: bool = False,
                   invalid: bytes | None = None) -> None:
    environment = os.environ.copy()
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, \
            ExitStack() as reservations:
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_reservation = reserve_port(reservations)
        srt_reservation = reserve_port(reservations)
        input_port = input_reservation.getsockname()[1]
        srt_port = srt_reservation.getsockname()[1]
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--latency-ms", "40", "--stats-interval-ms", "200",
                  "--input-idle-ms", "400",
                  "--payload-format", "rtp",
                  "--payload-size", str(payload_size)]
        sender_cmd = [str(demo), "send", "--udp-port", str(input_port),
                      "--srt-mode", "caller", *common]
        if dont_fragment:
            sender_cmd.append("--dont-fragment")
        receiver_cmd = [str(demo), "receive", "--udp-port", str(output_port),
                        "--srt-mode", "listener", *common]
        try:
            input_reservation.close()
            sender = Peer(sender_cmd, environment)
            peers.append(sender)
            sender.wait_for("INPUT RESERVED")
            sender.wait_for("CONNECTING")
            srt_reservation.close()
            receiver = Peer(receiver_cmd, environment)
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            if invalid is not None:
                source.sendto(invalid, ("127.0.0.1", input_port))
                if sender.process.wait(timeout=5) != 1:
                    raise AssertionError("invalid RTP payload was not rejected")
                sender.reader.join(timeout=2)
                if "invalid" not in "".join(sender.lines).lower():
                    raise AssertionError(f"wrong rejection: {sender.lines}")
                return
            for seq in range(65530, 65546):
                hdr = bytes([
                    0x80, 33,
                    (seq >> 8) & 0xFF, seq & 0xFF,
                    0, 0, (seq >> 8) & 0xFF, seq & 0xFF,
                    0x52, 0x54, 0x57, 0x01,
                ])
                pkt = hdr + (b"\x47" + bytes([seq & 0xFF]) * 187) * ts_pkts
                assert len(pkt) == 12 + ts_pkts * 188
                source.sendto(pkt, ("127.0.0.1", input_port))
                actual = sink.recv(65536)
                if actual != pkt:
                    raise AssertionError(f"RTP datagram mismatch at seq={seq}")
            if dont_fragment:
                status = sender.wait_for("STATUS", contains="dontfrag_active=")
                assert "dontfrag_active=1" in status.split(), status
                assert "oversize_send_drops=0" in status.split(), status
        finally:
            close_peers(peers)


def run_peer_auth_bridge(demo: Path, keygen: Path) -> None:
    def gen_pair(root: Path, name: str, fmt: str = "raw") -> tuple[Path, Path, dict[str, str]]:
        key_path = root / f"{name}.key"
        pub_path = root / f"{name}.pub"
        res = subprocess.run(
            [str(keygen), "generate", "--format", fmt,
             "--key-out", str(key_path), "--pub-out", str(pub_path), "--json"],
            capture_output=True, text=True, timeout=15, check=True,
        )
        return key_path, pub_path, json.loads(res.stdout)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sender_key, sender_pub, sender_meta = gen_pair(root, "sender", "raw")
        recv_key, recv_pub, recv_meta = gen_pair(root, "receiver", "raw")
        _, _, decoy_meta = gen_pair(root, "decoy", "raw")
        # Hex private key + multi-pin trusted file with comments (2 pins on caller
        # preserves hitless relay listener-key rollover).
        sender_hex_key_out = json.loads(
            subprocess.run(
                [str(keygen), "generate", "--json"],
                capture_output=True, text=True, timeout=15, check=True,
            ).stdout
        )
        caller_multi_trusted = root / "caller_trusted.hex"
        caller_multi_trusted.write_text(
            "# Pinned listener keys (decoy + active)\n"
            f"{decoy_meta['public_key']}\n\n"
            f"{recv_meta['public_key']}  # active listener\n",
            encoding="ascii",
        )
        listener_single_trusted = root / "listener_trusted.hex"
        listener_single_trusted.write_text(
            f"# Pinned caller key\n{sender_hex_key_out['public_key']}\n",
            encoding="ascii",
        )

        # CLI validation rejections for --peer-auth flags.
        for extra in (
            ["--peer-auth", "invalid"],
            ["--peer-auth-key-file", str(sender_key)],
            ["--peer-auth", "hybrid-psk", "--peer-auth-key-file", str(sender_key),
             "--peer-auth-trusted-file", str(recv_pub)],
            ["--peer-auth", "passwordless", "--passphrase-env", "ROBOTWEAX_PA_SECRET",
             "--peer-auth-key-file", str(sender_key),
             "--peer-auth-trusted-file", str(recv_pub)],
            ["--peer-auth", "hybrid-psk", "--passphrase-env", "ROBOTWEAX_PA_SECRET",
             "--peer-auth-key-file", str(sender_key)],
            ["--peer-auth", "hybrid-psk", "--passphrase-env", "ROBOTWEAX_PA_SECRET",
             "--peer-auth-key-file", str(sender_key),
             "--peer-auth-key-env", "ROBOTWEAX_PA_KEY",
             "--peer-auth-trusted-file", str(recv_pub)],
            ["--peer-auth", "passwordless", "--srt-mode", "rendezvous",
             "--srt-local-port", "9001", "--peer-auth-key-file", str(sender_key),
             "--peer-auth-trusted-file", str(recv_pub)],
        ):
            env = os.environ.copy()
            env["ROBOTWEAX_PA_SECRET"] = "peer-auth-bridge-secret"
            env["ROBOTWEAX_PA_KEY"] = sender_hex_key_out["private_key"]
            rejected = subprocess.run(
                [str(demo), "send", "--udp-port", str(free_port(set())),
                 "--srt-port", "9000", *extra],
                capture_output=True, text=True, timeout=5, env=env,
            )
            assert rejected.returncode == 1, (extra, rejected.stdout, rejected.stderr)

        # A listener has no callback to narrow its pins on the accepted child.
        rejected = subprocess.run(
            [str(demo), "receive", "--udp-port", str(free_port(set())),
             "--srt-mode", "listener", "--srt-port", str(free_port(set())),
             "--peer-auth", "passwordless", "--peer-auth-key-file", str(sender_key),
             "--peer-auth-trusted-file", str(caller_multi_trusted)],
            capture_output=True, text=True, timeout=5,
        )
        assert rejected.returncode == 1, rejected.stderr
        assert "passwordless listeners require exactly one trusted peer key" in rejected.stderr
        assert "READY" not in rejected.stdout

        def run_case(
            mode: str,
            *,
            reverse: bool = False,
            use_env_key_for_sender: bool = False,
            wrong_passphrase: bool = False,
            untrusted_peer: bool = False,
        ) -> None:
            env_sender = os.environ.copy()
            env_recv = os.environ.copy()
            secret_var = "ROBOTWEAX_BRIDGE_PA_SECRET"
            key_var = "ROBOTWEAX_BRIDGE_PA_KEY"
            env_sender[secret_var] = "bridge-peerauth-passphrase-1"
            env_recv[secret_var] = (
                "bridge-peerauth-passphrase-2"
                if wrong_passphrase
                else "bridge-peerauth-passphrase-1"
            )
            env_sender[key_var] = sender_hex_key_out["private_key"]

            peers: list[Peer] = []
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, \
                    ExitStack() as reservations:
                sink.bind(("127.0.0.1", 0))
                sink.settimeout(5)
                output_port = int(sink.getsockname()[1])
                input_res = reserve_port(reservations)
                srt_res = reserve_port(reservations)
                input_port = input_res.getsockname()[1]
                srt_port = srt_res.getsockname()[1]

                common = [
                    "--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                    "--latency-ms", "40", "--stats-interval-ms", "200",
                    "--input-idle-ms", "400", "--connect-timeout-ms", "3000",
                    "--peer-auth", mode,
                ]
                if mode == "hybrid-psk":
                    common += ["--passphrase-env", secret_var]

                if use_env_key_for_sender:
                    sender_cred = [
                        "--peer-auth-key-env", key_var,
                        "--peer-auth-trusted-file", str(caller_multi_trusted),
                    ]
                    sender_pub_hex = sender_hex_key_out["public_key"]
                    recv_trusted = root / "decoy.pub" if untrusted_peer else listener_single_trusted
                else:
                    sender_cred = [
                        "--peer-auth-key-file", str(sender_key),
                        "--peer-auth-trusted-file", str(recv_pub),
                    ]
                    sender_pub_hex = sender_meta["public_key"]
                    recv_trusted = root / "decoy.pub" if untrusted_peer else sender_pub
                recv_cred = [
                    "--peer-auth-key-file", str(recv_key),
                    "--peer-auth-trusted-file", str(recv_trusted),
                ]

                sender_cmd = [
                    str(demo), "send", "--udp-port", str(input_port),
                    "--srt-mode", "listener" if reverse else "caller",
                    *common, *sender_cred,
                ]
                recv_cmd = [
                    str(demo), "receive", "--udp-port", str(output_port),
                    "--srt-mode", "caller" if reverse else "listener",
                    *common, *recv_cred,
                ]
                try:
                    input_res.close()
                    if reverse:
                        srt_res.close()
                    sender = Peer(sender_cmd, env_sender)
                    peers.append(sender)
                    sender.wait_for("INPUT RESERVED")
                    sender.wait_for("READY" if reverse else "CONNECTING")
                    if not reverse:
                        srt_res.close()
                    receiver = Peer(recv_cmd, env_recv)
                    peers.append(receiver)
                    if wrong_passphrase or untrusted_peer:
                        if not reverse:
                            receiver.wait_for("READY")
                        caller = receiver if reverse else sender
                        if caller.process.wait(timeout=8) == 0:
                            raise AssertionError("unauthenticated peer-auth peer was not rejected")
                        return
                    s_conn = sender.wait_for("CONNECTED")
                    r_conn = receiver.wait_for("CONNECTED")
                    assert f"peer_auth={mode}" in s_conn.split(), s_conn
                    assert f"peer_auth={mode}" in r_conn.split(), r_conn
                    for line in (s_conn, r_conn):
                        assert "peer_verified=true" in line.split()
                        assert "peer_key" not in line and sender_pub_hex not in line
                        assert recv_meta["public_key"] not in line
                    for index in range(12):
                        pkt = (b"\x47" + bytes([index]) * 187) * 7
                        source.sendto(pkt, ("127.0.0.1", input_port))
                        actual = sink.recv(65536)
                        if actual != pkt:
                            raise AssertionError(f"peer-auth payload mismatch at {index}")
                finally:
                    close_peers(peers)

        run_case("hybrid-psk", reverse=False)
        run_case("hybrid-psk", reverse=True)
        run_case("passwordless", reverse=False, use_env_key_for_sender=True)
        run_case("hybrid-psk", reverse=False, wrong_passphrase=True)
        run_case("passwordless", reverse=False, use_env_key_for_sender=True, untrusted_peer=True)


def check_v2_rejection(caller: Peer, listener: Peer) -> None:
    # Both negative cases silently discard setup before admission. Require
    # SRT_ENOSERVER / SRT_REJ_TIMEOUT and no publication on either endpoint.
    reason = "SRT connection setup failed, reject_reason=16"
    expected = f"DISCONNECTED generation=0 srt_error=1001 reason={reason}"
    lines = [line.strip() for line in caller.lines]
    if (caller.process.returncode != 1 or expected not in lines
            or f"ERROR {reason}" not in lines):
        raise AssertionError(
            f"unexpected v2 setup failure (exit={caller.process.returncode}): {lines}"
        )
    for peer in (caller, listener):
        if peer.reader.is_alive() or any(line.startswith("CONNECTED") for line in peer.lines):
            raise AssertionError(f"v2 rejection did not cleanly precede admission: {peer.lines}")


def run_peer_auth_v2_bridge(demo: Path, keygen: Path) -> None:
    """Exercise PEERAUTH v2-KEM suites end-to-end through srt_udp_bridge."""
    for mode in ("v2-x25519-mlkem768", "v2-p384-mlkem1024"):
        for extra in (
            ["--arq-first"],
            ["--packet-filter", "fec,cols:8,rows:8,layout:even,arq:always"],
        ):
            result = subprocess.run(
                [str(demo), "send", "--udp-port", "5001", "--srt-port", "9000",
                 "--peer-auth", mode, "--peer-auth-key-file", "unused.key",
                 "--peer-auth-trusted-file", "unused.pub", *extra],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 1 or "peer-auth v2 does not support" not in result.stderr:
                raise AssertionError(f"expected v2 FEC option rejection: {result.stderr}")
        for size in (31, 65):
            result = subprocess.run(
                [str(demo), "receive", "--udp-port", "5000", "--srt-port", "9000",
                 "--peer-auth", mode, "--peer-auth-key-file", "unused.key",
                 "--peer-auth-trusted-file", "unused.pub",
                 "--passphrase-env", "ROBOTWEAX_BRIDGE_V2_PSK"],
                env={**os.environ, "ROBOTWEAX_BRIDGE_V2_PSK": "x" * size},
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 1 or "32..64 bytes" not in result.stderr:
                raise AssertionError(f"expected v2 PSK size rejection: {result.stderr}")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        def run_v2_case(
            suite_cli: str,
            bridge_mode: str,
            *,
            reverse: bool = False,
            with_psk: bool = False,
            wrong_psk: bool = False,
            untrusted_peer: bool = False,
            use_env_key_for_sender: bool = False,
        ) -> None:
            tag = f"{suite_cli}_{int(reverse)}_{int(with_psk)}_{int(wrong_psk)}_{int(untrusted_peer)}"
            s_key = root / f"{tag}_s.key"
            s_pub = root / f"{tag}_s.pub"
            r_key = root / f"{tag}_r.key"
            r_pub = root / f"{tag}_r.pub"
            d_key = root / f"{tag}_d.key"
            d_pub = root / f"{tag}_d.pub"

            s_meta = json.loads(
                subprocess.run(
                    [str(keygen), "generate", "--suite", suite_cli,
                     "--key-out", str(s_key), "--pub-out", str(s_pub), "--json"],
                    check=True, capture_output=True, text=True, timeout=10,
                ).stdout
            )
            r_meta = json.loads(
                subprocess.run(
                    [str(keygen), "generate", "--suite", suite_cli,
                     "--key-out", str(r_key), "--pub-out", str(r_pub), "--json"],
                    check=True, capture_output=True, text=True, timeout=10,
                ).stdout
            )
            subprocess.run(
                [str(keygen), "generate", "--suite", suite_cli,
                 "--key-out", str(d_key), "--pub-out", str(d_pub), "--json"],
                check=True, capture_output=True, text=True, timeout=10,
            )

            env_sender = os.environ.copy()
            env_recv = os.environ.copy()
            secret_var = "ROBOTWEAX_BRIDGE_V2_PSK"
            key_var = "ROBOTWEAX_BRIDGE_V2_KEY"
            if with_psk:
                env_sender[secret_var] = "bridge-peerauth-v2-hybrid-psk-secret-1"
                env_recv[secret_var] = (
                    "bridge-peerauth-v2-hybrid-psk-secret-2"
                    if wrong_psk
                    else "bridge-peerauth-v2-hybrid-psk-secret-1"
                )
            if use_env_key_for_sender:
                env_sender[key_var] = s_key.read_bytes().hex()

            peers: list[Peer] = []
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, \
                    ExitStack() as reservations:
                sink.bind(("127.0.0.1", 0))
                sink.settimeout(5)
                output_port = int(sink.getsockname()[1])
                input_res = reserve_port(reservations)
                srt_res = reserve_port(reservations)
                input_port = input_res.getsockname()[1]
                srt_port = srt_res.getsockname()[1]

                common = [
                    "--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                    "--latency-ms", "40", "--stats-interval-ms", "200",
                    "--input-idle-ms", "400", "--connect-timeout-ms", "3000",
                    "--peer-auth", bridge_mode,
                ]
                if with_psk:
                    common += ["--passphrase-env", secret_var]

                sender_cred = (
                    ["--peer-auth-key-env", key_var,
                     "--peer-auth-trusted-file", str(r_pub)]
                    if use_env_key_for_sender
                    else ["--peer-auth-key-file", str(s_key),
                          "--peer-auth-trusted-file", str(r_pub)]
                )
                recv_trusted = d_pub if untrusted_peer else s_pub
                recv_cred = [
                    "--peer-auth-key-file", str(r_key),
                    "--peer-auth-trusted-file", str(recv_trusted),
                ]
                sender_cmd = [
                    str(demo), "send", "--udp-port", str(input_port),
                    "--srt-mode", "listener" if reverse else "caller",
                    *common, *sender_cred,
                ]
                recv_cmd = [
                    str(demo), "receive", "--udp-port", str(output_port),
                    "--srt-mode", "caller" if reverse else "listener",
                    *common, *recv_cred,
                ]
                try:
                    input_res.close()
                    if reverse:
                        srt_res.close()
                    sender = Peer(sender_cmd, env_sender)
                    peers.append(sender)
                    sender.wait_for("INPUT RESERVED")
                    sender.wait_for("READY" if reverse else "CONNECTING")
                    if not reverse:
                        srt_res.close()
                    receiver = Peer(recv_cmd, env_recv)
                    peers.append(receiver)
                    if wrong_psk or untrusted_peer:
                        if not reverse:
                            receiver.wait_for("READY")
                        caller = receiver if reverse else sender
                        listener = sender if reverse else receiver
                        caller.process.wait(timeout=8)
                        if listener.process.poll() is not None:
                            raise AssertionError(f"listener exited during rejection: {listener.lines}")
                    else:
                        s_conn = sender.wait_for("CONNECTED")
                        r_conn = receiver.wait_for("CONNECTED")
                        if f"peer_auth={bridge_mode}" not in s_conn.split():
                            raise AssertionError(f"missing peer_auth in sender: {s_conn}")
                        if f"peer_auth={bridge_mode}" not in r_conn.split():
                            raise AssertionError(f"missing peer_auth in receiver: {r_conn}")
                        for line in (s_conn, r_conn):
                            if ("peer_verified=true" not in line.split() or "peer_key" in line
                                    or any(m["key_id"] in line for m in (r_meta, s_meta))):
                                raise AssertionError("missing verification or exposed peer ID")
                        for index in range(10):
                            pkt = (b"\x47" + bytes([index]) * 187) * 7
                            source.sendto(pkt, ("127.0.0.1", input_port))
                            actual = sink.recv(65536)
                            if actual != pkt:
                                raise AssertionError(f"v2 payload mismatch at {index}")
                finally:
                    close_peers(peers)
                if wrong_psk or untrusted_peer:
                    check_v2_rejection(caller, listener)

        run_v2_case("x25519-mlkem768", "v2-x25519-mlkem768", reverse=False)
        run_v2_case("x25519-mlkem768", "v2-x25519-mlkem768", reverse=True, use_env_key_for_sender=True)
        run_v2_case("p384-mlkem1024", "v2-p384-mlkem1024", reverse=False, with_psk=True)
        run_v2_case("p384-mlkem1024", "v2-p384-mlkem1024", reverse=False, with_psk=True, wrong_psk=True)
        run_v2_case("x25519-mlkem768", "v2-x25519-mlkem768", reverse=False, untrusted_peer=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", type=Path, required=True)
    parser.add_argument("--keygen", type=Path)
    parser.add_argument("--arq-first-only", action="store_true")
    parser.add_argument("--rtp-only", action="store_true")
    parser.add_argument("--peer-auth-only", action="store_true")
    parser.add_argument("--peer-auth-v2-only", action="store_true")
    args = parser.parse_args()
    demo = args.demo.resolve()
    if args.peer_auth_v2_only:
        if args.keygen is None:
            raise SystemExit("--peer-auth-v2-only requires --keygen")
        run_peer_auth_v2_bridge(demo, args.keygen.resolve())
        print("PASS peer-auth v2 bridge: X25519+ML-KEM-768, P-384+ML-KEM-1024 + PSK, reverse, key-env, wrong PSK & untrusted key rejection")
        return
    if args.peer_auth_only:
        if args.keygen is None:
            raise SystemExit("--peer-auth-only requires --keygen")
        run_peer_auth_bridge(demo, args.keygen.resolve())
        print("PASS peer-auth bridge: hybrid-psk, passwordless, multi-pin hex, key-env, wrong passphrase & untrusted key rejection")
        return
    if args.rtp_only:
        run_rtp_bridge(demo, ts_pkts=7, payload_size=1328, dont_fragment=True)
        run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, dont_fragment=False)
        for bad in (
            b"\x40\x21" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,  # V=1
            b"\x80\x60" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,  # PT=96
            b"\x80\x21" + b"\x00" * 10 + b"\x00" * 188,            # bad sync
            b"\x80\x21" + b"\x00" * 10 + (b"\x47" + b"\x00" * 187) * 7,  # >1140
        ):
            run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, invalid=bad)
        print("PASS RTP bridge: 1328 B (7 TS + DF), 1140 B (6 TS), invalid RTP rejection")
        return
    if args.arq_first_only:
        for reverse, encrypted in ((False, False), (True, False), (False, True)):
            run_bridge(demo, reverse=reverse, encrypted=encrypted, arq_first=True)
        print("PASS ARQ-first bridge: exact datagrams, Caller/Listener senders and AES-CTR")
        return
    help_result = subprocess.run([str(demo), "--help"], capture_output=True, timeout=5)
    assert help_result.returncode == 0
    invalid_cli = subprocess.run(
        [str(demo), "send", "--udp-port", "0", "--srt-port", "9000"],
        capture_output=True, timeout=5,
    )
    assert invalid_cli.returncode == 1
    for extra in (["--passphrase-env", ""],
                  ["--passphrase-env", "ROBOTWEAX_UNSET_TEST_SECRET"],
                  ["--srt-mode", "rendezvous"],
                  ["--srt-mode", "unknown"],
                  ["--srt-local-port", "9001"],
                  ["--srt-bind-host", "127.0.0.1"],
                  ["--srt-mode", "rendezvous", "--srt-local-port", "9001",
                   "--stream-id", "not-supported-in-rendezvous"],
                  ["--udp-interface", "127.0.0.1"],
                  ["--udp-host", "239.1.2.3", "--udp-ttl", "2"],
                  ["--reconnect", "maybe"],
                  ["--stats-interval-ms", "0"],
                  ["--payload-format", "bogus"],
                  ["--payload-size", "1328"],
                  ["--payload-format", "rtp", "--payload-size", "199"],
                  ["--payload-format", "rtp", "--payload-size", "1457"]):
        environment = os.environ.copy()
        environment.pop("ROBOTWEAX_UNSET_TEST_SECRET", None)
        rejected = subprocess.run(
            [str(demo), "send", "--udp-port", str(free_port(set())),
             "--srt-port", "9000", *extra],
            capture_output=True, timeout=5, env=environment,
        )
        assert rejected.returncode == 1, extra
    run_setup_shutdown(demo)
    run_input_reservation(demo)
    for reverse, encrypted in ((False, False), (True, False), (False, True)):
        run_bridge(demo, reverse=reverse, encrypted=encrypted)
    for reverse in (False, True):
        for encrypted in (False, True):
            run_bridge(demo, reverse=reverse, encrypted=encrypted, rendezvous=True)
    for invalid in (b"", b"not MPEG-TS", b"\x00" * 188,
                    (b"\x47" + b"\x00" * 187) * 8):
        run_bridge(demo, invalid=invalid)
    run_bridge(demo, multicast=True)
    for reverse in (False, True):
        for restart_sender in (False, True):
            run_bridge(demo, reverse=reverse, restart_sender=restart_sender)
    for restart_sender in (False, True):
        run_bridge(demo, rendezvous=True, restart_sender=restart_sender)
    run_failure_policy(demo)
    run_setup_drop(demo)
    run_rtp_bridge(demo, ts_pkts=7, payload_size=1328, dont_fragment=True)
    run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, dont_fragment=False)
    for bad_rtp in (
        b"\x40\x21" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,
        b"\x80\x60" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,
        b"\x80\x21" + b"\x00" * 10 + b"\x00" * 188,
        b"\x80\x21" + b"\x00" * 10 + (b"\x47" + b"\x00" * 187) * 7,
    ):
        run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, invalid=bad_rtp)
    print("PASS UDP->SRT->UDP: exact datagrams, RTP (1140/1328 B + DF), all SRT roles, AES-CTR, multicast, stats, reconnect, invalid payload rejection")


if __name__ == "__main__":
    main()
