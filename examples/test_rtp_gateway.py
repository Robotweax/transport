#!/usr/bin/env python3
"""Public-API dual-path RTP-over-SRT gateway loopback, PeerAuth, IPv6, and interop tests."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from test_udp_bridge import end_after_handshake


def make_rtp_ts(ssrc: int, seq: int, ts: int, ts_pkts: int = 7) -> bytes:
    hdr = struct.pack("!BBHII", 0x80, 33, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc & 0xFFFFFFFF)
    body = bytearray(ts_pkts * 188)
    for i in range(ts_pkts):
        off = i * 188
        body[off] = 0x47
        body[off + 1] = (seq >> 8) & 0xFF
        body[off + 2] = seq & 0xFF
        body[off + 3] = i & 0xFF
    return hdr + bytes(body)


def free_udp_port(family: int, bind_host: str, excluded: set[int]) -> int:
    for _ in range(40):
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.bind((bind_host, 0))
            port = int(s.getsockname()[1])
            if port not in excluded:
                excluded.add(port)
                return port
    raise RuntimeError(f"cannot allocate free UDP port on {bind_host}")


def ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


class GatewayProc:
    def __init__(self, cmd: list[str], env: dict[str, str]) -> None:
        self.cmd = cmd
        self.console_break = os.name == "nt"
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if self.console_break else 0),
        )
        self._cond = threading.Condition()
        self.stdout_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._stdout_eof = False
        self._stderr_eof = False
        self._stdout_consumed: set[int] = set()
        self._stderr_consumed: set[int] = set()
        self._t_out = threading.Thread(
            target=self._reader, args=(self.proc.stdout, False),
            daemon=True,
        )
        self._t_err = threading.Thread(
            target=self._reader, args=(self.proc.stderr, True),
            daemon=True,
        )
        self._t_out.start()
        self._t_err.start()

    def _reader(self, stream, is_stderr: bool) -> None:
        assert stream is not None
        for line in stream:
            with self._cond:
                if is_stderr:
                    self.stderr_lines.append(line)
                else:
                    self.stdout_lines.append(line)
                self._cond.notify_all()
        with self._cond:
            if is_stderr:
                self._stderr_eof = True
            else:
                self._stdout_eof = True
            self._cond.notify_all()

    def wait_event(self, event_name: str, *, leg: int | None = None,
                   from_stderr: bool = False, timeout: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                lines = self.stderr_lines if from_stderr else self.stdout_lines
                consumed = self._stderr_consumed if from_stderr else self._stdout_consumed
                eof = self._stderr_eof if from_stderr else self._stdout_eof
                for idx, line in enumerate(lines):
                    if idx in consumed:
                        continue
                    line_s = line.strip()
                    if not line_s.startswith("{"):
                        continue
                    try:
                        obj = json.loads(line_s)
                    except json.JSONDecodeError:
                        continue
                    if obj.get("event") != event_name:
                        continue
                    if leg is not None and obj.get("leg") != leg:
                        continue
                    consumed.add(idx)
                    return obj
                remaining = deadline - time.monotonic()
                if eof or remaining <= 0:
                    break
                self._cond.wait(timeout=min(remaining, 0.2))
            stdout_dump = "".join(self.stdout_lines)
            stderr_dump = "".join(self.stderr_lines)
        raise AssertionError(
            f"timed out waiting for event={event_name} leg={leg} stderr={from_stderr}\n"
            f"cmd={self.cmd}\n"
            f"rc={self.proc.poll()}\n"
            f"STDOUT:\n{stdout_dump}\n"
            f"STDERR:\n{stderr_dump}"
        )

    def stop_and_complete(self) -> tuple[int, dict]:
        if self.proc.poll() is None:
            if self.console_break:
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.proc.terminate()
        try:
            rc = self.proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait(timeout=5)
            raise AssertionError("gateway failed to stop cleanly")
        finally:
            self._t_out.join(timeout=2)
            self._t_err.join(timeout=2)
        for line in reversed(self.stdout_lines):
            s = line.strip()
            if s.startswith("{"):
                obj = json.loads(s)
                if obj.get("event") == "complete":
                    return rc, obj
        raise AssertionError(
            f"missing complete event (rc={rc})\n"
            f"STDOUT:\n{''.join(self.stdout_lines)}\n"
            f"STDERR:\n{''.join(self.stderr_lines)}"
        )

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self._t_out.join(timeout=2)
        self._t_err.join(timeout=2)


def run_dual_transfer(
    tx_bin: Path,
    rx_bin: Path,
    *,
    ts_pkts: int,
    payload_size: int,
    pkt_count: int = 120,
    start_seq: int = 100,
    playout_mode: str = "rtp-ts",
    playout_delay_ms: int = 60,
    hold_ms: int = 120,
    strategy: str = "merge",
    expect_duplicates: bool | None = None,
    leg_a_v6: bool = False,
    leg_b_v6: bool = False,
    udp_v6: bool = False,
    extra_tx: list[str] | None = None,
    extra_rx: list[str] | None = None,
    env_tx: dict[str, str] | None = None,
    env_rx: dict[str, str] | None = None,
    expect_both_connected: bool = True,
    prom_file: Path | None = None,
) -> tuple[dict, dict, list[float]]:
    used: set[int] = set()
    udp_fam = socket.AF_INET6 if udp_v6 else socket.AF_INET
    udp_host = "::1" if udp_v6 else "127.0.0.1"
    udp_in_port = free_udp_port(udp_fam, udp_host, used)
    udp_out_port = free_udp_port(udp_fam, udp_host, used)

    fam_a = socket.AF_INET6 if leg_a_v6 else socket.AF_INET
    host_a = "[::1]" if leg_a_v6 else "127.0.0.1"
    port_a = free_udp_port(fam_a, "::1" if leg_a_v6 else "127.0.0.1", used)

    fam_b = socket.AF_INET6 if leg_b_v6 else socket.AF_INET
    host_b = "[::1]" if leg_b_v6 else "127.0.0.1"
    port_b = free_udp_port(fam_b, "::1" if leg_b_v6 else "127.0.0.1", used)

    udp_in_arg = f"[{udp_host}]:{udp_in_port}" if udp_v6 else f"{udp_host}:{udp_in_port}"
    udp_out_arg = f"[{udp_host}]:{udp_out_port}" if udp_v6 else f"{udp_host}:{udp_out_port}"

    rx_cmd = [
        str(rx_bin), "rx",
        "--udp-out", udp_out_arg,
        "--leg-a", f"listener:{host_a}:{port_a}",
        "--leg-b", f"listener:{host_b}:{port_b}",
        "--payload-size", str(payload_size),
        "--latency-ms", "60",
        "--strategy", strategy,
        "--playout-mode", playout_mode,
        "--playout-delay-ms", str(playout_delay_ms),
        "--hold-ms", str(hold_ms),
        "--max-window-pkts", "1024",
        "--strict-mpegts",
        "--stats-interval-ms", "0",
    ]
    if prom_file is not None:
        rx_cmd += ["--prom-file", str(prom_file)]
    if extra_rx:
        rx_cmd += extra_rx

    tx_cmd = [
        str(tx_bin), "tx",
        "--udp-in", udp_in_arg,
        "--leg-a", f"caller:{host_a}:{port_a}",
        "--leg-b", f"caller:{host_b}:{port_b}",
        "--payload-size", str(payload_size),
        "--latency-ms", "60",
        "--strict-mpegts",
        "--stats-interval-ms", "0",
    ]
    if extra_tx:
        tx_cmd += extra_tx

    sink = socket.socket(udp_fam, socket.SOCK_DGRAM)
    sink.bind((udp_host, udp_out_port))
    sink.settimeout(5.0)
    src = socket.socket(udp_fam, socket.SOCK_DGRAM)

    rx = GatewayProc(rx_cmd, env_rx or os.environ.copy())
    tx: GatewayProc | None = None
    try:
        rx.wait_event("ready")
        rx.wait_event("leg_listening", leg=0)
        rx.wait_event("leg_listening", leg=1)
        tx = GatewayProc(tx_cmd, env_tx or os.environ.copy())
        tx.wait_event("ready")
        tx_conn_a = tx.wait_event("leg_connected", leg=0)
        rx_conn_a = rx.wait_event("leg_connected", leg=0)
        if expect_both_connected:
            tx_conn_b = tx.wait_event("leg_connected", leg=1)
            rx_conn_b = rx.wait_event("leg_connected", leg=1)
            assert tx_conn_b["eff_payload"] == payload_size, tx_conn_b
            assert rx_conn_b["eff_payload"] == payload_size, rx_conn_b
        assert tx_conn_a["eff_payload"] == payload_size, tx_conn_a
        assert rx_conn_a["eff_payload"] == payload_size, rx_conn_a

        expected: list[bytes] = []
        received: list[bytes] = []
        rx_times: list[float] = []
        ssrc = 0x52570502

        def recv_loop() -> None:
            while len(received) < pkt_count:
                try:
                    data, _ = sink.recvfrom(4096)
                    rx_times.append(time.monotonic())
                    received.append(data)
                except socket.timeout:
                    break

        t_recv = threading.Thread(target=recv_loop, daemon=True)
        t_recv.start()

        # Pace at 2 ms / 180 ticks (90 kHz) so rtp-ts playout spacing is clear.
        t0 = time.monotonic()
        for i in range(pkt_count):
            pkt = make_rtp_ts(ssrc, start_seq + i, 90000 + i * 180, ts_pkts)
            expected.append(pkt)
            target = t0 + i * 0.002
            rem = target - time.monotonic()
            if rem > 0:
                time.sleep(rem)
            src.sendto(pkt, (udp_host, udp_in_port))

        t_recv.join(timeout=6.0)
        time.sleep(0.15)

        tx_rc, tx_done = tx.stop_and_complete()
        rx_rc, rx_done = rx.stop_and_complete()
        assert tx_rc == 0, (tx_rc, tx_done)
        assert rx_rc == 0, (rx_rc, rx_done)
        for proc, cmd, role, done in ((tx, tx_cmd, "tx", tx_done), (rx, rx_cmd, "rx", rx_done)):
            if "--peer-auth" not in cmd:
                continue
            profile = cmd[cmd.index("--peer-auth") + 1]
            suite = {"v2-p384-mlkem1024": "0x0003",
                     "v2-x25519-mlkem768": "0x0002"}.get(profile, "off")
            sessions = []
            for line in proc.stdout_lines:
                if "peer_key" in line:
                    raise AssertionError("identity present in gateway output")
                event = json.loads(line)
                if event["event"] == "peer_session":
                    sessions.append(event)
            connected = [r for r in sessions if r["state"] == "connected"]
            assert {r["leg"] for r in connected} == ({0, 1} if expect_both_connected else {0})
            for record in sessions:
                assert record["role"] == role and record["required_profile"] == profile
                if record["state"] == "connected":
                    assert record["connected_suite"] == suite
                    assert record["peer_verified"] is True and record["acp1_active"] is True
                else:
                    assert record["connected_suite"] == "unknown"
                    assert record["peer_verified"] is record["acp1_active"] is None
            for name in ("leg_a", "leg_b"):
                snap = done[name]["srt"] if role == "tx" else done[name]
                if not snap["connected"]:
                    assert snap["peer_verified"] is snap["acp1_active"] is None
        assert len(received) == pkt_count, (
            f"expected {pkt_count} pkts, got {len(received)}; rx_done={rx_done}"
        )
        assert received == expected, "payload mismatch on received RTP stream"

        merge = rx_done["merge"]
        assert merge["emitted_total"] == pkt_count, merge
        assert merge["missing_skipped_total"] == 0, merge
        assert merge["payload_conflict_count"] == 0, merge
        want_dups = (expect_both_connected and strategy == "merge") if expect_duplicates is None else expect_duplicates
        if want_dups:
            assert merge["duplicates_suppressed"] == pkt_count, merge
        elif strategy == "stripe":
            assert merge["duplicates_suppressed"] == 0, merge
            assert merge["merge_recovered_from_a"] == 0, merge
            assert merge["merge_recovered_from_b"] == 0, merge
        return tx_done, rx_done, rx_times
    except Exception:
        if tx is not None:
            tx.kill()
        rx.kill()
        raise
    finally:
        sink.close()
        src.close()


def run_cli_validation_checks(gateway: Path) -> None:
    def expect_fail(args: list[str], substr: str = "") -> None:
        r = subprocess.run(
            [str(gateway), *args], capture_output=True, text=True, timeout=5
        )
        assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
        if substr:
            assert substr in r.stderr, (substr, r.stderr)

    # --hold-ms < --playout-delay-ms in rtp-ts mode must fail closed
    expect_fail([
        "rx", "--udp-out", "127.0.0.1:5004", "--leg-a", "listener:127.0.0.1:19001",
        "--playout-mode", "rtp-ts", "--playout-delay-ms", "300", "--hold-ms", "150",
    ], "--hold-ms must be >=")
    # invalid playout mode
    expect_fail([
        "rx", "--udp-out", "127.0.0.1:5004", "--leg-a", "listener:127.0.0.1:19001",
        "--playout-mode", "bogus",
    ], "--playout-mode")
    # IPv4/IPv6 bind family mismatch
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--bind-a", "::1",
    ], "address family")
    # IPv6 payload ceiling (1437 > 1436)
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:[::1]:19001",
        "--payload-size", "1437",
    ], "exceeds ceiling")
    # Phase B CLI validation: weighted-split requires --leg-b, weights require weighted-split, --tsbpd / --msgttl-ms bounds
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--tx-mode", "weighted-split",
    ], "requires --leg-b")
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--leg-b", "caller:127.0.0.1:19002", "--weight-a", "70",
    ], "require --tx-mode weighted-split")
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--tsbpd", "bogus",
    ], "--tsbpd")
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--msgttl-ms", "-2",
    ], "--msgttl-ms")
    expect_fail([
        "tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
        "--tsbpd", "off", "--crypto", "gcm", "--passphrase-env", "RW_UNUSED",
    ], "incompatible with AES-GCM")


def run_dead_leg_checks(gateway: Path) -> None:
    # A listener that cannot bind (192.0.2.1 is TEST-NET-1, never local) is a
    # startup error: the gateway must exit 2, not stay "ready" without a leg.
    used: set[int] = set()
    udp_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
    for mode, udp_opt in (("rx", "--udp-out"), ("tx", "--udp-in")):
        r = subprocess.run(
            [str(gateway), mode, udp_opt, f"127.0.0.1:{udp_port}",
             "--leg-a", "listener:192.0.2.1:19001", "--stats-interval-ms", "0"],
            capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 2, (mode, r.returncode, r.stdout, r.stderr)
        assert "leg_listen_error" in r.stderr, (mode, r.stderr)

    # With --reconnect off the gateway ends once its only leg has given up.
    srt_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
    for mode, udp_opt in (("rx", "--udp-out"), ("tx", "--udp-in")):
        r = subprocess.run(
            [str(gateway), mode, udp_opt, f"127.0.0.1:{udp_port}",
             "--leg-a", f"caller:127.0.0.1:{srt_port}", "--reconnect", "off",
             "--conn-timeout-ms", "300", "--stats-interval-ms", "0"],
            capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 0, (mode, r.returncode, r.stdout, r.stderr)
        assert '"event":"complete"' in r.stdout, (mode, r.stdout)


def run_tx_disconnect_snapshot(gateway: Path) -> None:
    """A TX leg that lost its peer must not keep reporting that peer's readings."""
    used: set[int] = set()
    udp_in = free_udp_port(socket.AF_INET, "127.0.0.1", used)
    udp_out = free_udp_port(socket.AF_INET, "127.0.0.1", used)
    srt_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
    # A 1 ms interval reports in the same pass that sees the send failure,
    # before the leg manager's 20 ms poll has cleared the leg.
    tx = GatewayProc([str(gateway), "tx", "--udp-in", f"127.0.0.1:{udp_in}",
                      "--leg-a", f"caller:127.0.0.1:{srt_port}", "--strict-mpegts",
                      "--reconnect-delay-ms", "100", "--stats-interval-ms", "1"],
                     os.environ.copy())
    rx: GatewayProc | None = None
    feeding = threading.Event()
    feeding.set()

    def feed() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as src:
            seq = 0
            while feeding.is_set():
                src.sendto(make_rtp_ts(0x52570503, seq, 90000 + seq * 90), ("127.0.0.1", udp_in))
                seq += 1
                time.sleep(0.001)

    feeder = threading.Thread(target=feed, daemon=True)
    try:
        tx.wait_event("ready")
        feeder.start()
        for _ in range(3):
            rx = GatewayProc([str(gateway), "rx", "--udp-out", f"127.0.0.1:{udp_out}",
                              "--leg-a", f"listener:127.0.0.1:{srt_port}",
                              "--strict-mpegts", "--stats-interval-ms", "0"], os.environ.copy())
            tx.wait_event("leg_connected", leg=0)
            rx.wait_event("leg_connected", leg=0)
            time.sleep(0.1)
            rx.stop_and_complete()
            rx = None
            tx.wait_event("leg_disconnected", leg=0)
        feeding.clear()
        feeder.join(timeout=2)
        tx_rc, _ = tx.stop_and_complete()
        assert tx_rc == 0, tx_rc
        reports = [json.loads(line) for line in tx.stdout_lines if line.startswith("{")]
        legs = [r["leg_a"]["srt"] for r in reports if r["event"] in ("stats", "complete")]
        assert any(leg["connected"] for leg in legs), "no live TX report"
        stale = [leg for leg in legs if not leg["connected"]
                 and not (leg["peer_verified"] is leg["acp1_active"] is None)]
        assert not stale, f"{len(stale)} disconnected reports kept peer readings: {stale[0]}"
    finally:
        feeding.clear()
        if rx is not None:
            rx.kill()
        tx.kill()


def run_setup_drop(gateway: Path) -> None:
    """A peer that leaves during setup is a lost connection, not a session."""
    for mode, udp_opt, other, other_opt in (("tx", "--udp-in", "rx", "--udp-out"),
                                            ("rx", "--udp-out", "tx", "--udp-in")):
        used: set[int] = set()
        udp_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        other_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        srt_port = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        listener = GatewayProc([str(gateway), mode, udp_opt, f"127.0.0.1:{udp_port}",
                                "--leg-a", f"listener:127.0.0.1:{srt_port}",
                                "--reconnect-delay-ms", "100", "--stats-interval-ms", "0"],
                               os.environ.copy())
        callers: list[GatewayProc] = []

        def call(port: int) -> GatewayProc:
            callers.append(GatewayProc(
                [str(gateway), other, other_opt, f"127.0.0.1:{other_port}",
                 "--leg-a", f"caller:127.0.0.1:{port}", "--stats-interval-ms", "0"],
                os.environ.copy()))
            return callers[-1]

        def sessions(start: int = 0) -> list[dict]:
            return [json.loads(line) for line in list(listener.stdout_lines)[start:]
                    if '"event":"peer_session"' in line]

        try:
            listener.wait_event("leg_listening", leg=0)
            for _ in range(3):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
                    relay.bind(("127.0.0.1", 0))
                    leaver = call(relay.getsockname()[1])
                    end_after_handshake(relay, ("127.0.0.1", srt_port))
                leaver.kill()
                time.sleep(0.3)
            # Only a session that starts from here on is known to be live.
            mark = len(listener.stdout_lines)
            call(srt_port).wait_event("leg_connected", leg=0)
            deadline = time.monotonic() + 10
            while not any(s["state"] == "connected" for s in sessions(mark)):
                assert time.monotonic() < deadline, (mode, "no live session", sessions())
                time.sleep(0.01)
            published = [s["connected_suite"] for s in sessions() if s["state"] == "connected"]
            # Every published session must carry the live session's observation.
            assert set(published) == {published[-1]}, (mode, published)
        finally:
            for proc in (*callers, listener):
                proc.kill()


def run_loopback_suite(gateway: Path) -> None:
    run_cli_validation_checks(gateway)
    run_dead_leg_checks(gateway)
    run_tx_disconnect_snapshot(gateway)
    run_setup_drop(gateway)

    with tempfile.TemporaryDirectory() as tmp:
        prom = Path(tmp) / "rx.prom"
        # 1. Default rtp-ts mode, 7-TS 1328 B, per-leg asymmetric latencies
        _, rx_done, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=120,
            playout_mode="rtp-ts", playout_delay_ms=100, hold_ms=150,
            extra_rx=["--latency-a-ms", "50", "--latency-b-ms", "100"],
            extra_tx=["--latency-a-ms", "50", "--latency-b-ms", "100",
                      "--maxbw-a", "6000000", "--maxbw-b", "6000000"],
            prom_file=prom,
        )
        assert rx_done["merge"]["playout_mode"] == "rtp-ts", rx_done
        prom_txt = prom.read_text(encoding="ascii")
        assert "rtp_srt_gw_rx_emitted_packets_total 120" in prom_txt, prom_txt
        assert "rtp_srt_gw_rx_inter_emit_spacing_p99_ms" in prom_txt, prom_txt

        # 2. Immediate regression mode, 6-TS 1140 B, AES-CTR-256
        env = os.environ.copy()
        env["RW_RTP_GW_PASS"] = "rtp-gateway-ctr-test-secret"
        _, rx_ctr, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=6, payload_size=1140, pkt_count=100,
            playout_mode="immediate", playout_delay_ms=0, hold_ms=120,
            extra_tx=["--passphrase-env", "RW_RTP_GW_PASS", "--crypto-mode", "ctr"],
            extra_rx=["--passphrase-env", "RW_RTP_GW_PASS", "--crypto-mode", "ctr"],
            env_tx=env, env_rx=env,
        )
        assert rx_ctr["merge"]["playout_mode"] == "immediate", rx_ctr

        # 3. IPv6 + mixed IPv4/IPv6 dual-leg (if host supports ::1)
        if ipv6_loopback_available():
            run_dual_transfer(
                gateway, gateway,
                ts_pkts=6, payload_size=1140, pkt_count=80,
                playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
                leg_a_v6=True, leg_b_v6=True, udp_v6=True,
            )
            run_dual_transfer(
                gateway, gateway,
                ts_pkts=7, payload_size=1328, pkt_count=80,
                playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
                leg_a_v6=False, leg_b_v6=True, udp_v6=False,
            )

        # 4. Phase B static weighted load sharing (70/30 split + RX stripe)
        # Each packet arrives on only one leg. Allow time for the slower
        # leg's TSBPD delivery and scheduler jitter before RTP playout.
        tx_sp, rx_sp, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=100,
            strategy="stripe",
            playout_mode="rtp-ts", playout_delay_ms=200, hold_ms=250,
            extra_tx=["--tx-mode", "weighted-split", "--weight-a", "70", "--weight-b", "30"],
            extra_rx=["--latency-a-ms", "50", "--latency-b-ms", "100"],
        )
        assert tx_sp["tx_mode"] == "weighted-split", tx_sp
        assert tx_sp["leg_a"]["assigned_pkts"] == 70, tx_sp
        assert tx_sp["leg_b"]["assigned_pkts"] == 30, tx_sp
        assert rx_sp["merge"]["strategy"] == "stripe", rx_sp
        assert rx_sp["merge"]["emitted_leg_a"] == 70, rx_sp
        assert rx_sp["merge"]["emitted_leg_b"] == 30, rx_sp

        # 5. Phase B explicit Gate C lab switch: --tsbpd off --msgttl-ms 250 + weighted-split 50/50
        tx_not, rx_not, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=80,
            strategy="stripe",
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=140,
            extra_tx=["--tx-mode", "weighted-split", "--tsbpd", "off", "--msgttl-ms", "250"],
            extra_rx=["--tsbpd", "off"],
        )
        assert tx_not["tsbpd"] is False and tx_not["msgttl_ms"] == 250, tx_not
        assert tx_not["leg_a"]["srt"]["tsbpd_mode"] is False, tx_not
        assert rx_not["leg_a"]["tsbpd_mode"] is False, rx_not
        assert rx_not["merge"]["emitted_leg_a"] == 40 and rx_not["merge"]["emitted_leg_b"] == 40, rx_not


def run_peer_auth_suite(gateway: Path, keygen: Path) -> None:
    def gen_pair(root: Path, name: str) -> tuple[Path, Path, dict]:
        kp = root / f"{name}.key"
        pp = root / f"{name}.pub"
        res = subprocess.run(
            [str(keygen), "generate", "--format", "raw",
             "--key-out", str(kp), "--pub-out", str(pp), "--json"],
            capture_output=True, text=True, timeout=15, check=True,
        )
        return kp, pp, json.loads(res.stdout)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tx_key, tx_pub, tx_meta = gen_pair(root, "tx")
        rx_key, rx_pub, _ = gen_pair(root, "rx")
        _, decoy_pub, decoy_meta = gen_pair(root, "decoy")

        # Validate IPv4 GCM ceiling (1441 rejected) and passwordless multi-pin listener rejected
        two_pins = root / "two_pins.hex"
        two_pins.write_text(f"{tx_meta['public_key']}\n{decoy_meta['public_key']}\n", encoding="ascii")
        for bad_args, substr in (
            (["tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
              "--payload-size", "1441", "--peer-auth", "passwordless",
              "--peer-auth-key-file", str(tx_key), "--peer-auth-trusted-file", str(rx_pub)],
             "exceeds ceiling 1440"),
            (["rx", "--udp-out", "127.0.0.1:5004", "--leg-a", "listener:127.0.0.1:19001",
              "--peer-auth", "passwordless",
              "--peer-auth-key-file", str(rx_key), "--peer-auth-trusted-file", str(two_pins)],
             "exactly one trusted peer key"),
        ):
            r = subprocess.run([str(gateway), *bad_args], capture_output=True, text=True, timeout=5)
            assert r.returncode == 1 and substr in r.stderr, (bad_args, r.returncode, r.stderr)

        # 1. Dual-leg passwordless (AES-GCM-256 + ACP1) + v0.5.2 wire pacing + DF + 16-bit seq rollover
        tx_done, rx_done, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=80, start_seq=65500,
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
            extra_tx=[
                "--peer-auth", "passwordless",
                "--peer-auth-key-file", str(tx_key),
                "--peer-auth-trusted-file", str(rx_pub),
                "--dont-fragment",
                "--maxbw", "6000000",
                "--maxbw-include-ipudp",
            ],
            extra_rx=[
                "--peer-auth", "passwordless",
                "--peer-auth-key-file", str(rx_key),
                "--peer-auth-trusted-file", str(tx_pub),
                "--dont-fragment",
            ],
        )
        assert rx_done["leg_a"]["crypto_mode"] == 2, rx_done
        assert tx_done["leg_a"]["srt"]["telemetry_available"] is True, tx_done
        assert tx_done["leg_a"]["srt"]["wire_bytes_sent"] > 0, tx_done

        # 2. Dual-leg hybrid-psk with hex key from env + 6-TS 1140 B
        env = os.environ.copy()
        env["RW_PA_PSK"] = "hybrid-psk-rtp-gateway-secret"
        env["RW_PA_TX_KEY"] = tx_key.read_bytes().hex()
        _, rx_h, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=6, payload_size=1140, pkt_count=60,
            playout_mode="rtp-ts", playout_delay_ms=60, hold_ms=100,
            extra_tx=[
                "--peer-auth", "hybrid-psk",
                "--passphrase-env", "RW_PA_PSK",
                "--peer-auth-key-env", "RW_PA_TX_KEY",
                "--peer-auth-trusted-file", str(rx_pub),
            ],
            extra_rx=[
                "--peer-auth", "hybrid-psk",
                "--passphrase-env", "RW_PA_PSK",
                "--peer-auth-key-file", str(rx_key),
                "--peer-auth-trusted-file", str(tx_pub),
            ],
            env_tx=env, env_rx=env,
        )

        # 3. Single-bad-leg auth resilience: Leg A valid, Leg B untrusted key!
        # Gateway must stay alive, alarm_auth_rejected on Leg B, and deliver 100% via Leg A.
        tx_res, rx_res, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=60,
            playout_mode="rtp-ts", playout_delay_ms=60, hold_ms=100,
            extra_tx=[
                "--peer-auth", "passwordless",
                "--peer-auth-key-file", str(tx_key),
                "--peer-auth-trusted-a", str(rx_pub),
                "--peer-auth-trusted-b", str(decoy_pub),
            ],
            extra_rx=[
                "--peer-auth", "passwordless",
                "--peer-auth-key-file", str(rx_key),
                "--peer-auth-trusted-file", str(tx_pub),
            ],
            expect_both_connected=False,
        )
        assert tx_res["leg_b"]["srt"]["auth_rejects"] >= 1, tx_res
        assert rx_res["merge"]["emitted_total"] == 60, rx_res
        assert rx_res["merge"]["duplicates_suppressed"] == 0, rx_res

        # 4. --fail-on-auth-reject exits with rc == 3 and emits alarm_auth_rejected
        used: set[int] = set()
        p_srt = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        p_in = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        p_out = free_udp_port(socket.AF_INET, "127.0.0.1", used)
        rx_p = GatewayProc([
            str(gateway), "rx",
            "--udp-out", f"127.0.0.1:{p_out}",
            "--leg-a", f"listener:127.0.0.1:{p_srt}",
            "--strategy", "single",
            "--peer-auth", "passwordless",
            "--peer-auth-key-file", str(rx_key),
            "--peer-auth-trusted-file", str(tx_pub),
            "--stats-interval-ms", "0",
        ], os.environ.copy())
        tx_p: GatewayProc | None = None
        try:
            rx_p.wait_event("ready")
            rx_p.wait_event("leg_listening", leg=0)
            tx_p = GatewayProc([
                str(gateway), "tx",
                "--udp-in", f"127.0.0.1:{p_in}",
                "--leg-a", f"caller:127.0.0.1:{p_srt}",
                "--peer-auth", "passwordless",
                "--peer-auth-key-file", str(tx_key),
                "--peer-auth-trusted-file", str(decoy_pub),
                "--fail-on-auth-reject",
                "--stats-interval-ms", "0",
            ], os.environ.copy())
            alarm = tx_p.wait_event("alarm_auth_rejected", leg=0, from_stderr=True)
            assert alarm["reject_reason"] == 11, alarm  # SRT_REJ_UNSECURE
            rc = tx_p.proc.wait(timeout=8)
            assert rc == 3, rc
        finally:
            if tx_p is not None:
                tx_p.kill()
            rx_p.kill()


def run_peer_auth_v2_suite(gateway: Path, keygen: Path) -> None:
    def gen_v2_pair(root: Path, name: str, suite_cli: str) -> tuple[Path, Path, dict]:
        kp = root / f"{name}.key"
        pp = root / f"{name}.pub"
        res = subprocess.run(
            [str(keygen), "generate", "--suite", suite_cli,
             "--key-out", str(kp), "--pub-out", str(pp), "--json"],
            capture_output=True, text=True, timeout=15, check=True,
        )
        return kp, pp, json.loads(res.stdout)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tx_k768, tx_p768, tx_m768 = gen_v2_pair(root, "tx768", "x25519-mlkem768")
        rx_k768, rx_p768, rx_m768 = gen_v2_pair(root, "rx768", "x25519-mlkem768")
        _, decoy_p768, _ = gen_v2_pair(root, "decoy768", "x25519-mlkem768")

        tx_k1024, tx_p1024, tx_m1024 = gen_v2_pair(root, "tx1024", "p384-mlkem1024")
        rx_k1024, rx_p1024, rx_m1024 = gen_v2_pair(root, "rx1024", "p384-mlkem1024")

        # Validate v2 CLI bounds: GCM ceiling (1441 rejected), CTR rejected, PSK length (31/65 rejected)
        for bad_args, extra_env, substr in (
            (["tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
              "--payload-size", "1441", "--peer-auth", "v2-x25519-mlkem768",
              "--peer-auth-key-file", str(tx_k768), "--peer-auth-trusted-file", str(rx_p768)],
             {}, "exceeds ceiling 1440"),
            (["tx", "--udp-in", "127.0.0.1:5000", "--leg-a", "caller:127.0.0.1:19001",
              "--crypto", "ctr", "--peer-auth", "v2-x25519-mlkem768",
              "--peer-auth-key-file", str(tx_k768), "--peer-auth-trusted-file", str(rx_p768)],
             {}, "--crypto-mode gcm"),
            (["rx", "--udp-out", "127.0.0.1:5004", "--leg-a", "listener:127.0.0.1:19001",
              "--peer-auth", "v2-p384-mlkem1024", "--passphrase-env", "RW_V2_BAD_PSK",
              "--peer-auth-key-file", str(rx_k1024), "--peer-auth-trusted-file", str(tx_p1024)],
             {"RW_V2_BAD_PSK": "x" * 31}, "32..64 bytes"),
            (["rx", "--udp-out", "127.0.0.1:5004", "--leg-a", "listener:127.0.0.1:19001",
              "--peer-auth", "v2-p384-mlkem1024", "--passphrase-env", "RW_V2_BAD_PSK",
              "--peer-auth-key-file", str(rx_k1024), "--peer-auth-trusted-file", str(tx_p1024)],
             {"RW_V2_BAD_PSK": "x" * 65}, "32..64 bytes"),
        ):
            r = subprocess.run(
                [str(gateway), *bad_args],
                env={**os.environ, **extra_env},
                capture_output=True, text=True, timeout=5,
            )
            assert r.returncode == 1 and substr in r.stderr, (bad_args, r.returncode, r.stderr)

        # 1. Dual-leg v2-x25519-mlkem768 (7-TS 1328 B, DF + wire pacing + 16-bit seq rollover)
        tx_done, rx_done, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=80, start_seq=65500,
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
            extra_tx=[
                "--peer-auth", "v2-x25519-mlkem768",
                "--peer-auth-key-file", str(tx_k768),
                "--peer-auth-trusted-file", str(rx_p768),
                "--dont-fragment",
                "--maxbw", "6000000",
                "--maxbw-include-ipudp",
            ],
            extra_rx=[
                "--peer-auth", "v2-x25519-mlkem768",
                "--peer-auth-key-file", str(rx_k768),
                "--peer-auth-trusted-file", str(tx_p768),
                "--dont-fragment",
            ],
        )
        assert rx_done["leg_a"]["crypto_mode"] == 2, rx_done

        # 2. Dual-leg v2-p384-mlkem1024 + optional PSK + hex key from env + 6-TS 1140 B
        env = os.environ.copy()
        env["RW_V2_PSK"] = "rtp-gateway-peerauth-v2-p384-mlkem1024-psk"
        env["RW_V2_TX_KEY"] = tx_k1024.read_bytes().hex()
        tx_1024, rx_1024, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=6, payload_size=1140, pkt_count=60,
            playout_mode="rtp-ts", playout_delay_ms=60, hold_ms=100,
            extra_tx=[
                "--peer-auth", "v2-p384-mlkem1024",
                "--passphrase-env", "RW_V2_PSK",
                "--peer-auth-key-env", "RW_V2_TX_KEY",
                "--peer-auth-trusted-file", str(rx_p1024),
            ],
            extra_rx=[
                "--peer-auth", "v2-p384-mlkem1024",
                "--passphrase-env", "RW_V2_PSK",
                "--peer-auth-key-file", str(rx_k1024),
                "--peer-auth-trusted-file", str(tx_p1024),
            ],
            env_tx=env, env_rx=env,
        )

        # 3. Single-bad-leg v2-KEM resilience: Leg A valid, Leg B untrusted pin.
        # Listener silently discards invalid v2 setup; Leg A must deliver 100%.
        tx_res, rx_res, _ = run_dual_transfer(
            gateway, gateway,
            ts_pkts=7, payload_size=1328, pkt_count=60,
            playout_mode="rtp-ts", playout_delay_ms=60, hold_ms=100,
            extra_tx=[
                "--conn-timeout-ms", "1000",
                "--peer-auth", "v2-x25519-mlkem768",
                "--peer-auth-key-file", str(tx_k768),
                "--peer-auth-trusted-a", str(rx_p768),
                "--peer-auth-trusted-b", str(decoy_p768),
            ],
            extra_rx=[
                "--peer-auth", "v2-x25519-mlkem768",
                "--peer-auth-key-file", str(rx_k768),
                "--peer-auth-trusted-file", str(tx_p768),
            ],
            expect_both_connected=False,
        )
        assert tx_res["leg_a"]["srt"]["sessions"] >= 1, tx_res
        assert tx_res["leg_b"]["srt"]["sessions"] == 0, tx_res
        assert rx_res["leg_b"]["sessions"] == 0, rx_res
        assert rx_res["merge"]["emitted_total"] == 60, rx_res
        assert rx_res["merge"]["duplicates_suppressed"] == 0, rx_res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", type=Path, help="Gateway binary path")
    ap.add_argument("--tx-bin", type=Path, help="Optional TX binary for cross-provider interop")
    ap.add_argument("--rx-bin", type=Path, help="Optional RX binary for cross-provider interop")
    ap.add_argument("--keygen", type=Path, help="robotweax_srt_peer_auth_keygen path")
    ap.add_argument("--peer-auth-only", action="store_true")
    ap.add_argument("--peer-auth-v2-only", action="store_true")
    ap.add_argument("--interop-only", action="store_true")
    args = ap.parse_args()

    if args.interop_only:
        assert args.tx_bin and args.rx_bin, "--interop-only requires --tx-bin and --rx-bin"
        run_dual_transfer(
            args.tx_bin, args.rx_bin,
            ts_pkts=7, payload_size=1328, pkt_count=100,
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
        )
        env = os.environ.copy()
        env["RW_INTEROP_PASS"] = "interop-aes-ctr-256-secret"
        run_dual_transfer(
            args.tx_bin, args.rx_bin,
            ts_pkts=6, payload_size=1140, pkt_count=100,
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=120,
            extra_tx=["--passphrase-env", "RW_INTEROP_PASS"],
            extra_rx=["--passphrase-env", "RW_INTEROP_PASS"],
            env_tx=env, env_rx=env,
        )
        # Phase B interop: static weighted-split 50/50 + stripe + --tsbpd off --msgttl-ms 250
        tx_is, rx_is, _ = run_dual_transfer(
            args.tx_bin, args.rx_bin,
            ts_pkts=7, payload_size=1328, pkt_count=80,
            strategy="stripe",
            playout_mode="rtp-ts", playout_delay_ms=80, hold_ms=140,
            extra_tx=["--tx-mode", "weighted-split", "--tsbpd", "off", "--msgttl-ms", "250"],
            extra_rx=["--tsbpd", "off"],
        )
        assert tx_is["leg_a"]["assigned_pkts"] == 40 and tx_is["leg_b"]["assigned_pkts"] == 40, tx_is
        assert rx_is["merge"]["emitted_leg_a"] == 40 and rx_is["merge"]["emitted_leg_b"] == 40, rx_is
        print("INTEROP_RTP_GATEWAY PASS")
        return 0

    assert args.gateway is not None, "--gateway is required"
    if args.peer_auth_v2_only:
        assert args.keygen is not None, "--peer-auth-v2-only requires --keygen"
        run_peer_auth_v2_suite(args.gateway, args.keygen)
        print("PEERAUTH_V2_RTP_GATEWAY PASS")
        return 0
    if args.peer_auth_only:
        assert args.keygen is not None, "--peer-auth-only requires --keygen"
        run_peer_auth_suite(args.gateway, args.keygen)
        print("PEERAUTH_RTP_GATEWAY PASS")
        return 0

    run_loopback_suite(args.gateway)
    print("LOOPBACK_RTP_GATEWAY PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
