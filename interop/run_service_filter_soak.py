"""Encrypted, paced MPEG-TS service extraction over impaired IPv4 loopback."""

import argparse
import ctypes as c
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

BITRATE = 4_000_000
MESSAGE = 7 * 188
LOOPBACK = "127.0.0.1"
SRTO_RCVTIMEO, SRTO_LATENCY, SRTO_PASSPHRASE, SRTO_PACKETFILTER = 14, 23, 26, 60


def address(port: int) -> bytes:
    family = (
        bytes([16, socket.AF_INET])
        if sys.platform == "darwin"
        else struct.pack("=H", socket.AF_INET)
    )
    return family + struct.pack("!H", port) + socket.inet_aton(LOOPBACK) + bytes(8)


def relay(udp, target, stop):
    caller = None
    original = dropped = retransmitted = 0
    udp.settimeout(0.1)
    while not stop.is_set():
        try:
            data, peer = udp.recvfrom(65535)
        except TimeoutError:
            continue
        if peer == target:
            if caller:
                udp.sendto(data, caller)
            continue
        if caller is None:
            caller = peer
        if caller != peer:
            continue
        if len(data) >= 16 and not data[0] & 0x80:
            if data[4] & 0x04:
                retransmitted += 1
            else:
                original += 1
                if original % 100 == 0:
                    dropped += 1
                    continue
        udp.sendto(data, target)
    return original, dropped, retransmitted


def transmit(lib, receiver, source, output):
    receiver.srt_getlasterror_str.restype = c.c_char_p
    lib.srt_getlasterror_str.restype = c.c_char_p

    def check(value, api=lib):
        if value < 0:
            raise RuntimeError(api.srt_getlasterror_str().decode())
        return value

    def received(value):
        return check(value, receiver)

    def receive(peer):
        buf = c.create_string_buffer(1500)
        remaining = source.stat().st_size
        with output.open("wb") as stream:
            while remaining:
                n = received(receiver.srt_recv(peer, buf, len(buf)))
                if n != min(MESSAGE, remaining):
                    raise RuntimeError("CBR message size changed")
                stream.write(buf.raw[:n])
                remaining -= n

    with ExitStack() as stack:
        check(lib.srt_startup())
        stack.callback(lib.srt_cleanup)
        if receiver is not lib:
            received(receiver.srt_startup())
            stack.callback(receiver.srt_cleanup)
        listener, sender = (
            received(receiver.srt_create_socket()),
            check(lib.srt_create_socket()),
        )
        for api, sock in ((receiver, listener), (lib, sender)):
            stack.callback(api.srt_close, sock)
            for option, value in [
                (SRTO_PASSPHRASE, b"local-soak-fixture"),
                (SRTO_LATENCY, struct.pack("=i", 300)),
                (SRTO_RCVTIMEO, struct.pack("=i", 3000)),
            ]:
                check(api.srt_setsockflag(sock, option, value, len(value)), api)
        config = b"pid,service:101,mode:cbr"
        check(lib.srt_setsockflag(sender, SRTO_PACKETFILTER, config, len(config)))
        received(receiver.srt_bind(listener, address(0), 16))
        received(receiver.srt_listen(listener, 1))
        bound = c.create_string_buffer(16)
        received(receiver.srt_getsockname(listener, bound, c.byref(c.c_int(16))))
        target = (LOOPBACK, struct.unpack_from("!H", bound.raw, 2)[0])
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind((LOOPBACK, 0))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))
        stop = threading.Event()
        stack.callback(stop.set)
        proxy = pool.submit(relay, udp, target, stop)
        check(lib.srt_connect(sender, address(udp.getsockname()[1]), 16))
        peer = received(receiver.srt_accept(listener, None, None))
        stack.callback(receiver.srt_close, peer)
        reader = pool.submit(receive, peer)
        start = time.monotonic()
        with source.open("rb") as stream:
            while data := stream.read(MESSAGE):
                due = start + (stream.tell() - len(data)) * 8 / BITRATE
                time.sleep(max(0, due - time.monotonic()))
                if reader.done():
                    reader.result()
                if check(lib.srt_send(sender, data, len(data))) != len(data):
                    raise RuntimeError("short send")
        reader.result()
        stop.set()
        original, dropped, retransmitted = proxy.result()
        print(f"{original=} {dropped=} {retransmitted=}")
        if not dropped or retransmitted < dropped:
            raise RuntimeError("expected loss and retransmission were not observed")


def validate(source, output):
    def hashes(path):
        return subprocess.check_output(
            [
                "ffmpeg",
                "-v",
                "error",
                "-xerror",
                "-i",
                path,
                "-map",
                "0:p:101",
                "-f",
                "framemd5",
                "-",
            ]
        )

    with source.open("rb") as before, output.open("rb") as after:
        while packet := before.read(188):
            result = after.read(188)
            pid = int.from_bytes(packet[1:3], "big") & 8191
            selected = int.from_bytes(result[1:3], "big") & 8191
            if len(result) != 188 or result[0] != 0x47:
                raise RuntimeError("invalid output framing")
            if pid in (256, 257):
                if result != packet:
                    raise RuntimeError(
                        f"media/PCR mismatch at byte {before.tell() - 188}"
                    )
            elif selected != (pid if pid in (0, 4096) else 8191):
                raise RuntimeError("unexpected PSI or stuffing PID")
    if hashes(source) != hashes(output):
        raise RuntimeError("decoded frame hashes differ")
    print(f"{output.stat().st_size} bytes, all slots and decoded frame hashes matched")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--receiver-library", type=Path, help="Optional independent SRT receiver library")
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        source, output = Path(work) / "input.ts", Path(work) / "output.ts"
        subprocess.run(
            [
                "ffmpeg",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=160x96:rate=25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440",
                "-f",
                "lavfi",
                "-i",
                "color=blue:size=160x96:rate=25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=880",
                "-t",
                str(args.seconds),
                "-map",
                "0",
                "-map",
                "1",
                "-map",
                "2",
                "-map",
                "3",
                "-c:v",
                "mpeg2video",
                "-c:a",
                "mp2",
                "-program",
                "program_num=101:st=0:st=1",
                "-program",
                "program_num=102:st=2:st=3",
                "-mpegts_start_pid",
                "256",
                "-mpegts_pmt_start_pid",
                "4096",
                "-muxrate",
                str(BITRATE),
                "-f",
                "mpegts",
                source,
            ],
            check=True,
        )
        sender = c.CDLL(str(args.library.resolve(strict=True)))
        receiver = (
            c.CDLL(str(args.receiver_library.resolve(strict=True)))
            if args.receiver_library else sender
        )
        transmit(sender, receiver, source, output)
        validate(source, output)


if __name__ == "__main__":
    main()
