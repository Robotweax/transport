"""Generate an MPTS, validate single-pass captures with TSDuck, and profile SRT."""

import argparse
import csv
import json
import re
import subprocess
from pathlib import Path

RATES = (10, 25, 50, 100, 150, 200)
MODES = ("off", "pid,service:101", "pid,service:101,mode:cbr")
COLUMNS = (
    "target_mbps,filter,input_bytes,output_bytes,actual_mbps,cpu_pct,"
    "peak_mib,send_p50_us,send_p99_us,delivery_p50_ms,delivery_p99_ms,saved_pct"
)


def execute(*command):
    return subprocess.check_output(command, text=True, timeout=120)


def generate(path):
    execute(
        "ffmpeg",
        "-v",
        "error",
        "-y",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=size=640x360:rate=25",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=size=640x360:rate=25",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=880",
        "-t",
        "3",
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
        "-b:v",
        "4M",
        "-minrate:v",
        "4M",
        "-maxrate:v",
        "4M",
        "-bufsize:v",
        "1M",
        "-c:a",
        "mp2",
        "-b:a",
        "192k",
        "-program",
        "program_num=101:st=0:st=1",
        "-program",
        "program_num=102:st=2:st=3",
        "-mpegts_start_pid",
        "256",
        "-mpegts_pmt_start_pid",
        "4096",
        "-muxrate",
        "10000000",
        "-pcr_period",
        "20",
        "-f",
        "mpegts",
        path,
    )


def verify(path, services, cbr, reference=None):
    """Check all table repetitions, including sections normally discarded on CRC error."""
    analysis = json.loads(execute("tsanalyze", "--json", path))
    psi = json.loads(execute("tspsi", "--clear", "-j", "-", path))
    ts = analysis["ts"]
    packets = ts["packets"]
    pids = {p["id"]: p["packets"] for p in analysis["pids"]}
    expected = {0}
    if cbr:
        expected.add(8191)
    if reference is None:
        expected.add(17)  # FFmpeg SDT
    if (
        packets["invalid-syncs"]
        or packets["transport-errors"]
        or ts["pids"]["unreferenced"]
    ):
        raise ValueError(f"{path}: invalid transport: {ts}")
    if any(p["discontinuities"] or p["pcr-leap"] for p in pids.values()):
        raise ValueError(f"{path}: continuity or clock error")
    (pat,) = [table for table in psi if table["#name"] == "PAT"]
    mappings = {
        entry["service_id"]: entry["program_map_pid"]
        for entry in pat["#nodes"]
        if entry["#name"] == "service"
    }
    pmts = {t["service_id"]: t for t in psi if t["#name"] == "PMT"}
    if set(mappings) != services or set(pmts) != services:
        raise ValueError(f"{path}: unexpected PAT/PMT selection")
    for service in services:
        video = 256 + 2 * (service - 101)
        pmt = pmts[service]
        streams = {
            n["elementary_pid"]: n["stream_type"]
            for n in pmt["#nodes"]
            if n["#name"] == "component"
        }
        if (
            mappings[service] != 4096 + service - 101
            or pmt["pcr_pid"] != video
            or streams != {video: 2, video + 1: 3}
        ):
            raise ValueError(f"{path}: unexpected program {pmt}")
        expected.update([video, video + 1, mappings[service]])
    if set(pids) != expected:
        raise ValueError(f"{path}: unexpected PIDs {set(pids)}")
    sections = {
        t["pid"]: t["sections"] for t in analysis["tables"] if t["tid"] in (0, 2)
    }
    for pid in (0, *mappings.values()):
        if sections[pid] != pids[pid]["total"] or (
            reference and sections[pid] != reference[0][pid]
        ):
            raise ValueError(f"{path}: missing PSI on PID {pid}")
    bad = execute(
        "tstables",
        "--only-invalid-sections",
        "--pid",
        "0",
        "--pid",
        "4096",
        "--pid",
        "4097",
        path,
    )
    if bad.strip():
        raise ValueError(f"{path}: invalid PSI: {bad[:300]}")
    clock_file = path.with_suffix(".pcr.csv")
    execute(
        "tsp",
        "-I",
        "file",
        path,
        "-P",
        "pcrextract",
        "--pcr",
        "--csv",
        "--output-file",
        clock_file,
        "-O",
        "drop",
    )
    with clock_file.open() as stream:
        clocks = [
            (int(r["PID"]), int(r["Value"]), int(r["Packet index in TS"]))
            for r in csv.DictReader(stream)
        ]
    if not clocks or len(clocks) != sum(p["pcr"] for p in pids.values()):
        raise ValueError(f"{path}: incomplete PCR extraction")
    if reference:
        original = [row for row in reference[1] if row[0] in expected]
        if [r[:2] for r in clocks] != [r[:2] for r in original]:
            raise ValueError(f"{path}: PCR values changed")
        if cbr and (clocks != original or packets["total"] != reference[2]):
            raise ValueError(f"{path}: CBR clock positions or size changed")
    # Compact output has no single fixed bitrate. Keep the constant-rate
    # diagnostic separately and gate the 13-tick limit only for CBR streams.
    bitrate = ["--bitrate", "10000000"] if cbr else []
    report = subprocess.run(
        [
            "tsp",
            "-v",
            "-I",
            "file",
            path,
            "-P",
            "continuity",
            "-P",
            "pcrverify",
            "--absolute",
            "--jitter-max",
            "13",
            *bitrate,
            "-O",
            "drop",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    ).stderr
    path.with_suffix(".pcr.log").write_text(report)
    match = re.search(
        r"(\d+) PCR OK, (\d+) with jitter > 13 .*?, (\d+) unchecked", report
    )
    if not match or "* continuity:" in report:
        raise ValueError(f"{path}: invalid TSDuck report: {report[-500:]}")
    good, jitter, unchecked = map(int, match.groups())
    if good + jitter + unchecked != len(clocks) or (cbr and jitter):
        raise ValueError(f"{path}: PCR verification failed")
    print(
        f"{path.name}: {packets['total']} packets, PSI {sections}, {len(clocks)} PCRs,"
        f" {jitter} above 13 ticks under {'fixed' if cbr else 'inferred'} bitrate"
    )
    return sections, clocks, packets["total"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--trials", type=int, default=3, help="zero for validation only"
    )
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    source = args.directory / "input.ts"
    binary = args.benchmark.resolve(strict=True)
    generate(source)
    reference = verify(source, {101, 102}, True)
    for name in ("101", "102", "101,102", "101,mode:cbr"):
        output = args.directory / f"{name}.ts"
        execute(binary, source, "10", "0", f"pid,service:{name}", output)
        ids = {int(s) for s in name.split(",") if s.isdigit()}
        verify(output, ids, name.endswith("mode:cbr"), reference)
    if args.trials:
        with (args.directory / "trials.csv").open("w") as stream:
            print(COLUMNS, file=stream)
            for trial in range(args.trials):
                start = trial % len(MODES)
                for rate in RATES:
                    for mode in MODES[start:] + MODES[:start]:
                        row = execute(binary, source, str(rate), "3", mode)
                        print(row, file=stream, end="", flush=True)


if __name__ == "__main__":
    main()
