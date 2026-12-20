# SPDX-License-Identifier: MIT
"""Static contract checks preventing wall-clock timed waits in library sources."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCAN_DIRS = (ROOT / "include", ROOT / "src")
CPP_SUFFIXES = {".h", ".hpp", ".c", ".cc", ".cpp", ".cxx"}

FORBIDDEN_PATTERNS = (
    (
        re.compile(r"\bstd::condition_variable(?:_any)?\b"),
        "Use MonotonicConditionVariable / MonotonicConditionVariableAny instead of std::condition_variable(_any)",
        set(),
    ),
    (
        re.compile(r"\bstd::timed_mutex\b"),
        "Use MonotonicTimedMutex instead of std::timed_mutex",
        set(),
    ),
    (
        re.compile(r"\bstd::chrono::system_clock\b"),
        "system_clock is permitted only for log timestamps in src/compat/logging.cpp "
        "and SimBindingSet2 not_after_unix_sec expiry checks in "
        "src/compat/peer_authentication_v2_transport.cpp",
        {
            "src/compat/logging.cpp",
            "src/compat/peer_authentication_v2_transport.cpp",
        },
    ),
    (
        re.compile(r"\bCLOCK_REALTIME\b"),
        "CLOCK_REALTIME is forbidden in library sources",
        set(),
    ),
)


class MonotonicClockContractTests(unittest.TestCase):
    def test_no_wall_clock_waits_or_unapproved_system_clock_in_library(self) -> None:
        violations: list[str] = []
        for scan_dir in SCAN_DIRS:
            for path in sorted(scan_dir.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in CPP_SUFFIXES:
                    continue
                rel = path.relative_to(ROOT).as_posix()
                text = path.read_text(encoding="utf-8")
                for line_no, line in enumerate(text.splitlines(), start=1):
                    # Ignore single-line comments so explanatory comments can name
                    # std::condition_variable / system_clock when documenting why
                    # monotonic primitives are used.
                    code = line.split("//", 1)[0]
                    for pattern, reason, allowed in FORBIDDEN_PATTERNS:
                        if rel in allowed:
                            continue
                        if pattern.search(code):
                            violations.append(f"{rel}:{line_no}: {reason}: {line.strip()}")
        self.assertEqual(violations, [], "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
