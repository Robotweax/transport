"""Regression cases for the Transport 1.1 installed contract check."""

import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "abi_dropin", ROOT / "tests" / "verify_v050_abi_dropin.py"
)
abi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(abi)


@unittest.skipUnless(sys.platform in ("darwin", "linux") and shutil.which("cc"),
                     "the binary compatibility job uses a POSIX C compiler")
class T01ContractTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.stage = Path(work.name)
        for name in abi.T01_HEADERS:
            target = self.stage / "include" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "include" / name, target)
        self.header = self.stage / "include/srt/srt.h"

    def test_comments_are_compatible(self):
        with self.header.open("a") as out:
            out.write("\n/* Migration guidance */\n")
        report = abi.verify_t01_contract("cc", ROOT, self.stage, ROOT, ROOT)
        hashes = report["installed_header_sha256"]["srt/srt.h"]
        self.assertNotEqual(hashes["baseline"], hashes["candidate"])

    def test_header_drift_is_rejected(self):
        original = self.header.read_text()
        for old, new in (
            ("SRTO_ROBOTWEAX_PEERAUTH_POLICY = 0x0100001d",
             "SRTO_ROBOTWEAX_PEERAUTH_POLICY = 0x0100ffff"),
            ("int events;", "long long events;"),
            ("SRTO_MAXREXMITBW = 63", "SRTO_MAXREXMITBW = 100"),
            ("ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF 0",
             "ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF 1"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, original)
                self.header.write_text(original.replace(old, new))
                with self.assertRaisesRegex(RuntimeError, "installed header drift"):
                    abi.verify_t01_contract("cc", ROOT, self.stage, ROOT, ROOT)

    def test_vector_drift_is_rejected(self):
        for name in abi.T01_FIXTURES:
            target = self.stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        vector = "tests/vectors/peerauth_v2_test_vectors.json"
        (self.stage / vector).write_text("{}")
        with self.assertRaisesRegex(RuntimeError, vector):
            abi.verify_t01_contract("cc", ROOT, self.stage, ROOT, self.stage)
