import json
from pathlib import Path
import re
import unittest


PACKAGING = Path(__file__).resolve().parents[1]

# Every recipe states the PQC (PEERAUTH v2-KEM) setting itself instead of
# relying on CMake's AUTO probe. Recipes whose target platforms all provide
# OpenSSL 3.5 or later pin ON directly; multi-release recipes that still serve
# OpenSSL 3.0 targets (Ubuntu 24.04, FreeBSD 14) pin ON on OpenSSL 3.5+
# releases and OFF on older releases by OS version.
EXPECTED = {
    "debian/rules": ["ON", "OFF"],
    "fedora/robotweax-srt.spec": ["ON"],
    "freebsd/net/robotweax-srt/Makefile": ["ON", "OFF"],
    "homebrew/robotweax-srt.rb": ["ON"],
    "vcpkg/ports/robotweax-srt/portfile.cmake": ["ON"],
    "windows/build-sdk.ps1": ["ON", "OFF"],
}


class PackagingPqcPinTests(unittest.TestCase):
    def test_every_recipe_pins_pqc_explicitly(self):
        for recipe, expected in EXPECTED.items():
            with self.subTest(recipe=recipe):
                text = (PACKAGING / recipe).read_text(encoding="utf-8")
                values = re.findall(
                    r"-DROBOTWEAX_SRT_ENABLE_PQC=([A-Za-z]+)", text)
                self.assertEqual(values, expected)
                self.assertNotIn("AUTO", values)

    def test_release_pinned_recipes_wire_explicit_flags(self):
        debian_rules = (PACKAGING / "debian/rules").read_text(encoding="utf-8")
        self.assertIn("$(ROBOTWEAX_PQC_CMAKE_FLAG)", debian_rules)
        self.assertIn("ge 26.04", debian_rules)
        self.assertIn("ge 13", debian_rules)

        freebsd_mk = (
            PACKAGING / "freebsd/net/robotweax-srt/Makefile"
        ).read_text(encoding="utf-8")
        self.assertIn(".include <bsd.port.options.mk>", freebsd_mk)
        self.assertIn("${OPSYS} == FreeBSD && ${OSVERSION} >= 1500000", freebsd_mk)

    def test_unconditional_pqc_recipes_require_openssl_35(self):
        spec = (PACKAGING / "fedora/robotweax-srt.spec").read_text(
            encoding="utf-8")
        self.assertRegex(
            spec,
            re.compile(
                r"^BuildRequires:\s+openssl-devel\s*>=\s*3\.5\b", re.MULTILINE))

        vcpkg_manifest = json.loads(
            (PACKAGING / "vcpkg/ports/robotweax-srt/vcpkg.json").read_text(
                encoding="utf-8"))
        openssl_deps = [
            dep for dep in vcpkg_manifest["dependencies"]
            if isinstance(dep, dict) and dep.get("name") == "openssl"
        ]
        self.assertEqual(openssl_deps, [{"name": "openssl", "version>=": "3.5.0"}])

    def test_windows_sdk_asserts_pqc_resolution_and_consumer_state(self):
        build_sdk = (PACKAGING / "windows/build-sdk.ps1").read_text(encoding="utf-8")
        self.assertIn("ROBOTWEAX_SRT_PQC_RESOLVED:INTERNAL=ON", build_sdk)
        self.assertIn("if ($PqcEnabled -ne $ExpectedPqc)", build_sdk)

        build_ci = (PACKAGING / "windows/build-ci.ps1").read_text(encoding="utf-8")
        self.assertIn("SdkExpectPqc=", build_ci)

        vcxproj = (PACKAGING / "windows/consumer/consumer.vcxproj").read_text(
            encoding="utf-8")
        self.assertIn("ROBOTWEAX_SRT_EXPECT_PQC=1", vcxproj)
        self.assertIn("ROBOTWEAX_SRT_EXPECT_NO_PQC=1", vcxproj)

    def test_qualify_scripts_assert_built_package_pqc_state(self):
        for rel, token in (
            ("linux/qualify-deb.sh", "-DTEST_PQC=\"$expect_pqc\""),
            ("linux/qualify-rpm.sh", "-DTEST_PQC=ON"),
            ("freebsd/qualify-freebsd.sh", "-DTEST_PQC=\"$expect_pqc\""),
            ("tests/qualify_vcpkg.py", "'-DTEST_PQC=ON'"),
        ):
            with self.subTest(script=rel):
                text = (PACKAGING / rel).read_text(encoding="utf-8")
                self.assertIn(token, text)
        for rel in (
            "linux/qualify-deb.sh",
            "linux/qualify-rpm.sh",
            "freebsd/qualify-freebsd.sh",
        ):
            with self.subTest(pkgconfig_check=rel):
                text = (PACKAGING / rel).read_text(encoding="utf-8")
                self.assertIn("-DROBOTWEAX_SRT_PQC", text)
        packaging_wf = (
            PACKAGING.parent / ".github/workflows/packaging.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("-DROBOTWEAX_SRT_PQC", packaging_wf)
        self.assertIn("-DTEST_PQC=ON", packaging_wf)

    def test_every_openssl_recipe_is_covered(self):
        recipes = set()
        pattern = re.compile(r"-DROBOTWEAX_SRT_CRYPTO_BACKEND=(?:openssl|\$CryptoBackend)\b")
        for path in PACKAGING.rglob("*"):
            if not path.is_file() or "tests" in path.parts:
                continue
            if path.suffix in {".md", ".json", ".py", ".sh"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if pattern.search(text):
                recipes.add(path.relative_to(PACKAGING).as_posix())
        self.assertEqual(recipes, set(EXPECTED))


if __name__ == "__main__":
    unittest.main()
