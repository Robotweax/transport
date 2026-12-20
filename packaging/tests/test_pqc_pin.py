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

    def test_every_openssl_recipe_is_covered(self):
        recipes = set()
        for path in PACKAGING.rglob("*"):
            if not path.is_file() or "tests" in path.parts:
                continue
            if path.suffix in {".md", ".json", ".ps1", ".py", ".sh"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "-DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl" in text:
                recipes.add(path.relative_to(PACKAGING).as_posix())
        self.assertEqual(recipes, set(EXPECTED))


if __name__ == "__main__":
    unittest.main()
