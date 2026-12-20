from pathlib import Path
import re
import unittest


PACKAGING = Path(__file__).resolve().parents[1]

# Every recipe states the PQC (PEERAUTH v2-KEM) setting itself. Left to the
# AUTO probe, the same recipe would build with or without it depending on the
# OpenSSL the build machine happens to have. ON is used only where the package
# manager always provides OpenSSL 3.5 or later.
EXPECTED = {
    "debian/rules": "OFF",
    "fedora/robotweax-srt.spec": "OFF",
    "freebsd/net/robotweax-srt/Makefile": "OFF",
    "homebrew/robotweax-srt.rb": "ON",
    "vcpkg/ports/robotweax-srt/portfile.cmake": "ON",
}


class PackagingPqcPinTests(unittest.TestCase):
    def test_every_recipe_pins_pqc_explicitly(self):
        for recipe, expected in EXPECTED.items():
            with self.subTest(recipe=recipe):
                text = (PACKAGING / recipe).read_text(encoding="utf-8")
                values = re.findall(
                    r"-DROBOTWEAX_SRT_ENABLE_PQC=([A-Za-z]+)", text)
                self.assertEqual(values, [expected])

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
