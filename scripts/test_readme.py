"""Checks that README.md and CONTRIBUTING.md still match the repository.

  python -m unittest scripts/test_readme.py

  - every relative link points at a file or directory that exists;
  - the rule in the README diff is copied from the example configuration;
  - each `$ go run ...` in the README prints exactly what the README shows
    (skipped where Go is not installed).
"""
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXAMPLE = "schema/examples/valid/rulesets/internal-to-untrusted.yaml"
LINK = re.compile(r"\]\(([^)\s]+)\)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def blocks(text, lang):
    """The contents of the fenced code blocks of one language."""
    return re.findall(rf"^```{lang}\n(.*?)^```$", text, re.S | re.M)


class Readme(unittest.TestCase):
    def test_relative_links_exist(self):
        for doc in ("README.md", "CONTRIBUTING.md"):
            for target in LINK.findall(read(doc)):
                if SCHEME.match(target) or target.startswith("#"):
                    continue
                path = target.partition("#")[0]
                with self.subTest(doc=doc, link=target):
                    self.assertTrue(os.path.exists(os.path.join(ROOT, path)))

    def test_diff_is_the_example(self):
        (diff,) = blocks(read("README.md"), "diff")
        lines = diff.splitlines()
        self.assertTrue(any(line.startswith("+") for line in lines))
        self.assertTrue(all(line[:1] in ("+", " ") for line in lines))
        shown = "\n".join(line[1:].rstrip() for line in lines)
        self.assertIn(shown + "\n", read(EXAMPLE))

    @unittest.skipUnless(shutil.which("go"), "Go is not installed")
    def test_console_output(self):
        sessions = blocks(read("README.md"), "console")
        self.assertTrue(sessions)
        for session in sessions:
            command, _, shown = session.partition("\n")
            self.assertTrue(command.startswith("$ go run ./cmd/songbird "), command)
            with self.subTest(command=command):
                run = subprocess.run(command[2:].split(), cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(run.stdout, shown)


if __name__ == "__main__":
    unittest.main()
