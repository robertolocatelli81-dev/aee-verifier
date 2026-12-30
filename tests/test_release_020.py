"""The version written in the code, the packaging metadata, the README and the CHANGELOG is one and the same, and
the README and the CHANGELOG give the same release date (0.2.0, the first release made as a package)."""

from __future__ import annotations

import datetime
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import aee_verifier  # noqa: E402

VERSION = "0.3.0"
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return fh.read()


class TestRelease(unittest.TestCase):
    def test_the_code_says_the_version(self):
        self.assertEqual(aee_verifier.__version__, VERSION)

    def test_pyproject_says_the_same_version_name_and_script(self):
        text = read("pyproject.toml")
        self.assertEqual(re.findall(r'(?m)^version = "([^"]*)"$', text), [VERSION])
        self.assertEqual(re.findall(r'(?m)^name = "([^"]*)"$', text), ["aee-verifier"])
        self.assertEqual(re.findall(r'(?m)^requires-python = "([^"]*)"$', text), [">=3.9"])
        self.assertEqual(re.findall(r'(?m)^dependencies = (.*)$', text), ["[]"])
        self.assertIn('aee-verify = "aee_verifier.cli:main"', text)

    def test_readme_and_changelog_give_the_version_and_one_release_date(self):
        readme = re.findall(r"(?m)^Version (\S+) — released on (\S+);", read("README.md"))
        changelog = re.findall(r"(?m)^## (\S+) — released on (\S+): ", read("CHANGELOG.md"))
        self.assertEqual(len(readme), 1, readme)
        self.assertEqual(readme[0][0], VERSION)
        self.assertEqual(changelog[0], readme[0])                 # the newest section is this release, same date
        self.assertTrue(DATE.fullmatch(readme[0][1]), readme)
        datetime.date.fromisoformat(readme[0][1])                 # a calendar date (2026-02-30 is refused)
        self.assertNotIn("unreleased", read("README.md").lower().split("## install")[0])
        self.assertEqual(len(re.findall(r"(?m)^## %s\b" % re.escape(VERSION), read("CHANGELOG.md"))), 1)

    def test_readme_install_lines_name_this_version(self):
        lines = [l for l in read("README.md").splitlines() if l.startswith("pip install")]
        self.assertEqual(len(lines), 3, lines)
        for line in lines:
            self.assertTrue(line.endswith("aee-verifier==" + VERSION) or line.endswith("@v" + VERSION), line)

    def test_mutation_table_lines_hold_the_mutated_text(self):
        """Each line a table of tests/MUTATION.md cites holds the text its mutation names (those of cli.py had stayed
        at 0.2.0 until 2026-12-30)."""
        module, checked = None, 0
        for row in read(os.path.join("tests", "MUTATION.md")).splitlines():
            if row.startswith("### "):
                found = re.match(r"### `(\w+)\.py`", row)
                module = found.group(1) if found else "verifier"
            cells = [c.strip() for c in row.split("|")]
            token = re.match(r"[^`]*`([^`]+)`", cells[2]) if len(cells) > 3 else None
            if not token or not re.search(r"\bL\d+", cells[1]):
                continue
            named = re.match(r"(\w+)\.py ", cells[1])
            source = named.group(1) if named else module
            lines = read(os.path.join(os.path.dirname(aee_verifier.__file__), source + ".py")).split("\n")   # the package imported
            for number in re.findall(r"\bL(\d+)", cells[1]):
                if (source, number) != ("timestamp", "25"):       # `_DAYS[0] = 0` names the element; the line is the list
                    self.assertIn(token.group(1), lines[int(number) - 1], "%s.py %s" % (source, row[:60]))
                    checked += 1
        self.assertGreaterEqual(checked, 40)


if __name__ == "__main__":
    unittest.main()
