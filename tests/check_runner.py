#!/usr/bin/env python3
"""Focused runner checks; run from the repository root: python3 tests/check_runner.py."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "run-suites.sh"


class RunnerChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="runner-check-")
        self.root = Path(self.tmp.name)
        shutil.copy2(RUNNER, self.root / RUNNER.name)

    def tearDown(self):
        directory = self.root / "tests"
        if directory.is_dir():
            directory.chmod(0o700)
        self.tmp.cleanup()

    def run_runner(self, *args):
        return subprocess.run([str(self.root / RUNNER.name), *args],
                              capture_output=True, text=True, timeout=10)

    def assert_discovery_fails(self):
        for args in ((), ("--list",)):
            with self.subTest(args=args):
                result = self.run_runner(*args)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("suites: 0", result.stdout)
                self.assertTrue(result.stderr, "expected a diagnostic")

    def test_missing_directory(self):
        self.assert_discovery_fails()

    def test_empty_directory(self):
        (self.root / "tests").mkdir()
        self.assert_discovery_fails()

    def test_no_suite_files(self):
        directory = self.root / "tests"
        directory.mkdir()
        (directory / "notes.txt").touch()
        (directory / "notatest.py").mkdir()
        self.assert_discovery_fails()

    @unittest.skipIf(os.geteuid() == 0, "root bypasses directory permissions")
    def test_unreadable_directory(self):
        directory = self.root / "tests"
        directory.mkdir()
        (directory / "exampletest.py").touch()
        directory.chmod(0o300)
        self.assert_discovery_fails()

    def test_extra_list_argument_rejected(self):
        directory = self.root / "tests"
        directory.mkdir()
        (directory / "exampletest.py").touch()
        result = self.run_runner("--list", "extra")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage:", result.stderr)

    def test_list_sorted_unique_and_basename_only(self):
        directory = self.root / "tests"
        directory.mkdir()
        for name in ("ztest.py", "atest.py", "detect.py", "probesuite.py", "other.py"):
            (directory / name).touch()
        result = self.run_runner("--list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         ["atest.py", "detect.py", "probesuite.py", "ztest.py"])

    def test_real_suite_count_and_membership(self):
        directory = ROOT / "tests"
        expected = {p.name for p in directory.glob("*test*.py")}
        expected.update(("detect.py", "probesuite.py"))
        result = subprocess.run([str(RUNNER), "--list"], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        names = result.stdout.splitlines()
        # As many as SUITES.md lists -- generated from the same files --
        # rather than a number pinned at one release.
        listed = [l for l in (ROOT / "SUITES.md").read_text().splitlines()
                  if l.startswith("- `")]
        self.assertEqual(len(names), len(listed))
        self.assertEqual(set(names), expected)
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
