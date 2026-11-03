#!/usr/bin/env python3
"""Regression for restest's cross-command memory snapshot."""
import itertools
import re
import unittest
from unittest.mock import patch

import restest
fs = restest.fs


class MemorySnapshotTest(unittest.TestCase):
    def test_cross_command_reads_ignore_tick_boundary(self):
        shell = fs.Shell(fs.VFS())
        original = fs.meminfo_now
        ticks = itertools.cycle((9097, 9098))
        seen = []

        def at_alternating_ticks(now=None):
            tick = next(ticks)
            seen.append(tick)
            return original(tick)

        with patch.object(fs, "meminfo_now", side_effect=at_alternating_ticks):
            output = shell.run("free -m; echo __S__; top -bn1 | head -5; "
                               "echo __S__; cat /proc/meminfo")
        free, top, meminfo = output.split("__S__")
        self.assertGreaterEqual(len(seen), 3)
        self.assertNotEqual(seen[0], seen[1])
        fields = next(line for line in free.splitlines() if line.startswith("Mem:")).split()
        top_free = re.search(r"MiB Mem :\s+[\d.]+ total,\s+([\d.]+) free,", top).group(1)
        mem_free = int(re.search(r"^MemFree:\s+(\d+) kB", meminfo, re.M).group(1))
        self.assertEqual(int(fields[3]), mem_free // 1024)
        self.assertEqual(top_free, format(mem_free / 1024, ".1f"))


if __name__ == "__main__":
    unittest.main()
