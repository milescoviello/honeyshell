#!/usr/bin/env python3
"""Devices and dd behave as on trixie: /dev/full, /dev/std*, /dev/tty, dd.

Measured in debian:trixie (coreutils 9.7, bash 5.2.37) and run here as
bash -c in a fresh /tmp/g. /dev/full accepted every write (F197); dd took
any operand, ignored conv= and status= and always printed its statistics,
before its data under 2>&1 (F200); /dev/stdin, /dev/stdout and /dev/stderr
were not the descriptors they name (F199); cat /dev/tty on an exec channel
read nothing and succeeded (F203); a timed read of /dev/zero or /dev/urandom
to EOF "finished" at 64 KiB with rc 0 instead of being killed (F198).
dd's elapsed time and rate are masked;
everything else is compared byte for byte.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import re
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F  # noqa: E402

CASES = [
 [
  "timeout 1 wc -c < /dev/zero; echo rc=$?",
  "rc=124\n",
  "",
  0
 ],
 [
  "timeout 1 md5sum /dev/urandom; echo rc=$?",
  "rc=124\n",
  "",
  0
 ],
 [
  "timeout 1 sha256sum < /dev/zero; echo rc=$?",
  "rc=124\n",
  "",
  0
 ],
 [
  "timeout 1 head -c 10 /dev/zero | wc -c; echo rc=$?",
  "10\nrc=0\n",
  "",
  0
 ],
 [
  "echo hi > /dev/full; echo rc=$?",
  "rc=1\n",
  "bash: line 1: echo: write error: No space left on device",
  0
 ],
 [
  "dd if=/dev/zero of=/dev/full bs=1 count=1; echo rc=$?",
  "rc=1\n",
  "dd: error writing '/dev/full': No space left on device\n1+0 records in\n0+0 records out\n0 bytes copied, 2.5202e-05 s, 0.0 kB/s",
  0
 ],
 [
  "printf x | tee /dev/full; echo rc=$?",
  "xrc=1\n",
  "tee: /dev/full: No space left on device",
  0
 ],
 [
  "head -c 100000 /dev/zero | wc -c",
  "100000\n",
  "",
  0
 ],
 [
  "dd if=/dev/zero bs=1M count=2 status=none | wc -c",
  "2097152\n",
  "",
  0
 ],
 [
  "printf 'abc\\n' | dd conv=ucase status=none",
  "ABC\n",
  "",
  0
 ],
 [
  "printf 'abc\\n' | dd conv=ucase 2>&1",
  "ABC\n0+1 records in\n0+1 records out\n4 bytes copied, 2.3366e-05 s, 171 kB/s\n",
  "",
  0
 ],
 [
  "printf 'hello' > f; printf 'XY' | dd of=f conv=notrunc status=none; cat f; echo",
  "XYllo\n",
  "",
  0
 ],
 [
  "printf 'hello' > g; printf 'XY' | dd of=g status=none; cat g; echo",
  "XY\n",
  "",
  0
 ],
 [
  "printf 'abcd' | dd conv=swab status=none; echo",
  "badc\n",
  "",
  0
 ],
 [
  "printf 'ABC' | dd conv=lcase status=none; echo",
  "abc\n",
  "",
  0
 ],
 [
  "printf 'abc' | dd status=noxfer 2>&1",
  "abc0+1 records in\n0+1 records out\n",
  "",
  0
 ],
 [
  "printf 'abc' | dd status=progress 2>&1 | tail -3",
  "abc0+1 records in\n0+1 records out\n3 bytes copied, 1.3751e-05 s, 218 kB/s\n",
  "",
  0
 ],
 [
  "dd if=/dev/zero bs=1k count=3 2>&1 | tail -1 | sed 's/, [0-9.e-]* s, .*//'",
  "3072 bytes (3.1 kB, 3.0 KiB) copied\n",
  "",
  0
 ],
 [
  "dd bogus=1 2>&1; echo rc=$?",
  "dd: unrecognized operand 'bogus=1'\nTry 'dd --help' for more information.\nrc=1\n",
  "",
  0
 ],
 [
  "dd conv=nope 2>&1; echo rc=$?",
  "dd: invalid conversion: ‘nope’\nTry 'dd --help' for more information.\nrc=1\n",
  "",
  0
 ],
 [
  "dd status=loud 2>&1; echo rc=$?",
  "dd: invalid status level: ‘loud’\nTry 'dd --help' for more information.\nrc=1\n",
  "",
  0
 ],
 [
  "echo out > /dev/stdout",
  "out\n",
  "",
  0
 ],
 [
  "echo err > /dev/stderr 2>/dev/null; echo rc=$?",
  "rc=0\n",
  "err",
  0
 ],
 [
  "echo viaerr 2>&1 > /dev/stderr",
  "viaerr\n",
  "",
  0
 ],
 [
  "printf 'in\\n' | cat /dev/stdin",
  "in\n",
  "",
  0
 ],
 [
  "printf 'in\\n' | head -1 /dev/stdin",
  "in\n",
  "",
  0
 ],
 [
  "echo x | tee /dev/stderr 2>/dev/null",
  "x\n",
  "",
  0
 ],
 [
  "cat /dev/tty; echo rc=$?",
  "rc=1\n",
  "cat: /dev/tty: No such device or address",
  0
 ],
 [
  "printf x > /dev/full; echo rc=$?",
  "rc=1\n",
  "bash: line 1: printf: write error: No space left on device",
  0
 ],
 [
  "cat /etc/hostname > /dev/full; echo rc=$?",
  "rc=1\n",
  "cat: write error: No space left on device",
  0
 ],
 [
  "ls / > /dev/full; echo rc=$?",
  "rc=2\n",
  "ls: write error: No space left on device",
  0
 ],
 [
  "date > /dev/full; echo rc=$?",
  "rc=1\n",
  "date: write error: No space left on device",
  0
 ],
 [
  "echo hi >> /dev/full; echo rc=$?",
  "rc=1\n",
  "bash: line 1: echo: write error: No space left on device",
  0
 ],
 [
  "cp /etc/hostname /dev/full; echo rc=$?",
  "rc=1\n",
  "cp: error writing '/dev/full': No space left on device",
  0
 ],
 [
  "cat /dev/full | head -c 4 | od -c | head -1",
  "0000000  \\0  \\0  \\0  \\0\n",
  "",
  0
 ],
 [
  "echo x | tee /dev/full /tmp/g/t; echo rc=$?; cat /tmp/g/t",
  "x\nrc=1\nx\n",
  "tee: /dev/full: No space left on device",
  0
 ],
 [
  "sh -c 'echo hi > /dev/full'; echo rc=$?",
  "rc=1\n",
  "sh: 1: echo: echo: I/O error",
  0
 ],
 [
  "head -c 70000 /dev/zero | wc -c",
  "70000\n",
  "",
  0
 ],
 [
  "head -c 3 /dev/urandom | wc -c",
  "3\n",
  "",
  0
 ]
]


def norm(x):
    return re.sub(r"[0-9.e-]+ s, [0-9.]+ [kMG]?B/s", "T", x)


bad = []
for c, o, e, rc in CASES:
    s = F.Shell(F.VFS())
    s.exec_mode = True
    s.run("mkdir -p /tmp/g; cd /tmp/g")
    s._err[:] = []
    out = s.run(c)
    err = "".join(s._err).rstrip("\n")
    if (norm(out), norm(err), s.last_rc) != (norm(o), norm(e.rstrip("\n")),
                                             rc):
        bad.append((c, (out, err, s.last_rc), (o, e, rc)))
for c, got, want in bad[:15]:
    print("DIFF %r\n   ours %r\n   real %r" % (c, got, want))
print("   device: %d/%d" % (len(CASES) - len(bad), len(CASES)))
sys.exit(1 if bad else 0)
