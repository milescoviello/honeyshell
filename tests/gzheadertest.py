#!/usr/bin/env python3
"""gzip and tar -z write the header GNU gzip writes, byte for byte.

Python's gzip module stamps OS 255 and XFL 2 and put the clock and a file
name into pipe output, so `echo x | gzip | od` began 1f 8b 08 00 <now> 02
ff where trixie writes 1f 8b 08 00 00000000 00 03, and `tar czf - | file -`
showed a "last modified" date no real tarball carries (F75). Measured on
hp-test: OS byte 3; XFL 2 at -9, 4 at -1, 0 otherwise; a file's name and
mtime only when a file was compressed, neither for a pipe or with -n; and
level-6 deflate whose bytes match gzip's own for these inputs.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.44")
s.exec_mode = True
s.run("cd /tmp; echo hello > gf; touch -d @1700000000 gf; echo x > f; "
      "touch -d @1700000000 f")


def head(cmd, n=12):
    return s.run("%s | od -An -tx1 -N%d | tr -s ' \\n' ' '" % (cmd, n)).strip()


eq("a pipe: no name, MTIME 0, XFL 0, OS 3",
   s.run("echo x | gzip | od -An -tx1"),
   " 1f 8b 08 00 00 00 00 00 00 03 ab e0 02 00 1f 08\n"
   " ea 46 02 00 00 00\n")
eq("a file: FNAME, its mtime, then its name",
   head("gzip -c f"), "1f 8b 08 08 00 f1 53 65 00 03 66 00")
eq("-9 sets XFL 2", head("gzip -9c f"), "1f 8b 08 08 00 f1 53 65 02 03 66 00")
eq("--best is -9", head("gzip --best -c gf", 10),
   "1f 8b 08 08 00 f1 53 65 02 03")
eq("-1 sets XFL 4", head("seq 1 2000 | gzip -1", 10),
   "1f 8b 08 00 00 00 00 00 04 03")
eq("-n drops the name and the mtime", s.run("gzip -nc gf | od -An -tx1"),
   " 1f 8b 08 00 00 00 00 00 00 03 cb 48 cd c9 c9 e7\n"
   " 02 00 20 30 3a 36 06 00 00 00\n")
# md5 of the whole stream, measured on hp-test at each level.
for lvl, md5 in (("", "ca4c9e025f9b57a968e00ed8ab099fd1"),
                 ("-9", "f834f115556115c8241f23f8a8fa7b74"),
                 ("-1", "20dcf537327002cfcfd1ae8894bf6de0")):
    eq("gzip %s deflates as GNU gzip does, byte for byte" % (lvl or "-6"),
       s.run("seq 1 2000 | gzip %s | md5sum" % lvl), "%s  -\n" % md5)
eq("tar czf is a pipe to gzip: no name, MTIME 0",
   head("tar czf - f", 10), "1f 8b 08 00 00 00 00 00 00 03")
s.run("tar czf a.tgz f")
eq("...and file(1) reads no date off it",
   s.run("file a.tgz"),
   "a.tgz: gzip compressed data, from Unix, original size modulo 2^32 "
   "10240\n")
eq("...and it still unpacks", s.run("tar tzf a.tgz"), "f\n")
eq("gunzip round-trips a pipe", s.run("echo round | gzip | gunzip"),
   "round\n")
eq("a rotated log is level 6 too, XFL 0",
   s.run("od -An -tx1 -j8 -N2 /var/log/syslog.2.gz | tr -d ' \\n'"), "0003")

print("   gzheader: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
