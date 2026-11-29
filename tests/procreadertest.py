#!/usr/bin/env python3
"""/proc/self is the process reading it, and ls /proc counts itself as ps does.

/proc/self was the session's shell, so `cat /proc/self/cmdline` said -bash,
`readlink /proc/self/exe` /usr/bin/bash and `cat /proc/self/comm` bash
whatever read them (F58); and `ls /proc` listed one pid fewer than `ps -e`,
because ps counts itself and its pipeline and ls did not (F92). On trixie
(hp-test) `ls /proc | grep -c` and `ps -e | wc -l` are the same number.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys
import time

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


s = F.Shell(F.VFS(), peer="198.51.100.53")
s.exec_mode = True

eq("readlink /proc/self/exe is readlink", s.run("readlink /proc/self/exe"),
   "/usr/bin/readlink\n")
eq("cat /proc/self/comm is cat", s.run("cat /proc/self/comm"), "cat\n")
eq("...and its argv", s.run("cat /proc/self/cmdline | tr '\\0' ' '"),
   "cat /proc/self/cmdline ")
eq("head's status names head",
   s.run("head -1 /proc/self/status"), "Name:\thead\n")
eq("a wrapper hands the process to what it runs",
   s.run("sudo readlink /proc/self/exe"), "/usr/bin/readlink\n")
shell = s.run("echo $$").strip()
eq("its pid is its own, and its parent is the shell",
   (s.run("readlink /proc/self").strip() != shell,
    s.run("cut -d' ' -f4 /proc/self/stat").strip()), (True, shell))
eq("a builtin still reads the shell's",
   s.run("read c < /proc/self/comm; echo $c"), "bash\n")
eq("/proc/$$ is the shell", s.run("cat /proc/$$/comm"), "bash\n")
eq("the reader is gone once it has exited",
   s.run("p=$(readlink /proc/self); ls -d /proc/$p 2>&1 | grep -c 'No such'"),
   "1\n")
eq("ls /proc and ps -e count the same processes",
   s.run("ls /proc | grep -cE '^[0-9]+$'"),
   s.run("ps -e --no-headers | wc -l"))
t0 = time.time()
s.run("for p in /proc/[0-9]*/comm; do read c < $p; done")
eq("a loop over every /proc/<pid> makes no processes of its own",
   time.time() - t0 < 30, True)

print("   procreader: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
