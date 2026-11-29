#!/usr/bin/env python3
"""ionice, renice and chrt fail where util-linux fails and keep what they set.

`ionice -c3 -p 99999` printed nothing and exited 0; `renice -n 5 -p 99999`
said "failed to get priority: No such process" without the pid; `renice -u
www-data 10` succeeded where util-linux reads -u as the priority; and
`chrt -f -p 5 1` returned 0 with the readback still SCHED_OTHER (F275).
Error texts are util-linux 2.41.5's on hp-test. Sets that hp-test (a
container without CAP_SYS_NICE) refuses succeed here, as they do for root
on a VM, and stay set.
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


s = F.Shell(F.VFS(), peer="198.51.100.51")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


TRY = "Try 'renice --help' for more information.\n"
eq("ionice on a dead pid", both("ionice -c3 -p 99999; echo rc=$?"),
   ("rc=1\n", "ionice: ioprio_set failed: No such process\n"))
eq("...and reading one", both("ionice -p 99999; echo rc=$?"),
   ("rc=1\n", "ionice: ioprio_get failed: No such process\n"))
eq("ionice reads back what it set", s.run("ionice -c3 -p 1; ionice -p 1"),
   "idle\n")
eq("a class by name", s.run("ionice -c best-effort -n 7 -p 1; ionice -p 1"),
   "best-effort: prio 7\n")
eq("an unknown class warns and the kernel refuses it",
   both("ionice -c9 -p 1; echo rc=$?"),
   ("rc=1\n", "ionice: unknown prio class 9\n"
    "ionice: ioprio_set failed: Invalid argument\n"))
eq("ionice runs a command", s.run("ionice -c2 -n7 echo ran"), "ran\n")

eq("renice on a dead pid names it",
   both("renice -n 5 -p 99999; echo rc=$?"),
   ("rc=1\n", "renice: failed to get priority for 99999 (process ID): "
    "No such process\n"))
eq("the priority comes first", both("renice -u www-data 10; echo rc=$?"),
   ("rc=1\n", "renice: invalid priority '-u'\n" + TRY))
eq("a user is reported by uid",
   s.run("renice 10 -u www-data"),
   "33 (user ID) old priority 0, new priority 10\n")
eq("...and every process of theirs moved",
   set(s.run("ps -o ni= -u www-data").split()), {"10"})
eq("renice keeps the value, and the next one starts from it",
   s.run("renice -n 5 -p 1; renice +3 1; ps -o ni= -p 1"),
   "1 (process ID) old priority 0, new priority 5\n"
   "1 (process ID) old priority 5, new priority 3\n  3\n")
eq("no target", both("renice -n 5; echo rc=$?"),
   ("rc=1\n", "renice: not enough arguments\n" + TRY))

eq("chrt -p", s.run("chrt -p 1"),
   "pid 1's current scheduling policy: SCHED_OTHER\n"
   "pid 1's current scheduling priority: 0\n"
   "pid 1's current runtime parameter: 1400000\n")
eq("chrt on a dead pid", both("chrt -p 99999; echo rc=$?"),
   ("rc=1\n", "chrt: failed to get pid 99999's policy: No such process\n"))
eq("a set sticks", s.run("chrt -f -p 5 1; echo rc=$?; chrt -p 1"),
   "rc=0\npid 1's current scheduling policy: SCHED_FIFO\n"
   "pid 1's current scheduling priority: 5\n")
eq("a priority outside the policy's range", both("chrt -o -p 5 1; echo rc=$?"),
   ("rc=1\n", "chrt: unsupported priority value for the policy: 5 "
    "(see --max for valid range)\n"))
eq("SCHED_BATCH keeps its runtime line",
   s.run("chrt -b -p 0 1; chrt -p 1").splitlines()[-1],
   "pid 1's current runtime parameter: 1400000")
eq("chrt runs a command", s.run("chrt -f 5 echo ran"), "ran\n")

print("   schedtool: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
