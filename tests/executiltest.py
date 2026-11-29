#!/usr/bin/env python3
"""whereis, logname and nsenter answer as trixie's util-linux and coreutils do.

`whereis tar` said "/bin/tar /usr/bin/tar" -- the merged-/usr symlink's
spelling as a second hit -- `logname` over an exec channel claimed a login
that exec sessions do not have, and `nsenter` refused everything with
EPERM, which root entering this box's own namespaces never sees (F247
F270). Measured on trixie: whereis searches util-linux's own list and
dedupes merged-/usr; logname with no utmp entry is "logname: no login
name", rc 1; nsenter with no namespace named is "no namespace specified",
its --help is 1515 bytes, and option errors carry util-linux's "Try" line.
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


s = F.Shell(F.VFS(), peer="198.51.100.46")
s.exec_mode = True


def both(cmd):
    return s.run("{ %s; } 2>&1; echo rc=$?" % cmd)


# No man pages: this box's dpkg excludes /usr/share/man, so whereis has
# none to report -- the binary alone, once.
eq("whereis tar names /usr/bin/tar once", s.run("whereis tar"),
   "tar: /usr/bin/tar\n")
eq("whereis -b", s.run("whereis -b tar"), "tar: /usr/bin/tar\n")
eq("an unknown name is its name and a colon", s.run("whereis nosuchcmd"),
   "nosuchcmd:\n")
eq("several names, one line each",
   len(s.run("whereis ls bash nginx").splitlines()), 3)
eq("nginx's config directory is found beside it",
   s.run("whereis nginx").split()[:3],
   ["nginx:", "/usr/sbin/nginx", "/etc/nginx"])

eq("logname over exec has no login", both("logname"),
   "logname: no login name\nrc=1\n")

eq("nsenter with no namespace", both("nsenter"),
   "nsenter: no namespace specified\nrc=1\n")
eq("nsenter --help is util-linux's, 1515 bytes",
   s.run("nsenter --help | wc -c"), "1515\n")
eq("-h is --help", s.run("nsenter -h | head -3"),
   "\nUsage:\n nsenter [options] [<program> [<argument>...]]\n")
eq("an unknown option", both("nsenter --bogus"),
   "nsenter: unrecognized option '--bogus'\n"
   "Try 'nsenter --help' for more information.\nrc=1\n")
eq("-t without its pid", both("nsenter -t"),
   "nsenter: option requires an argument -- 't'\n"
   "Try 'nsenter --help' for more information.\nrc=1\n")
eq("root entering pid 1's namespaces runs the command",
   both("nsenter -t 1 -m -u -n echo inside"), "inside\nrc=0\n")
eq("-V is util-linux's banner", s.run("nsenter -V").split()[:3],
   ["nsenter", "from", "util-linux"])

print("   executil: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
