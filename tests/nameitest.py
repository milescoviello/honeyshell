#!/usr/bin/env python3
"""namei types every component and follows the box's own symlinks.

It printed each component as a directory and never looked at one: `namei
/bin/sh` was d /, d bin, d sh, where trixie shows bin -> usr/bin, walks
into it, and shows sh -> dash (F222) -- on a box whose `ls -ld /bin` was
right. Expected text is util-linux 2.41's on hp-test.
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


s = F.Shell(F.VFS(), peer="198.51.100.50")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


SH = ("f: /bin/sh\n d /\n l bin -> usr/bin\n   d usr\n   d bin\n"
      " l sh -> dash\n   - dash\n")
eq("namei /bin/sh walks both links", both("namei /bin/sh; echo rc=$?"),
   (SH + "rc=0\n", ""))
eq("-l is modes, owners, vertical", s.run("namei -l /bin/sh"),
   "f: /bin/sh\ndrwxr-xr-x root root /\nlrwxrwxrwx root root bin -> usr/bin"
   "\ndrwxr-xr-x root root   usr\ndrwxr-xr-x root root   bin\n"
   "lrwxrwxrwx root root sh -> dash\n-rwxr-xr-x root root   dash\n")
eq("-m", s.run("namei -m /bin/sh"),
   "f: /bin/sh\n drwxr-xr-x /\n lrwxrwxrwx bin -> usr/bin\n"
   "   drwxr-xr-x usr\n   drwxr-xr-x bin\n lrwxrwxrwx sh -> dash\n"
   "   -rwxr-xr-x dash\n")
eq("-o", s.run("namei -o /bin/sh"),
   "f: /bin/sh\n d root root /\n l root root bin -> usr/bin\n"
   "   d root root usr\n   d root root bin\n l root root sh -> dash\n"
   "   - root root dash\n")
eq("-n does not follow", s.run("namei -n /bin/sh"),
   "f: /bin/sh\n d /\n l bin -> usr/bin\n l sh -> dash\n")
eq("-v", s.run("namei -v /bin/sh"),
   "f: /bin/sh\nd /\nl bin -> usr/bin\nd   usr\nd   bin\nl sh -> dash\n"
   "-   dash\n")
eq("-x marks the mount point", s.run("namei -x /bin/sh").splitlines()[1],
   " D /")
eq("an alternatives chain, two links deep",
   s.run("namei /usr/bin/awk"),
   "f: /usr/bin/awk\n d /\n d usr\n d bin\n l awk -> /etc/alternatives/awk"
   "\n   d /\n   d etc\n   d alternatives\n   l awk -> /usr/bin/gawk\n"
   "     d /\n     d usr\n     d bin\n     - gawk\n")
eq("a missing component", both("namei /etc/nope/x; echo rc=$?"),
   ("f: /etc/nope/x\n d /\n d etc\n    nope - No such file or directory\n"
    "rc=1\n", ""))
eq("relative paths start where you are",
   s.run("cd /etc; namei passwd; namei ."),
   "f: passwd\n - passwd\nf: .\n d .\n")
eq("a relative link target", s.run("ln -sfn ../etc /tmp/rel; "
                                   "namei /tmp/rel/hostname"),
   "f: /tmp/rel/hostname\n d /\n d tmp\n l rel -> ../etc\n   d ..\n"
   "   d etc\n - hostname\n")
out, err = both("ln -sf /tmp/loopa /tmp/loopb; ln -sf /tmp/loopb /tmp/loopa;"
                " namei /tmp/loopa; echo rc=$?")
eq("a loop stops at the twenty-first link",
   (sum(1 for ln in out.splitlines() if ln.strip().startswith("l ")),
    out.splitlines()[-1], err),
   (21, "rc=1", "namei: /tmp/loopa: exceeded limit of symlinks\n"))
eq("columns are as wide as the widest in the whole call",
   s.run("namei -l /etc/shadow /tmp"),
   "f: /etc/shadow\ndrwxr-xr-x root root   /\ndrwxr-xr-x root root   etc\n"
   "-rw-r----- root shadow shadow\nf: /tmp\ndrwxr-xr-x root root   /\n"
   "drwxrwxrwt root root   tmp\n")
eq("no operand", both("namei; echo rc=$?"),
   ("rc=1\n", "namei: pathname argument is missing\n"
    "Try 'namei --help' for more information.\n"))
eq("a bad option", both("namei --bogus; echo rc=$?"),
   ("rc=1\n", "namei: unrecognized option '--bogus'\n"
    "Try 'namei --help' for more information.\n"))

print("   namei: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
