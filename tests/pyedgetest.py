#!/usr/bin/env python3
"""python3's open() refuses bad arguments and f-strings honour !r, !s and !a.

`open()` with no file was an IsADirectoryError -- '' resolved to the cwd --
where python refuses the call itself, and `f"{x!r}"` printed x unquoted,
which also took the quotes off `f"{x=}"` (F174). The rest of that finding
-- read(n), r+ and readlines() on an empty file -- was already right and is
pinned here too. Expected values are python 3.13's on hp-test.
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


s = F.Shell(F.VFS(), peer="198.51.100.68")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


def last_err(cmd):
    out, err = both(cmd)
    return out, err.rstrip("\n").splitlines()[-1]


eq("open() with no file", last_err('python3 -c "print(open())"; echo rc=$?'),
   ("rc=1\n", "TypeError: open() missing required argument 'file' (pos 1)"))
eq("open(None)", last_err("python3 -c 'print(open(None))'; echo rc=$?"),
   ("rc=1\n", "TypeError: expected str, bytes or os.PathLike object, not "
    "NoneType"))
eq('open("")', last_err("python3 -c 'print(open(\"\"))'; echo rc=$?"),
   ("rc=1\n", "FileNotFoundError: [Errno 2] No such file or directory: ''"))
eq("nine arguments", last_err("python3 -c 'print(open(1,2,3,4,5,6,7,8,9))'; "
                              "echo rc=$?"),
   ("rc=1\n", "TypeError: open() takes at most 8 arguments (9 given)"))
eq("!r !s !a and a spec", both(
    """python3 -c 'x="a"; print(f"{x!r} {x!s} {x!a} {x!r:>5}")'"""),
   ("'a' a 'a'   'a'\n", ""))
eq("the = form", both(
    """python3 -c 'x=3; print(f"{x=}|{x = }|{x=!s}|{x=:>4}")'"""),
   ("x=3|x = 3|x=3|x=   3\n", ""))
eq("a nested spec", both("""python3 -c 'w=6; print(f"[{1.5:>{w}}]")'"""),
   ("[   1.5]\n", ""))
eq("read(5)", both("printf hello-world > /tmp/lva.txt; python3 -c "
                   "\"print(open('/tmp/lva.txt').read(5))\""), ("hello\n", ""))
eq("r+ reads", both("python3 -c \"print(repr(open('/tmp/lva.txt','r+')"
                    ".read()))\""), ("'hello-world'\n", ""))
eq("an empty file's readlines", both(": > /tmp/e.txt; python3 -c \"print("
                                     "open('/tmp/e.txt').readlines())\""),
   ("[]\n", ""))

print("   pyedge: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
