#!/usr/bin/env python3
"""Deep paths: PATH_MAX is enforced, and no tree can blow the stack.

The VFS accepted any path length, so `mkdir -p` built a 1500-component path
that real Linux refuses at ~4 KB ("File name too long"), and then ls -R, du
and tar -- recursive walkers -- died with a raw RecursionError on it. Even
under PATH_MAX a tree of one-letter names is ~2000 deep, past Python's
recursion limit; and each walker listed directories by scanning the whole
node table, so 2000 of them took 6-23 s.

Now: PATH_MAX/NAME_MAX at creation with ENAMETOOLONG messages in each
tool's shape, walkers driven by an explicit stack (_trampoline), and a
one-pass snapshot lister for read-only walks.

Each timing case runs in a child process with a hard timeout.

Usage:  python3 -W ignore deeppathtest.py      (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                               # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


# ------------------------------------------------------------ the limit
check("4095 bytes is a legal path",
      fakeshell.path_too_long(("/" + "a" * 199) * 20 + "/" + "b" * 94), False)
check("4096 bytes is not",
      fakeshell.path_too_long(("/" + "a" * 199) * 20 + "/" + "b" * 95), True)
check("a 255-byte name is legal", fakeshell.path_too_long("/" + "n" * 255),
      False)
check("a 256-byte name is not", fakeshell.path_too_long("/" + "n" * 256),
      True)

SH = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                     peer_port=40888)


def run(cmd):
    errs = []
    SH.err = lambda m: errs.append(str(m))
    out = SH.run(cmd)
    return ((out[0] if isinstance(out, tuple) else out) or ""), errs


DEEP = "/".join(["abcd"] * 900)          # ~4.5 KB, past PATH_MAX
TOO = "File name too long"
for label, cmd, want in (
        ("mkdir -p", "cd /tmp && mkdir -p %s" % DEEP,
         "mkdir: cannot create directory \u2018%s\u2019: %s" % (DEEP, TOO)),
        ("mkdir", "cd /tmp && mkdir %s" % DEEP,
         "mkdir: cannot create directory \u2018%s\u2019: %s" % (DEEP, TOO)),
        ("touch", "cd /tmp && touch %s" % DEEP,
         "touch: cannot touch '%s': %s" % (DEEP, TOO)),
        # An interactive login shell is argv0 "-bash" (VM 940, measured).
        ("cd", "cd /tmp && cd %s" % DEEP,
         "-bash: cd: %s: %s" % (DEEP, TOO)),
        ("ls", "cd /tmp && ls %s" % DEEP,
         "ls: cannot access '%s': %s" % (DEEP, TOO)),
        ("cat", "cd /tmp && cat %s" % DEEP, "cat: %s: %s" % (DEEP, TOO)),
        ("redirect", "cd /tmp && echo x > %s" % DEEP,
         "-bash: %s: %s" % (DEEP, TOO)),
        ("a 300-byte name", "cd /tmp && touch %s" % ("x" * 300),
         "touch: cannot touch '%s': %s" % ("x" * 300, TOO))):
    _o, errs = run(cmd)
    check("%s past PATH_MAX says ENAMETOOLONG" % label,
          errs[-1:] if errs else [], [want])
check("and nothing was created",
      SH.fs.exists("/tmp/" + "/".join(["abcd"] * 820)), False)
_o, _e = run("cd /tmp && mkdir -p ok/a/b && ls -d ok/a/b")
check("an ordinary mkdir -p still works", _o, "ok/a/b\n")

# --------------------------------------------- walkers on a deep tree
CHILD = r"""
import json, sys, time
sys.path.insert(0, %r)
import fakeshell
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23", peer_port=40888)
# 1500 levels: past Python's recursion limit (1000), and with paths short
# enough that the listings stay under the shell's 4 MB pipe cap.
p = "/tmp/d"; sh.fs.mkdir(p)
for _ in range(1500):
    p += "/a"; sh.fs.mkdir(p)
sh.fs.write(p + "/leaf", b"x")
out = [["levels", p.count("/a"), len(p), 0]]
for label, cmd in json.loads(sys.argv[1]):
    t0 = time.time()
    try:
        o = sh.run(cmd)
    except RecursionError:
        o = "<RecursionError>"
    except Exception as exc:
        o = "<raised %%s: %%s>" %% (type(exc).__name__, exc)
    out.append([label, o or "", time.time() - t0, 1])
print(json.dumps(out))
""" % os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CASES = [
    ("find", "find /tmp/d | wc -l", 2.0, "1502\n"),
    ("find -name", "find /tmp/d -name leaf | wc -l", 2.0, "1\n"),
    ("ls -R", "ls -R /tmp/d | grep -c ':$'", 6.0, "1501\n"),
    ("du -s", "du -s /tmp/d | cut -f2", 2.0, "/tmp/d\n"),
    ("du -a", "du -a /tmp/d | wc -l", 3.0, "1502\n"),
    ("tar cf", "tar cf /tmp/t.tar /tmp/d; echo rc=$?", 3.0, "rc=0\n"),
    ("tar tf", "tar tf /tmp/t.tar | wc -l", 2.0, "1502\n"),
    ("rm -rf", "rm -rf /tmp/d; ls /tmp/d 2>/dev/null | wc -l", 3.0, "0\n"),
]
try:
    p = subprocess.run([sys.executable, "-W", "ignore", "-c", CHILD,
                        json.dumps([[c[0], c[1]] for c in CASES])],
                       capture_output=True, text=True, timeout=240)
    res = json.loads(p.stdout.strip().splitlines()[-1])
except subprocess.TimeoutExpired:
    res = None
except Exception:                                              # noqa: BLE001
    res = []
    FAILS.append("FAIL child output unreadable:\n%s" % p.stderr[-1500:])
    CHECKS.append(False)
check("the deep-tree walks all returned", res is not None, True)
if res:
    check("the tree is 1500 levels deep", res[0][1], 1500)
for row, case in zip((res or [])[1:], CASES):
    label, o, dt, _ = row
    _l, _c, limit, want = case
    check("%s on a 2000-deep tree: no exception" % label,
          o.startswith("<"), False)
    check("%s: bounded (< %.0f s)" % (label, limit), dt < limit, True)
    check("%s: correct" % label, o, want)

# And the deepest tree PATH_MAX allows (~2044 one-letter levels): output
# beyond the pipe cap is not the point here, only that nothing raises.
CHILD2 = r"""
import sys, time
sys.path.insert(0, %r)
import fakeshell
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23", peer_port=40888)
p = "/tmp/m"; sh.fs.mkdir(p)
while sh.fs.mkdir(p + "/a"):
    p += "/a"
t0 = time.time(); bad = []
for cmd in ("ls -R /tmp/m >/dev/null", "du -a /tmp/m >/dev/null",
            "tar cf /tmp/m.tar /tmp/m", "find /tmp/m >/dev/null"):
    try:
        sh.run(cmd)
    except Exception as exc:
        bad.append("%%s: %%s" %% (cmd, type(exc).__name__))
import json
print(json.dumps([p.count("/a"), len(p), round(time.time() - t0, 2), bad]))
""" % os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    p2 = subprocess.run([sys.executable, "-W", "ignore", "-c", CHILD2],
                        capture_output=True, text=True, timeout=240)
    line = p2.stdout.strip().splitlines()[-1]
    lv, ln, secs, bad = json.loads(line)
except Exception:                                              # noqa: BLE001
    lv, ln, secs, bad = 0, 0, 999, ["no result"]
check("PATH_MAX stops the deepest tree just under 4096 bytes",
      (lv > 2000, ln < 4096), (True, True))
check("walking it raises nothing", bad, [])
check("...and all four walks finish in bounded time (< 15 s)", secs < 15,
      True)

# ordinary listings unchanged
o, _e = run("cd /tmp && mkdir -p t/x/y && touch t/x/f t/x/y/g && ls -R t | cat")
check("ls -R of a small tree", o, "t:\nx\n\nt/x:\nf\ny\n\nt/x/y:\ng\n")
o, _e = run("cd /tmp && tar cf s.tar t && tar tf s.tar")
check("tar member order", o, "t/\nt/x/\nt/x/f\nt/x/y/\nt/x/y/g\n")
o, _e = run("du -a /tmp/t | cut -f2")
check("du -a order", o, "/tmp/t/x/f\n/tmp/t/x/y/g\n/tmp/t/x/y\n/tmp/t/x\n"
      "/tmp/t\n")

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   deeppath: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
