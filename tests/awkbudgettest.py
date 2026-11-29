#!/usr/bin/env python3
"""awk cannot pin the honeypot with a huge program or an endless loop.

`awk -f prog` with a 1.3 MB uploaded program took ~7.7 s to parse on the
guest, inside the one honeypot process -- the lexer sliced the rest of the
source for every token, which is quadratic -- and uploads go up to 8 MB.
while(1) and do{}while(1) had no limit at all (only for() had a guard).

awkemu now lexes in place (linear), caps a program at MAX_TOKENS and every
loop at MAX_LOOP iterations program-wide, and ends over-budget runs the way
mawk ends when memory runs out.

Each timing case runs in a child process with a hard timeout, so a
regression fails the suite instead of hanging it.

Usage:  python3 -W ignore awkbudgettest.py      (expect N/N)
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
import awkemu                                                  # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


CHILD = r"""
import json, sys, time
sys.path.insert(0, %r)
import fakeshell
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23", peer_port=40888)
body = "".join('{ x%%d = $1 + %%d; if (x%%d > 3) print "v", x%%d }\n'
               %% (i, i, i, i) for i in range(25000))       # ~1.4 MB
sh.rawfs.write("/tmp/big.awk", body.encode())
sh.rawfs.write("/tmp/huge.awk", (body * 4).encode())       # ~5.7 MB
out = []
for label, cmd in json.loads(sys.argv[1]):
    errs = []
    sh.err = lambda m, _e=errs: _e.append(str(m))
    t0 = time.time()
    try:
        res = sh.run(cmd)
    except Exception as exc:
        res = ("<raised %%s: %%s>" %% (type(exc).__name__, exc), 1)
    o = res[0] if isinstance(res, tuple) else res
    out.append([label, o or "", "\n".join(errs), getattr(sh, "last_rc", None),
                time.time() - t0])
print(json.dumps(out))
""" % os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cases(pairs, timeout):
    try:
        p = subprocess.run([sys.executable, "-W", "ignore", "-c", CHILD,
                            json.dumps(pairs)], capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:                                          # noqa: BLE001
        FAILS.append("FAIL child output unreadable:\n%s" % p.stderr[-1500:])
        CHECKS.append(False)
        return []


HEAVY = [
    ("awk -f 1.4 MB", "echo 5 | awk -f /tmp/big.awk", 3.0,
     "awk: out of memory", 2),
    ("awk -f 5.7 MB", "echo 5 | awk -f /tmp/huge.awk", 3.0,
     "awk: out of memory", 2),
    # mawk by name: its budget ends the way mawk ends out of memory. The
    # box's awk is gawk (mariadb-server depends on it, refdiff batch 35),
    # which never runs out of memory counting -- see GAWK below.
    ("while(1)", "mawk 'BEGIN { while (1) x++ }'", 10.0,
     "awk: run time error: out of memory", 2),
    ("do while(1)", "mawk 'BEGIN { do x++; while (1) }'", 10.0,
     "awk: run time error: out of memory", 2),
    ("for(;;)", "mawk 'BEGIN { for (;;) x++ }'", 10.0,
     "awk: run time error: out of memory", 2),
]
res = run_cases([[c[0], c[1]] for c in HEAVY], timeout=180)
check("every over-budget program returned", res is not None, True)
for row, case in zip(res or [], HEAVY):
    label, o, e, rc, dt = row
    _l, _c, limit, want_err, want_rc = case
    check("%s finishes in bounded time (< %.0f s)" % (label, limit),
          dt < limit, True)
    check("%s ends the way mawk ends out of memory" % label,
          want_err in (e + o), True)
    check("%s exit status" % label, rc, want_rc)

# gawk's endless loop holds the shell as a hung process does (the sleep
# budget, as a socat listener): no out-of-memory text, and the suite's
# HONEY_SLEEP_CAP keeps it short.
GAWK = [("gawk while(1)", "awk 'BEGIN { while (1) x++ }'"),
        ("gawk for(;;)", "gawk 'BEGIN { for (;;) x++ }'")]
os.environ.setdefault("HONEY_SLEEP_CAP", "2")
res = run_cases([list(c) for c in GAWK], timeout=120)
for row in res or []:
    label, o, e, rc, dt = row
    check("%s: no mawk out-of-memory message" % label,
          "out of memory" in (e + o), False)
    check("%s: returns within the sleep budget" % label, dt < 60, True)

NORMAL = [
    ("sum a column", "printf '1 a\\n2 b\\n3 c\\n' | awk '{s += $1} END {print s}'",
     "6\n"),
    ("NF and NR", "printf 'a b c\\nd e\\n' | awk '{print NR, NF}'",
     "1 3\n2 2\n"),
    ("printf", "echo 3.14159 | awk '{printf \"%.2f|%5s|\\n\", $1, \"x\"}'",
     "3.14|    x|\n"),
    ("string functions", "echo hello | awk '{print toupper(substr($0, 2, 3)), "
     "length($0), index($0, \"l\")}'", "ELL 5 3\n"),
    ("a real loop still runs", "awk 'BEGIN { for (i = 0; i < 100000; i++) "
     "s += i; print s }'", "4999950000\n"),
    ("nested while", "awk 'BEGIN { i = 0; while (i < 300) { j = 0; "
     "while (j < 300) j++; i++ } print i * j }'", "90000\n"),
    ("hex, octal and \\x escapes", "awk 'BEGIN { print \"\\x41\\101\", 0x1F + 0, "
     "1.5e3, .5 }'", None),
    ("-F and $NF", "echo 'a:b:c' | awk -F: '{print $NF}'", "c\n"),
]
res = run_cases([[c[0], c[1]] for c in NORMAL], timeout=180)
check("the ordinary programs all ran", res is not None and len(res),
      len(NORMAL))
for row, case in zip(res or [], NORMAL):
    label, o, e, rc, dt = row
    if case[2] is None:
        # Whatever mawk's numeric quirks, the escapes lex to AA.
        check("%s still lexes" % label, o.startswith("AA "), True)
        continue
    check("%s unchanged" % label, o, case[2])

# The in-place lexer yields the same tokens the slicing one did.
toks = awkemu._lex('x = 0x1F + 1.5e3 - .5; s = "a\\x41\\101b"; print foo_9')
check("tokens: numbers, names and escapes",
      [t for t in toks if t[0] in ("NUMBER", "NAME", "STRING", "FUNC_NAME")],
      [("NAME", "x"), ("NUMBER", "0x1F"), ("NUMBER", "1.5e3"),
       ("NUMBER", ".5"), ("NAME", "s"), ("STRING", "aAAb"),
       ("NAME", "foo_9")])
check("the budgets are what the docs say",
      (awkemu.MAX_TOKENS, awkemu.MAX_LOOP), (200000, 2000000))

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   awkbudget: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
