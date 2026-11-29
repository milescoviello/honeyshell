#!/usr/bin/env python3
"""An uploaded script cannot pin the honeypot.

Exec requests and typed lines stop at MAX_CMD_LEN, but a script arrives
whole: SFTP-upload it (uploads go to 8 MB) and run `bash f.sh`. One 1 MB
line took 15.9 s on the guest and a 4 MB line over 95 s -- regex matches on
`text[i:]` slices and shlex's `token += c`, both quadratic -- and 50k short
lines took 2.9 s, all inside the one honeypot-ssh process with the GIL held.

The parser now matches in place, appends runs of plain characters whole, and
Shell.run has budgets (MAX_SCRIPT_BYTES, MAX_SCRIPT_LINE, MAX_SCRIPT_LINES)
that end an oversized script the way bash ends when malloc fails.

Each timing case runs in a child process with a hard timeout.

Usage:  python3 -W ignore scriptbudgettest.py      (expect N/N)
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
files = {
  "/tmp/one8.sh": "echo " + "a" * (8 << 20) + "\n",
  "/tmp/many8.sh": "echo hi\n" * ((8 << 20) // 8),
  "/tmp/many1.sh": "true\n" * ((1 << 20) // 5 - 10),
  "/tmp/word800.sh": "echo " + "a" * 100000 + "\n",
  "/tmp/longok.sh": "echo " + "QUJD" * 25000 + " | base64 -d | wc -c\n",
  "/tmp/esc.sh": "printf '" + "\\x41" * 25000 + "' | wc -c\n",
}
for p, body in files.items():
    sh.rawfs.write(p, body.encode())
out = []
for label, cmd in json.loads(sys.argv[1]):
    t0 = time.time()
    try:
        o = sh.run(cmd)
    except Exception as exc:
        o = "<raised %%s: %%s>" %% (type(exc).__name__, exc)
    out.append([label, o or "", time.time() - t0])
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


CASES = [
    # label, command, time limit, expected output (or a substring with "~")
    ("8 MB single-line script", "bash /tmp/one8.sh 2>&1; echo rc=$?", 2.0,
     "~bash: xmalloc: cannot allocate"),
    ("8 MB many-line script", "bash /tmp/many8.sh 2>&1 | tail -1; "
     "echo rc=${PIPESTATUS[0]}", 2.0, "~bash: xmalloc: cannot allocate"),
    ("8 MB script under sh", "sh /tmp/many8.sh 2>&1; echo rc=$?", 2.0,
     "~sh: 0: Out of space"),
    ("8 MB script piped to bash", "cat /tmp/one8.sh | bash 2>&1; echo rc=$?",
     3.0, "~xmalloc"),
    ("1 MB of short lines stops at the line budget",
     "bash /tmp/many1.sh 2>&1; echo rc=$?", 3.0, "~rc=2"),
    ("a 100 KB word still runs", "bash /tmp/word800.sh | wc -c", 2.0,
     "100001\n"),
    ("a 100 KB base64 line still decodes", "bash /tmp/longok.sh", 2.0,
     "75000\n"),
    ("25k printf escapes are linear", "bash /tmp/esc.sh", 2.0, "25000\n"),
]
res = run_cases([[c[0], c[1]] for c in CASES], timeout=240)
check("every oversized script returned", res is not None, True)
for row, case in zip(res or [], CASES):
    label, o, dt = row
    _l, _c, limit, want = case
    check("%s: bounded (< %.0f s)" % (label, limit), dt < limit, True)
    if want.startswith("~"):
        check("%s: %s" % (label, want[1:]), want[1:] in o, True)
    else:
        check("%s: output" % label, o, want)
    if "xmalloc" in want or "Out of space" in want:
        check("%s: exit status 2" % label, "rc=2" in o, True)

NORMAL = [
    ("functions, heredoc, loop",
     "printf 'f(){ echo in-f; }\\nf\\ncat <<EOF\\nheredoc ok\\nEOF\\n"
     "for i in 1 2; do echo $i; done\\n' > /tmp/n.sh; bash /tmp/n.sh",
     "in-f\nheredoc ok\n1\n2\n"),
    ("case/esac and $( )",
     "printf 'x=$(echo b)\\ncase $x in a) echo A;; b) echo B;; esac\\n'"
     " > /tmp/c.sh; bash /tmp/c.sh", "B\n"),
    ("redirections at depth 0 and nested",
     "printf '( ls /nope 2>/dev/null; echo in ) 2>&1\\necho out 3>&1\\n'"
     " > /tmp/r.sh; bash /tmp/r.sh", "in\nout\n"),
    ("keywords next to plain words",
     "printf 'if true; then echo yes; fi\\nfiles=1; done_x=2; echo $files"
     " $done_x\\n' > /tmp/k.sh; bash /tmp/k.sh", "yes\n1 2\n"),
    ("comments and #", "printf '#!/bin/sh\\n# c\\necho a#b ${#HOME}\\n'"
     " > /tmp/h.sh; bash /tmp/h.sh", "a#b 5\n"),
]
res = run_cases([[c[0], c[1]] for c in NORMAL], timeout=240)
check("the ordinary scripts all ran", res is not None and len(res),
      len(NORMAL))
for row, case in zip(res or [], NORMAL):
    check("%s unchanged" % case[0], row[1], case[2])

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   scriptbudget: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
