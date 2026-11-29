#!/usr/bin/env python3
"""Subshells and pipeline stages fork, and loops are not cut at 2000.
Found by the 2026-11-22 overnight Qwen pass (F20) and measured on trixie:
  while [ $i -lt 3000 ] ...    ours stopped silently at 2000 (while, until,
                               for-in and for ((;;)) alike); bash runs all
  cmd | while read; do n=..    bash runs each stage of a pipeline in a
                               subshell, so n is unset after; ours kept it,
                               and `echo x | read y` set y
  (cd /tmp); pwd               ours printed /tmp: ( ) restored variables and
                               shopts only, so cwd, set -u, umask, aliases,
                               functions and arrays leaked to the parent
Now a subshell and every stage of a multi-command pipeline save and
restore the whole fork state (Shell._fork_state), and loops stop at
MAX_LOOP (10^6) iterations or LOOP_SECONDS (20 s) of loop time per
top-level command, whichever is first.

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore forktest.py      (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                               # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


GOLDEN = [
    ('i=0; while [ $i -lt 3000 ]; do i=$((i+1)); done; echo i=$i',
     'i=3000\n',
     '', 0),
    ('n=0; for x in $(seq 1 5000); do n=$((n+1)); done; echo n=$n',
     'n=5000\n',
     '', 0),
    ('for ((k=0;k<4000;k++)); do :; done; echo k=$k',
     'k=4000\n',
     '', 0),
    ('i=0; until [ $i -ge 2500 ]; do i=$((i+1)); done; echo i=$i',
     'i=2500\n',
     '', 0),
    ('seq 1 5 | while read x; do c=$x; done; echo "c=${c-unset}"',
     'c=unset\n',
     '', 0),
    ('echo x | read y; echo "[$y]"',
     '[]\n',
     '', 0),
    ('true | z=5; echo "[$z]"',
     '[]\n',
     '', 0),
    ('cd /; (cd /tmp); pwd',
     '/\n',
     '', 0),
    ('cd /; echo hi | cd /tmp; pwd',
     '/\n',
     '', 0),
    ('(a=(1 2)); echo "[${a[@]}]"',
     '[]\n',
     '', 0),
    ('(f(){ echo F; }); f; echo rc=$?',
     'rc=127\n',
     'bash: line 1: f: command not found', 0),
    ('(set -u); echo "[$NOPE] ok"',
     '[] ok\n',
     '', 0),
    ('(umask 077); umask',
     '0022\n',
     '', 0),
    ('(export QQ=1); env | grep -c QQ',
     '0\n',
     '', 1),
    ('x=1; (x=2; echo in=$x); echo out=$x',
     'in=2\nout=1\n',
     '', 0),
    ('x=$(cd /tmp; y=2; pwd); pwd; echo "x=$x y=${y-unset}"',
     '/tmp/g\nx=/tmp y=unset\n',
     '', 0),
    ('a=(1); echo b | a+=(2); echo "${a[@]}"',
     '1\n',
     '', 0),
    ('v=0; { v=1; }; echo v=$v',
     'v=1\n',
     '', 0),
    ('v=0; echo | { v=1; }; echo v=$v',
     'v=0\n',
     '', 0),
    ('f(){ g=1; }; f | cat; echo "g=${g-unset}"',
     'g=unset\n',
     '', 0),
    ('set -- a b; echo | set -- c; echo "$@"',
     'a b\n',
     '', 0),
    ('(exit 3); echo after $?',
     'after 3\n',
     '', 0),
    ('true | exit 4; echo after $?',
     'after 4\n',
     '', 0),
]


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.run("mkdir -p /tmp/g; cd /tmp/g")
    sh._err[:] = []
    sh.exec_mode = True
    got = sh.run(case)
    got_err = "\n".join(str(e).rstrip("\n") for e in sh._err)
    check("stdout:  %s" % case[:60], got, out)
    check("stderr:  %s" % case[:60], got_err, err)
    check("status:  %s" % case[:60], sh.last_rc or 0, rc)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   fork: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
