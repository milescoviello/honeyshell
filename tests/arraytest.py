#!/usr/bin/env python3
"""Indexed arrays are sparse and negative subscripts behave like bash's.
Found by the 2026-11-22 overnight Qwen pass (F175) and measured on trixie:
  a[-1]=x                   bash: "a[-1]: bad array subscript", rc 1, the
                            -c script stops; ours raised IndexError and the
                            interactive session died (connection closed)
  a[5]=x; echo ${#a[@]}     bash 1 and ${!a[@]} = 5; ours padded five empty
                            strings in front, so 6 and 0..5
  a[99999999]=x             instant in bash; ours appended 10^8 strings in
                            the single honeypot process
  unset a / unset 'a[1]'    left the array in place
  ${a[@]: -1}               the space-before-minus offset form was not parsed
Now arrays are fakeshell.BashArray (index -> value), negative subscripts
count from one past the highest index, reads past the start print bash's
"a: bad array subscript" and go on, and unset removes elements or arrays.

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore arraytest.py      (expect N/N)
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
    ('a[-1]=x; echo after',
     '',
     'bash: line 1: a[-1]: bad array subscript', 1),
    ('a=(); echo "${a[-1]}"; echo after',
     '\nafter\n',
     'bash: line 1: a: bad array subscript', 0),
    ('a=(1 2); echo "${a[-3]}"; echo after',
     '\nafter\n',
     'bash: line 1: a: bad array subscript', 0),
    ('a=(1 2); a[-1]=z; echo "${a[@]}"',
     '1 z\n',
     '', 0),
    ('a=(1 2 3); a[-3]=q; echo "${a[@]}"; a[-4]=r; echo after',
     'q 2 3\n',
     'bash: line 1: a[-4]: bad array subscript', 1),
    ('a[5]=x; echo "${#a[@]} [${a[@]}] ${!a[@]}"',
     '1 [x] 5\n',
     '', 0),
    ('a[99999999]=x; echo "${#a[@]} ${!a[@]}"',
     '1 99999999\n',
     '', 0),
    ('a=(1 2); a[7]=z; echo "${a[-1]} ${#a[@]} ${!a[@]}"; a[-2]=w; echo "${!a[@]}"',
     'z 3 0 1 7\n0 1 6 7\n',
     '', 0),
    ('a=(x y z); unset "a[1]"; echo "${#a[@]} ${!a[@]} ${a[@]}"',
     '2 0 2 x z\n',
     '', 0),
    ('a=(1 2 3); echo "${a[@]:1}" "${a[@]: -1}"',
     '2 3 3\n',
     '', 0),
    ('a=(1 2 3); echo "${a[@]:-9}"',
     '1 2 3\n',
     '', 0),
    ('a=(); echo "${a[@]:-dflt}"',
     'dflt\n',
     '', 0),
    ('a=(x y z); unset a; echo "[${a[@]}] ${#a[@]}"',
     '[] 0\n',
     '', 0),
    ('a=(x y); a+=(z); a[9]=q; a+=(r); echo "${!a[@]} ${a[@]}"',
     '0 1 2 9 10 x y z q r\n',
     '', 0),
    ('v=scalar; v[2]=two; echo "${!v[@]} ${v[@]} $v"',
     '0 2 scalar two scalar\n',
     '', 0),
    ('a=(1 2 3 4 5); echo "${a[@]:1:2}" "${a[@]: -2:1}"',
     '2 3 4\n',
     '', 0),
    ('a=(p q); for x in "${a[@]}"; do echo "<$x>"; done',
     '<p>\n<q>\n',
     '', 0),
    ('a[3]=c; a[1]=a; for x in "${a[@]}"; do echo "<$x>"; done',
     '<a>\n<c>\n',
     '', 0),
    ('a=(1 2 3); unset \'a[-1]\'; echo "${!a[@]}"',
     '0 1\n',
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
print("   array: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
