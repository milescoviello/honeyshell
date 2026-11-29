#!/usr/bin/env python3
"""${X:?} / ${X?} abort with bash's status, and the default/alternate
operators see arrays. Found by the 2026-11-22 overnight Qwen pass (F19):
  bash -c 'echo ${ZZ:?req}'    bash exits 127; ours exited 1. A script
                               file and an interactive line give 1, dash 2.
  "${a[@]:-x}"                 ours gave x for a non-empty array: the
                               operators only looked in self.vars
  "${a[@]-x}" "${a[2]+y}"      the colon-less forms never matched an
                               array reference at all

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore paramoptest.py      (expect N/N)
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
    ('echo ${ZZ:?req}; echo after',
     '',
     'bash: line 1: ZZ: req', 127),
    ('echo ${YY?nope}; echo after',
     '',
     'bash: line 1: YY: nope', 127),
    ('ZZ=; echo ${ZZ:?}; echo after',
     '',
     'bash: line 1: ZZ: parameter null or not set', 127),
    ('ZZ=; echo "[${ZZ?unset-only}]"; echo after',
     '[]\nafter\n',
     '', 0),
    ("printf 'echo ${ZZ:?req}\\necho after\\n' > f.sh; bash f.sh; echo rc=$?",
     'rc=1\n',
     'f.sh: line 1: ZZ: req', 0),
    ("sh -c 'echo ${ZZ:?req}; echo after'; echo rc=$?",
     'rc=2\n',
     'sh: 1: ZZ: req', 0),
    ("bash -c 'echo ${ZZ:?req}; echo after'; echo rc=$?",
     'rc=127\n',
     'bash: line 1: ZZ: req', 0),
    ('a=(1 2 3); echo "${a[@]:-9}" "${a[@]:+alt}" "${a[5]:-d5}" "${a[1]-u}"',
     '1 2 3 alt d5 2\n',
     '', 0),
    ('a=(); echo "${a[@]:-dflt}" "[${a[@]:+alt}]" "${a[@]-unset}"',
     'dflt [] unset\n',
     '', 0),
    ('a=(x); echo "${a[0]:-d}" "${a[-1]:-d}" "${b[@]-nob}" "${b[0]:-nob0}"',
     'x x nob nob0\n',
     '', 0),
    ('v=s; echo "${v[@]:-d}" "${v[0]}" "${v[1]:-none}"',
     's s none\n',
     '', 0),
    ('a=(1 2); echo ${a[3]:?missing}; echo after',
     '',
     'bash: line 1: a[3]: missing', 127),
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
print("   paramop: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
