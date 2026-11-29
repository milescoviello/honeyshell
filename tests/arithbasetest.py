#!/usr/bin/env python3
"""Invalid integer constants are errors, as in bash.

Found by the 2026-11-22 overnight Qwen pass (F17): `$((2#aa))` printed 0 and the script went on;
bash: "2#aa: value too great for base (error token is "2#aa")", rc 1,
and the rest of the -c script never runs. Same for 08 / 09 (octal),
99#1 and 1#1 ("invalid arithmetic base"), 16# ("invalid integer
constant") and 0xg. Bases 37-64 now use bash digit values (a-z 10-35,
A-Z 36-61, @ 62, _ 63); up to base 36 letters are case-insensitive.

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore arithbasetest.py      (expect N/N)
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
    ('echo $((2#aa)); echo after',
     '',
     'bash: line 1: 2#aa: value too great for base (error token is "2#aa")', 1),
    ('echo $((1+2#aa)); echo after',
     '',
     'bash: line 1: 1+2#aa: value too great for base (error token is "2#aa")', 1),
    ('echo $((2#aa+1)); echo after',
     '',
     'bash: line 1: 2#aa: value too great for base (error token is "2#aa")', 1),
    ('echo $((08)); echo after',
     '',
     'bash: line 1: 08: value too great for base (error token is "08")', 1),
    ('echo $((09+1)); echo after',
     '',
     'bash: line 1: 09: value too great for base (error token is "09")', 1),
    ('echo $((99#1)); echo after',
     '',
     'bash: line 1: 99#1: invalid arithmetic base (error token is "99#1")', 1),
    ('echo $((1#1)); echo after',
     '',
     'bash: line 1: 1#1: invalid arithmetic base (error token is "1#1")', 1),
    ('echo $((64#_)) $((64#@)) $((36#zZ)) $((37#a)) $((37#A)) $((62#Z))',
     '63 62 1295 10 36 61\n',
     '', 0),
    ('echo $((0x)); echo after',
     '0\nafter\n',
     '', 0),
    ('echo $((0xg)); echo after',
     '',
     'bash: line 1: 0xg: value too great for base (error token is "0xg")', 1),
    ('echo $((16#)); echo after',
     '',
     'bash: line 1: 16#: invalid integer constant (error token is "16#")', 1),
    ('echo $((2#)); echo after',
     '',
     'bash: line 1: 2#: invalid integer constant (error token is "2#")', 1),
    ('x=2#aa; echo $((x)); echo after',
     '',
     'bash: line 1: 2#aa: value too great for base (error token is "2#aa")', 1),
    ('x=08; echo $((x+1)); echo after',
     '',
     'bash: line 1: 08: value too great for base (error token is "08")', 1),
    ('(( 2#aa )); echo "rc=$? after"',
     'rc=1 after\n',
     'bash: line 1: ((: 2#aa: value too great for base (error token is "2#aa")', 0),
    ('let \'y=08\'; echo "rc=$? after"',
     'rc=1 after\n',
     'bash: line 1: let: y=08: value too great for base (error token is "08")', 0),
    ('echo $((2#101)) $((8#17)) $((16#FF)) $((16#ff)) $((010)) $((0x1F)) $((-2#11))',
     '5 15 255 255 8 31 -3\n',
     '', 0),
    ('echo $(( 1 + 0x10 + 010 ))',
     '25\n',
     '', 0),
    ('echo $((64#zz)) $((10#09)) $((10#0009))',
     '2275 9 9\n',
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
print("   arithbase: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
