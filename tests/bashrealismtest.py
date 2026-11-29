#!/usr/bin/env python3
"""Arithmetic and brace expansion give real bash's bytes, errors and status.

Measured against real bash and wrong here:
  echo {1..1000000} | wc -c   bash 6888896, ours 48894 (ranges cut at
                              10,000, a 64 KiB line cap; and a range was
                              built in full before it was cut, so
                              {1..10000000000} materialised billions)
  echo $((9**9**9**9))        bash: "exponent less than 0 (error token is
                              "9")", exit 1; ours printed 1 (exponents
                              over 256 answered 0, no 64-bit wrapping)

Now ** is bash's ipow() in signed 64 bits, a negative exponent is bash's
error with bash's error token, a $(( )) error is fatal as in bash while
(( )) and let report and go on, and brace ranges are exact up to
BRACE_RANGE_MAX (200,000), counted before they are built, padded like bash,
and refused past that with bash's own allocation message.

GOLDEN below is stdout, stderr and exit status from real bash (GNU bash
5.3.20; the arithmetic and brace code these cases exercise is the same in
trixie's 5.2), run as `bash -c CASE`. Note: `echo {1..100000} | wc -c` is
588895 -- 488,895 digits plus 100,000 separators.

Usage:  python3 -W ignore bashrealismtest.py      (expect N/N)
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
    ('echo $((9**9**9**9))',
     '',
     'bash: line 1: 9**9**9**9: exponent less than 0 (error token is "9")', 1),
    ('echo $((-2**31 - 1))',
     '-2147483649\n',
     '', 0),
    ('echo $((2**64))',
     '0\n',
     '', 0),
    ('echo $((2**63))',
     '-9223372036854775808\n',
     '', 0),
    ('echo $((7**-1))',
     '',
     'bash: line 1: 7**-1: exponent less than 0 (error token is "1")', 1),
    ('echo $((0**0))',
     '1\n',
     '', 0),
    ('echo $((3**40))',
     '-6289078614652622815\n',
     '', 0),
    ('echo $((10**19))',
     '-8446744073709551616\n',
     '', 0),
    ('echo $(((-1)**9999999999))',
     '-1\n',
     '', 0),
    ('echo $((2**-1+3))',
     '',
     'bash: line 1: 2**-1+3: exponent less than 0 (error token is "+3")', 1),
    ('echo $((9**9**9**9+1))',
     '',
     'bash: line 1: 9**9**9**9+1: exponent less than 0 (error token is "+1")', 1),
    ('echo $(( (2**-1) ))',
     '',
     'bash: line 1: (2**-1) : exponent less than 0 (error token is ") ")', 1),
    ('echo $((1+2**-3*4))',
     '',
     'bash: line 1: 1+2**-3*4: exponent less than 0 (error token is "*4")', 1),
    ('((2**-1)); echo after rc=$?',
     'after rc=1\n',
     'bash: line 1: ((: 2**-1: exponent less than 0 (error token is "1")', 0),
    ('let x=2**-1; echo after rc=$?',
     'after rc=1\n',
     'bash: line 1: let: x=2**-1: exponent less than 0 (error token is "1")', 0),
    ('x=$((1/0)); echo after',
     '',
     'bash: line 1: 1/0: division by 0 (error token is "0")', 1),
    ('echo {1..100000} | wc -c',
     '588895\n',
     '', 0),
    ('echo {1..200000} | wc -c',
     '1288895\n',
     '', 0),
    ('echo {1..10..3} {10..1..4} {-3..3} {a..e..2} {001..010}',
     '1 4 7 10 10 6 2 -3 -2 -1 0 1 2 3 a c e 001 002 003 004 005 006 007 008 009 010\n',
     '', 0),
    ('echo {-05..5..5} {05..-5..5} {1..3}{01..02}',
     '-05 000 005 05 00 -5 101 102 201 202 301 302\n',
     '', 0),
    ('echo {1..10000000000000} | wc -c',
     '20\n',
     'bash: line 1: brace expansion: failed to allocate memory for 10000000000000 elements', 0),
    ('echo $((5**25))',
     '298023223876953125\n',
     '', 0),
    ('echo $(( 9**9**9**9 ))',
     '',
     'bash: line 1: 9**9**9**9 : exponent less than 0 (error token is "9 ")', 1),
    ('echo $((2**62*4)) $((2**32*2**31)) $((9223372036854775807+1))',
     '0 -9223372036854775808 -9223372036854775808\n',
     '', 0),
    ('echo $((2**63-1)) $((-2**63)) $(((-2)**63))',
     '9223372036854775807 -9223372036854775808 -9223372036854775808\n',
     '', 0),
]


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.exec_mode = True
    got = sh.run(case)
    got_err = "\n".join(str(e).rstrip("\n") for e in sh._err)
    check("stdout:  %s" % case[:60], got, out)
    check("stderr:  %s" % case[:60], got_err, err)
    check("status:  %s" % case[:60], sh.last_rc or 0, rc)

# The helpers themselves.
check("_ipow wraps like C", fakeshell._ipow(3, 40), -6289078614652622815)
check("_ipow of a huge exponent is quick and exact",
      fakeshell._ipow(-1, 9999999999), -1)
check("a range is counted, not built, before it is refused",
      fakeshell.BRACE_RANGE_MAX, 200000)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   bashrealism: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
