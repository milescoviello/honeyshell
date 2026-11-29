#!/usr/bin/env python3
"""numfmt and basename parse their options as GNU getopt does.

Measured in debian:trixie (coreutils 9.7). numfmt was refusing its own
documented long options (--debug, --invalid, --from-unit, --to-unit, -z),
crashed on --field=-2, and basename refused -s with its value attached
(-s1). Each case runs as bash -c in a fresh /tmp/g.

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore optparsetest.py      (expect N/N)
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
    ('numfmt --debug 1000',
     '1000\n',
     'numfmt: no conversion option specified', 0),
    ('numfmt --from',
     '',
     "numfmt: option '--from' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --to',
     '',
     "numfmt: option '--to' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --invalid=warn a 5',
     'a\n5\n',
     'numfmt: invalid number: ‘a’', 0),
    ('numfmt --invalid=fail a 5',
     'a\n5\n',
     'numfmt: invalid number: ‘a’', 2),
    ('numfmt --invalid=ignore a 5',
     'a\n5\n',
     '', 0),
    ('numfmt --invalid=bogus 5',
     '',
     "numfmt: invalid argument ‘bogus’ for ‘--invalid’\nValid arguments are:\n  - ‘abort’\n  - ‘fail’\n  - ‘warn’\n  - ‘ignore’\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --from-unit=1024 --to=iec 1',
     '1.0K\n',
     '', 0),
    ('numfmt --to-unit=1000 1000000',
     '1000\n',
     '', 0),
    ('numfmt --to-unit=1000 --to=si 10000000',
     '10k\n',
     '', 0),
    ('numfmt --grouping 1234567',
     '1234567\n',
     '', 0),
    ("printf '1000\\0002000\\000' | numfmt -z --to=si | od -c",
     '0000000   1   .   0   k  \\0   2   .   0   k  \\0\n0000012\n',
     '', 0),
    ('numfmt --zero-terminated 5 | od -c',
     '0000000   5  \\0\n0000002\n',
     '', 0),
    ('numfmt -x 5',
     '',
     "numfmt: invalid option -- 'x'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --zzz 5',
     '',
     "numfmt: unrecognized option '--zzz'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt -d',
     '',
     "numfmt: option requires an argument -- 'd'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --debug --to=si 1000',
     '1.0k\n',
     '', 0),
    ('numfmt --format',
     '',
     "numfmt: option '--format' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --field',
     '',
     "numfmt: option '--field' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --padding',
     '',
     "numfmt: option '--padding' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --round',
     '',
     "numfmt: option '--round' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --suffix',
     '',
     "numfmt: option '--suffix' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --to-unit',
     '',
     "numfmt: option '--to-unit' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --from-unit',
     '',
     "numfmt: option '--from-unit' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --delimiter',
     '',
     "numfmt: option '--delimiter' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --invalid',
     '',
     "numfmt: option '--invalid' requires an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --debug',
     '',
     'numfmt: no conversion option specified', 0),
    ('numfmt --grouping',
     '',
     '', 0),
    ('basename -s1 /tmp/sw.txt1',
     'sw.txt\n',
     '', 0),
    ('basename -as .txt a.txt b.txt',
     'a\nb\n',
     '', 0),
    ('basename -s',
     '',
     "basename: option requires an argument -- 's'\nTry 'basename --help' for more information.", 1),
    ('basename -q x',
     '',
     "basename: invalid option -- 'q'\nTry 'basename --help' for more information.", 1),
    ('basename -zs .c a.c | od -c',
     '0000000   a  \\0\n0000002\n',
     '', 0),
    ('basename -sa a.c',
     'a.c\n',
     '', 0),
    ('basename -a',
     '',
     "basename: missing operand\nTry 'basename --help' for more information.", 1),
    ('basename --suffix',
     '',
     "basename: option '--suffix' requires an argument\nTry 'basename --help' for more information.", 1),
    ('numfmt -5',
     '',
     "numfmt: invalid option -- '5'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt -1.5',
     '',
     "numfmt: invalid option -- '1'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt -- -5',
     '-5\n',
     '', 0),
    ('numfmt --to=si -- -1500',
     '-1.5k\n',
     '', 0),
    ('numfmt --from-unit=x 5',
     '',
     'numfmt: invalid unit size: ‘x’', 1),
    ('numfmt --to-unit=0 5',
     '',
     'numfmt: invalid unit size: ‘0’', 1),
    ('numfmt --debug=1 5',
     '',
     "numfmt: option '--debug' doesn't allow an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --grouping=x 5',
     '',
     "numfmt: option '--grouping' doesn't allow an argument\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --header 5',
     '5\n',
     '', 0),
    ('numfmt -zd, 5',
     '5\x00',
     '', 0),
    ('numfmt -M 5',
     '',
     "numfmt: invalid option -- 'M'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt -2 5',
     '',
     "numfmt: invalid option -- '2'\nTry 'numfmt --help' for more information.", 1),
    ('numfmt --field=-2 1 2 3',
     '1\n2\n3\n',
     '', 0),
    ('echo 1000 2000 3000 | numfmt --field=2- --to=si',
     '1000 2.0k 3.0k\n',
     '', 0),
    ('echo 1000 2000 3000 | numfmt --field=1,3 --to=si',
     '1.0k 2000 3.0k\n',
     '', 0),
    ('numfmt --field=x 5',
     '',
     "numfmt: invalid field value ‘x’\nTry 'numfmt --help' for more information.", 1),
    ('echo 1000 2000 3000 | numfmt --field=-2 --to=si',
     '1.0k 2.0k 3000\n',
     '', 0),
    ('echo 1000 2000 3000 | numfmt --field=- --to=si',
     '1.0k 2.0k 3.0k\n',
     '', 0),
    ('echo 1000 2000 | numfmt --field=0 --to=si',
     '',
     "numfmt: fields are numbered from 1\nTry 'numfmt --help' for more information.", 1),
    ('echo 1000 2000 | numfmt --field=2-1 --to=si',
     '',
     "numfmt: invalid decreasing range\nTry 'numfmt --help' for more information.", 1),
    ('echo 1000 2000 | numfmt --field=5 --to=si',
     '1000 2000\n',
     '', 0),
    ('echo 1000 2000 | numfmt --field=1-2,2 --to=si',
     '1.0k 2.0k\n',
     '', 0),
    ("echo '  1000  2000' | numfmt --field=2 --to=si",
     '  1000  2.0k\n',
     '', 0),
    ('echo 1000,2000 | numfmt -d, --field=2 --to=si',
     '1000,2.0k\n',
     '', 0),
    ('numfmt --field=2 --to=si 1000',
     '1000\n',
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
print("   optparse: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
