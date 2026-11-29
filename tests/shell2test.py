#!/usr/bin/env python3
"""Builtins and parse errors that answered differently from bash. Found by the
2026-11-22 overnight Qwen pass and measured on trixie:
  F37  command -v ls nosuch   bash 0 (fails only if NO name is found); ours 1.
                              -V also said "type: x: not found"
  F177 ;;; echo done          bash refuses the whole -c input ("syntax error
       echo hi >&; ...        near unexpected token", rc 2); ours ran the rest.
                              Kept narrow: 0 changed verdicts over 1253
                              distinct attacker exec commands
  F180 cat <<EOF to EOF       bash warns "here-document at line N delimited
                              by end-of-file"; ours was silent and added a line
  F205 printf %d abc          bash prints the parsed prefix, "invalid number"
                              (octal/hex variants) and exits 1; ours 0, rc 0
  F212 kill %1; wait %1       bash 143 (128+SIGTERM); ours 0 -- wait was a stub
  F248 $((1 + )) $((*2)) $((3 4))  bash's "operand expected" / "syntax error in
                              expression"; ours evaluated the left half
  F261 trap D DEBUG           never fired; now before every simple command and
                              each for-loop pass. echo hi 1>&- is EBADF, rc 1
  F276 ulimit -Z/-P/-T/-b/-k  trixie's bash rejects them (rc 2 + usage)

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore shell2test.py      (expect N/N)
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
    ('command -v ls nosuchcmd; echo rc=$?',
     '/usr/bin/ls\nrc=0\n',
     '', 0),
    ('command -v nosuchcmd; echo rc=$?',
     'rc=1\n',
     '', 0),
    ('command -v nosuch1 nosuch2; echo rc=$?',
     'rc=1\n',
     '', 0),
    ('command -V ls nosuchcmd; echo rc=$?',
     'ls is /usr/bin/ls\nrc=0\n',
     'bash: line 1: command: nosuchcmd: not found', 0),
    ("trap 'echo TRAPPED' EXIT; echo bye",
     'bye\nTRAPPED\n',
     '', 0),
    ("trap 'echo T2' EXIT; (echo sub); echo main",
     'sub\nmain\nT2\n',
     '', 0),
    (';;; echo done',
     '',
     "bash: -c: line 1: syntax error near unexpected token `;;'\nbash: -c: line 1: `;;; echo done'", 2),
    ('echo hi >&; echo rc=$?',
     '',
     "bash: -c: line 1: syntax error near unexpected token `;'\nbash: -c: line 1: `echo hi >&; echo rc=$?'", 2),
    ('echo a; ;; echo b',
     '',
     "bash: -c: line 1: syntax error near unexpected token `;;'\nbash: -c: line 1: `echo a; ;; echo b'", 2),
    ("printf 'cat <<EOF\\nhello\\nworld\\n' > h.sh; bash h.sh; echo rc=$?",
     'hello\nworld\nrc=0\n',
     "h.sh: line 3: warning: here-document at line 1 delimited by end-of-file (wanted `EOF')", 0),
    ("printf '%d\\n' abc; echo rc=$?",
     '0\nrc=1\n',
     'bash: line 1: printf: abc: invalid number', 0),
    ("printf '%d|%d\\n' 12x 3; echo rc=$?",
     '12|3\nrc=1\n',
     'bash: line 1: printf: 12x: invalid number', 0),
    ("printf '%i %x\\n' z 0x1g; echo rc=$?",
     '0 1\nrc=1\n',
     'bash: line 1: printf: z: invalid number\nbash: line 1: printf: 0x1g: invalid hex number', 0),
    ("printf '%f\\n' nope; echo rc=$?",
     '0.000000\nrc=1\n',
     'bash: line 1: printf: nope: invalid number', 0),
    ('sleep 5 & pid=$!; kill %1; echo kill_rc=$?; wait $pid; echo wait_rc=$?',
     'kill_rc=0\nwait_rc=143\n',
     '', 0),
    ('echo $((1 + )); echo rc=$?',
     '',
     'bash: line 1: 1 + : syntax error: operand expected (error token is "+ ")', 1),
    ('echo $((*2)); echo rc=$?',
     '',
     'bash: line 1: *2: syntax error: operand expected (error token is "*2")', 1),
    ('echo $(( 3 4 )); echo rc=$?',
     '',
     'bash: line 1: 3 4 : syntax error in expression (error token is "4 ")', 1),
    ('D(){ echo "dbg"; }; trap D DEBUG; echo x',
     'dbg\nx\n',
     '', 0),
    ('echo hi 1>&-; echo rc=$?',
     'rc=1\n',
     'bash: line 1: echo: write error: Bad file descriptor', 0),
    ('ulimit -Z; echo rc=$?',
     'rc=2\n',
     'bash: line 1: ulimit: -Z: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]', 0),
    ('ulimit -P; echo rc=$?',
     'rc=2\n',
     'bash: line 1: ulimit: -P: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]', 0),
    ('ulimit -T; echo rc=$?',
     'rc=2\n',
     'bash: line 1: ulimit: -T: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]', 0),
    ('ulimit -R; echo rc=$?',
     'unlimited\nrc=0\n',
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
print("   shell2: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
