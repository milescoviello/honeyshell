#!/usr/bin/env python3
"""printf quoting and cycling, here-strings and runaway recursion, as bash.
Found by the 2026-11-22 overnight Qwen pass and measured on trixie:
  F18 printf %q "b c"      bash b\\ c (backslashes, $'...' for unprintables);
                           ours double-quoted
  F21 printf "%s\\n" $(seq 100)  ours stopped after 65 passes of the format
  F22 wc -c <<<$(echo hi)  the space inside $( ) ended the here-string word,
                           so wc got "hi)" as a file
  F23 f(){ f; }; f         FUNCNEST unset: bash dies of SIGSEGV (139); set,
                           "environment: line N: f: maximum function nesting
                           level exceeded (N)". Ours printed the FUNCNEST
                           sentence with our own cap of 48 either way.

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore printfqtest.py      (expect N/N)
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
    ('printf "%s|%q" a "b c"',
     'a|b\\ c',
     '', 0),
    ('printf \'%q\\n\' "b c" "it\'s" \'a"b\' \'$x\' \'tab\tx\' \'\' \'ok\' \'a*b\' \'~home\' \'x=y\' \'é\' \'#c\' \'a#b\' \'a=~b\' \':~x\' \'x,y\' \'p+q\' \'(x)\' \'{a}\' \'w|v\' \'m;n\' \'q?\' \'b[0]\' \'^r\' \'`t`\' \'!x\' \'a&b\' \'<i>\'',
     'b\\ c\nit\\\'s\na\\"b\n\\$x\n$\'tab\\tx\'\n\'\'\nok\na\\*b\n\\~home\nx=y\né\n\\#c\na#b\na=\\~b\n:\\~x\nx\\,y\np+q\n\\(x\\)\n\\{a\\}\nw\\|v\nm\\;n\nq\\?\nb\\[0\\]\n\\^r\n\\`t\\`\n\\!x\na\\&b\n\\<i\\>\n',
     '', 0),
    ('printf \'%q\\n\' "$(printf \'a\\nb\')" "$(printf \'a\\tb\')" "$(printf \'x\\033y\')"',
     "$'a\\nb'\n$'a\\tb'\n$'x\\Ey'\n",
     '', 0),
    ('printf "%s\\n" $(seq 1 100) | wc -l',
     '100\n',
     '', 0),
    ("printf '%s ' $(seq 1 100) | wc -c",
     '292\n',
     '', 0),
    ("printf '%d,' $(seq 1 300) | wc -c",
     '1092\n',
     '', 0),
    ("printf '%s=%s\\n' a 1 b 2 c",
     'a=1\nb=2\nc=\n',
     '', 0),
    ("printf '%%\\n' a b c",
     '%\n',
     '', 0),
    ("printf 'no-conv\\n' a b",
     'no-conv\n',
     '', 0),
    ("printf '%b|' '\\0101\\101' '\\01x' '\\0' 'q'; echo",
     'AA|\x01x|\x00|q|\n',
     '', 0),
    ("echo -e '\\0101|\\101|\\01|\\x41'",
     'A|\\101|\x01|A\n',
     '', 0),
    ("printf '\\0101\\101\\x41\\n' | od -An -c",
     '  \\b   1   A   A  \\n\n',
     '', 0),
    ('wc -c <<<$(echo hi)',
     '3\n',
     '', 0),
    ('wc -w <<< $(echo a b c)',
     '3\n',
     '', 0),
    ('cat <<<"$(printf \'x\\ny\')"',
     'x\ny\n',
     '', 0),
    ('read -r v <<< $(echo one two); echo "[$v]"',
     '[one two]\n',
     '', 0),
    ('tr a-z A-Z <<<"$(echo hi)"$(echo -n !)',
     'HI!\n',
     '', 0),
    ('cat <<< ${HOME}/x',
     '/root/x\n',
     '', 0),
    ('cat <<< `echo bq`',
     'bq\n',
     '', 0),
    ('FUNCNEST=10; f(){ f; }; f; echo rc=$?',
     '',
     'environment: line 1: f: maximum function nesting level exceeded (10)', 1),
    ('f(){ if [ $1 -lt 40 ]; then f $(( $1 + 1 )); else echo deep=$1; fi; }; f 0',
     'deep=40\n',
     '', 0),
    ("sh -c 'f(){ f; }; f; echo after'; echo rc=$?",
     'rc=2\n',
     'sh: 1: Maximum function recursion depth (1000) reached', 0),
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

# FUNCNEST unset: a runaway recursion kills bash with SIGSEGV, and the
# parent reports the job with a pid nobody can predict -- so a pattern.
# Real: bash: line 1: 31466 Segmentation fault      (core dumped) bash -c '...'
import re as _re                                               # noqa: E402
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                     peer_port=40888)
sh.run("mkdir -p /tmp/g; cd /tmp/g")
sh._err[:] = []
sh.exec_mode = True
got = sh.run("bash -c 'f(){ f; }; f; echo rc=$?'; echo outer=$?")
err = "\n".join(str(e).rstrip("\n") for e in sh._err)
check("segv: stdout", got, "outer=139\n")
check("segv: job line", bool(_re.fullmatch(
    r"bash: line 1: \d+ Segmentation fault      \(core dumped\) "
    r"bash -c 'f\(\)\{ f; \}; f; echo rc=\$\?'", err)), True)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   printfq: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
