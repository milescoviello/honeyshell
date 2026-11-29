#!/usr/bin/env python3
"""coreutils, sed, awk and find answer like trixie's.
Found by the 2026-11-22 overnight Qwen pass and measured on trixie
(coreutils 9.7, sed 4.9, mawk 1.3.4 as the box ships, bash 5.2.37):
  F29  date -d       yesterday/tomorrow, "+N unit", "N unit ago", month
                     arithmetic, weekdays, GNU's zone-after-time quirk;
                     junk is "invalid date" rc 1 (it all meant "now")
  F30  numfmt        was cat; now --from/--to si|iec|iec-i|auto ...
  F32/F201 sort -V / -R   version order; a fresh random order per run
  F238 basename -a/-s; F213 paste -s and delimiter lists; F207 expr is a
       real evaluator (non-integer argument, division by zero, : regex);
       F214 join reports unsorted input, rc 1
  F233/F234 sed: unknown options are errors with usage, --version is the
       whole banner, -z is NUL-separated with no added newline
  F223/F224/F225 awk: print > f opens f once, >> appends, getline in all
       four forms (cmd | getline runs cmd in this emulator only)
  F226/F227 find -printf %y/%l/%Y/%%; -exec ... {} + batches
  F242/F74/F33/F73 du -h 4.0K, du -m/-B, ls --block-size, --full-time,
       --time-style; F86 id -n alone is an error; F204 env -i is empty;
       F206 timeout -s SIG gives 128+SIG; F219/F220 cp/mv -n -u -b;
       F246 chown follows a symlink operand; F259 declare -n / local -n;
       F178 select; F176 unterminated if/loop and a redirect with no target
       are syntax errors (lines before the error still run)

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore coreutils2test.py      (expect N/N)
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
    ("date -u -d '2026-01-15 12:00:00 +2 days' '+%F %T'",
     '2026-01-16 10:00:00\n',
     '', 0),
    ("date -u -d '2026-01-15 yesterday' +%F",
     '2026-01-14\n',
     '', 0),
    ("date -u -d '@0' +%F",
     '1970-01-01\n',
     '', 0),
    ("date -u -d '2026-03-01 -1 month' +%F",
     '2026-02-01\n',
     '', 0),
    ('numfmt --to=iec 1048576; numfmt --to=si 1500; numfmt --from=iec 1K; numfmt --to=iec-i 2048',
     '1.0M\n1.5k\n1024\n2.0Ki\n',
     '', 0),
    ("printf '1.10\\n1.9\\n1.2\\n2.0\\n' | sort -V | tr '\\n' ' '",
     '1.2 1.9 1.10 2.0 ',
     '', 0),
    ("printf 'b\\na\\nc\\n' | sort -R | sort | tr '\\n' ' '",
     'a b c ',
     '', 0),
    ('basename -a /x/one /y/two; basename -s .sh /a/b.sh',
     'one\ntwo\nb\n',
     '', 0),
    ("printf 'a\\nb\\nc\\n' | paste -s -d, -",
     'a,b,c\n',
     '', 0),
    ("printf 'a\\nb\\n' > p1; printf '1\\n2\\n' > p2; paste -d: p1 p2",
     'a:1\nb:2\n',
     '', 0),
    ('expr abc + 1; echo rc=$?',
     'rc=2\n',
     'expr: non-integer argument', 0),
    ('expr 5 + 3; expr length hello; expr 7 / 0; echo rc=$?',
     '8\n5\nrc=2\n',
     'expr: division by zero', 0),
    ("printf 'b 1\\na 2\\n' > j1; printf 'a x\\nb y\\n' > j2; join j1 j2; echo rc=$?",
     'b 1 y\nrc=1\n',
     'join: j1:2: is not sorted: a 2\njoin: input is not in sorted order', 0),
    ("printf 'a\\0b\\0' | sed -z 's/a/A/' | od -An -c",
     '   A  \\0   b  \\0\n',
     '', 0),
    ("sed --bogus 's/a/b/' /dev/null; echo rc=$?",
     'rc=1\n',
     "sed: unrecognized option '--bogus'\nUsage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n\n  -n, --quiet, --silent\n                 suppress automatic printing of pattern space\n      --debug\n                 annotate program execution\n  -e script, --expression=script\n                 add the script to the commands to be executed\n  -f script-file, --file=script-file\n                 add the contents of script-file to the commands to be executed\n  --follow-symlinks\n                 follow symlinks when processing in place\n  -i[SUFFIX], --in-place[=SUFFIX]\n                 edit files in place (makes backup if SUFFIX supplied)\n  -l N, --line-length=N\n                 specify the desired line-wrap length for the `l' command\n  --posix\n                 disable all GNU extensions.\n  -E, -r, --regexp-extended\n                 use extended regular expressions in the script\n                 (for portability use POSIX -E).\n  -s, --separate\n                 consider files as separate rather than as a single,\n                 continuous long stream.\n      --sandbox\n                 operate in sandbox mode (disable e/r/w commands).\n  -u, --unbuffered\n                 load minimal amounts of data from the input files and flush\n                 the output buffers more often\n  -z, --null-data\n                 separate lines by NUL characters\n      --help     display this help and exit\n      --version  output version information and exit\n\nIf no -e, --expression, -f, or --file option is given, then the first\nnon-option argument is taken as the sed script to interpret.  All\nremaining arguments are names of input files; if no input files are\nspecified, then the standard input is read.\n\nGNU sed home page: <https://www.gnu.org/software/sed/>.\nGeneral help using GNU software: <https://www.gnu.org/gethelp/>.", 0),
    ('sed --version | head -3',
     'sed (GNU sed) 4.9\nPackaged by Debian\nCopyright (C) 2022 Free Software Foundation, Inc.\n',
     '', 0),
    ('printf \'l1\\nl2\\n\' | awk \'{ print > "out.txt" }\'; cat out.txt',
     'l1\nl2\n',
     '', 0),
    ('printf \'l1\\nl2\\n\' | awk \'{ print >> "app.txt" }\'; cat app.txt',
     'l1\nl2\n',
     '', 0),
    ('printf \'x\\ny\\n\' > g.txt; awk \'BEGIN { while ((getline line < "g.txt") > 0) print "got", line }\'',
     'got x\ngot y\n',
     '', 0),
    ('awk \'BEGIN { "echo piped" | getline v; print v }\'',
     'piped\n',
     '', 0),
    ("mkdir d1; touch d1/f1 d1/f2; ln -s f1 d1/ln; find d1 -printf '%y %p %l\\n' | sort",
     'd d1 \nf d1/f1 \nf d1/f2 \nl d1/ln f1\n',
     '', 0),
    ("mkdir d1; touch d1/f1 d1/f2; find d1 -name 'f*' -exec echo X {} + | tr ' ' '\\n' | sort | tr '\\n' ' '; echo; find d1 -name 'f*' -exec echo Y {} \\; | sort",
     'X d1/f1 d1/f2 \nY d1/f1\nY d1/f2\n',
     '', 0),
    ("printf 'abc\\n' > s.txt; du -h s.txt; du -m s.txt; du -k s.txt",
     '4.0K\ts.txt\n1\ts.txt\n4\ts.txt\n',
     '', 0),
    ("printf 'abc\\n' > s.txt; ls -l --block-size=K s.txt | awk '{print $5}'; ls -l --block-size=1M s.txt | awk '{print $5}'",
     '1K\n1\n',
     '', 0),
    ('id -n; echo rc=$?',
     'rc=1\n',
     'id: printing only names or real IDs requires -u, -g, or -G', 0),
    ('env -i A=1 env',
     'A=1\n',
     '', 0),
    ('timeout -s TERM 1 sleep 5; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('timeout 1 sleep 5; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('echo new > a1; echo old > b1; cp -n a1 b1; cat b1; mv -n a1 b1; cat b1 a1',
     'old\nold\nnew\n',
     '', 0),
    ('echo v1 > c1; echo v2 > c2; cp -b c1 c2; ls c2*; cat c2~',
     'c2\nc2~\nv2\n',
     '', 0),
    ("echo t > tt; ln -s tt tl; chown nobody tl; stat -c '%U' tt; stat -L -c '%U' tl; stat -c '%U' tl 2>/dev/null || true",
     'nobody\nnobody\nroot\n',
     '', 0),
    ('x=$(echo $(echo $(echo $(echo deep)))); echo $x',
     'deep\n',
     '', 0),
    ('declare -n ref=target; target=1; ref=2; echo $target',
     '2\n',
     '', 0),
    ('echo | select x in a b; do echo $x; break; done; echo rc=$?',
     '\nrc=1\n',
     '1) a\n2) b\n#? 1) a\n2) b\n#? ', 0),
    ('if true; then echo a; echo rc=$?',
     '',
     'bash: -c: line 2: syntax error: unexpected end of file', 2),
    ('echo hi |; echo rc=$?',
     '',
     "bash: -c: line 1: syntax error near unexpected token `;'\nbash: -c: line 1: `echo hi |; echo rc=$?'", 2),
    ('echo hi >; echo rc=$?',
     '',
     "bash: -c: line 1: syntax error near unexpected token `;'\nbash: -c: line 1: `echo hi >; echo rc=$?'", 2),
    ("stat -c '%D %t %T' / | awk '{print NF}'",
     '3\n',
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

# timeout -s KILL: 137, and bash's job line for the killed timeout -- with a
# pid nobody can predict, so a pattern.
import re as _re                                               # noqa: E402
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                     peer_port=40888)
sh.run("mkdir -p /tmp/g; cd /tmp/g")
sh._err[:] = []
sh.exec_mode = True
got = sh.run("timeout -s KILL 1 sleep 5; echo rc=$?")
err = "\n".join(str(e).rstrip("\n") for e in sh._err)
check("timeout KILL: status", got, "rc=137\n")
check("timeout KILL: job line", bool(_re.fullmatch(
    r"bash: line 1: \d+ Killed                  timeout -s KILL 1 sleep 5",
    err)), True)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   coreutils2: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
