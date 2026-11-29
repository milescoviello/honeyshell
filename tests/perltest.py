#!/usr/bin/env python3
"""perl -e runs the one-liners people type, and fails the way perl fails.

perl is installed and `perl -e` ran nothing: `print "hi\\n"`, `exit 3` and
`syntax error here` all printed nothing and exited 0, and `perl -V` was 126
bytes of a 12602-byte summary (F110). Every expected value below is perl
5.40.1's on hp-test; system() and backticks go to this emulated shell.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.59")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


CASES = [
    ("""perl -e 'print "hi\\n"'""", "hi\n"),
    ("perl -e 'print 1+1, qq(\\n)'", "2\n"),
    ("""perl -e 'system("id")'; echo rc=$?""",
     "uid=0(root) gid=0(root) groups=0(root)\nrc=0\n"),
    ("echo x | perl -ne 'print'", "x\n"),
    ("perl -e 'exit 3'; echo rc=$?", "rc=3\n"),
    ("printf 'a\\nb\\n' | perl -pe 's/a/A/'", "A\nb\n"),
    ("printf 'a\\nb\\n' | perl -lne 'print length'", "1\n1\n"),
    ("perl -le 'print for 1..3'", "1\n2\n3\n"),
    ("""perl -e 'printf("%s-%d\\n", "x", 5)'""", "x-5\n"),
    ("""perl -e 'my $x = "v"; print "[$x]\\n"'""", "[v]\n"),
    ("perl -e 'print `echo bt`'", "bt\n"),
    ("""perl -e 'open(my $f, "<", "/etc/hostname") or die; print <$f>'""",
     "web01\n"),
    ("""perl -e 'print "a" x 3, "\\n"'""", "aaa\n"),
    ("""perl -e 'print $0, "\\n"'""", "-e\n"),
]
for cmd, want in CASES:
    eq(cmd, s.run(cmd), want)
ERRS = [
    ("perl -e 'syntax error here'; echo rc=$?",
     ("rc=255\n", 'Can\'t locate object method "syntax" via package "error" '
      '(perhaps you forgot to load "error"?) at -e line 1.\n')),
    ("perl -e 'foo()'; echo rc=$?",
     ("rc=255\n", "Undefined subroutine &main::foo called at -e line 1.\n")),
    ("""perl -e 'die "boom"'; echo rc=$?""",
     ("rc=255\n", "boom at -e line 1.\n")),
    ("""perl -e 'open(my $f, "<", "/nope") or die "cannot: $!"'; echo rc=$?""",
     ("rc=2\n", "cannot: No such file or directory at -e line 1.\n")),
    ("""perl -e 'print STDERR "e\\n"'""", ("", "e\n")),
    ("perl -e 'use strict; $x = 1;'; echo rc=$?",
     ("rc=255\n", 'Global symbol "$x" requires explicit package name (did '
      'you forget to declare "my $x"?) at -e line 1.\nExecution of -e '
      'aborted due to compilation errors.\n')),
    ("perl /nope.pl; echo rc=$?",
     ("rc=2\n", 'Can\'t open perl script "/nope.pl": No such file or '
      'directory\n')),
    ("perl -c -e 'print 1'", ("", "-e syntax OK\n")),
]
for cmd, want in ERRS:
    eq(cmd, both(cmd), want)
eq("perl -V is the whole summary", (int(s.run("perl -V | wc -c")),
                                     s.run("perl -V | head -1")),
   (12602, "Summary of my perl5 (revision 5 version 40 subversion 1) "
    "configuration:\n"))
eq("a script file runs", s.run("printf 'print \"f\\\\n\";\\n' > /tmp/p.pl; "
                               "perl /tmp/p.pl"), "f\n")

print("   perl: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
