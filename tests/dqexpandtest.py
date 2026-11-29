#!/usr/bin/env python3
"""A double-quoted string keeps its backslashes and quotes after an expansion.

expand_unquoted handed everything from the first $ on to expand(), which
reads its argument as an unquoted word. So once a "..." string had expanded
anything, the rest of it lost its backslashes and quotes: `printf "Hello
$name\\n"` printed "Hello Bobn" with no newline, `echo "$f 'x'"` dropped the
single quotes, `"$f \\"q\\""` the double ones, an escaped backtick after a $
ran as a command, and a here-document did all of the same. Separately,
`$'it\\'s'` -- ANSI-C quoting, where \\' does not close the string -- was a
syntax error, split lists in the wrong place, and field-split its result;
and "${f:-"x y"}" ended at the inner quote. Expected values are bash 5.2's
on hp-test (38 cases compared, all equal).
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


s = F.Shell(F.VFS(), peer="198.51.100.48")
s.exec_mode = True


def run(cmd):
    del s._err[:]
    return s.run(cmd)


CASES = [
    ('f=aa; echo "$f\\n"', 'aa\\n\n'),
    ('n=bob; printf "Hello $n\\n"', 'Hello bob\n'),
    ('f=aa; echo "$f x\\n"', 'aa x\\n\n'),
    ('f=aa; echo "${f}\\t"', 'aa\\t\n'),
    ('echo "$(echo a)\\n"', 'a\\n\n'),
    ('echo "$((1))\\n"', '1\\n\n'),
    ("f=aa; echo \"$f 'x'\"", "aa 'x'\n"),
    ('f=aa; echo "$f \\"q\\""', 'aa "q"\n'),
    ('f=aa; echo "$f \\`date\\`"', 'aa `date`\n'),
    ('echo "\\`x\\`$HOME"', '`x`/root\n'),
    ('f=aa; echo "$f\\\\$f"', 'aa\\aa\n'),
    ('f=aa; echo "${f}\\${f}"', 'aa${f}\n'),
    ("x='$HOME'; echo \"$x\"", '$HOME\n'),
    ('f=aa; echo -e "$f\\tb"', 'aa\tb\n'),
    ("f=aa; case \"$f\\n\" in 'aa\\n') echo ok;; *) echo no;; esac", 'ok\n'),
    ("f=aa; cat <<E\n$f\\n 'x' \"y\"\nE", "aa\\n 'x' \"y\"\n"),
    ("x=1; cat <<E\n\\$x \\`y\\` \\\\ z\nl2\\\ncont\nE", "$x `y` \\ z\nl2cont\n"),
    ("echo $'it\\'s'", "it's\n"),
    ("echo $'it\\'s'; echo two", "it's\ntwo\n"),
    ("x=$'it\\'s'; echo \"[$x]\"", "[it's]\n"),
    ("printf '[%s]' $'\\'q\\' $x'", "['q' $x]"),
    ("echo $'a\\'b # c'; echo z", "a'b # c\nz\n"),
    # A capital A once closed an ANSI-C string: the quote state was "A".
    ("printf '[%s]' $'An A: \\'Ab\\' as e'", "[An A: 'Ab' as e]"),
    ('unset f; echo "${f:-\'d\'}"', "'d'\n"),
    ("unset f; echo ${f:-'d'}", 'd\n'),
    ('unset f; echo "${f:-"x y"}"', 'x y\n'),
    ('unset f; set -- "${f:-"x y"}"; echo $#', '1\n'),
    ('f=v; echo "${f:+"[$f]"}"', '[v]\n'),
    ('unset f; echo "${f:-${g:-\'z\'}}"', "'z'\n"),
    ('unset f; echo "${f:-$(echo \'q\')}"', 'q\n'),
]
for cmd, want in CASES:
    eq(cmd, run(cmd), want)
eq("none of them wrote to stderr", "".join(s._err), "")

print("   dqexpand: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
