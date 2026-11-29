#!/usr/bin/env python3
"""A backslash at the end of a comment joined the next line into it.

A dropper seen from 27 addresses (last on 2026-11-19) ships a commented-out
copy of a pipeline above the live one:

    #find ${PATH//:/ } | while read f; do file "$f";done | grep \\
    find ${oldPATH//:/ } | xargs file | grep \\
        'statically linked' | ... | while read ff;do

In bash a comment ends at the newline, trailing backslash or not. Ours
joined continuations before recognising comments, so the comment swallowed
the live pipeline and its `while ... do`; the loop body then ran bare and
`done` and `fi` were executed as commands -- "fi: command not found" in the
middle of a script that runs cleanly on any real box.

Every expected value below is real bash 5.2's output for the same input.

Usage:  python3 tests/commentcontinuationtest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="commentcont-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")
os.environ.setdefault("HONEY_PERSONA", "default")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                        # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def run(src):
    sh = fs.Shell(fs.VFS(), peer="203.0.113.82", user="root")
    sh.exec_mode = True
    out = sh.run(src)
    return out, "".join(sh._err)


CASES = [
    ("a comment's trailing backslash does not join the next line",
     "echo a #comment \\\necho b\n", "a\nb\n"),
    ("the dropper's shape: commented pipeline above the live one",
     "if true ; then\n  #x | grep \\\n  echo c | while read q; do\n"
     "    echo \"in $q\"\n  done\nfi\necho end\n", "in c\nend\n"),
    ("a # inside double quotes is not a comment",
     'echo "x # not a comment \\\ny"\n', "x # not a comment y\n"),
    ("nor inside single quotes, where the backslash is literal",
     "echo 'q # \\\nr'\n", "q # \\\nr\n"),
    ("an ordinary continuation still joins",
     "echo one \\\ntwo\n", "one two\n"),
    ("an apostrophe inside double quotes opens nothing",
     'echo "it\'s" # tail \\\necho after\n', "it's\nafter\n"),
    ("an escaped # is a literal, and the line still continues",
     "echo a\\#b \\\nc\n", "a#b c\n"),
    ("$# is not a comment",
     "set -- p q; echo $# \\\nn\n", "2 n\n"),
]
for name, src, want in CASES:
    out, err = run(src)
    check(name, out, want)
    check("...and nothing ran as a stray command: " + name,
          "command not found" in err, False)

for f in FAILS:
    print(" ", f)
print("   commentcontinuation: %d checks, %d differ" % (len(CHECKS),
                                                       len(FAILS)))
sys.exit(1 if FAILS else 0)
