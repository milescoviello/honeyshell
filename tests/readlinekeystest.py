#!/usr/bin/env python3
"""Tab completes, Ctrl-R searches history and Ctrl-D deletes, as readline does.

Debian's bash binds "\\C-i": complete, "\\C-r": reverse-search-history and
"\\C-d": delete-char (`bind -p` on hp-test), and all three were silent no-ops
here: `cd /var/w<TAB>` stayed /var/w, Ctrl-R's letters were typed into the
line and run as a command, and ^D in the middle of a line deleted nothing
(F134).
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
import lineedit as L                                            # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.60")
s.exec_mode = True


def editor(history=None):
    e = L.LineEditor(history=history if history is not None else [])
    e.completer = s.complete
    return e


eq("Tab completes a directory, with its slash",
   editor().feed("cd /var/w\t\r", "# ")[1], ["cd /var/www/"])
eq("...a unique file, with a space after it",
   editor().feed("cat /etc/hostna\tx\r", "# ")[1], ["cat /etc/hostname x"])
eq("...a command in the first word",
   editor().feed("unam\t-a\r", "# ")[1], ["uname -a"])
eq("...from ~", editor().feed("cat ~/.bashr\t\r", "# ")[1],
   ["cat ~/.bashrc "])
e = editor()
out, _ = e.feed("ls /etc/pass\t", "# ")
eq("several matches extend to their common prefix", e.buf, "ls /etc/passwd")
eq("...then the bell", e.feed("\t", "# ")[0], "\a")
eq("...and a second Tab lists them",
   e.feed("\t", "# ")[0], "\r\npasswd   passwd-\r\n# ls /etc/passwd")
eq("nothing matches: the bell",
   editor().feed("ls /nosuch\t", "# ")[0], "ls /nosuch\a")
eq("dotfiles only when asked for",
   any(c.rsplit("/", 1)[-1].startswith(".")
       for c in s.complete("ls /root/", 9)[1]), False)

hist = ["echo HISTONE", "ls /tmp", "echo two"]
e = editor(hist)
out, lines = e.feed("\x12HIST", "# ")
eq("Ctrl-R searches history as you type",
   out.rsplit("\r\x1b[K", 1)[-1].split("\b")[0],
   "(reverse-i-search)`HIST': echo HISTONE")
eq("...and Enter runs the match", e.feed("\r", "# ")[1], ["echo HISTONE"])
e = editor(hist)
e.feed("\x12echo", "# ")
eq("Ctrl-R again finds the next older one", e.buf, "echo two")
e.feed("\x12", "# ")
eq("...", e.buf, "echo HISTONE")
e = editor(hist)
out, _ = e.feed("\x12zzz", "# ")
eq("no match says failed", "(failed reverse-i-search)`zzz'" in out, True)
e = editor(hist)
e.feed("par\x12two", "# ")
e.feed("\x07", "# ")
eq("Ctrl-G gives the original line back", e.buf, "par")
eq("the letters of a search are never run",
   editor(hist).feed("\x12HIST\r", "# ")[1], ["echo HISTONE"])

eq("Ctrl-D mid-line deletes the character under the cursor",
   editor().feed("echo abc\x1b[D\x1b[D\x04\r", "# ")[1], ["echo ac"])
e = editor()
e.feed("\x04", "# ")
eq("...and on an empty line is still end of input", e.done, True)

print("   readlinekeys: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
