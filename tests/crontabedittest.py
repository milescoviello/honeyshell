#!/usr/bin/env python3
"""crontab -e runs an editor on a copy of the crontab, as Debian's cron does.

It was a silent rc-0 no-op, and /usr/bin/sensible-editor -- which cron runs
when neither VISUAL nor EDITOR is set, and which sensible-utils ships --
did not exist (F193). Measured on hp-test (cron 3.0pl1, sensible-utils,
nano 8.4): with no crontab it says "no crontab for root - using an empty
one" and opens a 23-line template; an unchanged file is "No modification
made"; a failing editor is `crontab: "X" exited with status N`, rc 1; a
change is "crontab: installing new crontab", and a bad one gets cron's
error and a retry prompt. With no editor named, sensible-editor reaches
nano, which with no terminal draws one frame and gives up -- so on an exec
channel the whole thing fails exactly as trixie's does.

Getting there needed three shell fixes, each checked here: a function
whose `{` is on the line after `name()` (every sensible-utils function),
`command nano` not re-entering a nano() function, and `editor` -- a
symlink to nano -- not running a function called nano either.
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


def fresh():
    s = F.Shell(F.VFS(), peer="198.51.100.49")
    s.exec_mode = True
    return s


def both(s, cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


NOTTY = "Standard input is not a terminal\n"
EMPTY = "no crontab for root - using an empty one\n"

s = fresh()
out, err = both(s, "env -u TERM -u EDITOR -u VISUAL crontab -e </dev/null;"
                   " echo rc=$?; ls /var/spool/cron/crontabs | wc -l")
eq("no editor named: sensible-editor reaches nano, which has no terminal",
   err, EMPTY + NOTTY + 'crontab: "/usr/bin/sensible-editor" exited with '
   'status 1\n')
eq("...after drawing its frame over the 23-line template",
   out, "\x1b[?2004h\x1b)0\x1b[1;24r\x1b[m\x1b(B\x1b[4l\x1b[?7h\x1b[?25l"
   "\x1b[H\x1b[J\x1b[22;34H\x1b[0;7m\x1b(B[ Reading... ]\x1b[m\x1b(B"
   "\x1b[22;32H\x1b[0;7m\x1b(B[ Read 23 lines ]\x1b[m\x1b(B\x1b[?25h"
   # ...and the spool still holds only mlops's crontab: root's was
   # never written.
   "\x1b[24;1H\r\x1b[?2004lrc=1\n1\n")
out, err = both(s, "EDITOR=cat crontab -e")
eq("EDITOR=cat shows the template", (len(out.splitlines()), out.splitlines()[0],
                                      out.splitlines()[-1]),
   (23, "# Edit this file to introduce tasks to be run by cron.",
    "# m h  dom mon dow   command"))
eq("...and changes nothing", err, EMPTY + "No modification made\n")
s.run("printf '* * * * * true\\n' | crontab -")
eq("an existing crontab is what the editor gets, without the header",
   both(s, "EDITOR=cat crontab -e"),
   ("* * * * * true\n", "No modification made\n"))
s.run("crontab -r")
eq("a failing editor", both(s, "EDITOR=/bin/false crontab -e; echo rc=$?"),
   ("rc=1\n", EMPTY + 'crontab: "/bin/false" exited with status 1\n'))
eq("an editor that is not there",
   both(s, "EDITOR=nosuch crontab -e; echo rc=$?"),
   ("rc=1\n", EMPTY + "/bin/sh: 1: nosuch: not found\n"
    'crontab: "nosuch" exited with status 127\n'))
eq("VISUAL wins over EDITOR",
   both(s, "VISUAL=cat EDITOR=/bin/false crontab -e | wc -l")[0], "23\n")
eq("the copy is /tmp/crontab.XXXXXX/crontab, and it is gone after",
   (bool(__import__("re").fullmatch(
       r"/tmp/crontab\.[A-Za-z0-9]{6}/crontab\n",
       both(s, "EDITOR=/bin/echo crontab -e")[0])),
    s.run("ls -d /tmp/crontab.* 2>/dev/null")), (True, ""))
s.run("printf '#!/bin/sh\\necho \"* * * * * date\" >> \"$1\"\\n' > /tmp/ed;"
      " chmod +x /tmp/ed")
eq("an edit installs", both(s, "EDITOR=/tmp/ed crontab -e; echo rc=$?"),
   ("rc=0\n", EMPTY + "crontab: installing new crontab\n"))
eq("...and crontab -l has it", s.run("crontab -l | tail -1"),
   "* * * * * date\n")
s.run("crontab -r; printf '#!/bin/sh\\necho bad line >> \"$1\"\\n' > /tmp/ed2;"
      " chmod +x /tmp/ed2")
out, err = both(s, "echo n | EDITOR=/tmp/ed2 crontab -e; echo rc=$?")
eq("a bad edit is cron's error and a retry prompt",
   out, "Do you want to retry the same edit? (y/n) rc=0\n")
tmp = err.split('"')[1] if '"' in err else ""
eq("...naming the line the way cron counts it",
   err, EMPTY + "crontab: installing new crontab\n"
   '"%s":23: bad minute\nerrors in crontab file, can\'t install.\n'
   "crontab: edits left in %s\n" % (tmp, tmp))
eq("...and installs nothing", both(s, "crontab -l"),
   ("", "no crontab for root\n"))

eq("sensible-utils' programs exist and dpkg owns them",
   s.run("dpkg -S /usr/bin/sensible-editor /usr/bin/select-editor"),
   "sensible-utils: /usr/bin/sensible-editor\n"
   "sensible-utils: /usr/bin/select-editor\n")

eq("nano -V", s.run("nano -V").splitlines()[0], " GNU nano, version 8.4")
eq("nano with no terminal, a new file",
   both(s, "env -u TERM nano /tmp/nofile; echo rc=$?"),
   ("\x1b[?2004h\x1b)0\x1b[1;24r\x1b[m\x1b(B\x1b[4l\x1b[?7h\x1b[?25l"
    "\x1b[H\x1b[J\x1b[22;35H\x1b[0;7m\x1b(B[ New File ]\x1b[m\x1b(B"
    "\x1b[?25h\x1b[24;1H\r\x1b[?2004lrc=1\n", NOTTY))
eq("nano's unknown option", both(s, "nano --bogus; echo rc=$?"),
   ("Type 'nano -h' for a list of available options.\nrc=1\n",
    "nano: unrecognized option '--bogus'\n"))

s = fresh()
eq("a function whose { is on the next line",
   both(s, "f()\n{\n  echo hi\n}\nf"), ("hi\n", ""))
eq("...also under sh", both(s, "sh -c 'g ()\n{\n echo G\n}\ng'"), ("G\n", ""))
eq("command skips a function of the same name",
   s.run("ls(){ echo FN; }; command ls -d /tmp; ls"), "/tmp\nFN\n")
eq("a path never runs a function", s.run("/bin/ls -d /tmp"), "/tmp\n")
eq("nor does a symlink's target",
   s.run("nano(){ echo FN; }; editor -V | head -1"), " GNU nano, version 8.4\n")

print("   crontabedit: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
