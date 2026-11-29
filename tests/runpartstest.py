#!/usr/bin/env python3
"""run-parts runs, lists and reports as debianutils 5.23.2 does on trixie.

Its --help was Debian's, byte for byte, yet --version, --debug, --stdin and
a bare -- were "unrecognized option" under a usage line the help never
prints (F191); and the options it took did nothing: rc 0 whatever the
scripts exited, --exit-on-error ran on, --report printed no names,
--reverse ran forward, --arg was dropped, and only the last DIRECTORY ran
(F192). /etc/crontab's daily line is `run-parts --report /etc/cron.daily`,
so a failing job left no trace. Every expectation below was measured on
hp-test with these fixtures.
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
os.environ.setdefault("HONEY_SLEEP_CAP", "10")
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


FX = ("rm -rf /tmp/gx /tmp/gy; mkdir -p /tmp/gx /tmp/gy; "
      "printf '#!/bin/sh\\necho RUN-aa \"$@\"\\n' > /tmp/gx/aa; "
      "printf '#!/bin/sh\\necho RUN-bb\\nexit 3\\n' > /tmp/gx/bb; "
      "printf '#!/bin/sh\\necho RUN-cc\\n' > /tmp/gx/cc; "
      "printf '#!/bin/sh\\necho P\\n' > /tmp/gx/plain; "
      "printf '#!/bin/sh\\necho D2\\n' > /tmp/gy/dd; "
      "chmod +x /tmp/gx/aa /tmp/gx/bb /tmp/gx/cc /tmp/gy/dd; "
      "chmod 644 /tmp/gx/plain; ")
TRY = "Try `run-parts --help' for more information.\n"
BB3 = "run-parts: /tmp/gx/bb exited with return code 3\n"


def both(cmd):
    """stdout, then stderr, then the status, as separate pieces."""
    s = F.Shell(F.VFS(), peer="198.51.100.47")
    s.exec_mode = True
    s.run(FX)
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err), s.last_rc


def merged(cmd):
    s = F.Shell(F.VFS(), peer="198.51.100.47")
    s.exec_mode = True
    s.run(FX)
    return s.run("%s 2>&1; echo rc=$?" % cmd)


eq("a failing script sets the status and says so",
   both("run-parts /tmp/gx"), ("RUN-aa\nRUN-bb\nRUN-cc\n", BB3, 3))
eq("--exit-on-error stops at it",
   both("run-parts --exit-on-error /tmp/gx"), ("RUN-aa\nRUN-bb\n", BB3, 3))
eq("--verbose names each script before it runs, in order",
   merged("run-parts --verbose /tmp/gx"),
   "run-parts: executing /tmp/gx/aa\nRUN-aa\n"
   "run-parts: executing /tmp/gx/bb\nRUN-bb\n" + BB3 +
   "run-parts: executing /tmp/gx/cc\nRUN-cc\nrc=3\n")
eq("--report heads each script's output with its name",
   both("run-parts --report /tmp/gx"),
   ("/tmp/gx/aa:\nRUN-aa\n/tmp/gx/bb:\nRUN-bb\n/tmp/gx/cc:\nRUN-cc\n",
    BB3, 3))
eq("--reverse runs backwards",
   merged("run-parts --verbose --reverse /tmp/gx"),
   "run-parts: executing /tmp/gx/cc\nRUN-cc\n"
   "run-parts: executing /tmp/gx/bb\nRUN-bb\n" + BB3 +
   "run-parts: executing /tmp/gx/aa\nRUN-aa\nrc=3\n")
eq("--arg and -a pass arguments",
   both("run-parts -a ONE -a TWO --regex=^a /tmp/gx"),
   ("RUN-aa ONE TWO\n", "", 0))
eq("...and --verbose shows them",
   merged("run-parts -va ONE --regex=^a /tmp/gx"),
   "run-parts: executing /tmp/gx/aa ONE\nRUN-aa ONE\nrc=0\n")
eq("--list takes every directory, merged by name",
   both("run-parts --list /tmp/gx /tmp/gy"),
   ("/tmp/gx/aa\n/tmp/gx/bb\n/tmp/gx/cc\n/tmp/gy/dd\n/tmp/gx/plain\n", "",
    0))
eq("--test lists only what would run",
   both("run-parts --test /tmp/gx /tmp/gy"),
   ("/tmp/gx/aa\n/tmp/gx/bb\n/tmp/gx/cc\n/tmp/gy/dd\n", "", 0))
eq("two directories both run", both("run-parts /tmp/gx /tmp/gy"),
   ("RUN-aa\nRUN-bb\nRUN-cc\nD2\n", BB3, 3))
eq("a file or a missing path is silently empty",
   both("run-parts /tmp/gx/plain; run-parts /tmp/nope"), ("", "", 0))
eq("--list and --test together are refused",
   both("run-parts --list --test /tmp/gx"),
   ("", "run-parts: --list and --test can not be used together\n" + TRY,
    1))
eq("--version", both("run-parts --version")[0].splitlines()[0],
   "Debian run-parts program, version 5.23.2")
eq("-h is --help", both("run-parts -h")[0].splitlines()[0],
   "Usage: run-parts [OPTION]... DIRECTORY [DIRECTORY ...]")
eq("an unknown long option", both("run-parts --bogus /tmp/gx"),
   ("", "run-parts: unrecognized option '--bogus'\n" + TRY, 1))
eq("an unknown short one", both("run-parts -i /tmp/gx"),
   ("", "run-parts: invalid option -- 'i'\n" + TRY, 1))
eq("an ambiguous prefix", both("run-parts --re /tmp/gx"),
   ("", "run-parts: option '--re' is ambiguous; possibilities: '--report'"
    " '--reverse' '--regex'\n" + TRY, 1))
eq("a unique prefix is the option", both("run-parts --rev --li /tmp/gx")[0],
   "/tmp/gx/plain\n/tmp/gx/cc\n/tmp/gx/bb\n/tmp/gx/aa\n")
eq("options after the directory still count",
   both("run-parts /tmp/gx --test")[0], "/tmp/gx/aa\n/tmp/gx/bb\n/tmp/gx/cc\n")
eq("a bare -- ends the options", both("run-parts -- /tmp/gx")[2], 3)
eq("no directory", both("run-parts"),
   ("", "run-parts: missing operand\n" + TRY, 1))
eq("--arg without its value", both("run-parts --arg"),
   ("", "run-parts: option '--arg' requires an argument\n" + TRY, 1))
eq("--list takes no value", both("run-parts --list=x /tmp/gx"),
   ("", "run-parts: option '--list' doesn't allow an argument\n" + TRY, 1))
eq("a bad regex is regcomp's message",
   both("run-parts --list --regex='[a' /tmp/gx"),
   ("", "Unable to build regexp: Unmatched [, [^, [:, [., or [=\n", 1))
# Order of the "pass" lines is readdir order on trixie; this box keeps
# directory order lexicographic, as everywhere outside /proc.
eq("--debug traces the name checks",
   both("run-parts --debug --list --regex=^a /tmp/gx")[1],
   '"aa": customre pass\n"bb": customre fail\n"cc": customre fail\n'
   '"plain": customre fail\nlist of unique basenames:\n - aa\n'
   'checking /tmp/gx/aa... found\nprocessing: /tmp/gx/aa\n')
eq("--stdin hands each script its own copy",
   both("printf '#!/bin/sh\\ncat\\n' > /tmp/gx/aa; "
        "echo hi | run-parts --stdin --regex=^a /tmp/gx")[0], "hi\n")
eq("the first directory's file wins a shared name",
   both("printf '#!/bin/sh\\necho Y\\n' > /tmp/gy/aa; chmod +x /tmp/gy/aa;"
        " run-parts --regex=^a /tmp/gx /tmp/gy")[0], "RUN-aa\n")
eq("names outside the default rule are skipped",
   both("touch /tmp/gx/x.sh /tmp/gx/y~ /tmp/gx/z.dpkg-old; chmod +x "
        "/tmp/gx/*; run-parts --list --lsbsysinit /tmp/gx")[0],
   "/tmp/gx/aa\n/tmp/gx/bb\n/tmp/gx/cc\n/tmp/gx/plain\n")
eq("a dangling link is not there",
   both("ln -s /nope /tmp/gy/bad; run-parts --list /tmp/gy")[0],
   "/tmp/gy/dd\n")

print("   runparts: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
