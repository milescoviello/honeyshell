#!/usr/bin/env python3
"""A flag grep does not know, accepted in silence.

    $ grep --nope abc file
    abc
    $ echo $?
    0

The guest refuses it:

    grep: unrecognized option '--nope'
    Usage: grep [OPTION]... PATTERNS [FILE]...
    Try 'grep --help' for more information.
    $ echo $?
    2

That is the worst shape a wrong answer can take here. A script that asks
for something this box cannot do is told it got it, and acts on output
produced under different rules than the ones it requested.

Seven defects on one command, measured against the guest with grep
**3.11-4 on both sides**, so none of this is version drift:

| | ours, before | guest |
|---|---|---|
| `grep --nope abc f` | greps anyway, rc 0 | refuses, rc 2 |
| `grep -Q abc f` | greps anyway, rc 0 | `invalid option -- 'Q'`, rc 2 |
| `grep abc /nope f` | aborts, f never read | reports, reads f, rc 2 |
| `grep -s abc /nope f` | prints the error | silent, rc 2 |
| `grep -L zzz a b` | nothing | both names |
| `grep` with no args | `usage:`, no hint | `Usage:` + `Try 'grep --help'` |
| `rgrep` anything | version banner, rc 1 | it is `grep -r` |

The aborting one is the quietest and the most costly: `grep -r pass
/etc/nope /etc/shadow` gave up at the first operand, so the file that
mattered was never opened, and rc 2 reads as "I could not look" rather
than "it is not there".

`rgrep` had no implementation at all. It is the same two-line shell
script as egrep and fgrep -- `exec grep -r "$@"` -- which is why its
messages and its `--version` say grep.

## the prefix rule, which is not the -r flag

`grep -r abc f.txt` prints a bare `abc`; `grep -r abc onedir/` prints
`onedir/a.txt:abc` even with one file in it. So the name prefix follows
what was *searched*, not whether -r was given -- counting `recurse`
made `rgrep -c abc f.txt` answer `f.txt:1` where the guest says `1`.
It does not follow successful reads either: `grep pat /nope a b` still
prefixes a and b, because grep counts the operands it was given.

## not in here

- Recursive output **order**. The guest walks a directory in readdir
  order -- `b.txt` before `a.txt` for files created a then b -- which is
  not reproducible. Ours sorts. Compared as sets below.
- `zgrep` on an uncompressed file, which this box answers with
  `gzip: not in gzip format` where the guest greps it. That is the z*
  family and gzip is one of the fifteen version-drifted packages from
  sweep 298, so it is a separate measurement.

Usage:  python3 tests/grepflagtest.py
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

TMP = tempfile.mkdtemp(prefix="grepflag-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                        # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def box():
    s = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
    s.exec_mode = True
    s.run("mkdir -p /t/d /t/one /t/many")
    s.run("printf 'abc\\ndef\\n' > /t/a.txt")
    s.run("printf 'xyz\\n' > /t/b.txt")
    s.run("printf 'abc\\n' > /t/one/f.txt")
    s.run("printf 'abc\\n' > /t/many/f.txt; printf 'abc\\n' > /t/many/g.txt")
    s._err.clear()
    return s


def run(cmd, s):
    try:
        out = s.run(cmd)
        err = "".join(s._err)
        s._err.clear()
        return (out or ""), err, s.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


S = box()
USAGE = ("Usage: grep [OPTION]... PATTERNS [FILE]...\n"
         "Try 'grep --help' for more information.\n")

# ---------------------------------------------------------------------------
# an option grep does not know
# ---------------------------------------------------------------------------
check("an unknown long option is refused",
      run("grep --nope abc /t/a.txt", S),
      ("", "grep: unrecognized option '--nope'\n" + USAGE, 2),
      "it dropped the flag, grepped anyway and exited 0")
check("an unknown short option is refused, in its own wording",
      run("grep -Q abc /t/a.txt", S),
      ("", "grep: invalid option -- 'Q'\n" + USAGE, 2),
      "short and long are different messages on the guest")
check("egrep refuses it as grep, because it is grep",
      run("egrep --nope abc /t/a.txt", S),
      ("", "grep: unrecognized option '--nope'\n" + USAGE, 2))
check("a known long option is still accepted",
      run("grep --quiet abc /t/a.txt", S)[::2], ("", 0))
check("...and a known short one",
      run("grep -Z abc /t/a.txt", S)[::2], ("abc\n", 0))
check("...and a -NUM context flag",
      run("grep -1 abc /t/a.txt", S)[2], 0,
      "-NUM is --context=NUM and must not read as an invalid option")
check("no args is the usage, with the hint",
      run("grep", S), ("", USAGE, 2),
      "it printed a lowercase `usage:` and no Try line")

# ---------------------------------------------------------------------------
# an operand grep cannot read does not end the run
# ---------------------------------------------------------------------------
check("a missing operand is reported and the rest are still read",
      run("grep abc /nope/x /t/a.txt", S),
      ("/t/a.txt:abc\n", "grep: /nope/x: No such file or directory\n", 2),
      "it returned at the first bad operand, so the file that mattered "
      "was never opened")
check("-s silences the message and keeps the status",
      run("grep -s abc /nope/x /t/a.txt", S),
      ("/t/a.txt:abc\n", "", 2))
check("a directory operand without -r is the same shape",
      run("grep abc /t/d /t/a.txt", S),
      ("/t/a.txt:abc\n", "grep: /t/d: Is a directory\n", 2))
check("...and -s silences that too",
      run("grep -s abc /t/d /t/a.txt", S), ("/t/a.txt:abc\n", "", 2))
check("--no-messages is the same as -s",
      run("grep --no-messages abc /nope/x /t/a.txt", S),
      ("/t/a.txt:abc\n", "", 2))
check("an error outranks no-match for -q",
      run("grep -q abc /nope/x", S)[1:],
      ("grep: /nope/x: No such file or directory\n", 2))
check("...and -sq is silent about it",
      run("grep -sq abc /nope/x", S)[1:], ("", 2))
check("but a match still wins for -q",
      run("grep -q abc /nope/x /t/a.txt", S)[::2], ("", 0),
      "grep -q exits 0 the moment it finds one, errors or not")

# ---------------------------------------------------------------------------
# -L, the complement of -l
# ---------------------------------------------------------------------------
check("-L names the files with no match",
      run("grep -L abc /t/a.txt /t/b.txt", S)[::2], ("/t/b.txt\n", 0),
      "it printed nothing, so a sweep for the files NOT yet matching "
      "something read as though every one of them did")
check("...and all of them when nothing matches, rc 1",
      run("grep -L zzz /t/a.txt /t/b.txt", S)[::2],
      ("/t/a.txt\n/t/b.txt\n", 1),
      "the rc is still the line rule, not the file rule")
check("--files-without-match is the same option",
      run("grep --files-without-match zzz /t/a.txt", S)[::2],
      ("/t/a.txt\n", 1))
check("-l is unchanged",
      run("grep -l abc /t/a.txt /t/b.txt", S)[::2], ("/t/a.txt\n", 0))
check("-q beats -l",
      run("grep -lq abc /t/a.txt", S)[::2], ("", 0))

# ---------------------------------------------------------------------------
# the prefix follows what was searched
# ---------------------------------------------------------------------------
check("-r on a single file does not prefix",
      run("grep -r abc /t/a.txt", S)[::2], ("abc\n", 0),
      "counting the -r flag made rgrep print a name grep does not")
check("-r on a directory does, even with one file in it",
      run("grep -r abc /t/one", S)[::2], ("/t/one/f.txt:abc\n", 0))
check("-rc on a single file is a bare count",
      run("grep -rc abc /t/a.txt", S)[::2], ("1\n", 0))
check("-h suppresses it again",
      run("grep -r -h abc /t/many", S)[::2], ("abc\nabc\n", 0))
check("-H forces it on a single file",
      run("grep -H abc /t/a.txt", S)[::2], ("/t/a.txt:abc\n", 0))
check("two operands prefix even when one could not be read",
      run("grep -s abc /nope/x /t/a.txt", S)[0], "/t/a.txt:abc\n",
      "grep counts the operands it was given, not the ones it read")

# ---------------------------------------------------------------------------
# rgrep
# ---------------------------------------------------------------------------
check("rgrep recurses",
      sorted(run("rgrep abc /t/many", S)[0].split()),
      ["/t/many/f.txt:abc", "/t/many/g.txt:abc"],
      "every rgrep invocation answered with a version banner and rc 1; "
      "compared as a set because readdir order on the guest is not sorted")
check("rgrep -l recurses",
      sorted(run("rgrep -l abc /t/many", S)[0].split()),
      ["/t/many/f.txt", "/t/many/g.txt"])
check("rgrep on one file behaves like grep -r on one file",
      run("rgrep -n abc /t/a.txt", S)[::2], ("1:abc\n", 0))
check("rgrep -v too", run("rgrep -v abc /t/a.txt", S)[::2], ("def\n", 0))
check("rgrep -c too", run("rgrep -c abc /t/a.txt", S)[::2], ("1\n", 0))
check("rgrep -q too", run("printf 'abc\\n' | rgrep -q b", S)[::2], ("", 0),
      "this is the one that found the whole family")
for _name in ("grep", "egrep", "fgrep", "rgrep"):
    check("%s --version says it is grep" % _name,
          run("%s --version" % _name, S)[0].split("\n")[0],
          "grep (GNU grep) 3.11",
          "rgrep answered 'rgrep 3.11' -- a program that does not exist")
check("rgrep -V is the same",
      run("rgrep -V", S)[0].split("\n")[0], "grep (GNU grep) 3.11")

# ---------------------------------------------------------------------------
# the ordinary paths, which must not have moved
# ---------------------------------------------------------------------------
check("plain grep still greps", run("grep abc /t/a.txt", S)[::2],
      ("abc\n", 0))
check("no match is still 1", run("grep zzz /t/a.txt", S)[::2], ("", 1))
check("-c counts per file",
      run("grep -c abc /t/a.txt /t/b.txt", S)[::2],
      ("/t/a.txt:1\n/t/b.txt:0\n", 0))
check("-v inverts", run("grep -v abc /t/a.txt", S)[::2], ("def\n", 0))
check("-n numbers", run("grep -n def /t/a.txt", S)[::2], ("2:def\n", 0))
check("stdin still works",
      run("printf 'abc\\n' | grep b", S)[::2], ("abc\n", 0))
check("-e is still collected",
      run("printf 'a\\nb\\n' | grep -e a -e b", S)[::2], ("a\nb\n", 0),
      "greptest owns this one; here only to catch a regression")

for f in FAILS:
    print(" ", f)
print("   grepflag: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
