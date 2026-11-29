#!/usr/bin/env python3
"""zgrep could only read files that were already compressed.

    $ zgrep beta /var/log/syslog
    gzip: /var/log/syslog: not in gzip format

The guest greps it and exits 0. That is the first thing anyone types
when they do not know which of the rotated logs are gzipped and which
are not -- `zgrep pattern /var/log/syslog*` across a directory holding
both -- and here it failed on every uncompressed one.

## the mechanism, which is the fix

zgrep is a shell script. Its body is

    gzip -cdfq -- "$file" | grep ...

and the `-f` is doing the work: on a decompress, **force means data that
is not a gzip stream is passed through verbatim** rather than refused.
Measured on the guest, gzip 1.13:

    gzip -cdfq p.txt   ->  the file, rc 0
    gzip -cdq  p.txt   ->  gzip: p.txt: not in gzip format, rc 1

So this was never a zgrep bug. `-f` was unimplemented in the shared
decompress path, and zgrep was the caller that needed it. Fixing the
primitive fixed zgrep, zegrep and zfgrep at once, and left `zcat` and
`gunzip -c` correctly refusing -- they do not pass -f, and the guest
refuses them too. Both halves are checked below, because "make zgrep
work" would have been easy to do by making zcat wrong.

## two more, found on the way

**The error has an empty line in front of it.** `cat -A` on the guest:

    $
    gzip: p.txt: not in gzip format$

Ours printed one line. The blank is on stderr and it is there every
time.

**gzip names the file it looked for, not the one you typed.** It appends
`.gz` when the given name does not exist, so `zgrep x missing.log`
reports `gzip: missing.log.gz: No such file or directory` -- and says
`gzip:`, not `zgrep:`, because gzip is what failed. Ours had zgrep check
existence itself and blame the typed name: two readers of one question,
and an attacker sees the wrong one.

**zegrep and zfgrep were aliases that dropped their flag.**

    cmd_zegrep = cmd_zgrep

so `zegrep 'b(e)ta' f` ran a *basic* regex, where `(` is a literal
paren, and matched nothing on a line the guest returns. This is the same
mistake the `egrep`/`fgrep` aliases carried before it was caught there;
it was simply one family further out, and nothing had looked.

## the version question

gzip is `1.13-1` here against `1.13-1+deb13u1` on the guest, one of the
fifteen drifted packages sweep 298 deliberately left alone. Nothing here
pins a byte of gzip's own files. `-f`, the leading blank line and the
`.gz` suffix are upstream gzip 1.13 behaviour, identical in both
revisions -- the Debian revision is what the *script files* differ by,
and those are still untouched.

Usage:  python3 tests/zgreptest.py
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

TMP = tempfile.mkdtemp(prefix="zgrep-")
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


S = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
S.exec_mode = True


def run(cmd):
    """(stdout, stderr, rc) -- never raises."""
    try:
        out = S.run(cmd)
        err = "".join(S._err)
        S._err.clear()
        return (out or ""), err, S.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


run("mkdir -p /z")
run("printf 'alpha\\nbeta\\ngamma\\n' > /z/plain.txt")
run("printf 'beta\\nb(e)ta\\n' > /z/paren.txt")
run("printf 'alpha\\nbeta\\n' > /z/g.txt")
run("gzip -kf /z/g.txt")
S._err.clear()

NOT_GZ = "\ngzip: %s: not in gzip format\n"

# ---------------------------------------------------------------------------
# the thing that was broken
# ---------------------------------------------------------------------------
check("zgrep reads an uncompressed file",
      run("zgrep beta /z/plain.txt")[::2], ("beta\n", 0),
      "it answered 'not in gzip format' on a file the guest greps -- "
      "`zgrep pattern /var/log/syslog` is the shape that found it")
check("...and a compressed one, as before",
      run("zgrep beta /z/g.txt.gz")[::2], ("beta\n", 0))
check("...and both at once, prefixed",
      run("zgrep beta /z/plain.txt /z/g.txt.gz")[::2],
      ("/z/plain.txt:beta\n/z/g.txt.gz:beta\n", 0),
      "the plain one was dropped from a mixed list, so a sweep over a "
      "rotated log directory silently skipped the live log")
check("no match on a plain file is 1, not 2",
      run("zgrep zzz /z/plain.txt")[::2], ("", 1),
      "rc 2 reads as 'I could not look' where the answer is 'not there'")

for _flag, _want in (("-c", "3\n"), ("-l", "/z/plain.txt\n"),
                     ("-n", "2:beta\n"), ("-v", "alpha\ngamma\n"),
                     ("-i", "beta\n")):
    _pat = "a" if _flag == "-c" else ("BETA" if _flag == "-i" else "beta")
    check("zgrep %s works on a plain file" % _flag,
          run("zgrep %s %s /z/plain.txt" % (_flag, _pat))[::2], (_want, 0))
check("zgrep -q works on a plain file",
      run("zgrep -q beta /z/plain.txt")[::2], ("", 0))
check("zgrep on stdin still works",
      run("printf 'alpha\\n' | zgrep alpha")[::2], ("alpha\n", 0))

# ---------------------------------------------------------------------------
# the primitive, which is where the fix lives
# ---------------------------------------------------------------------------
check("gzip -cdf passes non-gzip data through",
      run("gzip -cdf /z/plain.txt")[::2], ("alpha\nbeta\ngamma\n", 0),
      "this is the whole mechanism: zgrep's body is `gzip -cdfq`")
check("...and gzip -cd still refuses it",
      run("gzip -cd /z/plain.txt")[1:], (NOT_GZ % "/z/plain.txt", 1))
check("zcat still refuses a plain file",
      run("zcat /z/plain.txt")[1:], (NOT_GZ % "/z/plain.txt", 1),
      "making zgrep work by making zcat tolerant would have been the "
      "easy wrong fix -- the guest refuses this one")
check("gunzip -c still refuses it too",
      run("gunzip -c /z/plain.txt")[1:], (NOT_GZ % "/z/plain.txt", 1))
check("zcat still reads a real gzip file",
      run("zcat /z/g.txt.gz")[::2], ("alpha\nbeta\n", 0))

# ---------------------------------------------------------------------------
# the error shapes
# ---------------------------------------------------------------------------
check("the refusal has an empty line before it",
      run("zcat /z/plain.txt")[1].startswith("\n"), True,
      "cat -A on the guest shows a bare $ above the message, every time")
check("a missing file is reported by gzip, with .gz appended",
      run("zgrep beta /z/nope.txt")[1:],
      ("gzip: /z/nope.txt.gz: No such file or directory\n", 2),
      "zgrep checked existence itself and blamed the typed name; gzip "
      "is what actually failed and it names the path it opened")
check("...and giving the .gz explicitly does not double it",
      run("zgrep beta /z/nope.txt.gz")[1:],
      ("gzip: /z/nope.txt.gz: No such file or directory\n", 2))

# ---------------------------------------------------------------------------
# zegrep and zfgrep are not aliases
# ---------------------------------------------------------------------------
check("zegrep is zgrep -E",
      run("zegrep 'b(e)ta' /z/paren.txt")[::2], ("beta\n", 0),
      "aliased straight to cmd_zgrep, it ran a basic regex where ( is a "
      "literal and matched nothing")
check("zfgrep is zgrep -F",
      run("zfgrep 'b(e)ta' /z/paren.txt")[::2], ("b(e)ta\n", 0))
check("zgrep itself is basic, so it matches the literal",
      run("zgrep 'b(e)ta' /z/paren.txt")[::2], ("b(e)ta\n", 0))
check("zegrep reads a plain file too, with -E semantics",
      run("zegrep 'b(e)ta' /z/plain.txt")[::2], ("beta\n", 0),
      "-E makes b(e)ta a group matching beta; the same pattern under "
      "zgrep's basic regex matches only the literal")
check("zfgrep reads a plain file too",
      run("zfgrep beta /z/plain.txt")[::2], ("beta\n", 0))

for f in FAILS:
    print(" ", f)
print("   zgrep: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
