#!/usr/bin/env python3
"""From a written file to a running process: chmod, the shebang, and source.

Every loader on this box does the same three things -- write a script, make
it executable, run it -- and there are several ways to do each. exectest.py
covers how execution *fails*. This asks whether the ways of succeeding agree
with each other, and they did not.

chmod's leading-dash modes never worked at all. The argument parser dropped
every "-<letter>" as an option, so `chmod -x`, `-w`, `-r`, `-s`, `-t` and
`-rwx` silently changed nothing with one operand and failed with "invalid
mode" with two, and `chmod -r` was routed to the recursive branch, which is
`-R` only. Disabling a dropped binary with `chmod -x` is ordinary
housekeeping and it had never once worked. Separately, a clause with no
who-class is limited by the umask -- `chmod +w` on a 0444 file gives 0644,
not the 0666 we produced -- except for `=`, which is not limited, and GNU
warns and exits 1 when the umask blocks a bare `-`. All of that is measured
against the real chmod here, 340 combinations of mode and starting
permission, one and two operands.

The shebang did not decide what shell the script ran in. A child gets the
environment, and BASH_VERSION is not exported by a real bash either, so a
script run through its own `#!/bin/bash` had no BASH_VERSION while the
identical file run as `bash s.sh` did -- and `[ -n "$BASH_VERSION" ]` is the
standard way a stager picks its syntax. `#!/bin/sh` now yields a shell with
BASH_VERSION unset, which is what tells dash from bash on Debian.

source got four things wrong. `exit` in a sourced file must end the calling
shell -- it runs in the current shell, the same rule the `{ ... }` group
already followed -- and instead the caller carried on, so we ran commands a
real box would never have reached. `return` must end only the file, and once
`exit` propagated it killed the caller too. `. f a b` sets the positional
parameters and did not, so a sourced stager saw $# of 0. And a missing file
was reported as "bash: source: x: ..." where bash says "bash: line 1: x:".

Machine-independent: every case runs against real bash and real coreutils in
a fresh temp directory and against the emulator, and stdout and stderr must
match. The build host's bash version differs from the persona's by design
and is normalised; nothing else is.

Run from ~/opsec/honeypot:  python3 -W ignore scripttest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

SETUP = [
    r"""printf '#!/bin/bash\necho "dollar0=$0"\necho "count=$#"\necho "one=$1"\nMARK=set-by-script\necho "shell=${BASH_VERSION:+bash}${BASH_VERSION:-nobash}"\nexit 7\n' > s.sh""",
    r"""printf '#!/bin/sh\necho plain-sh\n' > p.sh""",
    r"""printf 'echo noshebang\n' > n.sh""",
    r"""printf '#!/bin/sh\necho "sh-shell=${BASH_VERSION:+bash}${BASH_VERSION:-nobash}"\n' > d.sh""",
    r"""printf '#!/usr/bin/env bash\necho "env-shell=${BASH_VERSION:+bash}${BASH_VERSION:-nobash}"\n' > e.sh""",
    r"""printf 'VAR=fromsource\nreturn 4\necho notreached\n' > r.sh""",
    r"""printf 'echo inner\n. ./r.sh\necho after-inner\n' > o.sh""",
    r"""printf 'f(){ exit 9; }\nf\necho notreached\n' > fx.sh""",
    "chmod +x s.sh p.sh d.sh e.sh",
]

INVOKE = [
    # the same script, run every way a loader runs one
    "./s.sh; echo rc=$?",
    "./s.sh a b; echo rc=$?",
    "sh s.sh; echo rc=$?",
    "bash s.sh; echo rc=$?",
    "bash s.sh a b; echo rc=$?",
    "sh -c ./s.sh; echo rc=$?",
    "cat s.sh | sh; echo rc=$?",
    "cat s.sh | bash; echo rc=$?",
    "bash ./s.sh; echo rc=$?",
    "/bin/sh s.sh; echo rc=$?",
    "command ./s.sh; echo rc=$?",
    "exec 2>/dev/null; ./s.sh; echo rc=$?",
    "eval \"$(cat n.sh)\"; echo rc=$?",
    "./n.sh; echo rc=$?",
    "sh n.sh; echo rc=$?",
    "./p.sh; echo rc=$?",
    "bash -c 'echo $0' ; echo rc=$?",
    "sh -c 'echo $0 $1' x y; echo rc=$?",
    # which shell the shebang actually picks
    "./d.sh; echo rc=$?",
    "./e.sh; echo rc=$?",
    "sh d.sh; echo rc=$?",
    "bash d.sh; echo rc=$?",
    "bash -c 'echo ${BASH_VERSION:+bash}${BASH_VERSION:-nobash}'",
    "sh -c 'echo ${BASH_VERSION:+bash}${BASH_VERSION:-nobash}'",
    # source: exit ends the caller, return ends only the file
    "MARK=orig; . ./s.sh; echo rc=$?; echo mark=$MARK",
    "MARK=orig; ./s.sh >/dev/null; echo mark=$MARK",
    ". ./r.sh; echo rc=$?; echo var=$VAR",
    "source ./r.sh; echo rc=$?; echo var=$VAR",
    ". ./o.sh; echo rc=$?",
    ". ./fx.sh; echo after",
    ". ./nosuch.sh; echo rc=$?",
    ". ./n.sh; echo rc=$?",
    ". ./s.sh a b",
    "echo 'exit 5' > z.sh; . ./z.sh; echo after",
    # the execute bit actually gating execution
    "chmod 644 s.sh; ./s.sh; echo rc=$?",
    "chmod 755 s.sh; ./s.sh; echo rc=$?",
    "chmod -x s.sh; ./s.sh; echo rc=$?",
    "chmod -x s.sh; sh s.sh; echo rc=$?",
    "chmod +x n.sh; ./n.sh; echo rc=$?",
    "set -e; ./s.sh; echo after",
    # --- python3 -c, which used to do nothing at all -------------------
    #
    # `python3 -c "print(6*7)"` printed nothing here; a file write created
    # nothing; only --version answered. On a box whose story is an ML
    # training node that is instantly wrong, and it is also a capture
    # loss, because `python3 -c` is a standard stager idiom -- every
    # one-liner an attacker ran was evidence we did not take.
    #
    # These run through the same differential harness as the shell cases,
    # so the left-hand side is a real python3 and any drift shows up as a
    # diff rather than as a guess about what python does.
    """python3 -c 'print(6*7)'; echo rc=$?""",
    """python3 -c 'print("hello".upper())'""",
    """python3 -c 'print(len("abcdef"))'""",
    """python3 -c 'print([x*2 for x in range(4)])'""",
    """python3 -c 'print(",".join(str(i) for i in range(4)))'""",
    """python3 -c 'print("%s-%d" % ("a", 7))'""",
    """python3 -c 'print(f"{2+2} ok")'""",
    """python3 -c 'print("abc"[::-1])'""",
    """python3 -c 'import base64; print(base64.b64encode(b"hi"))'""",
    """python3 -c 'import hashlib; print(hashlib.md5(b"x").hexdigest())'""",
    """python3 -c 'import sys; print(sys.platform)'""",
    """python3 -c 'for i in range(3): print(i)'""",
    # the failure modes matter as much as the successes: an unsupported
    # construct has to look like a mistake in their code, not a gap here
    """python3 -c 'print(undefined_name)' 2>&1; echo rc=$?""",
    """python3 -c 'import nosuchmodule' 2>&1; echo rc=$?""",
    """python3 -c 'import sys; sys.exit(3)'; echo rc=$?""",
    """python3 -c 'print(1/0)' 2>&1 | tail -1""",
    # ...and the stager shape itself: write a script, then run it
    # the stager shape itself: write a script through python,
    # then run it. chr(10) rather than an escape so the case
    # survives this file's own quoting -- written with a
    # backslash-n it became an unterminated string literal and
    # tested the SyntaxError path twice instead.
    'python3 -c \'open("p.sh","w").write("echo staged"+chr(10))\' && sh p.sh',
    # --- sys.stdin, which was simply absent -----------------------------
    #
    # `python3 -c "import sys; print(sys.stdin.read())"` raised
    #   AttributeError: module 'sys' has no attribute 'stdin'
    # on a box whose python otherwise works, and piping into python is the
    # ordinary way to hand it data -- `json.load(sys.stdin)` fails the same
    # way. The shell already passed the piped text through to the
    # interpreter; nothing exposed it.
    #
    # These constructs behave identically on 3.12 and 3.13, so the local
    # python3 is a valid reference for them. Anything version-dependent
    # (sys.version, sys.version_info) must not be added here: the dev host
    # is not the persona's python.
    """printf 'a\nb\n' | python3 -c 'import sys; print(repr(sys.stdin.read()))'""",
    """printf 'a\nb\n' | python3 -c 'import sys; print(sys.stdin.readlines())'""",
    """printf 'a\nb\n' | python3 -c 'import sys; """
    """print(repr(sys.stdin.readline()))'""",
    """printf 'a\nb\n' | python3 -c 'import sys
for l in sys.stdin: print(repr(l))'""",
    # No trailing newline, and nothing at all: both are real shapes for a
    # pipe and neither may invent or drop a byte.
    """printf 'a' | python3 -c 'import sys; print(repr(sys.stdin.read()))'""",
    """printf '' | python3 -c 'import sys; print(repr(sys.stdin.read()))'""",
    """printf 'x' | python3 -c 'import sys; print(sys.stdin.isatty())'""",
    """printf 'x' | python3 -c 'import sys; print(sys.stdin.fileno())'""",
    """echo '{"a":1}' | python3 -c 'import sys,json; """
    """print(json.load(sys.stdin))'""",
    # input() shares that one position. It used to return
    # stdin.split(chr(10))[0] every time, so two calls read the same line
    # twice and a two-prompt script saw one answer; and at EOF it returned
    # "" where the real one raises.
    """printf 'one\ntwo\n' | python3 -c 'print(input()); print(input())'""",
    """printf '' | python3 -c 'print(input())' 2>&1; echo rc=$?""",
    # --- -c takes one argument, and the rest is argv --------------------
    #
    # `src = " ".join(a[1:])` folded every later argument into the program,
    # so `python3 -c "import sys; print(sys.argv)" a b` compiled
    # "print(sys.argv) a b" and died with SyntaxError -- while argv itself
    # was already being built correctly two lines below. Passing arguments
    # to a -c program is ordinary usage.
    """python3 -c 'import sys; print(sys.argv)' a b""",
    """python3 -c 'import sys; print(sys.argv)'""",
    """python3 -c 'import sys; print(sys.argv[0], len(sys.argv))' x y z""",
    """python3 -c 'import sys; print(sys.argv[2])' p q r""",
    # --- and the program itself can arrive on stdin ---------------------
    #
    # With no script and no -c, python reads the program from stdin.
    # `curl ... | python3` and `base64 -d | python3` are stager idioms as
    # common as -c, and this did nothing at all: `echo 'print(99)' | python3`
    # printed nothing and returned 0, so the second stage was lost as
    # evidence whether or not it would have run. It is logged as
    # python_exec now, like every other route in.
    """echo 'print(99)' | python3""",
    """echo 'import sys; sys.exit(4)' | python3; echo rc=$?""",
    """echo 'print(7)' | python3 -""",
    """printf 'x=5\nprint(x*2)\n' | python3""",
    """echo cHJpbnQoOTkp | base64 -d | python3""",
    """python3 <<< 'print(11)'""",
    """printf '' | python3; echo rc=$?""",
    # The program is the stdin, so the program's own sys.stdin is already
    # at EOF -- and argv is [''] for the bare form, ['-', ...] with the
    # dash spelled out.
    """echo 'import sys; print(repr(sys.stdin.read()))' | python3""",
    """echo 'import sys; print(sys.argv)' | python3""",
    """echo 'import sys; print(sys.argv)' | python3 - a b""",
    # A broken program has to blame <stdin>, not <string> or a filename.
    """echo 'print(' | python3 2>&1; echo rc=$?""",
]

MODES = [
    "+x", "-x", "+w", "-w", "+r", "-r", "+rwx", "-rwx",
    "a+x", "a-x", "u+x", "u-x", "g-w", "o-r", "go-w", "go-rwx",
    "u=rwx,go=", "a=r", "u+s", "g+s", "+t", "-t", "+s", "-s",
    "u+rw,g-w,o=", "=x", "a+X", "u+X", "+X",
    "0755", "755", "4755", "0644", "1777",
]
STARTS = ["0664", "0755", "0600", "0777", "0444"]


def devers(t):
    """The persona's bash version against the build host's, by design."""
    return re.sub(r"bash5\.\d+\.\d+\(1\)-release", "bashVER", t)


def real_sh(cmd):
    """Fresh directory per case: a `chmod -x` must not leak into the next."""
    tmp = tempfile.mkdtemp()
    subprocess.run(["bash", "-c", "umask 022; " + "; ".join(SETUP)],
                   cwd=tmp, capture_output=True)
    p = subprocess.run(["bash", "--noprofile", "--norc", "-c",
                        "export LC_ALL=C; " + cmd],
                       capture_output=True, text=True, timeout=20, cwd=tmp)
    return devers(p.stdout), devers(p.stderr)


def ours_sh(cmd):
    sh = fs.Shell(fs.VFS())
    sh.exec_mode = True
    sh.run("rm -rf /work; mkdir -p /work")
    sh.cwd = "/work"
    for step in SETUP:
        sh.run(step)
    del sh._err[:]
    return devers(sh.run(cmd)), devers("".join(sh._err))


def real_chmod(mode, start, nfiles):
    tmp = tempfile.mkdtemp()
    files = " ".join("f%d" % i for i in range(nfiles))
    p = subprocess.run(
        ["bash", "-c",
         "export LC_ALL=C; umask 022; touch %s; chmod %s %s; "
         "chmod %s %s; echo rc=$?; stat -c '%%a' %s"
         % (files, start, files, mode, files, files)],
        capture_output=True, text=True, timeout=20, cwd=tmp)
    return p.stdout, p.stderr


_CHMOD_BOX = []


def ours_chmod(mode, start, nfiles):
    """One box and a fresh directory per case, as real_chmod has one machine.

    A new box per case was 0.7 s of each case's 0.75, and 340 of them ran
    this suite past its 900 s on GitHub's four-core runner. Every case gives
    the same output either way."""
    if not _CHMOD_BOX:
        _CHMOD_BOX.append(fs.Shell(fs.VFS()))
        _CHMOD_BOX[0].exec_mode = True
    sh = _CHMOD_BOX[0]
    sh.cwd = "/"
    sh.run("rm -rf /w; mkdir -p /w")
    sh.cwd = "/w"
    files = " ".join("f%d" % i for i in range(nfiles))
    sh.run("touch %s" % files)
    sh.run("chmod %s %s" % (start, files))
    del sh._err[:]
    out = sh.run("chmod %s %s; echo rc=$?; stat -c '%%a' %s"
                 % (mode, files, files))
    return out, "".join(sh._err)


def main():
    verbose = "-v" in sys.argv
    ok = bad = 0

    def compare(label, real, ours):
        nonlocal ok, bad
        if real == ours:
            ok += 1
            if verbose:
                print("  ok      %s" % label)
            return
        bad += 1
        print("  DIFFER  %s" % label)
        if real[0] != ours[0]:
            print("     real out: %r" % real[0][:200])
            print("     ours out: %r" % ours[0][:200])
        if real[1] != ours[1]:
            print("     real err: %r" % real[1][:200])
            print("     ours err: %r" % ours[1][:200])

    for cmd in INVOKE:
        try:
            compare("$ " + cmd, real_sh(cmd), ours_sh(cmd))
        except Exception as exc:                              # noqa: BLE001
            bad += 1
            print("  ERROR   $ %s -> %r" % (cmd, exc))

    for nfiles in (1, 2):
        for start in STARTS:
            for mode in MODES:
                label = "chmod %s (from %s, %d file%s)" % (
                    mode, start, nfiles, "" if nfiles == 1 else "s")
                try:
                    compare(label, real_chmod(mode, start, nfiles),
                            ours_chmod(mode, start, nfiles))
                except Exception as exc:                      # noqa: BLE001
                    bad += 1
                    print("  ERROR   %s -> %r" % (label, exc))

    print("\nscripttest: passed %d, failed %d" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
