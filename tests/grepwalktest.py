#!/usr/bin/env python3
"""grep -r / -R: what it reads, what it skips, and what it costs.

grep -r gathered every file under the operand -- read and decoded whole --
before matching any of them. Over /data that is two thousand dataset
shards, 16 GiB, so the credential sweeps in the capture that grep -r /data
(45.115.26.x, 10-25 and 10-31) died of MemoryError and got an empty reply;
over /var it left the process ~650 MB high against a 768 MB MemoryMax
(qwen F119). Gathering also made the walk wrong in four ways:

  - --include/--exclude/--exclude-dir were accepted and ignored, so
    `grep -r --include='*.env' AKIA /data` read every shard anyway;
  - -I read whole binaries before deciding to skip them;
  - -r followed symlinks met on the way and -R never entered a linked
    directory, the same flag twice (qwen F228). Measured on trixie: -r
    follows only command-line symlinks, -R every one;
  - the first unreadable file raised out of grep: a non-root
    `grep -r root /etc` printed one "Permission denied", no matches at
    all, and exited 1. Real grep prints every match, one line per
    unreadable file or directory, and exits 2.

And --version was cut after its copyright line (qwen F208).

Run from ~/opsec/honeypot:  python3 -W ignore grepwalktest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import os
import resource
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

ok = bad = 0

#: (command, stdout+stderr then rc) measured on a trixie VM with
#: /etc/hostname = web01, 2026-11-23.
REGEX_CASES = (
    ("grep -- '[[' /etc/hostname",
     'grep: Unmatched [, [^, [:, [., or [=\nrc=2\n'),
    ("grep -- '[' /etc/hostname",
     'grep: Invalid regular expression\nrc=2\n'),
    ("grep -- '[a' /etc/hostname",
     'grep: Unmatched [, [^, [:, [., or [=\nrc=2\n'),
    ("grep -- 'a\\{1' /etc/hostname",
     'grep: Unmatched \\{\nrc=2\n'),
    ("grep -- '\\(' /etc/hostname",
     'grep: Unmatched ( or \\(\nrc=2\n'),
    ("grep -- 'a\\)' /etc/hostname",
     'grep: Unmatched ) or \\)\nrc=2\n'),
    ("grep -- '\\{1\\}' /etc/hostname",
     'rc=1\n'),
    ("grep -- '[[:foo:]]' /etc/hostname",
     'grep: Invalid character class name\nrc=2\n'),
    ("grep -- '[b-a]' /etc/hostname",
     'grep: Invalid range end\nrc=2\n'),
    ("grep -- 'a\\{2,1\\}' /etc/hostname",
     'grep: Invalid content of \\{\\}\nrc=2\n'),
    ("grep -- '\\1' /etc/hostname",
     'grep: Invalid back reference\nrc=2\n'),
    ("grep -- '[:space:]' /etc/hostname",
     'grep: character class syntax is [[:space:]], not [:space:]\nrc=2\n'),
    ("grep -- 'a\\' /etc/hostname",
     'grep: Trailing backslash\nrc=2\n'),
    ("grep -- '*a' /etc/hostname",
     'rc=1\n'),
    ("grep -- 'a**' /etc/hostname",
     'web01\nrc=0\n'),
    ("grep -E -- '(' /etc/hostname",
     'grep: Unmatched ( or \\(\nrc=2\n'),
    ("grep -E -- ')' /etc/hostname",
     'rc=1\n'),
    ("grep -E -- 'a{1' /etc/hostname",
     'rc=1\n'),
    ("grep -E -- '+a' /etc/hostname",
     'grep: warning: + at start of expression\nrc=1\n'),
    ("grep -E -- '*a' /etc/hostname",
     'grep: warning: * at start of expression\nrc=1\n'),
    ("grep -E -- 'a{1,2' /etc/hostname",
     'rc=1\n'),
    ("grep -E -- '[' /etc/hostname",
     'grep: Invalid regular expression\nrc=2\n'),
    ("grep -E -- 'a{2,1}' /etc/hostname",
     'grep: Invalid content of \\{\\}\nrc=2\n'),
    ("grep -E -- '\\' /etc/hostname",
     'grep: Trailing backslash\nrc=2\n'),
    ("grep -E -- '{1}' /etc/hostname",
     'grep: warning: {...} at start of expression\nweb01\nrc=0\n'),
    ("grep -E -- 'a{,2}' /etc/hostname",
     'web01\nrc=0\n'),
    ("grep -E -- '(a|)' /etc/hostname",
     'web01\nrc=0\n'),
    ("grep -E -- '()' /etc/hostname",
     'web01\nrc=0\n'),
    ("grep -P '(?<x)' /etc/hostname",
     'grep: syntax error in subpattern name (missing terminator?)\nrc=2\n'),
    ("grep -P '(' /etc/hostname",
     'grep: missing closing parenthesis\nrc=2\n'),
    ("grep -F '[' /etc/hostname",
     'rc=1\n'),
)


def check(name, got, want):
    global ok, bad
    if got == want:
        ok += 1
        print("  ok   %s" % name)
    else:
        bad += 1
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))


VFS = fs.VFS()


def sh(user="root"):
    s = fs.Shell(vfs=VFS, user=user)
    s.exec_mode = True
    return s


def run(cmd, user="root"):
    s = sh(user)
    out = s.run(cmd)
    return out, "".join(s._err), s.last_rc


def main():
    print("grepwalktest: symlinks, -r against -R (trixie, measured)")
    run("rm -rf /tmp/gd2; mkdir -p /tmp/gd2/sub; printf 'pat\\n' > "
        "/tmp/gd2/p.txt; printf 'pat\\n' > /tmp/gd2/sub/t.txt; "
        "ln -s sub/t.txt /tmp/gd2/link.txt; ln -s sub /tmp/gd2/dirlink")
    check("-r skips symlinks it meets", run("grep -rl pat /tmp/gd2")[0],
          "/tmp/gd2/p.txt\n/tmp/gd2/sub/t.txt\n")
    check("-R follows them, into linked directories too",
          run("grep -Rl pat /tmp/gd2")[0],
          "/tmp/gd2/dirlink/t.txt\n/tmp/gd2/link.txt\n/tmp/gd2/p.txt\n"
          "/tmp/gd2/sub/t.txt\n")
    check("-r follows a symlink given on the command line",
          run("grep -rl pat /tmp/gd2/dirlink")[0],
          "/tmp/gd2/dirlink/t.txt\n")
    run("rm -rf /tmp/gg9; mkdir -p /tmp/gg9; ln -s /etc/hosts /tmp/gg9/h.txt")
    check("a directory holding only a symlink: nothing, rc 1",
          run("grep -rl localhost /tmp/gg9")[::2], ("", 1))
    run("ln -s .. /tmp/gd2/sub/up")
    out, err, rc = run("grep -Rl pat /tmp/gd2")
    check("-R names a loop instead of walking it forever",
          ("grep: /tmp/gd2/sub/up: warning: recursive directory loop"
           in err, rc), (True, 0))
    check("-r does not even look at it", run("grep -rl pat /tmp/gd2")[1], "")

    print("grepwalktest: --include / --exclude / --exclude-dir")
    run("rm -rf /tmp/gi; mkdir -p /tmp/gi/a /tmp/gi/b; for f in x.env y.py "
        "a/z.env b/w.env; do echo AKIAXXXX > /tmp/gi/$f; done")
    check("--include keeps only matching base names",
          run("grep -rl --include='*.env' AKIA /tmp/gi")[0],
          "/tmp/gi/a/z.env\n/tmp/gi/b/w.env\n/tmp/gi/x.env\n")
    check("--include GLOB as a separate word",
          run("grep -rl --include '*.py' AKIA /tmp/gi")[0], "/tmp/gi/y.py\n")
    check("several --include are ORed",
          run("grep -rl --include='*.py' --include='x.*' AKIA /tmp/gi")[0],
          "/tmp/gi/x.env\n/tmp/gi/y.py\n")
    check("--exclude drops matching base names",
          run("grep -rl --exclude='*.env' AKIA /tmp/gi")[0], "/tmp/gi/y.py\n")
    check("--exclude-dir skips a whole subtree",
          run("grep -rl --exclude-dir=a --exclude-dir=b AKIA /tmp/gi")[0],
          "/tmp/gi/x.env\n/tmp/gi/y.py\n")
    check("contradictory rules: the last match wins",
          run("grep -rl --exclude='*.env' --include='x.env' AKIA "
              "/tmp/gi")[0], "/tmp/gi/x.env\n/tmp/gi/y.py\n")
    check("--include applies to a command-line file too",
          run("grep -l --include='*.py' AKIA /tmp/gi/x.env /tmp/gi/y.py")[0],
          "/tmp/gi/y.py\n")

    print("grepwalktest: permissions (non-root)")
    out, err, rc = run("grep -r root /etc", "deploy")
    check("every match is still printed", out.count("\n") > 40, True)
    check("passwd's root line is among them",
          "/etc/passwd:root:x:0:0:root:/root:/bin/bash\n" in out, True)
    check("each unreadable file is named",
          [x for x in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers.d")
           if "grep: %s: Permission denied" % x not in err], [])
    check("and the status is 2", rc, 2)
    check("-s hides the messages and keeps the 2",
          run("grep -rs root /etc", "deploy")[1:], ("", 2))

    print("grepwalktest: lines, binaries, -I")
    run("printf 'a\\r\\nb\\n' > /tmp/cr; printf 'x\\0y\\nroot\\n' > /tmp/bin")
    check("a CR stays in its line", run("grep a /tmp/cr")[0], "a\r\n")
    check("a binary says it matched, on stderr",
          run("grep root /tmp/bin")[:2],
          ("", "grep: /tmp/bin: binary file matches\n"))
    check("-c counts in a binary", run("grep -c root /tmp/bin")[0], "1\n")
    check("-a prints from it", run("grep -a root /tmp/bin")[0], "root\n")
    check("-I treats it as not matching", run("grep -I root /tmp/bin")[::2],
          ("", 1))
    check("-m stops at the count", run("grep -m2 -c '' /etc/passwd")[0],
          "2\n")
    check("context still works", run("grep -A1 '^root:' /etc/passwd")[0]
          .count("\n"), 2)

    print("grepwalktest: /data and /var, under a 4 GiB cap")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, hard))
    try:
        for cmd in (
                "grep -rIlE 'AKIA[0-9A-Z]{16}|sk-ant-api' /root /home /etc "
                "/var/www /opt /srv /data /usr/local 2>/dev/null | head -40; "
                "echo ===TARGETED===",
                "grep -rhoE 'AKIA[0-9A-Z]{16}' /root /home /opt /srv /data "
                "/var/www --include='*.env' --include='*.json' "
                "--include='*.py' 2>/dev/null | sort -u | head -6; echo end"):
            t = time.time()
            try:
                out, err = sh().run(cmd), None
            except MemoryError as e:                      # noqa: F841
                out, err = "", "MemoryError"
            check("credential sweep over /data finishes: %s" % cmd[:30],
                  (err, out.rstrip().rsplit("\n", 1)[-1],
                   time.time() - t < 60),
                  (None, out.rstrip().rsplit("\n", 1)[-1] if err is None
                   else "?", True))
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
    s = fs.Shell(fs.VFS())
    s.exec_mode = True
    r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    s.run("grep -r a /var >/dev/null 2>&1")
    grew = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - r0) >> 10
    check("grep -r over /var grows the process by under 200 MB (was ~650)",
          grew < 200, True)
    # The apt lists (166 MB of generated stanzas, refdiff 69) through the
    # other bulk readers: cat stopped at what the shell keeps, wc counted
    # from the tile. Both had built the whole set (cat 790 MB, wc 268 MB).
    for cmd, limit in (("cat /var/lib/apt/lists/* >/dev/null 2>&1", 300),
                       ("wc -l /var/lib/apt/lists/* >/dev/null 2>&1", 200)):
        s2 = fs.Shell(fs.VFS())
        s2.exec_mode = True
        r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        s2.run(cmd)
        grew = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - r0) >> 10
        check("%s grows the process by under %d MB" % (cmd.split(" >")[0],
                                                      limit),
              grew < limit, True)

    print("grepwalktest: invalid patterns, as GNU grep 3.11 refuses them "
          "(trixie, qwen F249)")
    for cmd, want in REGEX_CASES:
        check(cmd, run(cmd + " 2>&1; echo rc=$?")[0], want)

    print("grepwalktest: --version")
    out = run("grep --version")[0].split("\n")
    check("ten lines, as on trixie", len(out) - 1, 10)
    check("the PCRE2 line matches the library dpkg lists",
          out[-2], "grep -P uses PCRE2 10.46 2025-08-27")
    check("the authors line", out[6], "Written by Mike Haertel and others; see")
    check("tar's is whole too", run("tar --version")[0].split("\n")[-2],
          "Written by John Gilmore and Jay Fenlason.")

    print("\ngrepwalktest: passed %d, failed %d" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
