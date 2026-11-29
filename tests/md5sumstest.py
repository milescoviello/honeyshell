"""dpkg verified packages against a file it did not have.

`dpkg -V` answered, and `/var/lib/dpkg/info/*.md5sums` did not exist. The
guest has 335 of them sitting beside its .list files; this box had zero.
So the box verified its own packages out of nothing, and the first thing
an intruder does after replacing a binary -- compare `md5sum` against what
dpkg recorded -- had only one of its two readers.

They are computable now that elf_body is deterministic, which is what
makes this a real axis rather than a fixture: the digest in
coreutils.md5sums and the output of `md5sum /usr/bin/ls` are two readers
of the same bytes.

## which paths get a line

Measured against all 335 of the guest's, not a sample: every path in the
package's .list that is **not a directory, not a symlink and not a
conffile**. Zero mismatches across all 335.

    coreutils   463 list - 151 dirs - 46 symlinks -  0 conffiles = 266
    openssh-server  74 -  43 -  2 -  9 = 20
    bash           166 -  96 -  1 -  4 = 65

## the part that is easy to get backwards

A .md5sums file is written once, at install time, and does not move. That
is the entire mechanism tampering is detected by. Generated from current
content it would follow the attacker's bytes instead -- `md5sum` and the
.md5sums line could then never disagree, while `dpkg -V` said they did,
which is a worse contradiction than the missing file. So the digest from
before the first write to a path is kept, and the checks below tamper with
a binary and assert the stored line does NOT move.

Size is computable without hashing anything -- 32 hex digits, two spaces,
the path without its leading slash, a newline -- so `ls -l` is right
before anything reads the file, and the digests are only computed when
something does.

Usage:  python3 tests/md5sumstest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import re
import sys

import fakeshell

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def new_shell(port):
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.177",
                         peer_port=port)
    sh.exec_mode = True
    sh.run("true")
    return sh


def t(sh, cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "").rstrip("\n")


sh = new_shell(44800)

# ---- the files exist at all
n_md5 = t(sh, "ls /var/lib/dpkg/info/*.md5sums 2>/dev/null | wc -l")
check("there are .md5sums files", int(n_md5 or 0) > 100, True,
      "the guest has 335 and this box had 0, while dpkg -V answered anyway")
check("...one beside each .list that has eligible files",
      t(sh, "ls /var/lib/dpkg/info/*.list | wc -l") >= n_md5, True)
check("...with dpkg's mode",
      t(sh, "stat -c '%a %U:%G' /var/lib/dpkg/info/coreutils.md5sums"),
      "644 root:root")

# ---- ls -l is right before anything reads the file
declared = t(sh, "stat -c %s /var/lib/dpkg/info/coreutils.md5sums")
actual = t(sh, "wc -c < /var/lib/dpkg/info/coreutils.md5sums")
check("the size is right before the digests are computed", declared, actual,
      "the size comes from the path list, the content from hashing")

# ---- the format dpkg writes
body = t(sh, "cat /var/lib/dpkg/info/coreutils.md5sums")
lines = body.split("\n")
check("every line is a digest, two spaces, a relative path",
      [l for l in lines if not re.fullmatch(r"[0-9a-f]{32}  \S.*", l)], [])
check("paths carry no leading slash",
      [l for l in lines if l.split("  ", 1)[-1].startswith("/")], [])

# ---- THE axis: the two readers of one file's bytes
stored = dict((p, d) for d, p in
              (l.split("  ", 1) for l in lines if "  " in l))
check("coreutils.md5sums has a line for usr/bin/ls",
      "usr/bin/ls" in stored, True)
check("and it is what md5sum prints for that file",
      stored.get("usr/bin/ls"), t(sh, "md5sum /usr/bin/ls").split()[0],
      "one reader and a blank is not an axis")
check("...and for a second file, so it is not a coincidence",
      stored.get("usr/bin/cat"), t(sh, "md5sum /usr/bin/cat").split()[0])

# ---- what is eligible, and what is not
check("no directory gets a line",
      [p for p in stored if t(sh, "test -d /%s && echo d" % p) == "d"], [])
check("no symlink gets a line",
      [p for p in list(stored)[:40]
       if t(sh, "test -L /%s && echo l" % p) == "l"], [])
check("no conffile gets a line",
      [p for p in stored if p.startswith("etc/")], [],
      "measured across all 335 of the guest's: /etc never appears")
check("every path that does get a line is really there",
      [p for p in list(stored)[:40]
       if t(sh, "test -f /%s && echo y" % p) != "y"], [])

# ---- a file written once does not move when an attacker rewrites it
sh2 = new_shell(44801)
def digest_of(sh_, line):
    """The digest off a `grep` hit, or "" when there is no line at all.

    Guarded: against a build with no .md5sums files this is empty, and the
    suite has to report that as a difference rather than raise IndexError
    and take the rest with it.
    """
    parts = line.split()
    return parts[0] if parts else ""


before = t(sh2, "grep ' usr/bin/ls$' /var/lib/dpkg/info/coreutils.md5sums")
_NOMAN = " | grep -v '^missing     /usr/share/man/'"
check("dpkg -V is quiet to start with, bar the excluded man pages",
      t(sh2, "dpkg -V coreutils" + _NOMAN), "")
check("there is a recorded digest to compare against",
      bool(digest_of(sh2, before)), True,
      "no .md5sums file means nothing to tamper against")
sh2.run("printf '#!/bin/sh\\necho pwned\\n' > /usr/bin/ls")
after = t(sh2, "grep ' usr/bin/ls$' /var/lib/dpkg/info/coreutils.md5sums")
check("the recorded digest does NOT follow the attacker's bytes",
      after, before,
      "a .md5sums written at install time is the whole mechanism tamper "
      "detection rests on; regenerating it would make the two readers "
      "agree forever while dpkg -V said they did not")
check("...so it now disagrees with md5sum",
      digest_of(sh2, after) == t(sh2, "md5sum /usr/bin/ls").split()[0],
      False)
check("...and dpkg -V reports exactly that file",
      t(sh2, "dpkg -V coreutils" + _NOMAN), "??5??????   /usr/bin/ls")

# ---- a package whose files are untouched stays quiet
check("an untouched package verifies clean",
      t(sh2, "dpkg -V netbase"), "")

for f in FAILS:
    print(" ", f)
print("   md5sums: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
