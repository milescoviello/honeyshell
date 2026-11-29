"""The auto/manual mark that nothing could change.

`apt-mark showauto` answered out of a frozenset literal compiled into the
command. So the mark was read-only, and the three commands that are
supposed to change or reflect it did not:

    apt-mark manual libc6       printed nothing, flipped nothing
    apt-mark auto nginx         printed nothing, flipped nothing
    apt-get install libc6       no "set to manually installed", no flip
    apt list --installed        "[installed]" for every package

and `/var/lib/apt/extended_states` -- the file apt actually keeps the mark
in, and the thing an admin reads to see what was pulled in as a dependency
rather than asked for -- did not exist at all.

So `apt-mark showauto` said libc6 was automatic, `apt-get install libc6`
agreed to install it and said nothing, and `apt-mark showauto` still said
automatic afterwards. Three readers of one fact, and the fact was frozen.

## measured on trixie

    apt-mark manual libc6   ->  libc6 set to manually installed.      rc 0
    apt-mark auto libc6     ->  libc6 set to automatically installed. rc 0

and `apt-get install` on a package that was already installed prints two
lines if it was manual and **three** if it was auto -- the extra one being
the promotion:

    libc6 is already the newest version (2.41-12+deb13u3).
    libc6 set to manually installed.
    0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.

`apt list --installed` marks the automatic ones `[installed,automatic]`.

The file is stanzas of three lines, mode 644, and a *manual* package has
no stanza at all -- apt removes it rather than writing `Auto-Installed: 0`.
Keeping the mark there means the replay journal carries it across a
restart, the same reasoning the dpkg hold state already uses.

## what was checked and is NOT a defect

`apt list` prints `pkg/stable,now` while every source names trixie. That
looked wrong and is not: trixie's Release file carries `Suite: stable`, and
a real trixie container with lists fetched prints `apt/stable,now` too.

Usage:  python3 tests/aptmarktest.py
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
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.168",
                         peer_port=port)
    sh.exec_mode = True
    sh.run("true")
    return sh


def t(sh, cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "").rstrip("\n")


sh = new_shell(44500)

# ---- the file apt keeps the mark in
check("extended_states exists",
      t(sh, "test -f /var/lib/apt/extended_states && echo y"), "y",
      "the file an admin reads to see what was pulled in was missing")
check("...with apt's mode", t(sh, "stat -c '%a %U:%G' /var/lib/apt/"
                              "extended_states"), "644 root:root")
first = t(sh, "head -3 /var/lib/apt/extended_states").split("\n")
check("...and apt's stanza shape",
      [first[0].split(":")[0] if first else "",
       first[1] if len(first) > 1 else "",
       first[2] if len(first) > 2 else ""],
      ["Package", "Architecture: amd64", "Auto-Installed: 1"])

# ---- the three readers agree about one fact
auto_cmd = set(t(sh, "apt-mark showauto").split())
auto_file = set(re.findall(r"^Package: (\S+)$",
                           t(sh, "cat /var/lib/apt/extended_states"), re.M))
installed = set(n for n, _v, _a in fakeshell.Shell.PACKAGES)
auto_list = set(re.findall(r"^(\S+)/\S+ \S+ \S+ \[installed,automatic\]$",
                           t(sh, "apt list --installed 2>/dev/null"), re.M))
check("showauto has packages to talk about", len(auto_cmd) > 0, True)
check("showauto agrees with the file", auto_cmd, auto_file & installed,
      "showauto answered from a frozenset, so it could not")
check("apt list agrees with both", auto_list, auto_cmd,
      "every package printed [installed] regardless of its mark")
check("showmanual is the complement",
      set(t(sh, "apt-mark showmanual").split()) & auto_cmd, set())

# ---- apt-mark changes the mark, and says so
victim = sorted(auto_cmd)[0]
check("apt-mark manual prints what trixie prints",
      t(sh, "apt-mark manual %s" % victim),
      "%s set to manually installed." % victim,
      "it was a silent no-op")
check("...and the package is no longer automatic",
      t(sh, "apt-mark showauto | grep -cx %s" % victim), "0")
check("...and the stanza is gone from the file, not set to 0",
      t(sh, "grep -c '^Package: %s$' /var/lib/apt/extended_states" % victim),
      "0", "apt removes the stanza rather than writing Auto-Installed: 0")
check("...and apt list stops calling it automatic",
      t(sh, "apt list --installed 2>/dev/null | grep -E '^%s/' "
            "| grep -c automatic" % victim), "0")

check("apt-mark auto prints what trixie prints",
      t(sh, "apt-mark auto nginx"), "nginx set to automatically installed.")
check("...and it takes", t(sh, "apt-mark showauto | grep -cx nginx"), "1")
check("...and apt list says so too",
      t(sh, "apt list --installed 2>/dev/null | grep -E '^nginx/'"
            " | grep -c ',automatic]'"), "1")

# ---- installing a package explicitly promotes it, and only then
sh2 = new_shell(44501)
auto2 = sorted(set(t(sh2, "apt-mark showauto").split()))[0]
lines = t(sh2, "apt-get install -y %s 2>&1 | tail -3" % auto2).split("\n")
check("installing an automatic package promotes it",
      lines[1] if len(lines) > 1 else "",
      "%s set to manually installed." % auto2,
      "apt prints three lines for an auto package and two for a manual one")
check("...and the mark really flipped",
      t(sh2, "apt-mark showauto | grep -cx %s" % auto2), "0")

man = t(sh2, "apt-get install -y nginx 2>&1 | tail -2").split("\n")
check("installing an already-manual package does not print the line",
      any("set to manually installed" in x for x in man), False,
      "the line is the promotion, not a greeting")
check("...and still reports nothing to do",
      man[-1] if man else "",
      "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.")

# ---- hold and unhold, which shared this branch, still work
sh3 = new_shell(44502)
check("apt-mark hold still works",
      t(sh3, "apt-mark hold nginx"), "nginx set on hold.")
check("...and showhold sees it",
      t(sh3, "apt-mark showhold | grep -cx nginx"), "1")
check("an unknown package is still an error",
      t(sh3, "apt-mark manual definitelynotapackage >/dev/null 2>&1; echo $?"),
      "100")

for f in FAILS:
    print(" ", f)
print("   aptmark: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
