#!/usr/bin/env python3
"""The box patched itself with a package it said was not installed.

Sweep 286 gave this box the apt history a self-patching Debian server has.
Every line of it reads

    Commandline: /usr/bin/unattended-upgrade

and none of that existed. `dpkg -l` had no `unattended-upgrades`,
`dpkg -S /etc/apt/apt.conf.d/50unattended-upgrades` answered "no path
found" about a file sitting right there, and `/usr/bin/unattended-upgrade`
was not on the filesystem at all. Four readers, four different stories
about whether this machine upgrades itself.

Measured on the guest: `unattended-upgrades 2.12 all`, depending on
`python3-apt 3.0.0`, owning `/usr/bin/unattended-upgrade` (a 108,830-byte
Python script), the apt config, the motd hook, an init script, a kernel
postinst hook and a logrotate stanza.

## wtmpdb, the same shape of gap

Sweep 277 made `/usr/bin/last` a symlink to `wtmpdb` and the package is in
the table, but `/var/log/wtmp.db` -- the database wtmpdb reads -- did not
exist, and `last` signed off with util-linux's wording. Measured in a
debian:trixie container with wtmpdb installed:

    wtmpdb begins Sun Oct  4 02:01:52 2026

not "wtmp begins". The database is SQLite 3, and `/var/lib/wtmpdb/wtmp.db`
is a symlink to `../../log/wtmp.db`.

## and what file(1) calls a script

`/usr/bin/unattended-upgrade` is a Python script, which exposed that the
shebang branch named everything with "sh" anywhere in the interpreter path
a POSIX shell script and everything else the bare word "script". Measured
on file 5.46:

    #!/bin/bash          Bourne-Again shell script, ASCII text executable
    #!/bin/sh            POSIX shell script, ASCII text executable
    #!/usr/bin/python3   Python script, ASCII text executable
    #!/usr/bin/perl      Perl script text executable

-- note perl's carries no ", ASCII".

Usage:  python3 tests/uupkgtest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import re
import sys

import time
import fakeshell

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.102",
                     peer_port=43800)
sh.run("true")


def t(cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "")


# ---- the package behind the logs
installed = dict((l.split()[1].split(":")[0], l.split()[2])
                 for l in t("dpkg -l").splitlines()
                 if l.startswith("ii ") and len(l.split()) > 2)
check("unattended-upgrades is installed",
      installed.get("unattended-upgrades"), "2.12",
      "every apt-history line names its binary; dpkg -l had no such package")
check("...and python3-apt, which it imports",
      installed.get("python3-apt"), "3.0.0")

check("the binary the history names exists",
      t("test -x /usr/bin/unattended-upgrade && echo y").strip(), "y",
      "Commandline: /usr/bin/unattended-upgrade, for a file that was absent")
check("...and is the Python script it is",
      t("file -b /usr/bin/unattended-upgrade").strip(),
      "Python script, ASCII text executable")
check("...at the size the guest's is",
      t("wc -c < /usr/bin/unattended-upgrade").strip(), "108830")
check("...starting with the shebang, not random bytes",
      t("head -1 /usr/bin/unattended-upgrade").strip(), "#!/usr/bin/python3",
      "a Python script padded with random bytes is not a Python script")

# ---- dpkg-query's two halves agree about who owns what
for path in ("/usr/bin/unattended-upgrade",
             "/usr/share/unattended-upgrades/50unattended-upgrades",
             "/etc/update-motd.d/92-unattended-upgrades",
             "/etc/logrotate.d/unattended-upgrades"):
    check("dpkg -S attributes %s" % path,
          t("dpkg -S %s 2>&1" % path).strip(),
          "unattended-upgrades: %s" % path)
# ...but not the copy in apt.conf.d: 2.12's postinst writes that one from
# /usr/share through ucf, so no package lists it. Measured on trixie
# (refdiff batch 11): "dpkg-query: no path found matching pattern
# /etc/apt/apt.conf.d/50unattended-upgrades", and ucfq names the package.
check("dpkg -S does not claim the ucf-managed apt.conf.d copy",
      t("dpkg -S /etc/apt/apt.conf.d/50unattended-upgrades 2>&1").strip(),
      "dpkg-query: no path found matching pattern "
      "/etc/apt/apt.conf.d/50unattended-upgrades")
check("dpkg -S still attributes another package's data file",
      t("dpkg -S /etc/services 2>&1").strip(), "netbase: /etc/services",
      "the search list was five packages hardcoded; it is every installed "
      "package now, and this is the regression that would prove otherwise")
check("every path dpkg -L lists is on the filesystem",
      t("dpkg -L unattended-upgrades | grep -v ^/usr/share/man/ | "
        "while read p; do test -e \"$p\" || echo MISSING $p; done").strip(),
      "", "man pages are listed though excluded from the disk, as dpkg does")

# ---- the shutdown log: the watcher's two warnings at every boot (VM
# 940, batch 88: five boots, five pairs, none for its run), monthly
# rotated like the rest
shut = t("cd /var/log/unattended-upgrades && zcat -f "
         "$(ls -r unattended-upgrades-shutdown.log*)")
boots = [l for l in shut.splitlines() if "Unable to monitor" in l]
check("the shutdown log and its rotations exist", bool(shut), True)
_last = (time.mktime(time.strptime(boots[-1][:19], "%Y-%m-%d %H:%M:%S"))
         if boots else 0)
check("...with two warnings per boot, the running one's last",
      (len(shut.splitlines()), abs(_last - fakeshell.BOOT_TS) < 30),
      (2 * len(fakeshell.boot_times()), True),
      "the watcher starts with unattended-upgrades.service, not with a run")
check("...and names the missing python3-gi, as the guest's does",
      shut.rstrip("\n").endswith("install the python3-gi package"), True)

# ---- wtmpdb
check("last signs off as wtmpdb, not wtmp",
      t("last -3").strip().splitlines()[-1].split()[0], "wtmpdb",
      "/usr/bin/last is wtmpdb's, and it names its own database")
check("the database wtmpdb reads exists",
      t("test -f /var/log/wtmp.db && echo y").strip(), "y",
      "the tool, the symlink and the package, and no database behind them")
check("...and is a SQLite database",
      t("file -b /var/log/wtmp.db").strip().split(",")[0],
      "SQLite 3.x database")
check("...with the symlink trixie puts beside it",
      t("readlink /var/lib/wtmpdb/wtmp.db").strip(), "../../log/wtmp.db")
check("...which resolves to the real file",
      t("readlink -f /var/lib/wtmpdb/wtmp.db").strip(), "/var/log/wtmp.db")
check("last still prints login records",
      len([l for l in t("last").splitlines() if re.match(r"^\w+\s+pts/", l)])
      > 0, True, "a box up for weeks with no logins at all is the tell")

# ---- and the binary answers the way the real one does
check("unattended-upgrade --help is optparse's own text",
      t("unattended-upgrade --help").rstrip().splitlines()[0],
      "Usage: unattended-upgrade [options]")
check("...all fifteen lines of it",
      len(t("unattended-upgrade --help").rstrip().splitlines()), 15)
check("a bare run says nothing and succeeds",
      [t("unattended-upgrade").strip(),
       t("unattended-upgrade >/dev/null 2>&1; echo $?").strip()], ["", "0"],
      "measured in a trixie container: it logs to its own file, not here")
check("an option it does not have is an error, not a silent success",
      t("unattended-upgrade --bogus 2>&1").strip().splitlines()[-1],
      "unattended-upgrade: error: no such option: --bogus")
check("...and exits 2",
      t("unattended-upgrade --bogus >/dev/null 2>&1; echo $?").strip(), "2")

# ---- what file(1) calls each interpreter
for shebang, want in (
        ("#!/bin/bash", "Bourne-Again shell script, ASCII text executable"),
        ("#!/bin/sh", "POSIX shell script, ASCII text executable"),
        ("#!/usr/bin/python3", "Python script, ASCII text executable"),
        ("#!/usr/bin/python3.13", "Python script, ASCII text executable"),
        ("#!/usr/bin/env python3", "Python script, ASCII text executable"),
        ("#!/usr/bin/perl", "Perl script text executable")):
    sh.run("printf '%s\\nx=1\\n' '" + shebang + "' > /tmp/shebang_probe")
    check("file names %-22s" % shebang,
          t("file -b /tmp/shebang_probe").strip(), want,
          "everything with sh in the path was a POSIX shell script and "
          "everything else was the bare word script")

for f in FAILS:
    print(" ", f)
print("   uupkg: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
