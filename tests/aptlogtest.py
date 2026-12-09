#!/usr/bin/env python3
"""A box configured to patch itself, with no record of ever patching itself.

The persona ships `/etc/apt/apt.conf.d/50unattended-upgrades`, the
`92-unattended-upgrades` motd hook and the apt timer, and `uptime` says
weeks. Its `/var/log/dpkg.log` was two lines dated the day after the image
was built, there was no `/var/log/apt` at all, and no
`/var/log/unattended-upgrades`. Measured against the guest, a real trixie
cloud box, nine files were missing:

    apt/history.log            apt/term.log        apt/eipp.log.xz
    unattended-upgrades/unattended-upgrades.log
    unattended-upgrades/unattended-upgrades-dpkg.log
    unattended-upgrades/unattended-upgrades-shutdown.log
    cloud-init.log  cloud-init-output.log  wtmp.db

"When was this box last patched" is among the first things an intruder
asks, and the honest answer here was "there is no apt history on this
machine", which no Debian server produces.

## one rule, five readers

The thing that makes this hard to keep true is that five files have to
agree with each other AND with `dpkg -l`. So the runs are *derived* from
the package table rather than written beside it: a package sitting at
`+debNuM` was upgraded from `u(M-1)`, which means the end state is
whatever `dpkg -l` already prints and cannot drift from it.

The per-package dpkg.log sequence is the one dpkg really writes, measured
on the guest:

    startup archives unpack / upgrade / status triggers-pending libc-bin /
    status half-configured OLD / unpacked OLD / half-installed OLD /
    unpacked NEW / startup packages configure / configure NEW <none> /
    status unpacked NEW / half-configured NEW / installed NEW / trigproc

And the no-op days in unattended-upgrades.log are the point: a file with
entries only on the days something was upgraded describes a timer that
runs only when there is work, which is not what a timer is.

Usage:  python3 tests/aptlogtest.py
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


sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.72",
                     peer_port=43300)
sh.run("true")


def t(cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "")


def whole(path):
    """A log and its monthly rotations, oldest first: apt, dpkg and
    unattended-upgrades all rotate monthly (VM 940, batch 88), so the
    live file is this month's alone."""
    names = t("ls -1 %s.* 2>/dev/null" % path).split()
    names.sort(key=lambda n: -int(n[len(path) + 1:].split(".")[0]))
    return "".join(t("zcat -f %s" % n) for n in names + [path])


# ---- the files a Debian box with unattended-upgrades has
for path in ("/var/log/apt/history.log",
             "/var/log/apt/term.log",
             "/var/log/apt/eipp.log.xz",
             "/var/log/unattended-upgrades/unattended-upgrades.log",
             "/var/log/unattended-upgrades/unattended-upgrades-dpkg.log"):
    check("%s exists" % path, t("test -f %s && echo y" % path).strip(), "y",
          "missing entirely on a box that ships 50unattended-upgrades")
    if not path.endswith(".xz"):
        check("...and it and its rotations are not empty",
              whole(path) != "", True)

check("the compressed one is not described as text",
      t("file /var/log/apt/eipp.log.xz").strip().split(": ", 1)[-1],
      "XZ compressed data, checksum CRC64")

# ---- the installed versions are what every log ends at
installed, removed = {}, {}
for ln in t("dpkg -l").splitlines():
    p = ln.split()
    if len(p) > 3 and p[0] == "ii":
        installed[p[1].split(":")[0]] = p[2]
    elif len(p) > 3 and p[0] == "rc":
        # Kernels the upgrades retired: removed, config-files kept.
        removed[p[1].split(":")[0]] = p[2]
check("dpkg -l has packages to compare against", len(installed) > 100, True)

hist = whole("/var/log/apt/history.log")
upgrades = []
for ln in hist.splitlines():
    if ln.startswith("Upgrade: "):
        upgrades += re.findall(r"([a-z0-9.+-]+):(\w+) \(([^,]+), ([^)]+)\)",
                               ln)
check("history.log records at least one upgrade", len(upgrades) > 0, True,
      "a box up for weeks with no apt history is the tell")
# A package upgraded more than once (php8.4, one run per security release
# since the install) is checked as a chain: its last run lands on what
# dpkg -l reports, and each run starts where the one before it ended.
last, chain_bad = {}, []
for n, _a, o, new in upgrades:
    if n in last and last[n] != o:
        chain_bad.append((n, last[n], o))
    last[n] = new
check("every package's last upgrade is the version dpkg -l reports",
      [(n, installed.get(n), v) for n, v in last.items()
       if installed.get(n, removed.get(n)) != v], [],
      "the logs are derived from the package table so they cannot drift")
check("each package's upgrades chain, old to new", chain_bad, [])
# Each step moves forward through the package's own changelog (VM 940,
# refdiff 87): versions published together arrive as one upgrade, so a
# step may skip one (openssh u2 -> u4 with 13.5), but never goes back and
# never names a version the package did not have.
_bad = []
# The kernels walk linux-signed-amd64's own history (kernel_story).
_kh = sorted({re.sub(r"\+(\d+)$", r"-\1", v)
              for v, _d, _t in fakeshell.pkghistdata.KMETA},
             key=fakeshell._kver_key, reverse=True)
for _p, _a, o, n in upgrades:
    _h = (_kh if _p.startswith("linux-image-") else
          [v for v, _t in (fakeshell._pkg_history(_p, installed.get(_p, n))
                           or ())])
    if o not in _h or n not in _h or _h.index(n) >= _h.index(o):
        _bad.append((_p, o, n))
check("every upgrade moves forward through the package's changelog",
      _bad, [])

# ---- dpkg.log's final state agrees too
final, gone = {}, {}
for ln in whole("/var/log/dpkg.log").splitlines():
    p = ln.split()
    if len(p) == 6 and p[2] == "status" and p[3] == "installed":
        final[p[4].split(":")[0]] = p[5]
        gone.pop(p[4].split(":")[0], None)
    elif len(p) == 6 and p[2] == "status" and p[3] == "config-files":
        gone[p[4].split(":")[0]] = p[5]
        final.pop(p[4].split(":")[0], None)
check("dpkg.log records more than the image build", len(final) > 2, True,
      "it was two lines dated the day after the image was built")
check("dpkg.log's final state matches dpkg -l",
      [(k, v, installed.get(k)) for k, v in final.items()
       if installed.get(k) != v], [])
check("...and the kernels it removed are dpkg's rc ones",
      sorted(gone.items()), sorted(removed.items()))
check("dpkg.log carries the real upgrade sequence",
      "startup archives unpack" in whole("/var/log/dpkg.log")
      and "startup packages configure" in whole("/var/log/dpkg.log"), True,
      "measured on the guest; ours had only `status installed` lines")

# ---- the timer ran on the days nothing happened, too
uu = whole("/var/log/unattended-upgrades/unattended-upgrades.log")
runs = uu.count("Starting unattended upgrades script")
noops = uu.count("No packages found that can be upgraded unattended")
check("the timer logs a run for most days of uptime",
      runs >= max(1, int((time.time() - fakeshell.BOOT_TS) / 86400) - 2), True,
      "%d runs for %.0f days up" % (runs,
                                    (time.time() - fakeshell.BOOT_TS) / 86400))
# At the guest's versions (13.8 and trixie-security's current) about half
# the mornings have something to install; the rest log a no-op.
check("and a good share of those runs found nothing to do",
      noops >= runs // 3, True,
      "%d no-ops of %d runs -- a timer that only logs when there is work "
      "is not a timer" % (noops, runs))

# ---- and the newest entry is not from before the box was up
newest = t("tail -1 /var/log/unattended-upgrades/unattended-upgrades.log")
m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", newest.strip())
check("the newest unattended-upgrades entry parses", bool(m), True,
      repr(newest[:60]))
if m:
    age = time.time() - time.mktime(time.strptime(m.group(1),
                                                  "%Y-%m-%d %H:%M:%S"))
    check("...and it is from the last two days", age < 2 * 86400, True,
          "%.1f days old -- a log whose newest line predates `date` by a "
          "week answers the question by itself" % (age / 86400))

# ---- apt's own formatting, measured
check("history.log uses apt's two-space date separator",
      bool(re.search(r"^Start-Date: \d{4}-\d\d-\d\d  \d\d:\d\d:\d\d$",
                     hist, re.M)), True)
# Two entries are the admin's own: the stack install that opens the box's
# logs (the cloud image ships them empty), by sudo, so apt names who; and
# root's `apt install -y git tmux jq` twenty-five minutes later
# (gitinstdata, VM 940 refdiff 100), which has no Requested-By.
check("every run but the admin's two is attributed to unattended-upgrade",
      hist.count("Commandline: /usr/bin/unattended-upgrade"),
      hist.count("Start-Date: ") - 2)
check("...the second is root's git, tmux and jq",
      hist.count("Commandline: apt install -y git tmux jq\nInstall: "), 1)
check("...and the install is the first entry, apt-get install by deploy",
      bool(re.match(r"Start-Date: [^\n]+\nCommandline: apt-get install -y "
                    r"[^\n]+\nRequested-By: deploy \(1000\)\nInstall: ",
                    hist)), True, hist[:200])
check("term.log names the packages history.log claims",
      all(n in whole("/var/log/apt/term.log")
          for n, _a, _o, _v in upgrades),
      True)

# ---- modes, which logrotate and the postinst decide
check("term.log is root:adm 640, as apt leaves it",
      t("stat -c '%U %G %a' /var/log/apt/term.log").strip(), "root adm 640")

for f in FAILS:
    print(" ", f)
print("   aptlog: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
