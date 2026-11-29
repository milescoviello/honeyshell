#!/usr/bin/env python3
"""Seven paths update-alternatives claimed, that were plain files.

`/etc/alternatives` was half-modelled: the directory existed, the admin
database described fourteen alternatives, and seven of the links it
claimed were regular ELFs on disk. Compared whole against the guest --
every name in its `/etc/alternatives` that has a link in bin or sbin,
45 of them -- seven were wrong and the rest were either right already or
belong to packages this persona does not install:

    /usr/bin/which                 should resolve to which.debianutils
    /usr/sbin/iptables             should resolve to xtables-nft-multi
    /usr/sbin/iptables-save        "
    /usr/sbin/iptables-restore     "
    /usr/sbin/ip6tables            "
    /usr/sbin/ip6tables-save       "
    /usr/sbin/ip6tables-restore    "

So `update-alternatives --display iptables` said the link points at
`/usr/sbin/iptables-nft` while `readlink -f /usr/sbin/iptables` answered
with itself -- two readers, one question, on a box whose nft backend is
the entire reason the legacy binaries still exist.

## the shapes, measured on the guest

iptables is three hops, and the last one is RELATIVE:

    /usr/sbin/iptables -> /etc/alternatives/iptables
                       -> /usr/sbin/iptables-nft
                       -> xtables-nft-multi

Writing that last link absolute would be a difference anyone running
`ls -l /usr/sbin` can see. Priorities are Debian's: legacy 10, nft 20, so
nft wins on auto; `which.debianutils` is priority 0.

The two ends are not the same kind of thing either. `which.debianutils`
is a 1080-byte POSIX shell script beginning `#! /bin/sh` -- note the
space, which is debianutils' own -- and `xtables-nft-multi` is a
228,768-byte ELF that all twelve iptables names call into.

## the regression this had to avoid

Sweep 277 learned it with `init`: making a name a symlink makes the bare
name dispatch on its *target's* basename, so `init` became `bash:
systemd: command not found`. Unguarded, `which` here would have become
`which.debianutils: command not found`. The seven names are in
`_PKG_SYMLINK_NAMES`, and the checks at the bottom run the commands.

Usage:  python3 tests/altlinktest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import sys

import fakeshell

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.126",
                     peer_port=43950)
sh.exec_mode = True
sh.run("true")


def t(cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "").strip()


# ---- every path update-alternatives claims is a link to /etc/alternatives
CLAIMED = {
    "which": "/usr/bin/which",
    "awk": "/usr/bin/awk",
    "editor": "/usr/bin/editor",
    "pager": "/usr/bin/pager",
    "iptables": "/usr/sbin/iptables",
    "iptables-save": "/usr/sbin/iptables-save",
    "iptables-restore": "/usr/sbin/iptables-restore",
    "ip6tables": "/usr/sbin/ip6tables",
    "ip6tables-save": "/usr/sbin/ip6tables-save",
    "ip6tables-restore": "/usr/sbin/ip6tables-restore",
}
for name, path in sorted(CLAIMED.items()):
    check("%s is a link into /etc/alternatives" % path,
          t("readlink %s" % path), "/etc/alternatives/" + name,
          "update-alternatives claimed it and it was a plain ELF")

# ---- and the chain ends somewhere real
FINAL = {
    "/usr/bin/which": "/usr/bin/which.debianutils",
    "/usr/sbin/iptables": "/usr/sbin/xtables-nft-multi",
    "/usr/sbin/iptables-save": "/usr/sbin/xtables-nft-multi",
    "/usr/sbin/iptables-restore": "/usr/sbin/xtables-nft-multi",
    "/usr/sbin/ip6tables": "/usr/sbin/xtables-nft-multi",
    "/usr/sbin/ip6tables-save": "/usr/sbin/xtables-nft-multi",
    "/usr/sbin/ip6tables-restore": "/usr/sbin/xtables-nft-multi",
}
for path, final in sorted(FINAL.items()):
    check("%s resolves to the real binary" % path,
          t("readlink -f %s" % path), final,
          "it resolved to itself, because it was the file")
    check("...and that file is there",
          t("test -f %s && echo y" % final), "y")

# ---- the last hop is relative, the way ls -l shows it
for name in ("iptables-nft", "ip6tables-nft", "iptables-nft-save",
             "ip6tables-nft-restore"):
    check("/usr/sbin/%s points at the multi-call binary relatively" % name,
          t("readlink /usr/sbin/%s" % name), "xtables-nft-multi",
          "absolute here would be visible in one ls -l of /usr/sbin")

# ---- the two ends are different kinds of thing
check("which.debianutils is a shell script",
      t("file -b /usr/bin/which.debianutils"),
      "POSIX shell script, ASCII text executable")
check("...of the size debianutils ships",
      t("wc -c < /usr/bin/which.debianutils"), "1080")
check("...beginning with debianutils' own shebang, space and all",
      t("head -1 /usr/bin/which.debianutils"), "#! /bin/sh")
check("xtables-nft-multi is an ELF",
      t("file -b /usr/sbin/xtables-nft-multi").split(",")[0],
      "ELF 64-bit LSB pie executable")
check("...at the size the guest's is",
      t("wc -c < /usr/sbin/xtables-nft-multi"), "228768")

# ---- update-alternatives and the filesystem agree, which is the point
for name, path in (("iptables", "/usr/sbin/iptables"),
                   ("ip6tables", "/usr/sbin/ip6tables"),
                   ("which", "/usr/bin/which")):
    disp = t("update-alternatives --display %s" % name)
    points = ""
    for ln in disp.splitlines():
        if ln.strip().startswith("link currently points to"):
            points = ln.split("points to", 1)[1].strip()
    check("--display %s names what the link really reaches" % name,
          points, t("readlink /etc/alternatives/%s" % name),
          "the database described links that were not on disk")
    check("--display %s calls it auto mode" % name,
          disp.splitlines()[0] if disp else "", "%s - auto mode" % name)

check("nft outranks legacy, as Debian's priorities say",
      [l.strip() for l in t("update-alternatives --display iptables"
                            ).splitlines() if "priority" in l],
      ["/usr/sbin/iptables-legacy - priority 10",
       "/usr/sbin/iptables-nft - priority 20"])

# ---- and nothing started dispatching on its target's basename
check("which still runs", t("which ls"), "/usr/bin/ls",
      "sweep 277: a symlinked name dispatches on the TARGET's basename "
      "unless it is in _PKG_SYMLINK_NAMES -- this would have become "
      "'which.debianutils: command not found'")
check("which still fails the way which fails",
      t("which nosuchcmd-xyz; echo rc=$?"), "rc=1")
check("iptables still runs",
      t("iptables -L 2>&1 | head -1"), "Chain INPUT (policy ACCEPT)")
check("ip6tables still runs",
      t("ip6tables -L 2>&1 | head -1"), "Chain INPUT (policy ACCEPT)")
check("iptables-save still runs",
      t("iptables-save 2>&1 | head -1").startswith("#"), True,
      t("iptables-save 2>&1 | head -1"))

for f in FAILS:
    print(" ", f)
print("   altlink: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
