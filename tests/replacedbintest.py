#!/usr/bin/env python3
"""A binary the attacker replaced has to be the binary that runs.

This is the anti-forensics step every miner performs, and the box was
quietly undoing it. One actor here replaced 23 binaries in a single session

    ps  top  htop  kill  pkill  killall  xkill  pgrep  lsof  strace  gdb
    netstat  ss  w  who  whoami  users  finger  last  loginctl  id
    uptime  watch

then ran `chattr +i` on /bin, /usr/bin, /sbin and /usr/sbin, installed a
miner as srbminer.service, and ran `ps`. It got the real process list back,
with its own miner in it, out of a file it had overwritten two seconds
earlier.

Four readers, two answers:

    cat /usr/bin/ps      the attacker's script
    file /usr/bin/ps     POSIX shell script, ASCII text executable
    stat -c %s           22
    ps                   behaved exactly like procps

The sharpest form of it: `/usr/bin/ps` already ran the replacement, because
executing a path has always read the file at that path. Only the bare name
`ps` went to the built-in. Two spellings of one file, and the one an
attacker types is the one that lied.

The rule that makes this work: a stock file's bytes are known, so bytes that
are *not* the known ones say the file is not the one the package installed,
and dispatch runs it.

That used to be simply "has content at all", because every stock binary was
an ELF stub with no content. Sweep 298 gave eleven of them Debian's real
script bytes -- egrep is forty-one bytes of shell, not an ELF -- so the rule
is now "content that is not what the package shipped", which is the same
statement and a stricter one. Both halves are checked below: a stock script
still dispatches natively, and an overwritten one runs the attacker's.

What deliberately does *not* change: `command -v`, `which`, `type` and
`dpkg -S` all still name the path and the owning package, because replacing
a file does not remove it from dpkg's list. That is what `dpkg -V` is for,
and it is the difference an operator uses to find the tampering.

Usage:  python3 tests/replacedbintest.py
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

HIDER = "printf '#!/bin/sh\\necho HIDDEN\\n' > %s; chmod 755 %s"


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append((name, got, want))


def box():
    fs = fakeshell.VFS()
    return fs, fakeshell.Shell(vfs=fs, peer="203.0.113.9", peer_port=44321)


def replace(sh, path):
    sh.run(HIDER % (path, path))


def main():
    # -- the baseline the rule depends on -----------------------------------
    fs, sh = box()
    bins = [p for p in fs.node_paths()
            if p.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"))]
    real = [p for p in bins
            if (fs.nodes.get(p) and not fs.nodes[p].is_dir
                and fs.nodes[p].link is None)]
    check("the persona has binaries", len(real) > 300, True)
    # The rule's precondition, stated as a check. A stock path may hold
    # content now, but only Debian's own -- anything else at one of these
    # paths is a replacement, which is exactly what the rule asserts.
    try:
        import scriptdb
        known = dict(scriptdb.SCRIPTS)
    except ImportError:                                        # noqa: BLE001
        known = {}
    # pkgconfdata carries packages' own files too -- sensible-utils' five
    # programs, e2scrub, galera_recovery -- byte for byte from trixie.
    try:
        import pkgconfdata
        known.update({p: v[2] for p, v in pkgconfdata.FILES.items()})
    except ImportError:                                        # noqa: BLE001
        pass
    scripted = [p for p in real
                if fs.nodes[p].elf is None and fs.nodes[p].content
                and known.get(p, "").encode("utf-8")
                != fs.nodes[p].content]
    check("no stock path holds bytes the package did not ship", scripted, [])
    # ...and the eleven that legitimately do are really there, so this is
    # not passing because the table is empty.
    shipped = [p for p in real
               if fs.nodes[p].elf is None and fs.nodes[p].content]
    check("the stock scripts sweep 298 added are present",
          len(shipped) >= 11, True)

    # -- the headline -------------------------------------------------------
    fs, sh = box()
    sh.run("mkdir -p /root/.x; echo x > /root/.x/miner; "
           "chmod 755 /root/.x/miner; nohup /root/.x/miner &")
    check("ps sees the miner before the swap",
          sh.run("ps -eo args --no-headers | grep -c '[/]root/.x/miner'")
          .strip(),
          "1")
    replace(sh, "/usr/bin/ps")
    check("ps runs what is at /usr/bin/ps", sh.run("ps"), "HIDDEN\n")
    check("...whatever arguments it is given", sh.run("ps -ef"), "HIDDEN\n")
    check("...and the miner is no longer listed",
          "/root/.x/miner" in sh.run("ps -ef"), False)
    # One inode, two names: /bin is a symlink into /usr/bin.
    check("the pre-merge spelling runs it too", sh.run("/bin/ps"), "HIDDEN\n")
    check("...and so does the absolute path",
          sh.run("/usr/bin/ps"), "HIDDEN\n")

    # -- the readers that must NOT change -----------------------------------
    check("command -v still names the path",
          sh.run("command -v ps").strip(), "/usr/bin/ps")
    check("which agrees", sh.run("which ps").strip(), "/usr/bin/ps")
    check("type agrees", sh.run("type ps").strip(), "ps is /usr/bin/ps")
    check("dpkg still owns the path", sh.run("dpkg -S /usr/bin/ps").strip(),
          "procps: /usr/bin/ps")
    check("file describes what is actually there",
          "shell script" in sh.run("file /usr/bin/ps"), True)
    check("stat reports the replacement's size",
          sh.run("stat -c %s /usr/bin/ps").strip(), "22")

    # -- an unreplaced neighbour is untouched -------------------------------
    check("top still works", sh.run("top -bn1 | head -1").startswith("top - "),
          True)
    # top names a task by its comm, as procps does.
    check("...and still sees the miner",
          any(l.endswith(" miner") for l in sh.run("top -bn1").splitlines()),
          True)

    # -- it survives the reconnect ------------------------------------------
    # Anti-forensics that undoes itself on the next login is worse than none.
    fs2 = fakeshell.VFS()
    fs2.load_journal(fs.dump_journal())
    sh2 = fakeshell.Shell(vfs=fs2, peer="203.0.113.9", peer_port=44322)
    check("the replacement survives a reconnect", sh2.run("ps"), "HIDDEN\n")

    # -- the same rule on a path that ships as a script ---------------------
    # egrep is forty-one bytes of Debian shell, not an ELF stub. It must
    # dispatch natively while those are its bytes, and run the attacker's
    # the moment they are not -- the whole precondition above, exercised.
    fs3, sh3 = box()
    check("a stock script greps before the swap",
          sh3.run("printf 'abc\\n' | egrep b"), "abc\n")
    replace(sh3, "/usr/bin/egrep")
    check("...and runs the replacement after it",
          sh3.run("printf 'abc\\n' | egrep b"), "HIDDEN\n")
    check("...by absolute path too",
          sh3.run("printf 'abc\\n' | /usr/bin/egrep b"), "HIDDEN\n")
    check("dpkg still owns the replaced script",
          sh3.run("dpkg -S /usr/bin/egrep").strip(), "grep: /usr/bin/egrep")

    # -- the whole toolkit, as it was actually used -------------------------
    fs, sh = box()
    toolkit = ["ps", "top", "pgrep", "pkill", "killall", "lsof", "netstat",
               "ss", "w", "who", "whoami", "last", "id", "uptime"]
    for name in toolkit:
        path = "/usr/bin/%s" % name
        if not fs.exists(path):
            continue
        replace(sh, path)
    for name in toolkit:
        if not fs.exists("/usr/bin/%s" % name):
            continue
        check("%s runs the replacement" % name, sh.run(name), "HIDDEN\n")

    # -- and a name we never implemented behaves the same --------------------
    fs, sh = box()
    replace(sh, "/usr/bin/curl")
    check("a replaced curl is the attacker's curl",
          sh.run("curl http://example.com"), "HIDDEN\n")

    # -- restoring the file restores nothing by magic ------------------------
    # A replaced binary that is then deleted is gone, not silently back.
    fs, sh = box()
    replace(sh, "/usr/bin/ps")
    sh.run("rm -f /usr/bin/ps")
    check("deleting the replacement leaves no ps",
          sh.run("command -v ps").strip(), "")
    check("...and running it fails", sh.run("ps"), "")

    # -- an immutable bin directory does not resurrect the original ---------
    # The real actor chattr'd the directories after replacing the files. If
    # that put the stock binary back, the whole sequence would undo itself.
    fs, sh = box()
    replace(sh, "/usr/bin/ps")
    sh.run("chattr -R +i /usr/bin")
    check("ps is still the replacement after chattr +i",
          sh.run("ps"), "HIDDEN\n")
    check("lsattr shows the directory locked",
          "i" in sh.run("lsattr -d /usr/bin").split()[0], True)

    for name, got, want in FAILS:
        print("  FAIL %-58s got %r want %r" % (name, got, want))
    return len(FAILS)


if __name__ == "__main__":
    rc = main()
    print("replacedbintest: %d checks, %s"
          % (len(CHECKS), "%d differ" % rc if rc else "all pass"))
    sys.exit(1 if rc else 0)
