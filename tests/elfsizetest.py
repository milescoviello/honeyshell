"""A size nobody measured, on a file anyone can stat.

`ls -l /usr/bin/systemctl` said 1,055,000 bytes. The guest's says 297,904.
Same package, same version -- systemd 257.13-1~deb13u1 on both -- so the
number was not drift, it was an estimate, out by 3.5x and ending in three
zeros, which is what an estimate looks like.

## the check that had to come first

Eighteen of the modelled binaries differed from the guest's. Fourteen of
them *should*: their package version differs too, because the guest has
been patched since this persona was pinned -- iproute2, openssl, curl,
procps, python3.13, nano, util-linux, perl-base. Correcting those sizes
would have made the file match a version this box does not claim, which
is a worse answer than the one it had.

Four differed on the SAME version, and those were wrong:

    systemctl  1,055,000 -> 297,904     systemd 257.13-1~deb13u1
    htop         187,424 -> 358,648     htop 3.4.1-5
    btop       1,284,376 -> 1,510,496   btop 1.3.2-0.1
    wget         553,424 ->  482,672    wget 1.25.0-2

Three of those four are tools an intruder reaches for immediately -- htop
and btop to see what the box is doing, wget to pull the next stage.

## what is pinned below

Every binary whose package version matches the guest's, measured
2026-10-04: 54 of them. Those are the ones where a difference is
unambiguously an error rather than drift. The other 65 are deliberately
not pinned here, because the guest will keep moving ahead of the persona
and a suite that chased it would fail for the wrong reason.

The sizes are not cosmetic any more either: since sweep 294 they feed the
digests in /var/lib/dpkg/info/*.md5sums, so a wrong size is a wrong
recorded hash.

Usage:  python3 tests/elfsizetest.py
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


#: Measured on the guest, for binaries whose package version this persona
#: also claims. Whole list, not a sample.
GUEST_SIZES = {
    "apt": 18752, "base64": 47528, "basename": 43432, "btop": 1510496,
    "cat": 47592, "chmod": 72136, "cp": 149960, "cut": 55752,
    "dash": 129736, "date": 100808, "dd": 76272, "df": 109488,
    "dirname": 43432, "echo": 43432, "env": 56144, "expr": 51624,
    "fastfetch": 1658856, "find": 233040, "fstab-decode": 14576,
    "grep": 203152, "head": 51656, "htop": 358648, "id": 51656,
    "killall5": 26944, "kmod": 174328, "ls": 158632, "md5sum": 55752,
    "mkdir": 88488, "mv": 149960, "nohup": 47528, "nproc": 47528,
    "printf": 68008, "pwd": 43432, "rm": 76232, "rmdir": 43432,
    "seq": 47528, "sha256sum": 55752, "sleep": 43432, "sort": 121552,
    "sshd": 568224, "systemctl": 297904, "tail": 80360, "tar": 458280,
    "timeout": 47984, "touch": 88520, "tr": 59816, "uname": 43464,
    "uniq": 55752, "useradd": 159640, "wc": 68048, "wget": 482672,
    "who": 63944, "whoami": 43432, "xargs": 76232,
}

sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.203",
                     peer_port=45100)
sh.run("true")


def t(cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "").strip()


# ---- the table itself
missing = [n for n in GUEST_SIZES if n not in fakeshell.ELF_SIZES]
check("every measured binary is modelled", missing, [])
wrong = {n: (fakeshell.ELF_SIZES.get(n), s)
         for n, s in GUEST_SIZES.items()
         if fakeshell.ELF_SIZES.get(n) != s}
check("every same-version size is the guest's", wrong, {},
      "a size that differs on the SAME package version is an invention, "
      "not drift")

# ---- the four that were wrong, named so the regression is readable
for name, size in (("systemctl", 297904), ("htop", 358648),
                   ("btop", 1510496), ("wget", 482672)):
    check("ELF_SIZES[%s]" % name, fakeshell.ELF_SIZES.get(name), size)

# ---- and what `ls -l` actually prints, which is the one-command check
for name, size in (("systemctl", 297904), ("htop", 358648),
                   ("btop", 1510496), ("wget", 482672)):
    check("ls -l /usr/bin/%s" % name,
          t("stat -c %%s /usr/bin/%s" % name), str(size),
          "the table and the filesystem have to agree too")

# ---- the synthesised bytes really are that long
for name, size in (("systemctl", 297904), ("wget", 482672)):
    check("wc -c /usr/bin/%s" % name,
          t("wc -c < /usr/bin/%s" % name), str(size),
          "stat reads the node, wc reads the bytes")

# ---- and the digest dpkg records is over the corrected bytes
import hashlib                                                  # noqa: E402
for name, pkg in (("systemctl", "systemd"), ("wget", "wget")):
    line = t("grep ' usr/bin/%s$' /var/lib/dpkg/info/%s.md5sums"
             % (name, pkg))
    check("%s.md5sums records a digest for %s" % (pkg, name),
          bool(line), True)
    if line:
        check("...and it is the digest of the file as it now is",
              line.split()[0], t("md5sum /usr/bin/%s" % name).split()[0],
              "sizes feed the digests since sweep 294")

# ---- a round number is a smell, so say how many remain
_round = sorted(n for n, v in fakeshell.ELF_SIZES.items()
                if v % 1000 == 0 and n in GUEST_SIZES)
check("no same-version size is a suspiciously round number", _round, [],
      "systemctl was 1,055,000 and wrong by 3.5x")

for f in FAILS:
    print(" ", f)
print("   elfsize: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
