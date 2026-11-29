#!/usr/bin/env python3
"""Where one filesystem ends and the next begins, in four readers.

`find / -xdev` is how anyone walks a box without falling into procfs.
This one walked straight in:

    find / -xdev        83,504 paths
      of which /proc    67,867
                /sys     9,205

Both flags, `-xdev` and `-mount`, were parsed off the expression and
dropped. A real find prunes at every mount point and lists the mount
point DIRECTORY -- it is an entry in the parent filesystem -- and
nothing below it. Measured in debian:trixie:

    find / -xdev | grep -c '^/proc'     1
    find / -xdev | grep -c '^/sys'      1
    find /proc -xdev                    the same as `find /proc`, because
                                        there the start point IS procfs
    find / -mount                       byte-identical to -xdev

On this box that is 4,022 paths rather than 83,504, and /tmp, /data and
/boot/efi are pruned too, because -xdev means the device the start point
is on and they are three other devices.

The box already knew all of it. `stat -c %d` gives / 2049, /proc 22,
/sys 21, /dev 6, /run 24, /tmp 32 and /data 66305, from the same
maj:min column lsblk and findmnt read, and `du -x -s /proc` already
answered 0. So this was find's walker, not the device model.

## df asked the wrong table

    $ df -h /proc
    /dev/sda1       1.8T  384G  1.4T  23% /

df hides pseudo filesystems unless asked, and the table it matched an
operand against was the hidden-ones-removed one -- so every path under
/proc, /sys and /dev/pts resolved to the root filesystem. The real
answer has no blocks and says so with a dash:

    proc               0     0     0    - /proc

`df -a` had the same hole from the other side: it printed exactly what
plain `df` printed, where the real one lists every mount.

## and one filesystem had three inode counts

/tmp is mounted `nr_inodes=1048576` -- the box's own /proc/mounts says
so -- and:

    df -i /tmp      132,101,881     the tmpfs default
    stat -f /tmp              0     a missing key in the inode table
    /proc/mounts      1,048,576     the truth

Measured in debian:trixie on three tmpfs mounts: with
`nr_inodes=1048576` both df and statfs say 1048576, without the option
both say the kernel's default (4098932 there, half the pages), and with
`nr_inodes=0` both say 0 and df prints `-` for IUse%. They are one
statfs call, so they cannot disagree -- and a mount that names its own
inode count has already answered the question.

`stat -f` on a pseudo filesystem was wrong in the same family: /proc
reported 256 blocks, from the table's default, where the real one
reports 0.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: Mount point -> the filesystem type /proc/mounts gives it. The pseudo
#: ones are the ones df hides and -xdev prunes.
PSEUDO = ("/proc", "/sys", "/dev/pts", "/sys/kernel/security",
          "/sys/fs/cgroup")


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-54s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 44),
                                                 brief(got, 44)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return out, err, s.last_rc


def paths(s, cmd):
    return [p for p in run(s, cmd)[0].split("\n") if p]


def t_xdev_lists_the_mount_point_and_stops():
    s = shell()
    all_ = paths(s, "find / -xdev 2>/dev/null")
    # VM 940's `find / -xdev | wc -l` is 32717 (refdiff batch 41); this
    # box leaves the man pages out, as its dpkg excludes say.
    check("the walk returns a tree, not a box", 1000 < len(all_) < 40000,
          len(all_))
    for m in ("/proc", "/sys", "/dev", "/run", "/tmp", "/data", "/boot/efi"):
        under = [p for p in all_ if p == m or p.startswith(m + "/")]
        eq("-xdev keeps %-10s and nothing under it" % m, under, [m])
    # the root filesystem itself is still walked
    check("/usr is walked", len([p for p in all_
                                 if p.startswith("/usr/")]) > 500,
          len([p for p in all_ if p.startswith("/usr/")]))
    check("/etc is walked", len([p for p in all_
                                 if p.startswith("/etc/")]) > 100,
          len([p for p in all_ if p.startswith("/etc/")]))
    check("...and /boot, which is on the root device",
          len([p for p in all_ if p.startswith("/boot/")]) > 3,
          [p for p in all_ if p.startswith("/boot/")][:4])


def t_mount_is_the_same_flag():
    s = shell()
    eq("-mount is -xdev", paths(s, "find / -mount 2>/dev/null"),
       paths(s, "find / -xdev 2>/dev/null"))


def t_the_start_point_sets_the_device():
    s = shell()
    # Each find lists itself under /proc (F92), and that pid is gone by
    # the time the other one runs; compare what is still there.
    def _live(ps):
        import re as _re
        return [p for p in ps
                if not _re.match(r"/proc/(\d+)", p)
                or s.fs.exists("/proc/" + _re.match(r"/proc/(\d+)", p)
                               .group(1))]
    eq("find /proc -xdev is find /proc",
       _live(paths(s, "find /proc -xdev -maxdepth 2 2>/dev/null")),
       _live(paths(s, "find /proc -maxdepth 2 2>/dev/null")))
    eq("find /data -xdev is find /data",
       paths(s, "find /data -xdev -maxdepth 2 2>/dev/null"),
       paths(s, "find /data -maxdepth 2 2>/dev/null"))
    # and a nested mount is pruned from the filesystem that holds it
    sysp = paths(s, "find /sys -xdev 2>/dev/null")
    for m in ("/sys/kernel/security", "/sys/fs/cgroup"):
        under = [p for p in sysp if p == m or p.startswith(m + "/")]
        eq("find /sys -xdev stops at %s" % m, under, [m])


def t_xdev_agrees_with_stat_and_du():
    """The device model was already right; this is the join."""
    s = shell()
    devs = {}
    for m in ("/", "/proc", "/sys", "/dev", "/run", "/tmp", "/data"):
        devs[m] = run(s, "stat -c '%%d' %s" % m)[0].strip()
    check("every mount has its own st_dev", len(set(devs.values())) == 7,
          devs)
    eq("du -x stops at a mount point too",
       [l.split()[0] for l in paths(s, "du -x -s /proc /sys")], ["0", "0"])


def t_df_names_the_pseudo_filesystem():
    s = shell()
    for m, src in (("/proc", "proc"), ("/sys", "sysfs"),
                   ("/dev/pts", "devpts")):
        row = paths(s, "df -h %s" % m)[-1].split()
        eq("df -h %-9s names %s" % (m, src), row[0], src)
        eq("...with no blocks", row[1:4], ["0", "0", "0"])
        eq("...and a dash for Use%", row[4], "-")
        eq("...on its own mount point", row[5], m)
    # a FILE inside procfs resolves to procfs, not to /
    row = paths(s, "df -h /proc/1/stat")[-1].split()
    eq("df resolves a file to the longest mount prefix",
       (row[0], row[5]), ("proc", "/proc"))
    # and the ordinary filesystems are untouched
    row = paths(s, "df -h /")[-1].split()
    eq("the root filesystem still reads as itself",
       (row[0], row[5]), ("/dev/sda1", "/"))
    check("...with a real percentage", row[4].endswith("%"), row)


def t_df_without_a_operand_still_hides_them():
    s = shell()
    plain = [l.split()[0] for l in paths(s, "df -h")[1:]]
    for src in ("proc", "sysfs", "devpts"):
        check("plain df hides %s" % src, src not in plain, plain)
    check("...but shows the tmpfs mounts", "tmpfs" in plain, plain)
    all_ = [l.split()[0] for l in paths(s, "df -ah")[1:]]
    for src in ("proc", "sysfs", "devpts"):
        check("df -a lists %s" % src, src in all_, all_)
    check("df -a is a superset", set(plain) <= set(all_), (plain, all_))
    check("...and it is longer", len(all_) > len(plain),
          (len(all_), len(plain)))


def t_stat_f_on_a_pseudo_filesystem_is_zero():
    s = shell()
    for m, ty in (("/proc", "proc"), ("/sys", "sysfs"),
                  ("/dev/pts", "devpts")):
        out = run(s, "stat -f -c '%%T %%b %%f %%a %%c %%d' %s" % m)[0].split()
        eq("stat -f %-9s names the type" % m, out[:1], [ty])
        eq("...and reports no blocks or inodes", out[1:], ["0"] * 5)
    # / is unaffected
    out = run(s, "stat -f -c '%T %b' /")[0].split()
    eq("the root filesystem still has blocks", out[0], "ext2/ext3")
    check("...a lot of them", int(out[1]) > 1000000, out)


def t_one_inode_count_per_filesystem():
    """df -i, stat -f and the mount options are one statfs call."""
    s = shell()
    mounts = {}
    for line in paths(s, "cat /proc/mounts"):
        f = line.split()
        if len(f) > 3:
            m = re.search(r"\bnr_inodes=(\d+)", f[3])
            if m:
                mounts[f[1]] = int(m.group(1))
    check("some mounts name their own nr_inodes", len(mounts) >= 2,
          sorted(mounts))
    dfi = {}
    for line in paths(s, "df -i")[1:]:
        f = line.split()
        if len(f) >= 6:
            dfi[f[5]] = f[1]
    for mnt, want in sorted(mounts.items()):
        eq("df -i %-6s is the mount's own nr_inodes" % mnt,
           dfi.get(mnt), str(want))
        eq("stat -f %-6s agrees" % mnt,
           run(s, "stat -f -c '%%c' %s" % mnt)[0].strip(), str(want))
    # every mount df -i lists has to agree with statfs, not just those two
    for mnt, itot in sorted(dfi.items()):
        if mnt.startswith("/run/credentials") or mnt == "/run/user/0":
            continue
        eq("df -i and stat -f agree about %s" % mnt,
           run(s, "stat -f -c '%%c' %s" % mnt)[0].strip(), itot)


TESTS = [t_xdev_lists_the_mount_point_and_stops,
         t_mount_is_the_same_flag,
         t_the_start_point_sets_the_device,
         t_xdev_agrees_with_stat_and_du,
         t_df_names_the_pseudo_filesystem,
         t_df_without_a_operand_still_hides_them,
         t_stat_f_on_a_pseudo_filesystem_is_zero,
         t_one_inode_count_per_filesystem]


def main():
    for t in TESTS:
        try:
            t()
        except Exception as exc:                              # noqa: BLE001
            check(t.__name__, False, "crashed: %r" % (exc,))
    print("passed %d, failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("failed: " + ", ".join(FAIL[:8]))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
