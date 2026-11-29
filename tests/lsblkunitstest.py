#!/usr/bin/env python3
"""Does lsblk round like util-linux, or like df?

Like df, which is the wrong answer. `lsblk` and `df -h` print the same
byte counts and are not supposed to print the same strings:

    util-linux  size_to_human_string()  rounds to NEAREST, one decimal
    coreutils   human_readable()        rounds UP, decimal under 10

Measured side by side in a debian:trixie container, util-linux 2.41.5
against coreutils 9.7, on four ext4 loop devices:

    | bytes           | lsblk  | df -h |
    |-----------------|--------|-------|
    |  20,957,446,144 | 19.5G  |  20G  |
    |   3,147,853,824 |  2.9G  | 3.0G  |
    |  16,719,073,280 | 15.6G  |  16G  |
    |     480,591,872 | 458.3M | 459M  |
    |      63,057,920 |  60.1M |  61M  |
    |     387,125,248 | 369.2M | 370M  |
    | 105,089,261,568 |  97.9G |  98G  |

Both renderings come from one byte count -- `lsblk -b` and `df -B1`
agreed to the byte on all twelve columns -- so an lsblk that prints df's
numbers is not off by a rounding step, it is using the wrong tool's
arithmetic. _ul_human has existed since sweep 329 and says in its own
docstring that "the two are supposed to disagree", and the lsblk row
builder beside it went on calling _df_human. The persona's root
filesystem printed FSAVAIL 1.4T where a real lsblk prints 1.3T, and its
28 TB data disk printed SIZE 28T where a real lsblk prints 27.9T.

Two more readers of the same shape:

  - **the optical drive had three sizes.** /proc/partitions said 1048575
    blocks (1,073,740,800 bytes), /sys/block/sr0/size said 2097151
    sectors (1,073,741,312) and `lsblk -b` said 1,073,741,824 -- three
    numbers for one empty DVD-ROM, within 1 KiB of each other and
    therefore invisible in every humanised form. The suite checks every
    block device, not just sr0: one byte count, three readers.

  - **`fdisk -l` ignored its operands.** `fdisk -l /dev/sda` printed all
    three disks, and `fdisk -l /dev/nosuch` printed all three disks and
    exited 0. Real fdisk prints the disks you name, in the order you name
    them, and exits 1 after `fdisk: cannot open /dev/nosuch: No such
    file or directory`.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: (bytes, 1K-blocks, util-linux 2.41.5, coreutils 9.7). Measured, not
#: derived: four ext4 loop devices of 20 GiB, 500 MB, 2 GiB and 100 GiB
#: in a privileged debian:trixie container, each filled with dd, read
#: with `lsblk -o FSSIZE,FSUSED,FSAVAIL` and `df -h`/`df -k`/`df -B1`.
MEASURED = (
    (20957446144, 20466256, "19.5G", "20G"),
    (3147853824, 3074076, "2.9G", "3.0G"),
    (16719073280, 16327220, "15.6G", "16G"),
    (480591872, 469328, "458.3M", "459M"),
    (63057920, 61580, "60.1M", "61M"),
    (387125248, 378052, "369.2M", "370M"),
    (2040373248, 1992552, "1.9G", "2.0G"),
    (1258844160, 1229340, "1.2G", "1.2G"),
    (657379328, 641972, "626.9M", "627M"),
    (105089261568, 102626232, "97.9G", "98G"),
    (41945423872, 40962328, "39.1G", "40G"),
    (57758351360, 56404640, "53.8G", "54G"),
)

CANNOT_OPEN = "fdisk: cannot open %s: No such file or directory"


def brief(x, n=92):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-52s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 42),
                                                 brief(got, 42)))


def ul_ref(n):
    """util-linux's rule, written here so the suite does not import ours."""
    v, idx, units = float(n), 0, ("B", "K", "M", "G", "T", "P")
    while v >= 1024 and idx < len(units) - 1:
        v, idx = v / 1024.0, idx + 1
    txt = "%.0f" % v if idx == 0 else "%.1f" % v
    return (txt[:-2] if txt.endswith(".0") else txt) + units[idx]


def df_ref(kb):
    """coreutils' rule, likewise. Takes 1K blocks, as df does."""
    if kb < 1024:
        return "%dK" % kb if kb else "0"
    v, units, idx = float(kb) / 1024.0, ("M", "G", "T", "P"), 0
    while v >= 1024 and idx < len(units) - 1:
        v, idx = v / 1024.0, idx + 1
    c1 = math.ceil(round(v * 10, 6)) / 10.0
    if c1 >= 1024 and idx < len(units) - 1:
        v, idx = c1 / 1024.0, idx + 1
        c1 = math.ceil(round(v * 10, 6)) / 10.0
    return ("%.1f%s" % (c1, units[idx])) if c1 < 10 \
        else ("%d%s" % (math.ceil(round(v, 6)), units[idx]))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return out, err, s.last_rc


def rows(text, ncol):
    """Data rows of a column listing, tree glyphs stripped from the name."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= ncol:
            f[0] = f[0].lstrip("|-`\\ ").lstrip("├└─ ")
            out.append(f)
    return out


def t_the_two_rules_are_the_real_tools_rules():
    """Before using the references, check they reproduce the measurement."""
    for b, kb, ul, df in MEASURED:
        eq("util-linux renders %d as %s" % (b, ul), ul_ref(b), ul)
        eq("coreutils renders %d as %s" % (b, df), df_ref(kb), df)
    check("the two rules disagree on most of the measured columns",
          sum(1 for b, kb, u, d in MEASURED if u != d) >= 9,
          "if these agreed everywhere the suite below would prove nothing")


def t_lsblk_sizes_are_util_linuxs_not_dfs():
    s = shell()
    cols = "NAME,FSSIZE,FSUSED,FSAVAIL,MOUNTPOINT"
    human = rows(run(s, "lsblk -o %s" % cols)[0], 5)
    byte = rows(run(s, "lsblk -b -o %s" % cols)[0], 5)
    check("lsblk prints mounted filesystems", len(human) >= 3, human)
    eq("the -b listing has the same rows", len(byte), len(human))
    differs = 0
    for h, b in zip(human, byte):
        eq("%s: -b and the humanised form are the same rows" % h[0], h[0], b[0])
        for i, col in ((1, "FSSIZE"), (2, "FSUSED"), (3, "FSAVAIL")):
            eq("%s %s is util-linux's rendering of %s"
               % (h[0], col, b[i]), h[i], ul_ref(int(b[i])))
            if h[i] != df_ref(int(b[i]) // 1024):
                differs += 1
    check("...and that is not df's rendering, somewhere in the table",
          differs >= 1,
          "every column agreed with coreutils, which is what the bug "
          "looked like: the row builder called _df_human")


def t_the_same_bytes_reach_df():
    """One byte count, two tools. The strings differ; the bytes may not."""
    s = shell()
    cols = "NAME,FSSIZE,FSUSED,FSAVAIL,MOUNTPOINT"
    byte = rows(run(s, "lsblk -b -o %s" % cols)[0], 5)
    seen = 0
    for b in byte:
        mnt = b[4]
        dfk = run(s, "df -k %s" % mnt)[0].splitlines()
        dfh = run(s, "df -h %s" % mnt)[0].splitlines()
        if len(dfk) < 2 or len(dfh) < 2:
            continue
        k, hm = dfk[-1].split(), dfh[-1].split()
        if len(k) < 4 or len(hm) < 4:
            continue
        seen += 1
        for i, col in ((1, "total"), (2, "used"), (3, "avail")):
            eq("%s %s: lsblk -b is df -k times 1024" % (mnt, col),
               b[i], str(int(k[i]) * 1024))
            eq("%s %s: df -h is coreutils' rendering of it" % (mnt, col),
               hm[i], df_ref(int(k[i])))
        seen += 0
    check("at least three mounts were compared", seen >= 3, seen)


def t_every_block_device_has_one_size():
    """/proc/partitions, /sys/class/block/*/size and lsblk -b, reconciled.

    Measured on loop devices in debian:trixie, util-linux 2.41.5: the
    sector count is the device, /proc/partitions is that count floored
    to 1 KiB blocks (2097151 -> 1048575, 1023 -> 511, 2047 -> 1023) and
    `lsblk -b` is sectors * 512. So blocks * 1024 is NOT the size of a
    device with an odd sector count, and reconciling the three readers
    through kilobytes silently moves the drive.
    """
    s = shell()
    part = {}
    for line in (run(s, "cat /proc/partitions")[0] or "").splitlines()[2:]:
        f = line.split()
        if len(f) == 4 and f[2].isdigit():
            part[f[3]] = int(f[2])
    check("/proc/partitions lists devices", len(part) >= 5, sorted(part))
    byte = dict((r[0], r[1]) for r in
                rows(run(s, "lsblk -b -o NAME,SIZE")[0], 2))
    eq("lsblk lists the same devices", sorted(byte), sorted(part))
    odd = 0
    for name, blocks in sorted(part.items()):
        sysfs = (run(s, "cat /sys/class/block/%s/size" % name)[0] or "").strip()
        check("%-11s sysfs publishes a sector count" % name,
              sysfs.isdigit(), sysfs)
        if not sysfs.isdigit():
            continue
        sect = int(sysfs)
        odd += sect % 2
        eq("%-11s /proc/partitions is the sector count floored" % name,
           blocks, sect // 2)
        eq("%-11s lsblk -b is the sector count in bytes" % name,
           byte.get(name), str(sect * 512))
        eq("%-11s lsblk's humanised size follows from it" % name,
           dict(rows(run(s, "lsblk -o NAME,SIZE")[0], 2)).get(name),
           ul_ref(sect * 512))
    # sr0 (2097151), and sda1: the image's root runs from 262144 to the
    # disk's last usable LBA, an odd count on VM 940 too (41680863, batch 53)
    check("two devices have an odd sector count, where the floor shows",
          odd == 2, "%d devices with an odd sector count" % odd)


def t_the_optical_drive_is_just_under_a_gibibyte():
    """It had three sizes, all within 1 KiB -- so nothing humanised showed it.

    0x1fffff sectors is the sr driver's capacity for a drive with no
    medium, so the odd number is the point: the drive is empty.
    """
    s = shell()
    eq("/proc/partitions sr0", run(s, "grep sr0 /proc/partitions")[0].split(),
       ["11", "0", "1048575", "sr0"])
    eq("/sys/block/sr0/size", run(s, "cat /sys/block/sr0/size")[0].strip(),
       "2097151")
    eq("lsblk -b sr0", rows(run(s, "lsblk -b -o NAME,SIZE /dev/sr0")[0], 2),
       [["sr0", "1073741312"]])
    eq("lsblk sr0", rows(run(s, "lsblk -o NAME,SIZE /dev/sr0")[0], 2),
       [["sr0", "1024M"]])
    check("...and 1,073,741,824 appears nowhere, which is where a round "
          "gibibyte would have come from",
          "1073741824" not in (run(s, "lsblk -b")[0]
                               + run(s, "cat /proc/partitions")[0]), True)


def t_fdisk_l_prints_the_disks_it_was_given():
    """And it is the two disks: fdisk's bare listing skips every cdrom.

    next_proc_partition() filters on blkdev_is_cdrom() through an
    O_NONBLOCK open, which succeeds on an empty drive, so sr0 is dropped
    from `fdisk -l` before the medium is ever asked about -- unlike
    lsblk, which lists it. Read out of util-linux 2.41.5's own
    fdisk-list.c, the version the persona claims.
    """
    s = shell()
    heads = [l.split(":")[0] for l in run(s, "fdisk -l")[0].splitlines()
             if l.startswith("Disk /dev/")]
    eq("a bare fdisk -l prints the disks and not the cdrom", heads,
       ["Disk /dev/sda", "Disk /dev/nvme0n1"])
    for dev in ("/dev/sda", "/dev/nvme0n1"):
        out, err, rc = run(s, "fdisk -l %s" % dev)
        heads = [l for l in out.splitlines() if l.startswith("Disk /dev/")
                 and ":" in l]
        eq("fdisk -l %-12s prints one disk" % dev, len(heads), 1)
        check("fdisk -l %-12s prints that disk" % dev,
              bool(heads) and heads[0].startswith("Disk %s:" % dev), heads)
        eq("fdisk -l %-12s exits 0" % dev, rc, 0)
        eq("fdisk -l %-12s says nothing on stderr" % dev, err, "")


def t_fdisk_cannot_open_an_empty_drive():
    """"No medium found", not "No such file or directory".

    fdisk_assign_device() opens O_RDONLY without O_NONBLOCK, so an empty
    sr0 answers ENOMEDIUM (123, strerror "No medium found") and fdisk's
    warn() prints that. The box was answering as though the device node
    did not exist, on a box whose /proc/partitions, /sys/block and lsblk
    all carry sr0.
    """
    s = shell()
    out, err, rc = run(s, "fdisk -l /dev/sr0")
    eq("stdout is empty", out, "")
    eq("stderr is the ENOMEDIUM message", err.strip(),
       "fdisk: cannot open /dev/sr0: No medium found")
    eq("rc is 1", rc, 1)
    check("the device it cannot open is one lsblk lists",
          "sr0" in run(s, "lsblk -o NAME")[0], True)
    out, err, rc = run(s, "fdisk -l /dev/sr0 /dev/sda")
    eq("a good disk beside it still prints",
       [l.split(":")[0] for l in out.splitlines()
        if l.startswith("Disk /dev/")], ["Disk /dev/sda"])
    eq("...and the status is still 1", rc, 1)


def t_fdisk_l_keeps_the_order_and_reports_what_it_cannot_open():
    s = shell()
    out, err, rc = run(s, "fdisk -l /dev/nvme0n1 /dev/sda")
    eq("two operands print in argument order",
       [l.split(":")[0] for l in out.splitlines()
        if l.startswith("Disk /dev/")],
       ["Disk /dev/nvme0n1", "Disk /dev/sda"])
    eq("...and that exits 0", rc, 0)
    eq("...with an empty stderr", err, "")

    out, err, rc = run(s, "fdisk -l /dev/nosuch")
    eq("an unknown device prints nothing", out, "")
    eq("...names itself on stderr", err.strip(), CANNOT_OPEN % "/dev/nosuch")
    eq("...and exits 1", rc, 1)

    out, err, rc = run(s, "fdisk -l /dev/nosuch /dev/sda")
    eq("a bad operand does not take the good one with it",
       [l.split(":")[0] for l in out.splitlines()
        if l.startswith("Disk /dev/")], ["Disk /dev/sda"])
    eq("...stderr still names the bad one", err.strip(),
       CANNOT_OPEN % "/dev/nosuch")
    eq("...and the exit status is still 1", rc, 1)

    out, err, rc = run(s, "fdisk -l sda")
    eq("a bare device name works, as it does for real fdisk",
       [l.split(":")[0] for l in out.splitlines()
        if l.startswith("Disk /dev/")], ["Disk /dev/sda"])
    eq("...and exits 0", rc, 0)


def t_fdisk_separates_disks_with_two_blank_lines():
    """fputs("\n\n") after the open succeeds, and nothing at the end.

    Measured against fdisk 2.41.5 on two partitioned loop devices: the
    first stanza's last partition row is followed by two empty lines and
    then the next `Disk /dev/...` line, and the output ends on a
    partition row. The separator belongs to the operand's position, so
    `fdisk -l /dev/nosuch /dev/sda` OPENS with two empty lines -- the
    second operand prints its separator even though the first printed
    nothing at all.
    """
    s = shell()
    for cmd in ("fdisk -l", "fdisk -l /dev/sda /dev/nvme0n1"):
        out = run(s, cmd)[0]
        lines = out.split("\n")
        starts = [i for i, l in enumerate(lines) if l.startswith("Disk /dev/")
                  and ":" in l]
        eq("%-30s prints two disks" % cmd, len(starts), 2)
        if len(starts) == 2:
            i = starts[1]
            eq("%-30s puts two empty lines between them" % cmd,
               lines[i - 2:i], ["", ""])
            check("%-30s does not put three" % cmd, lines[i - 3] != "",
                  lines[i - 4:i])
        check("%-30s ends on a partition row" % cmd,
              out.endswith("\n") and not out.endswith("\n\n"),
              repr(out[-30:]))

    out = run(s, "fdisk -l /dev/nosuch /dev/sda")[0]
    eq("a failed first operand still leaves the separator",
       out.split("\n")[:2], ["", ""])
    out = run(s, "fdisk -l /dev/sda /dev/nosuch")[0]
    check("a failed last operand adds nothing after the good one",
          out.endswith("order.\n"), repr(out[-24:]))


TESTS = [t_the_two_rules_are_the_real_tools_rules,
         t_lsblk_sizes_are_util_linuxs_not_dfs,
         t_the_same_bytes_reach_df,
         t_every_block_device_has_one_size,
         t_the_optical_drive_is_just_under_a_gibibyte,
         t_fdisk_l_prints_the_disks_it_was_given,
         t_fdisk_cannot_open_an_empty_drive,
         t_fdisk_separates_disks_with_two_blank_lines,
         t_fdisk_l_keeps_the_order_and_reports_what_it_cannot_open]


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
