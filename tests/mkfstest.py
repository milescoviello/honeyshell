#!/usr/bin/env python3
"""mke2fs and its names, against e2fsprogs 1.47.2 on trixie.

`mkfs.ext4` was "command not found" and `mke2fs` printed a generic usage
line, on a box whose dpkg lists e2fsprogs with mkfs.ext4 in it -- the first
thing anyone formatting a new volume types. Every byte below was captured
from mkfs.ext4 in debian:trixie on 2026-11-19 (sparse image files of 4 MiB,
100 MiB and 1 GiB, od -c), and the refusals are mke2fs's own wording.

Usage:  python3 tests/mkfstest.py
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
import tempfile

TMP = tempfile.mkdtemp(prefix="mkfs-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")
os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                         # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


S = fs.Shell(fs.VFS(), peer="203.0.113.91", user="root")


def run(cmd):
    try:
        out = S.run(cmd) or ""
    except Exception as exc:                                  # noqa: BLE001
        out = "EXCEPTION %s: %s" % (type(exc).__name__, exc)
    err = "".join(S._err)
    S._err.clear()
    return out, err


def prog(label, width_of, done="done" + " " * 28 + "\n"):
    w = len(str(width_of))
    n = 2 * w + 1
    return (label + "%*d/%d" % (w, 0, width_of) + "\b" * n + " " * n
            + "\b" * n + done)


BANNER = "mke2fs 1.47.2 (1-Jan-2025)\n"
SB = "Writing superblocks and filesystem accounting information: "

# --- 4 MiB: one group, 1k blocks --------------------------------------------
run("truncate -s 4M /tmp/a.img")
o, e = run("mkfs.ext4 /tmp/a.img")
check("4 MiB: the banner on stderr", e, BANNER)
check("4 MiB: stdout byte for byte", o,
      prog("Discarding device blocks: ", 4096)
      + "Creating filesystem with 4096 1k blocks and 1024 inodes\n\n"
      + prog("Allocating group tables: ", 1)
      + prog("Writing inode tables: ", 1)
      + "Creating journal (1024 blocks): done\n"
      + prog(SB, 1, done="done\n\n"))

# --- 100 MiB: 13 groups, backups on 1/3/5/7/9 -------------------------------
run("truncate -s 100M /tmp/b.img")
o, _ = run("mkfs.ext4 /tmp/b.img")
o = re.sub(r"UUID: [0-9a-f-]{36}", "UUID: U", o)
check("100 MiB: stdout byte for byte", o,
      prog("Discarding device blocks: ", 102400)
      + "Creating filesystem with 102400 1k blocks and 25584 inodes\n"
      + "Filesystem UUID: U\n"
      + "Superblock backups stored on blocks: \n"
      + "\t8193, 24577, 40961, 57345, 73729\n\n"
      + prog("Allocating group tables: ", 13)
      + prog("Writing inode tables: ", 13)
      + "Creating journal (4096 blocks): done\n"
      + prog(SB, 13, done="done\n\n"))

# --- 1 GiB: 4k blocks -------------------------------------------------------
run("truncate -s 1G /tmp/c.img")
o, _ = run("mkfs.ext4 /tmp/c.img")
o = re.sub(r"UUID: [0-9a-f-]{36}", "UUID: U", o)
check("1 GiB: stdout byte for byte", o,
      prog("Discarding device blocks: ", 262144)
      + "Creating filesystem with 262144 4k blocks and 65536 inodes\n"
      + "Filesystem UUID: U\n"
      + "Superblock backups stored on blocks: \n"
      + "\t32768, 98304, 163840, 229376\n\n"
      + prog("Allocating group tables: ", 8)
      + prog("Writing inode tables: ", 8)
      + "Creating journal (8192 blocks): done\n"
      + prog(SB, 8, done="done\n\n"))
o, _ = run("mkfs.ext4 -n /tmp/c.img")
check("-n stops after the layout", re.sub(r"UUID: \S+", "UUID: U", o),
      "Creating filesystem with 262144 4k blocks and 65536 inodes\n"
      "Filesystem UUID: U\nSuperblock backups stored on blocks: \n"
      "\t32768, 98304, 163840, 229376\n\n")
check("-q prints nothing at all", run("mkfs.ext4 -q /tmp/c.img"), ("", ""))
o, _ = run("truncate -s 10G /tmp/d.img; mkfs.ext4 -n /tmp/d.img")
check("10 GiB geometry", o.splitlines()[0],
      "Creating filesystem with 2621440 4k blocks and 655360 inodes")

# --- names and types ----------------------------------------------------------
o, _ = run("mke2fs -F /tmp/a.img")
check("plain mke2fs is ext2: no journal", "Creating journal" in o, False)
o, _ = run("mkfs /tmp/a.img")
check("util-linux mkfs defaults to ext2 too", "Creating journal" in o, False)
o, _ = run("mkfs -t ext4 /tmp/a.img")
check("mkfs -t ext4 journals", "Creating journal (1024 blocks)" in o, True)
o, e = run("mkfs.ext3 /tmp/a.img")
check("mkfs.ext3 journals", "Creating journal (1024 blocks)" in o, True)
o, e = run("mke2fs -t ext9 /tmp/a.img; echo rc=$?")
check("an unknown type", (e, o), (BANNER + "\nYour mke2fs.conf file does "
                                  "not define the ext9 filesystem type.\n"
                                  "Aborting...\n", "rc=1\n"))
o, e = run("mkfs -t xfs /tmp/a.img; echo rc=$?")
check("mkfs -t xfs: no mkfs.xfs on this box",
      (e, o), ("mkfs: failed to execute mkfs.xfs: No such file or "
               "directory\n", "rc=1\n"))
o, e = run("mkfs; echo rc=$?")
check("mkfs with nothing", (e, o), ("mkfs: no device specified\nTry 'mkfs "
                                    "--help' for more information.\n",
                                    "rc=1\n"))
o, e = run("mkfs.ext4; echo rc=$?")
check("usage names the program it ran as", (e.splitlines()[0], o),
      ("Usage: mkfs.ext4 [-c|-l filename] [-b block-size] [-C "
       "cluster-size]", "rc=1\n"))
o, e = run("mkfs.ext4 -Z /tmp/a.img; echo rc=$?")
check("a bad option", (e.splitlines()[0], o),
      ("mkfs.ext4: invalid option -- 'Z'", "rc=1\n"))
_, e = run("mke2fs -V")
check("-V", e, "mke2fs 1.47.2 (1-Jan-2025)\n\tUsing EXT2FS Library version "
               "1.47.2\n")

# --- targets ----------------------------------------------------------------
o, e = run("mkfs.ext4 /tmp/nope; echo rc=$?")
check("a missing file with no size", (e, o), (
    BANNER + "The file /tmp/nope does not exist and no size was "
    "specified.\n", "rc=1\n"))
o, _ = run("mkfs.ext4 /tmp/new.img 8M; stat -c %s /tmp/new.img")
check("a size makes the file, and nothing is discarded", (
    o.startswith("Creating regular file /tmp/new.img\nCreating filesystem "
                 "with 8192 1k blocks and 2048 inodes\n"),
    "Discarding" in o, o.splitlines()[-1]), (True, False, "8388608"), o)
o, e = run("mkfs.ext4 /dev/sda1; echo rc=$?")
check("a mounted partition is refused", (e, o), (
    BANNER + "/dev/sda1 is mounted; will not make a filesystem here!\n",
    "rc=1\n"))
o, e = run("mkfs.ext4 /dev/nvme0n1p1; echo rc=$?")
check("...so is /data", e.splitlines()[-1],
      "/dev/nvme0n1p1 is mounted; will not make a filesystem here!")
o, e = run("mkfs.ext4 /dev/sda; echo rc=$?")
check("a disk with mounted partitions is in use", (e, o), (
    BANNER + "/dev/sda is apparently in use by the system; will not make a "
    "filesystem here!\n", "rc=1\n"))
o, e = run("mkfs.ext4 /dev/sr0; echo rc=$?")
check("an empty CD drive", (e.splitlines()[-1], o), (
    "mkfs.ext4: No medium found while trying to determine filesystem size",
    "rc=1\n"))
o, e = run("mkfs.ext4 /dev/sda14")
# sda14 is the image's 3M BIOS boot partition (batch 53): mke2fs's "small"
# type, 1k blocks and one inode per 4 KiB.
check("an unmounted partition is formatted at its own size",
      o.splitlines()[1], "Creating filesystem with 3072 1k blocks and 768 "
      "inodes")
o, e = run("mkfs.ext4 /tmp; echo rc=$?")
check("a directory", (e.splitlines()[-1], o), (
    "mkfs.ext4: Is a directory while trying to determine filesystem size",
    "rc=1\n"))

# --- the package ----------------------------------------------------------------
o, _ = run("ls -l /usr/sbin/mkfs.ext4 /usr/sbin/fsck.ext4 /usr/sbin/e2label "
           "| awk '{print $1, $NF}'")
check("the aliases are links, as on trixie", o.splitlines(), [
    "lrwxrwxrwx tune2fs", "lrwxrwxrwx e2fsck", "lrwxrwxrwx mke2fs"])
o, _ = run("stat -c %s /usr/sbin/mke2fs /usr/sbin/e2fsck /usr/sbin/mkfs")
check("measured sizes", o.split(), ["146000", "360880", "14728"])
o, _ = run("dpkg -S /usr/sbin/mkfs.ext4 /usr/sbin/mkfs /usr/sbin/debugfs")
check("dpkg owns them", o.splitlines(), [
    "e2fsprogs: /usr/sbin/mkfs.ext4", "util-linux: /usr/sbin/mkfs",
    "e2fsprogs: /usr/sbin/debugfs"])
o, _ = run("/usr/sbin/mkfs.ext4 /dev/sda1 2>&1")
check("run by path through the link", o.splitlines()[-1],
      "/dev/sda1 is mounted; will not make a filesystem here!")

# --- the rest of e2fsprogs, with nothing to act on ---------------------------
o, e = run("fsck.ext4; echo rc=$?")
check("fsck.ext4's own usage and exit 16", (e.splitlines()[0], o), (
    "Usage: fsck.ext4 [-panyrcdfktvDFV] [-b superblock] [-B blocksize]",
    "rc=16\n"))
o, e = run("dumpe2fs; echo rc=$?")
check("dumpe2fs no longer quotes tune2fs's usage", e.splitlines()[1],
      "Usage: dumpe2fs [-bfghimxV] [-o superblock=<num>] [-o "
      "blocksize=<num>] device")
o, e = run("e4crypt | head -1; echo rc=${PIPESTATUS[0]}")
check("e4crypt lists its commands and exits 0", o,
      "Available commands:\nrc=0\n")
o, e = run("e2label /dev/sda1; echo rc=$?")
check("e2label prints the (empty) label", o, "\nrc=0\n")
o, e = run("e2label /dev/sda15; echo rc=$?")
check("e2label on the vfat ESP", (e, o), (
    "e2label: Bad magic number in super-block while trying to open "
    "/dev/sda15\n/dev/sda15 contains a vfat file system\n", "rc=1\n"))

for f in FAILS:
    print(" ", f)
print("   mkfs: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
