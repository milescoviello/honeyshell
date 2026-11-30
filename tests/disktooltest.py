#!/usr/bin/env python3
"""Disk tools, the package archive and shell job lists, as VM 940 has them.

Refdiff batches 54-61 and replay v8.

  * blkid in both modes: the cache (/run/blkid/blkid.tab, seeded by boot's
    fsck and grown in libblkid's sysfs order) and low-level probing (-p),
    with every output format and the errors.
  * ext4's geometry: overhead, inode groups, the reserve and ext4's own
    4096 clusters, for / and for the 28 TiB /data; dumpe2fs, tune2fs,
    e2fsck, fsck and fsck.fat on each device, with their exit codes.
  * udev's partition properties, lsblk PARTN, sysfs's readdir order.
  * A package's files carry one build date; the archive offers trixie's
    real candidates; dpkg-query's showformat and the names dpkg only knows
    from relationships.
  * `a && b &` forks the whole list; wait flushes a job's output; find
    walks a symlinked start point named with a slash; coreutils' wording
    for a refused open; sed's error position; python's import carets.

Every expectation names its batch. Run from honeypot/.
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
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("HONEY_PERSONA", "default")
os.environ.setdefault("HONEY_SLEEP_CAP", "2")
import fakeshell as fs  # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append(name)
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))
    else:
        print("  ok   %s" % name)


V = fs.VFS()


def run(cmd, user="root"):
    sh = fs.Shell(vfs=V, user=user)
    sh.exec_mode = True
    out = sh.run(cmd)
    return out, "".join(sh._err).rstrip("\n"), sh.last_rc


def main():
    # -- ext4 geometry (batches 55, 56)
    g = fs.ext4_geometry(5210107, 8192, 16384, 368)
    check("VM 940's root: overhead, inodes, reserved GDT",
          (g["overhead"], g["inodes"], g["rgdt"]), (102169, 1302528, 365))
    g = fs.ext4_geometry(7499999488, 32, 262144)
    check("VM 940's 28 TiB largefile4 volume",
          (g["overhead"], g["inodes"], g["blocks"] - g["overhead"]),
          (1270700, 7324224, 7498728788))
    check("/data's statfs total is that volume's",
          fs.DATA_BLOCKS, 7498728788 * 4)
    out = run("df -B1 /data")[0].splitlines()[1].split()
    check("df -B1 /data is the measured byte count", out[1], "30714793115648")
    out = run("stat -f /")[0]
    m = re.search(r"Total: (\d+)\s+Free: (\d+)\s+Available: (\d+)", out)
    tot, free, avail = map(int, m.groups())
    check("/'s statfs total is blocks less overhead",
          tot, fs.ROOT_FS["blocks"] - fs.ROOT_FS["overhead"])
    check("Available is free less the reserve and 4096 clusters",
          free - avail, fs.ROOT_RESERVED // 4 + 4096)

    # -- dumpe2fs / tune2fs (56)
    out, err, rc = run("dumpe2fs -h /dev/nvme0n1p1")
    check("the data volume has a superblock", rc, 0)
    check("...labelled, mounted on /data, without resize_inode",
          ("Filesystem volume name:   shards" in out,
           "Last mounted on:          /data" in out,
           "resize_inode" in out, "Reserved GDT blocks" in out),
          (True, True, False, False))
    check("...with its 1G journal", "Total journal size:       1024M" in out,
          True)
    out, err, rc = run("dumpe2fs -h /dev/sda15")
    check("dumpe2fs on the ESP: rc 19, the plausibility line on stdout",
          (rc, out), (19, "Couldn't find valid filesystem superblock.\n"
                          "/dev/sda15 contains a vfat file system\n"))
    out, err, rc = run("tune2fs -l /dev/sda")
    check("tune2fs on a disk: gpt on stderr, rc 1",
          (rc, err.splitlines()[-1]),
          (1, "Found a gpt partition table in /dev/sda"))
    out, err, rc = run("dumpe2fs -h /dev/nope")
    check("dumpe2fs on nothing: ENOENT's 2", rc, 2)
    out, err, rc = run("dumpe2fs -h /dev/disk/by-uuid/%s" % fs.ROOT_UUID)
    check("a by-uuid path opens the filesystem", rc, 0)
    out, err, rc = run("tune2fs")
    check("tune2fs's whole usage", len(err.splitlines()), 8)

    # -- e2fsck / fsck / fsck.fat (57)
    out, err, rc = run("e2fsck /dev/sda1")
    check("a mounted ext4 is refused", (out, err.splitlines()[-1], rc),
          ("/dev/sda1 is mounted.\n", "e2fsck: Cannot continue, aborting.",
           8))
    out, err, rc = run("e2fsck -n /dev/sda1")
    check("-n reads it", (rc, out.startswith("Warning!  /dev/sda1 is "
                                              "mounted.\n")), (0, True))
    m = re.search(r"Free blocks count wrong \((\d+), counted=(\d+)\)", out)
    check("...and finds the superblock's lagging count",
          int(m.group(1)) - int(m.group(2)), fs._SB_LAG_BLOCKS)
    check("...ending with the summary line",
          out.rstrip().splitlines()[-1].endswith(
              "/%d blocks" % fs.ROOT_FS["blocks"]), True)
    out, err, rc = run("e2fsck")
    check("no device: the usage, rc 16", (rc, err.splitlines()[0]),
          (16, "Usage: e2fsck [-panyrcdfktvDFV] [-b superblock] "
               "[-B blocksize]"))
    out, err, rc = run("e2fsck -n /dev/nope")
    check("a missing device", (out, rc), ("Possibly non-existent device?\n",
                                           8))
    # by path: a user's PATH has no /usr/sbin (VM 940 used runuser)
    out, err, rc = run("/usr/sbin/e2fsck -n /dev/sda1", user="deploy")
    check("not root", (rc, out.splitlines()[-1]),
          (8, "You must have r/o access to the filesystem or be root"))
    out = run("fsck -AN")[0].splitlines()
    check("fsck -AN walks fstab", out[1:],
          ["[/usr/sbin/fsck.ext4 (1) -- /] fsck.ext4 /dev/sda1 ",
           "[/usr/sbin/fsck.vfat (1) -- /boot/efi] fsck.vfat /dev/sda15 ",
           "[/usr/sbin/fsck.ext4 (1) -- /data] fsck.ext4 /dev/nvme0n1p1 "])
    out, err, rc = run("fsck.fat -n /dev/sda15")
    check("fsck.fat on the mounted ESP: dirty bit, rc 1",
          (rc, "Dirty bit is set." in out), (1, True))

    # -- blkid (54, 55, 57)
    out = run("cat /run/blkid/blkid.tab")[0]
    check("boot left the fsck'd devices in the cache, in check order",
          re.findall(r">(/dev/\S+)</device>", out),
          ["/dev/sda15", "/dev/nvme0n1p1", "/dev/sda1"])
    check("...with libblkid's DEVNO and unpadded TIME",
          re.match(r'<device DEVNO="0x080f" TIME="\d+\.\d+" ', out)
          is not None, True)
    out = run("blkid -c /dev/null -o device")[0].split()
    check("no cache: sysfs order (kernfs hash), as the guest's sda14 "
          "sda15 sda1", out,
          ["/dev/nvme0n1p1", "/dev/sda14", "/dev/sda15", "/dev/sda1"])
    out = run("blkid -p /dev/sda15")[0]
    check("-p on the ESP: VM 940's tag order",
          re.findall(r'(\w+)="', out),
          ["SEC_TYPE", "UUID", "VERSION", "FSBLOCKSIZE", "BLOCK_SIZE",
           "FSSIZE", "TYPE", "USAGE", "PART_ENTRY_SCHEME", "PART_ENTRY_UUID",
           "PART_ENTRY_TYPE", "PART_ENTRY_NUMBER", "PART_ENTRY_OFFSET",
           "PART_ENTRY_SIZE", "PART_ENTRY_DISK"])
    check("...FSSIZE is the BPB's sectors", 'FSSIZE="129991680"' in out, True)
    out = run("blkid -p /dev/nvme0n1p1")[0]
    check("a 28 TiB ext4: FSLASTBLOCK 64-bit, FSSIZE the low word's",
          ('FSLASTBLOCK="7499999488"' in out,
           'FSSIZE="13127811858432"' in out), (True, True))
    check("a disk is its partition table", run("blkid /dev/sda")[0],
          '/dev/sda: PTUUID="%s" PTTYPE="gpt"\n' % fs.DISK_PTUUID)
    check("sr0 with no medium: nothing, rc 2",
          run("blkid -p /dev/sr0")[::2], ("", 2))
    out = run("blkid -o export /dev/sda1")[0]
    check("-o export", out.splitlines()[:2],
          ["DEVNAME=/dev/sda1", "UUID=%s" % fs.ROOT_UUID])
    out = run("blkid -o udev /dev/sda1")[0]
    check("-o udev doubles UUID with _ENC", out.splitlines()[:2],
          ["ID_FS_UUID=%s" % fs.ROOT_UUID, "ID_FS_UUID_ENC=%s" % fs.ROOT_UUID])
    out = run("blkid -o json /dev/sda14")[0]
    check("-o json, three-space indent, no devname", out,
          '{\n   "partuuid": "%s"\n}\n' % fs.partuuid_of("/dev/sda14"))
    out = run("blkid -o list")[0].splitlines()
    check("-o list off a tty: no rule", (out[0], out[1]),
          ("device     fs_type label    mount point    UUID", ""))
    check("...a long name wraps", out[3], "/dev/nvme0n1p1")
    check("-i", run("blkid -i /dev/sda")[0],
          '/dev/sda: MINIMUM_IO_SIZE="512" PHYSICAL_SECTOR_SIZE="512" '
          'DISKSEQ="1" LOGICAL_SECTOR_SIZE="512"\n')
    check("-L finds the label", run("blkid -L shards")[0], "/dev/nvme0n1p1\n")
    check("-p without a device", run("blkid -p")[1:],
          ("blkid: The low-level probing mode requires a device", 4))
    check("an unknown format", run("blkid -o bogus")[1:],
          ("blkid: unsupported output format bogus", 4))
    check("-k lists 80", len(run("blkid -k")[0].splitlines()), 80)
    out, err, rc = run("/usr/sbin/blkid -p /dev/sda1", user="deploy")
    check("-p as a user", (err, rc),
          ("blkid: error: /dev/sda1: Permission denied", 2))
    check("cache mode as a user reads the file, entries only",
          run("/usr/sbin/blkid", user="deploy")[0].count("\n"),
          run("cat /run/blkid/blkid.tab")[0].count("</device>"))

    # -- udev, lsblk, sysfs (55)
    out = run("udevadm info /dev/sda1")[0]
    check("a partition's R: line and PARTN", ("\nR: 1\n" in out,
                                              "E: PARTN=1\n" in out),
          (True, True))
    check("...its disk's table and the full probe",
          ("E: ID_PART_TABLE_TYPE=gpt" in out, "E: ID_FS_USAGE=filesystem"
           in out, "E: ID_PART_ENTRY_OFFSET=262144" in out,
           "E: UDISKS_AUTO=0" in out), (True, True, True, True))
    out = run("lsblk -o NAME,PARTN /dev/sda")[0].splitlines()
    check("lsblk PARTN, right-aligned", out[3], "├─sda14    14")
    out = run("ls -f /sys/block/sda")[0].split()
    check("sysfs lists in kernfs order", out[:8],
          [".", "..", "uevent", "ext_range", "range", "partscan", "sda14",
           "alignment_offset"])
    check("...with the stat file", "stat" in out, True)
    out = run("cat /sys/block/sda/stat")[0]
    check("stat's fields are %8lu", re.match(r"^ *\d+ +\d+", out) is not None
          and len(out.split(" ")[0]) <= 8, True)

    # -- package files share their build date (replay v8)
    out = run('dpkg -L e2fsprogs | xargs ls -ld --time-style=+%F 2>/dev/null'
              ' | grep -v "^d" | grep -v " /etc/" | awk "{print \\$6}" '
              '| sort -u')[0].split()
    check("every e2fsprogs file outside /etc has one date", len(out), 1)
    out = run("ls -l --time-style=+%F /usr/sbin/fsck.ext4 /usr/sbin/e2fsck")[0]
    check("...links included", len(set(re.findall(r" (\d{4}-\d\d-\d\d) ",
                                                   out))), 1)

    # -- dpkg-query and the archive (58-60)
    check("dpkg knows strace from htop's Suggests",
          run("dpkg-query -W strace")[::2], ("strace\t\n", 0))
    check("...as not-installed",
          run("dpkg-query -W -f='${Package} ${Status}\\n' strace")[0],
          "strace unknown ok not-installed\n")
    check("a name nothing mentions", run("dpkg-query -W nosuchpkg")[1:],
          ("dpkg-query: no packages found matching nosuchpkg", 1))
    check("db:Status-Abbrev",
          run("dpkg-query -W -f='${db:Status-Abbrev}|${Package}' bash")[0],
          "ii |bash")
    check("a width and binary:Package",
          run("dpkg-query -W -f='${binary:Package;-14}|' libc6")[0],
          "libc6:amd64   |")
    check("strace's candidate is trixie's",
          "Candidate: 6.13+ds-1" in run("apt-cache policy strace")[0], True)
    check("...and its size apt's", "Size: 1422560" in run(
        "apt-cache show strace")[0], True)

    # -- the shell (replay v8)
    t0 = time.time()
    out = run("sleep 30 && echo a & echo b")[0]
    check("`a && b &` forks the whole list", (out, time.time() - t0 < 5),
          ("b\na\n", True))
    check("wait flushes a job", run("echo a & wait; echo b")[0], "a\nb\n")
    check("an or-list too", run("false || echo r & echo s")[0], "s\nr\n")
    out = run("sleep 30 & jobs -l")[0]
    check("jobs -l pads the pid", re.match(r"^\[1\]\+ +\d+ Running", out)
          is not None and out.index("Running") == 11, True)
    run("ln -sfn /etc/ssh /tmp/dtl")
    check("find through a symlinked start named with a slash",
          len(run("find /tmp/dtl/ -maxdepth 1")[0].splitlines()) > 1, True)
    check("...but not without", run("find /tmp/dtl -maxdepth 1")[0],
          "/tmp/dtl\n")
    check("-H follows it", len(run("find -H /tmp/dtl -maxdepth 1")[0]
                                .splitlines()) > 1, True)
    check("touch's own words", run("touch /usr/bin/x", user="deploy")[1],
          "touch: cannot touch '/usr/bin/x': Permission denied")
    check("head's", run("head -1 /etc/shadow", user="deploy")[1],
          "head: cannot open '/etc/shadow' for reading: Permission denied")
    check("cp reading", run("cp /etc/shadow /tmp/q", user="deploy")[1],
          "cp: cannot open '/etc/shadow' for reading: Permission denied")
    check("sed names the bad flag's position", run(
        'echo a | sed "s/a/b/c/"')[1],
        "sed: -e expression #1, char 7: unknown option to `s'")
    check("...and the unterminated command", run('echo a | sed "s/a/b"')[1],
          "sed: -e expression #1, char 5: unterminated `s' command")
    err = run("python3 -c \"import crypt; print(1)\"")[1].splitlines()
    check("python underlines a failing import sharing its line",
          err[2:4], ["    import crypt; print(1)", "    ^^^^^^^^^^^^"])

    # -- python 3.13's own faces (replay v8)
    check("a module function prints as python's",
          run('python3 -c "import os,time; print(os.getcwd, time.time, '
              'type(os.getcwd))"')[0],
          "<built-in function getcwd> <built-in function time> "
          "<class 'builtin_function_or_method'>\n")
    check("...a pure-python one with its own name",
          run('python3 -c "import os; print(os.path.join)"')[0].startswith(
              "<function join at 0x"), True)
    check("os.path is posixpath", run(
        'python3 -c "import os; print(os.path, os.path.__name__)"')[0],
        "<module 'posixpath' (frozen)> posixpath\n")
    check("...and its name in an error", run(
        'python3 -c "import os.path; os.path.joinn"')[1].splitlines()[-1],
        "AttributeError: module 'posixpath' has no attribute 'joinn'. Did "
        "you mean: 'join'?")
    check("Did you mean, on a module", run(
        'python3 -c "import sys; sys.__stdlib_module_names"')[1]
        .splitlines()[-1],
        "AttributeError: module 'sys' has no attribute "
        "'__stdlib_module_names'. Did you mean: 'stdlib_module_names'?")
    check("...on a list", run('python3 -c "[].apend(1)"')[1]
          .splitlines()[-1], "AttributeError: 'list' object has no "
          "attribute 'apend'. Did you mean: 'append'?")
    check("...on a name", run('python3 -c "pritn(1)"')[1].splitlines()[-1],
          "NameError: name 'pritn' is not defined. Did you mean: 'print'?")
    check("...but never a name the sandbox hides", run(
        'python3 -c "import re; re._compiler"')[1].splitlines()[-1],
        "AttributeError: module 're' has no attribute '_compiler'")
    check("os.open exists", run(
        'python3 -c "import os; print(os.open)"')[0],
        "<built-in function open>\n")
    # -- the guest's 3.13 reprs (refdiff 61)
    V.write("/tmp/dtt_repr.py",
            b"import signal,socket,sys,pathlib,errno,zlib\n"
            b"print([signal.SIGTERM], signal.SIGTERM, signal.SIGIOT.name,\n"
            b"      [socket.AF_INET], sys.version_info, pathlib.Path, zlib,\n"
            b"      hasattr(errno, 'EHWPOISON'))\n")
    out = run("python3 /tmp/dtt_repr.py")[0]
    check("enums, structseq, pathlib._local, built-in modules", out,
          "[<Signals.SIGTERM: 15>] 15 SIGABRT [<AddressFamily.AF_INET: 2>] "
          "sys.version_info(major=3, minor=13, micro=5, releaselevel='final',"
          " serial=0) <class 'pathlib._local.Path'> <module 'zlib' "
          "(built-in)> False\n")
    out = run('python3 -c "import random,logging; print(random.randint, '
              'logging.debug)"')[0]
    check("random's bound methods, logging's functions",
          re.match(r"^<bound method Random\.randint of <random\.Random "
                   r"object at 0x[0-9a-f]+>> <function debug at "
                   r"0x[0-9a-f]+>$", out.strip()) is not None, True)

    # -- running what is not there (refdiff 63), byte for byte
    import re as _re
    _t = open(os.path.expanduser("~/honeypot-data/refdiff/measure-63.txt")
              ).read() if os.path.exists(os.path.expanduser(
                  "~/honeypot-data/refdiff/measure-63.txt")) else ""
    _real = {m.group(1): m.group(2) for m in _re.finditer(
        r"=== R (sp\d+)\nrc=\d+\n--- stdout \d+ \d+\n.*?--- stderr\n"
        r"(.*?)--- end", _t, _re.S)}
    for _k, _code in (
            ("sp1", 'import subprocess; subprocess.run(["/nonexist/x", "-v"])'),
            ("sp2", 'import subprocess; subprocess.run(["nosuchcmd", "-v"])'),
            ("sp6", 'import subprocess; subprocess.check_output(["nosuchcmd"])'),
            ("sp9", 'import subprocess; subprocess.run(["/etc/passwd"])'),
            ("sp10", 'import subprocess; subprocess.check_call(["nosuchcmd"])')):
        V.write("/tmp/dtt_sp.py", (_code + "\n").encode())
        _err = run("python3 -c '%s'" % _code)[1] + "\n"
        if _k in _real:
            check("subprocess traceback as trixie's (%s)" % _k, _err,
                  _real[_k])
    check("getstatusoutput through /bin/sh",
          run("python3 -c 'import subprocess; print(subprocess."
              "getstatusoutput(\"nosuchcmd\"))'")[0],
          "(127, '/bin/sh: 1: nosuchcmd: not found')\n")
    check("os.execv on nothing", run(
        "python3 -c 'import os; os.execv(\"/nonexist/x\", [\"x\"])'")[1]
        .splitlines()[-1], "FileNotFoundError: [Errno 2] No such file or "
        "directory")
    check("os.system is sh's", run(
        "python3 -c 'import os; os.system(\"nosuchcmd\")'")[1],
        "sh: 1: nosuchcmd: not found")

    # -- /dev, /proc/devices, mountinfo (refdiff 65-66)
    devs = run("cat /proc/devices")[0]
    chars = set(re.findall(r"^\s*(\d+) ", devs.split("Block devices:")[0],
                           re.M))
    blocks = set(re.findall(r"^\s*(\d+) ", devs.split("Block devices:")[1],
                            re.M))
    bad = []
    for line in run("find /dev -type c -o -type b | xargs stat -c '%n %F "
                    "%t %T'")[0].splitlines():
        f = line.split()
        major = str(int(f[-2], 16))
        if ("character" in line and major not in chars) or \
                ("block" in line and major not in blocks):
            bad.append(f[0])
    check("every device node's major is one /proc/devices lists", bad, [])
    misc = set(re.findall(r"^\s*(\d+) ", run("cat /proc/misc")[0], re.M))
    # Major 10 by the link's own name. `" 10:" in l` also matched ls's
    # clock, so in any hour the boot fell at ten (`Oct 20 10:48`) every
    # link in /dev/char was read as a misc device.
    badm = [l for l in run("ls -l /dev/char")[0].splitlines()
            if len(l.split()) > 3 and l.split()[-3].startswith("10:")
            and l.split()[-3].split(":")[1] not in misc]
    check("every udev misc device is in /proc/misc", badm, [])
    check("the consoles, rtc and the generics exist", run(
        "ls -d /dev/vcs /dev/vcsa6 /dev/rtc0 /dev/sg0 /dev/sg1 "
        "/dev/bsg/0:0:0:0 /dev/input/event0 /dev/nvme0 /dev/ng0n1 "
        "/dev/char/4:64 /dev/block/259:1 2>&1 | wc -l")[0].strip(), "11")
    check("nvidia0 is a character device",
          run("stat -c '%F %t %T' /dev/nvidia0")[0],
          "character special file c3 0\n")
    mi = run("cat /proc/self/mountinfo")[0]
    check("mountinfo ids and parents as the guest's",
          [l.split()[:3] for l in mi.splitlines()[:6]],
          [["23", "28", "0:21"], ["24", "28", "0:22"], ["25", "28", "0:6"],
           ["26", "25", "0:23"], ["27", "28", "0:24"], ["28", "1", "8:1"]])
    check("binfmt_misc sits on its autofs trigger",
          re.search(r"^51 34 0:48 / /proc/sys/fs/binfmt_misc ", mi, re.M)
          is not None, True)
    check("devpts is mode=600", "gid=5,mode=600,ptmxmode=000" in
          run("grep devpts /proc/mounts")[0], True)

    # -- dumpe2fs's groups (batches 56, 77)
    g = run("dumpe2fs /dev/sda1 2>/dev/null | sed -n '/^Group 0:/,/^Group 3:/p'")[0]
    gl = g.splitlines()
    check("group 0: the primary superblock, descriptors, reserved GDT",
          [l.split(" at ")[0] for l in gl[1:3]],
          ["  Primary superblock", "  Reserved GDT blocks"])
    check("...its bitmaps and inode table first in the flex group",
          [l.split(",")[0] for l in gl[3:6]],
          ["  Block bitmap at 369 (+369)", "  Inode bitmap at 385 (+385)",
           "  Inode table at 401-912 (+401)"])
    check("group 1 keeps a backup superblock",
          any(l.startswith("  Backup superblock at 32768,") for l in gl), True)
    check("group 2 does not, and its bitmaps are in group 0",
          [l.split(", csum")[0] for l in gl
           if l.startswith("  Block bitmap at 371")],
          ["  Block bitmap at 371 (bg #0 + 371)"])
    e = run("dumpe2fs /dev/sda1 2>/dev/null | grep -m1 -A6 "
            "'INODE_UNINIT, BLOCK_UNINIT'")[0].splitlines()
    check("an untouched group: all free, its inode bitmap never written",
          (e[-3].split(", ", 1)[1], e[-5].endswith("csum 0x00000000")),
          ("8192 free inodes, 0 directories, 8192 unused inodes", True))
    check("-x prints blocks in hex",
          run("dumpe2fs -x /dev/sda1 2>/dev/null | grep -m1 '^Group 0:'")[0],
          "Group 0: (Blocks 0x00000000-0x00007fff) csum " + gl[0].split(
              "csum ")[1] + "\n")
    c = run("dumpe2fs /dev/sda1 2>/dev/null | wc -c")[0]
    check("the listing stops under the shell's output ceiling",
          0 < int(c) <= fs.MAX_OUTPUT, True)
    print("disktooltest: %d checks, %d failed" % (len(CHECKS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
