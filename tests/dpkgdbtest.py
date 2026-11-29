#!/usr/bin/env python3
"""dpkg's database, the boot chain and the boot journal, as VM 940 has them.

Refdiff batches 41-48 compared each against the reference VM (real trixie,
the genericcloud image this box claims to be):

  * `dpkg -S` is dpkg-query's searchfiles(): a bare name is *name*, a
    wildcard is fnmatch over every path a list names, walked in dpkg's
    FNV-1a hash order (262139 buckets); `dpkg -S ip` printed 3 lines here
    and prints ~1000 there, in an order this reproduces exactly.
  * /var/lib/dpkg: Multi-Arch: same info files named pkg:amd64, the
    maintainer scripts and control files, 22 diversions, 3 statoverrides,
    the triggers; dpkg-divert and dpkg-statoverride as the real tools.
  * ext4 directory sizes, lost+found, root inodes, ls -li.
  * One boot identity: root=PARTUUID with the serial console, in
    /proc/cmdline, dmesg, grub.cfg, the ESP's stub and fstab; the serial
    getty that console= starts; growfs and the fsck@ instances; the boot's
    oneshots Starting and Finished in the journal.

  * /run/systemd as the guest's; the device units, udev 257's partition
    links, the AHCI CD-ROM and the guest agent's virtio port (47-52).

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
    # -- dpkg -S (batches 41, 42)
    b = fs.Shell._fsys_bucket
    check("dpkg's hash: the guest's /usr/bin/ip then /usr/sbin/ip",
          b("/usr/bin/ip") <= b("/usr/sbin/ip"), True)
    out = run("dpkg -S ip")[0].splitlines()
    check("a bare name is a substring search", len(out) > 500, True)
    check("...printed in hash order",
          [b(l.split(": ", 1)[1]) for l in out]
          == sorted(b(l.split(": ", 1)[1]) for l in out), True)
    check("a name nothing contains: dpkg's own pattern in the complaint",
          run("dpkg -S nosuchxyzq")[1:],
          ("dpkg-query: no path found matching pattern *nosuchxyzq*", 1))
    check("no argument at all",
          run("dpkg -S")[1:],
          ("dpkg-query: error: --search needs at least one file name "
           "pattern argument\n\nUse --help for help about querying "
           "packages.", 2))
    check("a glob", run("dpkg -S '*bin/ip'")[0],
          "iproute2: /usr/bin/ip\niproute2: /usr/sbin/ip\n")
    check("a trailing /. is cut", run("dpkg -S /usr/bin/.")[0],
          run("dpkg -S /usr/bin")[0])
    check("/. itself is no path", run("dpkg -S /.")[1:],
          ("dpkg-query: no path found matching pattern /.", 1))
    check("a backslash escapes", run("dpkg -S '/usr/bin/\\['")[0],
          "coreutils: /usr/bin/[\n")
    check("./ is not skipped in a pattern", run("dpkg -S ./usr/bin/ls")[1],
          "dpkg-query: no path found matching pattern *./usr/bin/ls*")
    check("// is", run("dpkg -S //usr/bin/ls")[0],
          "coreutils: /usr/bin/ls\n")
    check("a diversion, then its owners",
          run("dpkg -S vim91/doc/help.txt")[0].splitlines()[:3],
          ["diversion by vim-runtime from: /usr/share/vim/vim91/doc/help.txt",
           "diversion by vim-runtime to: "
           "/usr/share/vim/vim91/doc/help.txt.vim-tiny",
           "vim-runtime, vim-tiny: /usr/share/vim/vim91/doc/help.txt"])
    owners = run("dpkg -S /usr/bin")[0].split(": ")[0].split(", ")
    check("a directory's owners last-loaded first: systemd ends the line",
          owners[-1], "systemd")

    # -- /var/lib/dpkg (batches 41, 43)
    info = run("ls /var/lib/dpkg/info")[0].split()
    check("Multi-Arch: same lists carry :amd64", "libc6:amd64.list" in info,
          True)
    check("...and M-A foreign ones do not", "coreutils.list" in info, True)
    check("the maintainer scripts are there",
          run("head -2 /var/lib/dpkg/info/openssh-server.postinst")[0],
          "#!/bin/sh\nset -e\n")
    check("a kernel's scripts name this box's kernel",
          ("version=%s" % fs.KERNEL) in run(
              "cat /var/lib/dpkg/info/linux-image-%s.postinst" % fs.KERNEL)[0],
          True)
    check("22 diversions", len(run("dpkg-divert --list")[0].splitlines()), 22)
    check("the statoverrides cron, PHP and D-Bus made",
          run("dpkg-statoverride --list")[0],
          "root crontab 2755 /usr/bin/crontab\n"
          "root root 1733 /var/lib/php/sessions\n"
          "root messagebus 4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n")
    check("the triggers dpkg watches",
          run("cat /var/lib/dpkg/triggers/ldconfig")[0], "libc-bin\n")

    # -- dpkg-divert, dpkg-statoverride (batch 44)
    check("divert bare", run("dpkg-divert")[1:],
          ("dpkg-divert: warning: please specify --no-rename explicitly, the "
           "default will change to --rename in 1.20.x\ndpkg-divert: error: "
           "--add needs a single argument\n\nUse --help for help about "
           "diverting files.", 2))
    check("add", run("dpkg-divert --add /usr/bin/foo")[0],
          "Adding 'local diversion of /usr/bin/foo to /usr/bin/foo.distrib'\n")
    check("...is written in hash order: bucket 17185, third",
          run("dpkg-divert --list")[0].splitlines()[2],
          "local diversion of /usr/bin/foo to /usr/bin/foo.distrib")
    check("...and dpkg -S sees it", run("dpkg -S /usr/bin/foo")[0],
          "local diversion from: /usr/bin/foo\n"
          "local diversion to: /usr/bin/foo.distrib\n")
    check("add again", run("dpkg-divert --add /usr/bin/foo")[0],
          "Leaving 'local diversion of /usr/bin/foo to /usr/bin/foo.distrib'\n")
    check("listpackage / truename",
          run("dpkg-divert --listpackage /usr/bin/foo; "
              "dpkg-divert --truename /usr/bin/foo")[0],
          "LOCAL\n/usr/bin/foo.distrib\n")
    check("remove", run("dpkg-divert --remove /usr/bin/foo")[0],
          "Removing 'local diversion of /usr/bin/foo to /usr/bin/foo.distrib'\n")
    check("a user cannot write the database",
          run("dpkg-divert --add /tmp/x", user="deploy")[1].split("\n")[-1],
          "dpkg-divert: error: unable to create new file "
          "'/var/lib/dpkg/diversions-new': Permission denied")
    check("statoverride twice",
          run("dpkg-statoverride --add root root 4755 /usr/bin/id; "
              "dpkg-statoverride --add root root 4755 /usr/bin/id")[1:],
          ("dpkg-statoverride: error: an override for '/usr/bin/id' already "
           "exists; aborting", 2))
    run("dpkg-statoverride --remove /usr/bin/id")

    # -- directories (batch 45)
    check("/usr/bin is five blocks", run("stat -c %s /usr/bin")[0], "20480\n")
    check("dpkg's info/ is the guest's",
          run("stat -c %s /var/lib/dpkg/info")[0], "77824\n")
    check("lost+found is mke2fs's",
          run("stat -c '%a %s %i' /lost+found")[0], "700 16384 11\n")
    check("/ is inode 2, the ESP's root 1",
          run("stat -c %i / /boot/efi")[0], "2\n1\n")
    check("ls -li prints the inode", run("ls -lid /lost+found")[0][:3],
          "11 ")

    # -- the boot chain (batch 46)
    part = fs.partuuid_of("/dev/sda1")
    cmdline = run("cat /proc/cmdline")[0].strip()
    check("the kernel's line is the image's",
          cmdline, "BOOT_IMAGE=/boot/vmlinuz-%s root=PARTUUID=%s ro "
          "console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 "
          "consoleblank=0" % (fs.KERNEL, part))
    check("...and dmesg's", ("Command line: " + cmdline) in run("dmesg")[0],
          True)
    check("grub.cfg boots it",
          ("\tlinux\t/boot/vmlinuz-%s root=PARTUUID=%s ro console=tty0 "
           % (fs.KERNEL, part)) in run("cat /boot/grub/grub.cfg")[0], True)
    check("grub.cfg is no padded file",
          "####" in run("cat /boot/grub/grub.cfg")[0], False)
    check("the ESP's stub finds / by its UUID",
          run("head -1 /boot/efi/EFI/debian/grub.cfg")[0],
          "search.fs_uuid %s root hd0,gpt1 \n" % fs.ROOT_UUID)
    check("fstab is the image's, PARTUUIDs and growfs",
          run("head -1 /etc/fstab")[0],
          "PARTUUID=%s / ext4 rw,discard,errors=remount-ro,x-systemd.growfs "
          "0 1\n" % part)
    check("grub.d says so", run("cat /etc/default/grub.d/10_cloud.cfg")[0],
          "# Use PARTUUID instead of UUID for root=\n"
          "GRUB_DISABLE_LINUX_UUID=true\nGRUB_DISABLE_LINUX_PARTUUID=\n")
    check("the serial console's getty runs",
          run("ps -o tty=,args= -C agetty")[0].splitlines()[-1],
          "ttyS0    /sbin/agetty -o -- \\u --noreset --noclear --keep-baud "
          "115200,57600,38400,9600 - vt220")
    check("...enabled by the generator",
          run("systemctl is-enabled serial-getty@ttyS0")[0],
          "enabled-runtime\n")
    check("...in its escaped slice",
          run("cat /proc/447/cgroup")[0],
          "0::/system.slice/system-serial\\x2dgetty.slice/"
          "serial-getty@ttyS0.service\n")
    check("growfs ran", run("systemctl is-active systemd-growfs-root")[0],
          "active\n")
    units = run("systemctl list-units --all --no-legend --plain")[0]
    check("the ESP's and the data disk's fsck units",
          len(re.findall(r"^systemd-fsck@dev-disk-by\S+\s+loaded\s+active"
                         r"\s+exited", units, re.M)), 2)

    # -- the boot journal (batch 46)
    j = run("journalctl -b --no-pager")[0]
    check("oneshots finish", "Finished systemd-sysctl.service - Apply Kernel "
          "Variables." in j, True)
    check("an alias is not started on its own",
          ("Started sshd.service" in j, "Started mysql.service" in j),
          (False, False))
    check("a simple service has no Starting line",
          "Starting cron.service" in j, False)
    check("a notify one does", "Starting ssh.service" in j, True)

    # -- /run/systemd, devices (batches 47-52)
    rs = run("ls /run/systemd")[0].split()
    check("/run/systemd has the guest's entries",
          [x for x in ("inaccessible", "io.systemd.Credentials", "netif",
                       "notify", "propagate", "resolve", "units", "userdb")
           if x not in rs], [])
    check("the fstab generator's root mount",
          "Where=/\nType=ext4\nOptions=rw,discard,errors=remount-ro,"
          "x-systemd.growfs\n" in run("cat /run/systemd/generator/-.mount")[0],
          True)
    check("eth0's networkd state names its lease",
          "DHCP_LEASE=/run/systemd/netif/leases/2\n"
          in run("cat /run/systemd/netif/links/2")[0], True)
    check("the CD-ROM is the AHCI DVD-ROM udev names",
          run("readlink /dev/disk/by-id/ata-QEMU_DVD-ROM_QM00003 /dev/cdrom")
          [0], "../../sr0\nsr0\n")
    check("a partition's udev 257 links",
          run("readlink /dev/disk/by-diskseq/1-part1 "
              "/dev/disk/by-path/pci-0000:00:05.0-scsi-0:0:0:0-part/"
              "by-partnum/15")[0], "../../sda1\n../../../../sda15\n")
    check("lsblk -S, as measured",
          run("lsblk -S")[0].splitlines()[2],
          "sr0  2:0:0:0    rom  QEMU     QEMU DVD-ROM  2.5+ QM00003     ata")
    dev = run("systemctl list-units --type=device --no-legend --plain")[0]
    check("device units: the disk, its sysfs twin, the port, eth0",
          [u for u in ("dev-sda.device", "dev-ttyS0.device",
                       "dev-virtio\\x2dports-org.qemu.guest_agent.0.device",
                       "sys-subsystem-net-devices-eth0.device")
           if not re.search(r"(?m)^%s\s+loaded\s+active\s+plugged" %
                            re.escape(u), dev)], [])
    check("qemu-ga holds its port", "/dev/vport3p1" in run(
        "ls -l /proc/490/fd")[0], True)
    check("a device follows its sysfs unit",
          run("systemctl status dev-sda.device")[0].split("\n")[1].startswith(
              "    Follows: unit currently follows state of sys-devices-"),
          True)
    check("a month-old start reads in months",
          re.search(r"; \d+ months? \d+ days? ago",
                    run("systemctl status ssh")[0]) is not None, True)
    check("targets are just active",
          run("systemctl status multi-user.target")[0].split("\n")[2]
          .startswith("     Active: active since "), True)
    check("the default target is the one default.target names",
          (run("systemctl get-default")[0],
           run("readlink /usr/lib/systemd/system/default.target")[0]),
          ("graphical.target\n", "graphical.target\n"))

    print("dpkgdbtest: %d checks, %d failed" % (len(CHECKS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
