#!/usr/bin/env python3
"""sysfs has the trees every Linux box has: /sys/dev, /sys/power, a full /sys/kernel.

`ls /sys` listed nine entries where trixie lists eleven -- no /sys/dev (the
links that turn a device number into its sysfs path) and no /sys/power --
/sys/kernel had 5 entries against a 6.12 kernel's ~30, and each cpuN had 5
where trixie has 12 (F101 F102). /sys/dev is derived from the `dev` files,
so it cannot disagree with /sys/block; every new link lands somewhere.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.42")
s.exec_mode = True
eq("/sys lists dev and power", [x for x in s.run("ls /sys").split()
                                if x in ("dev", "power")], ["dev", "power"])
majmin = s.run("cat /sys/block/sda/sda1/dev").strip()
eq("/sys/dev/block/MAJ:MIN of sda1 is sda1's directory",
   s.run("readlink -f /sys/dev/block/%s" % majmin).strip(),
   s.run("readlink -f /sys/block/sda/sda1").strip())
eq("/sys/dev/char resolves /dev/null's number",
   s.run("cat /sys/dev/char/1:3/dev").strip(), "1:3")
eq("/sys/power/state", s.run("cat /sys/power/state"), "freeze mem disk\n")
kern = s.run("ls /sys/kernel").split()
for want in ("kexec_loaded", "rcu_expedited", "uevent_seqnum", "vmcoreinfo",
             "reboot", "slab", "notes", "mm", "security"):
    eq("/sys/kernel has %s" % want, want in kern, True)
cpu1 = s.run("ls /sys/devices/system/cpu/cpu1").split()
eq("cpu1 has trixie's twelve entries", cpu1,
   ["cache", "cpu_capacity", "crash_notes", "crash_notes_size", "driver",
    "firmware_node", "hotplug", "node0", "online", "power", "subsystem",
    "topology", "uevent"])
eq("...and cpu0 the same without online",
   "online" in s.run("ls /sys/devices/system/cpu/cpu0").split(), False)
eq("cpuN's driver is processor, on the cpu bus",
   s.run("basename $(readlink -f /sys/devices/system/cpu/cpu5/driver)"),
   "processor\n")
eq("its firmware node is an ACPI processor",
   s.run("cat /sys/devices/system/cpu/cpu5/firmware_node/hid"),
   "ACPI0007\n")
dangling = s.run("for l in $(find /sys/dev /sys/bus/cpu "
                 "/sys/devices/system/cpu/cpu7 -maxdepth 2 -type l); do "
                 "[ -e \"$l\" ] || echo $l; done")
eq("no new link dangles", dangling, "")

print("   sysfsextra: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
