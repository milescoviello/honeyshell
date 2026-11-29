#!/usr/bin/env python3
"""journald looks like it runs: its sockets, their owners, and journal files file(1) knows.

/run/systemd/journal held only `stdout`, ss -x had no journald row but that
one and no owner on any unix row, /dev/log did not exist, and `file` called
every journal "data" (F146). Measured with journald started inside
hp-test: dev-log, io.systemd.journal, seqnum (24 bytes), socket and stdout;
u_dgr UNCONN rows for dev-log and socket; owners in ss's Process column;
and file(1)'s "Journal file, <date>, online, keyed hash siphash24,
compressed zstd, compact, header size 0x110, entries 0x.." line.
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


s = F.Shell(F.VFS(), peer="198.51.100.77")
s.exec_mode = True
run = s.run

eq("/run/systemd/journal has journald's five",
   [(l.split()[0], l.split()[-1]) for l in run(
       "ls -l /run/systemd/journal").splitlines()[1:]],
   [("srw-rw-rw-", "dev-log"), ("srw-------", "io.systemd.journal"),
    ("-rw-r--r--", "seqnum"), ("srw-rw-rw-", "socket"),
    ("srw-rw-rw-", "stdout")])
eq("seqnum is 24 bytes", run("stat -c %s /run/systemd/journal/seqnum"),
   "24\n")
eq("/dev/log is journald's dev-log", run("readlink /dev/log"),
   "/run/systemd/journal/dev-log\n")
ss = run("ss -xlnp")
eq("dev-log and socket are unconnected datagram sockets",
   sorted(re.findall(r"^u_dgr UNCONN .*?(/run/systemd/journal/\S+)", ss,
                     re.M)),
   ["/run/systemd/journal/dev-log", "/run/systemd/journal/socket"])
eq("io.systemd.journal listens", bool(re.search(
    r"^u_str LISTEN .*/run/systemd/journal/io.systemd.journal ", ss, re.M)),
   True)
row = next(l for l in ss.splitlines() if "/run/systemd/journal/stdout " in l)
eq("ss names the owners, newest pid first", row.split()[-1],
   'users:(("systemd-journal",pid=194,fd=4),("systemd",pid=1,fd=25))')
eq("...and /proc agrees with it", run("readlink /proc/194/fd/4"),
   "socket:[15990]\n")
php = next(l for l in ss.splitlines() if "php8.4-fpm.sock" in l)
eq("php-fpm's workers hold the pool socket on fd 0",
   (php.split()[-1].count('"php-fpm8.4"'), run("readlink /proc/661/fd/0")),
   (3, "socket:[19204]\n"))
eq("no owner column without -p", "users:" in run("ss -xln"), False)
eq("the datagram sockets are St 01 in /proc/net/unix",
   [l.split()[5] for l in run("grep journal/ /proc/net/unix").splitlines()
    if l.endswith(("dev-log", "/socket"))], ["01", "01"])
desc = run("file -b /var/log/journal/*/system.journal")
eq("file(1) reads the journal header", bool(re.match(
    r"Journal file, \w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4}, online, keyed "
    r"hash siphash24, compressed zstd, compact, header size 0x110, entries "
    r"0x[0-9a-f]+\n$", desc)), True)
eq("...and an archived one says so", "archived" in run(
    "file -b /var/log/journal/*/system@*-*-*.journal | head -1"), True)
eq("/proc/<pid> carries the process's own group",
   run("stat -c '%U %G' /proc/884"), "mysql mysql\n")

print("   journaldfoot: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
