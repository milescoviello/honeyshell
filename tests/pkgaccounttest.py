#!/usr/bin/env python3
"""The package accounts are trixie's, as the guest has them.

/etc/passwd carried bookworm's shapes -- "MySQL Server,,," on a MariaDB
box, systemd users homed in /run/systemd with ",,," GECOS, sshd at 104 --
and /etc/group an `ssh` group no trixie package creates (F79). The rows
are now VM 940's (measured by miles-23): systemd-sysusers' ids counting
down from 998, adduser's up from 100, trixie's GECOS and homes, udev's
groups. Every file and process that names one of these owners follows.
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


s = F.Shell(F.VFS(), peer="198.51.100.55")
s.exec_mode = True

GUEST = ("systemd-network:x:998:998:systemd Network Management:/:"
         "/usr/sbin/nologin\n"
         "systemd-timesync:x:997:997:systemd Time Synchronization:/:"
         "/usr/sbin/nologin\n"
         "uuidd:x:101:101::/run/uuidd:/usr/sbin/nologin\n"
         "messagebus:x:996:996:System Message Bus:/nonexistent:"
         "/usr/sbin/nologin\n"
         "systemd-resolve:x:990:990:systemd Resolver:/:/usr/sbin/nologin\n"
         "sshd:x:989:65534:sshd user:/run/sshd:/usr/sbin/nologin\n"
         "mysql:x:103:104:MariaDB Server:/nonexistent:/bin/false\n")
eq("the package accounts are the guest's, in its order",
   s.run("grep -E '^(systemd-|uuidd|messagebus|sshd|mysql)' /etc/passwd"),
   GUEST)
eq("the package groups too",
   s.run("awk -F: '$3>=100 && $3<1000 || $3>=900 && $3<1000' /etc/group"
         " | cut -d: -f1,3 | tr '\\n' ' '"),
   "users:100 systemd-journal:999 systemd-network:998 systemd-timesync:997 "
   "uuidd:101 messagebus:996 tcpdump:102 input:995 sgx:994 clock:993 "
   "kvm:992 render:991 systemd-resolve:990 _ssh:103 polkitd:988 "
   "crontab:987 mysql:104 prometheus:120 ")
eq("no `ssh` group", s.run("getent group ssh; echo rc=$?"), "rc=2\n")
eq("no ,,, GECOS on a package account",
   s.run("awk -F: '$3<1000 && $5 ~ /,,,/' /etc/passwd"), "")
eq("sysusers' shadow shape",
   s.run("grep -E '^(systemd-network|messagebus|sshd|mysql):' /etc/shadow"
         " | cut -d: -f1,4-"),
   "mysql::::::\nmessagebus::::::\nsystemd-network:::::1:\nsshd::::::\n")
eq("no two accounts share a uid",
   s.run("cut -d: -f3 /etc/passwd | sort | uniq -d"), "")
eq("pwck and grpck find no unknown groups",
   [ln for ln in s.run("pwck -r 2>&1; grpck -r 2>&1").splitlines()
    if "group" in ln and "does not exist" in ln], [])
for path, owner in (("/run/mysqld/mysqld.pid", "mysql:mysql"),
                    ("/run/mysqld", "mysql:root"),
                    ("/var/lib/mysql", "mysql:mysql"),
                    ("/var/log/journal", "root:systemd-journal"),
                    ("/usr/bin/crontab", "root:crontab"),
                    ("/run/uuidd", "uuidd:uuidd"),
                    ("/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
                     "root:messagebus")):
    eq("%s is %s" % (path, owner), s.run("stat -c %%U:%%G %s" % path).strip(),
       owner)
eq("ps and passwd agree on mariadbd's owner",
   s.run("ps -o user=,uid= -p $(pgrep -f /usr/sbin/mariadbd | head -1)")
   .split(), ["mysql", "103"])
eq("a crontab is installed root:crontab",
   s.run("echo '* * * * * true' | crontab -; "
         "stat -c %G /var/spool/cron/crontabs/root"), "crontab\n")

print("   pkgaccount: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
