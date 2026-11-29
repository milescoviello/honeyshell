#!/usr/bin/env python3
"""The running daemons' pid files are in /run and name the pids ps shows.

There were none, though nginx.conf says `pid /run/nginx.pid;`, and php-fpm's
named 645 beside a master at 660, so `kill -0 $(cat /run/php/php8.4-fpm.pid)`
failed (F153 F154). Measured on trixie: crond.pid, crond.reboot (empty, mode
000), nginx.pid and sshd.pid 644 root, /run/mysqld owned mysql:root holding
mysqld.pid 660 mysql:mysql, /run/faillock with root's tally, and no
/run/nginx directory at all.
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


s = F.Shell(F.VFS(), peer="198.51.100.41")
s.exec_mode = True


def pgrep(pattern):
    return s.run("pgrep -f '%s' | head -1" % pattern).strip()


for path, pattern in (("/run/nginx.pid", "nginx: master"),
                      ("/run/php/php8.4-fpm.pid", "php-fpm: master"),
                      ("/run/crond.pid", "/usr/sbin/cron"),
                      ("/run/sshd.pid", "sshd: /usr/sbin/sshd"),
                      ("/run/mysqld/mysqld.pid", "/usr/sbin/mariadbd")):
    eq("%s names the running process" % path,
       s.run("cat %s" % path).strip(), pgrep(pattern))
eq("kill -0 on php-fpm's pid file succeeds",
   s.run("kill -0 $(cat /run/php/php8.4-fpm.pid); echo $?").strip(), "0")
eq("pid files are 644 root",
   s.run("stat -c '%a %U:%G' /run/nginx.pid /run/sshd.pid /run/crond.pid"),
   "644 root:root\n" * 3)
eq("crond.reboot is empty and mode 000",
   s.run("stat -c '%a %s' /run/crond.reboot"), "0 0\n")
eq("/run/mysqld is mysql:root", s.run("stat -c '%U:%G' /run/mysqld"),
   "mysql:root\n")
eq("mysqld.pid is 660 mysql:mysql",
   s.run("stat -c '%a %U:%G' /run/mysqld/mysqld.pid"), "660 mysql:mysql\n")
eq("/run/faillock holds root's tally", s.run("ls /run/faillock"), "root\n")
eq("there is no /run/nginx directory",
   s.run("ls -d /run/nginx 2>&1"),
   "ls: cannot access '/run/nginx': No such file or directory\n")

print("   pidfile: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
