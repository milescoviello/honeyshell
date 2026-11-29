#!/usr/bin/env python3
"""Installed cron jobs run when they come due, as cron would run them.

cron -f is in the process table and its unit is active, yet a
`* * * * * echo x > /tmp/mark` installed with crontab(1) never wrote the
mark -- the way an attacker checks a persistence install, and it said cron
was dead (F60). Jobs now run at the first command after they come due:
user crontabs, and lines added to /etc/crontab and /etc/cron.d; once per
due window, as their user, under /bin/sh, with output kept out of the
session and sleeps skipped. A URL a job fetches is fetched once per box,
never once a minute. A stopped or killed cron runs nothing.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys
import time

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F  # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


def box():
    fs = F.VFS()
    fetched = []
    s = F.Shell(fs, download=lambda url: fetched.append(url) or None)
    s.exec_mode = True
    return fs, s, fetched


def age(fs, path, secs=130):
    """Pretend the install happened `secs` ago and nothing ran since."""
    fs.nodes[path].mtime -= secs
    fs._cron_last = time.time() - secs


fs, s, _f = box()
s.run("echo '* * * * * /bin/echo fired67 > /tmp/cronmark67' | crontab -")
eq("before a minute passes nothing has run",
   s.run("cat /tmp/cronmark67 2>/dev/null; echo rc=$?"), "rc=1\n")
age(fs, "/var/spool/cron/crontabs/root")
eq("after a minute boundary the job has run",
   s.run("cat /tmp/cronmark67"), "fired67\n")
eq("...and its output never reached the session",
   s.run("echo next"), "next\n")

fs, s, _f = box()
s.run("echo '* * * * * root echo sys > /tmp/sysmark' >> /etc/crontab")
age(fs, "/etc/crontab")
eq("a line added to /etc/crontab runs as its user",
   s.run("cat /tmp/sysmark"), "sys\n")

fs, s, _f = box()
s.run("printf '* * * * * id -un > /tmp/who\\n' > /etc/cron.d/x")
age(fs, "/etc/cron.d/x")
eq("/etc/cron.d without a user field is not a job",
   s.run("cat /tmp/who 2>&1 | head -1"),
   "cat: /tmp/who: No such file or directory\n")

fs, s, _f = box()
s.run("echo '* * * * * id -un > /tmp/who' | crontab -u deploy -")
age(fs, "/var/spool/cron/crontabs/deploy")
eq("a user's crontab runs as that user", s.run("cat /tmp/who"), "deploy\n")

fs, s, _f = box()
s.run("echo '@hourly echo h > /tmp/h' | crontab -")
age(fs, "/var/spool/cron/crontabs/root", 3700)
eq("@hourly runs once an hour has turned", s.run("cat /tmp/h"), "h\n")

fs, s, _f = box()
s.run("echo '* * * * * echo m > /tmp/m' | crontab -; systemctl stop cron")
age(fs, "/var/spool/cron/crontabs/root")
eq("a stopped cron runs nothing", s.run("ls /tmp/m 2>&1 | wc -l"), "1\n")
eq("...the miss is the real error",
   s.run("ls /tmp/m 2>&1"),
   "ls: cannot access '/tmp/m': No such file or directory\n")

fs, s, fetched = box()
s.run("echo '* * * * * wget -q -O /tmp/p http://203.0.113.9/p' | crontab -")
for _ in range(3):
    age(fs, "/var/spool/cron/crontabs/root", 130)
    s.run("true")
eq("a job's URL is fetched once per box, not every minute",
   fetched.count("http://203.0.113.9/p"), 1)

fs, s, _f = box()
s.run("echo '* * * * * sleep 300; echo s > /tmp/s' | crontab -")
age(fs, "/var/spool/cron/crontabs/root")
t0 = time.time()
out = s.run("cat /tmp/s")
eq("a job's sleep does not hold up the session",
   (out, time.time() - t0 < 5), ("s\n", True))

print("   cronrun: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
