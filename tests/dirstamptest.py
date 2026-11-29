#!/usr/bin/env python3
"""A directory's timestamps move when its entries change.

They did not here, so a crontab installed a minute ago sat in a spool
directory whose mtime was four months old:

    -rw------- 1 root crontab  225 Oct  6 15:29 root
    drwx-wx--T 2 root crontab 4096 May 28 13:24 .

`ls -lt`, `ls -lat` and `find -newer` all read that number, and it is how
anyone -- an attacker checking whether their persistence stuck, or a
responder asking what changed -- looks for recent activity. A box where
the parent never moves answers "nothing has been touched since May"
while holding a file written this minute.

Measured in debian:trixie on ext4, one second between steps:

| operation                   | the directory's mtime/ctime |
|-----------------------------|-----------------------------|
| create a file               | **moves**                   |
| write to an existing file   | unchanged                   |
| touch an existing file      | unchanged                   |
| chmod a file                | unchanged                   |
| unlink                      | **moves**                   |
| mkdir                       | **moves**                   |
| rmdir                       | **moves**                   |
| rename within the directory | **moves**                   |
| symlink                     | **moves**                   |
| write into a subdirectory   | the subdirectory, not it    |

mtime and ctime stay equal through all of it, and atime never moves.

The same question asked of the seeded tree found the other half: 172
symlinks in /etc/ssl/certs were created at seed time with `now()`, so
every one of them was stamped at the moment the attacker logged in, and
`find / -mmin -5` on an idle box returned 172 certificate links nobody
had touched -- freshly on every reconnect. On a real box those are
update-ca-certificates' output and carry its run date: measured on this
host, every hash link in /etc/ssl/certs reads 2025-02-16 20:58:02 on a
machine up five days. They now carry the date of the bundle and the
extracted .crt files beside them, which one update-ca-certificates run
produced together.

And `stat -c '%.9Y'` -- the documented way to read a timestamp at
nanosecond resolution, and the one a fingerprinter uses to compare two
files -- printed `?9Y`, because the precision syntax was unparsed.
Measured against coreutils 9.7: `%.Y` is nine digits, `%.0Y` has no
separator, `%.3Y` is three, the fraction is TRUNCATED rather than
rounded (1791301041.728559518 gives .728 and 1791301041.750559608 gives
.7), the same holds for X, Z and W, and a precision on any other
specifier is an ordinary string precision -- `%.3y` is "202".
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import re
import time
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-52s %s" % (name, brief(detail)))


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


def num(x):
    """A stamp as a float, or None when the box did not print one.

    Against HEAD `stat -c '%.9Y'` answers "?9Y", and a suite has to
    report that rather than die on a ValueError.
    """
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def stamps(s, path):
    """(mtime, ctime, atime) at nanosecond resolution."""
    out = run(s, "stat -c '%%.9Y %%.9Z %%.9X' %s" % path)[0].split()
    return tuple(out) if len(out) == 3 else (None, None, None)


def t_an_entry_change_moves_the_directory():
    s = shell()
    run(s, "mkdir -p /tmp/dt/sub")
    run(s, "echo existing > /tmp/dt/keep.txt")
    moves = (("create a file", ": > /tmp/dt/new.txt", True),
             ("write to an existing file", "echo more >> /tmp/dt/keep.txt",
              False),
             ("touch an existing file", "touch /tmp/dt/keep.txt", False),
             ("chmod a file", "chmod 600 /tmp/dt/keep.txt", False),
             ("unlink", "rm /tmp/dt/new.txt", True),
             ("mkdir", "mkdir /tmp/dt/d2", True),
             ("rmdir", "rmdir /tmp/dt/d2", True),
             ("rename within the directory",
              "mv /tmp/dt/keep.txt /tmp/dt/kept.txt", True),
             ("symlink", "ln -s kept.txt /tmp/dt/l1", True),
             ("hard link", "ln /tmp/dt/kept.txt /tmp/dt/h1", True))
    for label, cmd, should in moves:
        before = stamps(s, "/tmp/dt")
        run(s, cmd)
        after = stamps(s, "/tmp/dt")
        check("%-27s %s the directory" % (label,
                                          "moves" if should else "leaves"),
              (before[0] != after[0]) == should,
              "%s -> %s" % (before[0], after[0]))
        check("%-27s ...and its ctime with it" % label,
              (before[1] != after[1]) == should,
              "%s -> %s" % (before[1], after[1]))
        eq("%-27s ...and never its atime" % label, after[2], before[2])
        eq("%-27s ...mtime and ctime stay equal" % label, after[0], after[1])


def t_a_write_into_a_subdirectory_stops_there():
    s = shell()
    run(s, "mkdir -p /tmp/ds/sub")
    before_parent = stamps(s, "/tmp/ds")
    before_sub = stamps(s, "/tmp/ds/sub")
    run(s, ": > /tmp/ds/sub/x")
    check("the subdirectory moves", stamps(s, "/tmp/ds/sub")[0]
          != before_sub[0], before_sub[0])
    eq("...and its parent does not", stamps(s, "/tmp/ds")[0],
       before_parent[0])


def t_the_crontab_spool_shows_the_install():
    """The case that found this."""
    s = shell()
    spool = "/var/spool/cron/crontabs"
    before = stamps(s, spool)
    run(s, "echo '*/5 * * * * /tmp/x.sh' | crontab -")
    after = stamps(s, spool)
    check("installing a crontab moves the spool directory",
          after[0] != before[0], "%s -> %s" % (before[0], after[0]))
    _file = stamps(s, spool + "/root")
    _a, _f = num(after[0]), num(_file[0])
    check("the directory is not older than the file it holds",
          _a is not None and _f is not None and _a >= _f - 1,
          "dir %s file %s" % (after[0], _file[0]))
    # and `ls -la` shows them in the same minute
    rows = run(s, "ls -la %s" % spool)[0].split("\n")
    dot = [r for r in rows if r.rstrip().endswith(" .")]
    rootf = [r for r in rows if r.rstrip().endswith(" root")]
    check("ls -la agrees", bool(dot) and bool(rootf), rows)
    if dot and rootf:
        eq("...on the same date", dot[0].split()[5:8],
           rootf[0].split()[5:8])
    # removing it moves the directory again
    _mid = stamps(s, spool)
    run(s, "crontab -r")
    check("crontab -r moves it too", stamps(s, spool)[0] != _mid[0],
          _mid[0])


def t_ls_lt_floats_what_the_session_touched():
    s = shell()
    run(s, "mkdir -p /srv/newdir")
    first = run(s, "ls -lt /")[0].split("\n")
    names = [l.split()[-1] for l in first if l.split() and l[0] in "dl-"]
    check("srv is at the top of ls -lt", names[:1] == ["srv"], names[:4])
    _srv, _boot = num(stamps(s, "/srv")[0]), num(stamps(s, "/boot")[0])
    check("...and / itself is not stale about it",
          _srv is not None and _boot is not None and _srv > _boot,
          (stamps(s, "/srv")[0], stamps(s, "/boot")[0]))


def t_a_fresh_session_has_nothing_freshly_stamped():
    """No part of the SEEDED tree carries the session's own clock.

    The volatile surfaces are expected to: /dev and /run are tmpfs, the
    logs under /var/log are written by the box as it runs (a gate run
    caught /var/log/syslog, which is exactly the kind of file that
    should be moving), and sysfs really does report "now" -- measured on
    this host, `ls -l /sys/module/` prints the current minute on a
    machine up five days. What must NOT be fresh is anything the seed
    laid down: /etc, /usr, /root, /home, /opt, /var/lib, /var/spool.
    """
    s = shell()
    out = run(s, "find / -xdev -newermt '-10 minutes' 2>/dev/null")[0]
    paths = [p for p in out.split("\n") if p]
    # ...and what the box's own timers rewrite on their schedule (VM 940,
    # batch 79): systemd's stamp for each Persistent timer, timesyncd's
    # clock file, apt's periodic stamps and dpkg's database after an
    # unattended run, logrotate's state, dpkg-db-backup's copies, man-db's
    # cache. phpsessionclean fires at :09 and :39, so its stamp is inside
    # any ten-minute window a third of the time -- this check failed on
    # whenever the gate happened to run, not on what the seed did.
    # /root/backup.sql is the nightly dump's (/etc/cron.d/p2p-backup, 03:17):
    # a CI run of over two hours spanning 03:17 found it fresh, as it is.
    volatile = ("/proc", "/sys", "/dev", "/run", "/var/log",
                "/var/lib/systemd/timers", "/var/lib/systemd/timesync",
                "/var/lib/apt", "/var/lib/dpkg", "/var/lib/logrotate",
                "/var/backups", "/var/cache/man", "/root/backup.sql")
    stale = sorted(p for p in paths if not p.startswith(volatile))
    eq("no part of the seeded tree is stamped at login", stale[:6], [])
    check("...and the volatile surfaces are", len(paths) >= 3, paths[:8])
    # the specific case: /etc is seeded, so none of it may be fresh
    etc = run(s, "find /etc -newermt '-10 minutes' 2>/dev/null")[0]
    eq("none of /etc is freshly stamped",
       sorted(p for p in etc.split("\n") if p)[:6], [])


def t_the_certificate_links_carry_their_bundles_date():
    """One update-ca-certificates run in the image build: the links
    within a second of each other, the bundle written after them; the
    .crt files keep their .deb's whole second (VM 940: links 04:56:34,
    bundle 04:56:54, .crt 2026-10-21 15:37:59)."""
    s = shell()
    bundle = stamps(s, "/etc/ssl/certs/ca-certificates.crt")[0]
    links = run(s, "ls /etc/ssl/certs/")[0].split()
    hashed = [n for n in links if re.match(r"^[0-9a-f]{8}\.\d$", n)]
    check("the hash links exist", len(hashed) == 148, len(hashed))
    sample = hashed[:12] + [n for n in links if n.endswith(".pem")][:12]
    st = [num(stamps(s, "/etc/ssl/certs/" + n)[0]) for n in sample]
    check("the links were made in one run",
          None not in st and max(st) - min(st) < 2, st[:4])
    # The bundle is the last update-ca-certificates run's: the image's,
    # right after the links -- or, when an unattended run has upgraded
    # ca-certificates since (20250419+deb13u1 dropped two roots), that
    # run's postinst, which leaves the unchanged links alone.
    _up = [l for l in run(s, "zcat -f /var/log/dpkg.log*")[0].splitlines()
           if " upgrade ca-certificates:" in l]
    _ut = (time.mktime(time.strptime(max(_up)[:19], "%Y-%m-%d %H:%M:%S"))
           if _up else None)
    check("...before the bundle it ends with",
          None not in st and num(bundle) is not None
          and 0 < num(bundle) - (_ut or max(st)) < 60
          and num(bundle) > max(st), (bundle, max(st or [0]), _ut))
    crt = stamps(s, "/usr/share/ca-certificates/mozilla/ACCVRAIZ1.crt")[0]
    check("an extracted .crt keeps its .deb's whole second",
          crt is not None and crt.endswith(".000000000") and
          num(crt) < num(bundle), crt)
    # and it is not the session's clock
    now = run(s, "date +%s")[0].strip()
    _b, _n = num(bundle), num(now)
    check("which is not now",
          _b is not None and _n is not None and abs(_b - _n) > 3600,
          "%s vs %s" % (bundle, now))


def t_stat_reads_a_timestamp_at_nanosecond_resolution():
    s = shell()
    run(s, ": > /tmp/st1")
    nine = run(s, "stat -c '%.9Y' /tmp/st1")[0].strip()
    check("%.9Y is seconds.nanoseconds",
          bool(re.match(r"^\d{10}\.\d{9}$", nine)), nine)
    eq("%.Y is the same nine digits",
       run(s, "stat -c '%.Y' /tmp/st1")[0].strip(), nine)
    _parts = nine.split(".")
    _sec = _parts[0]
    _frac = _parts[1] if len(_parts) > 1 else ""
    eq("%.0Y has no separator", run(s, "stat -c '%.0Y' /tmp/st1")[0].strip(),
       _sec)
    eq("%Y is the same whole number",
       run(s, "stat -c '%Y' /tmp/st1")[0].strip(), _sec)
    for prec in (1, 3, 6):
        eq("%%.%dY truncates, it does not round" % prec,
           run(s, "stat -c '%%.%dY' /tmp/st1" % prec)[0].strip(),
           _sec + "." + _frac[:prec] if _frac else _sec)
    for spec in ("Z", "X", "W"):
        v = run(s, "stat -c '%%.9%s' /tmp/st1" % spec)[0].strip()
        check("%%.9%s is nine digits too" % spec,
              bool(re.match(r"^\d+\.\d{9}$", v)), v)
    eq("a precision on a string specifier is a string precision",
       run(s, "stat -c '%.3y' /tmp/st1")[0].strip(),
       run(s, "stat -c '%y' /tmp/st1")[0].strip()[:3])
    eq("...and %.9n is just the name",
       run(s, "stat -c '%.9n' /tmp/st1")[0].strip(), "/tmp/st1")


TESTS = [t_an_entry_change_moves_the_directory,
         t_a_write_into_a_subdirectory_stops_there,
         t_the_crontab_spool_shows_the_install,
         t_ls_lt_floats_what_the_session_touched,
         t_a_fresh_session_has_nothing_freshly_stamped,
         t_the_certificate_links_carry_their_bundles_date,
         t_stat_reads_a_timestamp_at_nanosecond_resolution]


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
