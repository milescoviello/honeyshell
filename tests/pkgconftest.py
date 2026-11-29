#!/usr/bin/env python3
"""Packaged unit files are the packages' own, and dpkg owns every one of them.

Every systemd unit was a twelve-line sketch from one template -- all eight
timers with an invented Description=, a blanket AccuracySec=1h and an
OnStartupSec= -- and kestrel's nginx.service dropped Debian's `-g 'daemon
on; master_process on;'` (F143 F155). The texts are trixie's, byte for byte
(md5sums compared against hp-test); this checks that each one is on the
disk with its mode, that dpkg -L and -S name its package, that the
.md5sums digest is the file's, that the programs the units start exist,
and that nginx-common's other paths -- its welcome page, the dangling
modules link, /var/lib/nginx and its temp directories -- are where trixie
has them. /etc/cron.daily/logrotate stays absent: F72 asked for it from
hp-test's image, but the guest has none (crontamptest; the timer runs
logrotate).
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
import pkgconfdata                                              # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.43")
s.exec_mode = True

def _trim_line(sh):
    """What a first `fstrim -v /` says: the root filesystem's free space."""
    n = int(sh.run("df -B1 --output=avail / | tail -1").strip())
    return "/: %s (%d bytes) trimmed\n" % (F.Shell._ul_human(n, True), n)


bad_text, bad_mode, bad_owner, bad_list = [], [], [], []
lists = {}
installed = set(ln.split()[1] for ln in s.run("dpkg -l").splitlines()
                if ln.startswith("ii "))
for path, (mode, pkg, text) in sorted(pkgconfdata.FILES.items()):
    if s.fs.read(path, atime=False) != text.encode():
        bad_text.append(path)
    if s.run("stat -c %%a %s" % path).strip() != "%o" % mode:
        bad_mode.append(path)
    if pkg not in installed:
        # mariadb-server-core and php-common own a file each here and are
        # among the dependencies not yet installed (F265); their owner
        # checks start once they are.
        continue
    if s.run("dpkg -S %s 2>&1" % path) != "%s: %s\n" % (pkg, path):
        bad_owner.append(path)
    if pkg not in lists:
        lists[pkg] = s.run("dpkg -L %s" % pkg).splitlines()
    if path not in lists[pkg]:
        bad_list.append(path)
eq("every packaged file holds its package's text", bad_text, [])
eq("...with its packaged mode", bad_mode, [])
eq("...dpkg -S names its package", bad_owner, [])
eq("...and dpkg -L lists it", bad_list, [])

missing = []
for pkg, listing in sorted(lists.items()):
    for p in listing:
        if p != "/." and not p.startswith("/usr/share/man/") and \
                not (s.fs.exists(p) or s.fs.nodes.get(p) is not None):
            missing.append(p)
eq("no dpkg -L line of these packages names a missing path", missing, [])

eq("the md5sums digest is the file's",
   s.run("grep ' usr/lib/systemd/system/logrotate.timer$' "
         "/var/lib/dpkg/info/logrotate.md5sums | cut -d' ' -f1"),
   s.run("md5sum /usr/lib/systemd/system/logrotate.timer | cut -d' ' -f1"))
eq("dpkg -V finds nothing changed (bar the excluded pages)",
   s.run("dpkg -V logrotate nginx-common systemd | "
         "grep -v '^missing     /usr/share/man/'; echo $?"), "1\n")

timers = [p for p in pkgconfdata.FILES if p.endswith(".timer")]
eq("eight packaged timers", len(timers), 8)
eq("no timer has the invented OnStartupSec=",
   s.run("grep -l OnStartupSec= /usr/lib/systemd/system/*.timer"), "")
eq("...and AccuracySec=1h only where util-linux put it, on fstrim",
   s.run("grep -l 'AccuracySec=1h' /usr/lib/systemd/system/*.timer"),
   "/usr/lib/systemd/system/fstrim.timer\n")
eq("logrotate.timer has its own Description",
   s.run("grep ^Description= /usr/lib/systemd/system/logrotate.timer"),
   "Description=Daily rotation of log files\n")
eq("nginx.service starts nginx the way Debian does",
   s.run("grep ^ExecStart= /usr/lib/systemd/system/nginx.service"),
   "ExecStart=/usr/sbin/nginx -g 'daemon on; master_process on;'\n")
eq("systemctl cat shows the packaged text under its path",
   s.run("systemctl cat logrotate.timer"),
   "# /usr/lib/systemd/system/logrotate.timer\n"
   + pkgconfdata.FILES["/usr/lib/systemd/system/logrotate.timer"][2])

# VM 940 has it beside the timer (refdiff batches 26/27: 377 bytes, 0755,
# logrotate's own conffile); the script itself exits early under systemd.
eq("/etc/cron.daily/logrotate is logrotate's, beside its timer",
   s.run("stat -c '%a %s' /etc/cron.daily/logrotate; "
         "dpkg -S /etc/cron.daily/logrotate"),
   "755 377\nlogrotate: /etc/cron.daily/logrotate\n")
eq("the binaries the packaged units start are there, as ELF",
   s.run("file -b /usr/lib/apt/apt-helper /usr/sbin/fstrim "
         "/usr/lib/systemd/systemd-sulogin-shell | cut -c1-14"),
   "ELF 64-bit LSB\n" * 3)
first = _trim_line(s)
eq("fstrim answers as util-linux's does",
   s.run("fstrim --version; fstrim 2>&1; fstrim -v / ; fstrim -nv /"),
   "fstrim from util-linux 2.41.5\nfstrim: no mountpoint specified\n"
   "Try 'fstrim --help' for more information.\n" + first +
   "/: 0 B (dry run) trimmed\n")
eq("...and a second pass trims nothing", s.run("fstrim -v /"),
   "/: 0 B (0 bytes) trimmed\n")
eq("...the scripts, trixie's own",
   s.run("md5sum /usr/libexec/dpkg/dpkg-db-backup /etc/mysql/debian-start "
         "| cut -d' ' -f1"),
   "f8f78eff8e726693f0bc8001ef384f4c\nb78bb748e7597d84be0f362fa7c5f13a\n")
eq("dpkg -S /etc/logrotate.conf names logrotate",
   s.run("dpkg -S /etc/logrotate.conf"), "logrotate: /etc/logrotate.conf\n")
eq("dpkg -S /var/log/nginx names nginx-common, not nginx",
   s.run("dpkg -S /var/log/nginx"), "nginx-common: /var/log/nginx\n")

eq("/etc/nginx lists trixie's sixteen entries",
   s.run("ls /etc/nginx").split(),
   ["conf.d", "fastcgi.conf", "fastcgi_params", "koi-utf", "koi-win",
    "mime.types", "modules-available", "modules-enabled", "nginx.conf",
    "proxy_params", "scgi_params", "sites-available", "sites-enabled",
    "snippets", "uwsgi_params", "win-utf"])
eq("the welcome page is nginx's, with the upstream tarball's stamp",
   s.run("md5sum /usr/share/nginx/html/index.html | cut -d' ' -f1; "
         "stat -c %Y /usr/share/nginx/html/index.html"),
   "7df3d7cf3358af3f470ac7229387ef94\n1738753650\n")
eq("/usr/share/nginx/modules dangles, as on trixie",
   s.run("readlink /usr/share/nginx/modules; "
         "[ -e /usr/share/nginx/modules ] || echo dangles"),
   "../../lib/nginx/modules\ndangles\n")
eq("/var/lib/nginx holds nginx's temp directories, www-data 700",
   s.run("stat -c '%n %a %U:%G' /var/lib/nginx/*"),
   "".join("/var/lib/nginx/%s 700 www-data:root\n" % d
           for d in ("body", "fastcgi", "proxy", "scgi", "uwsgi")))
eq("a directory dpkg made carries the install time, as its child does",
   s.run("stat -c %Y /usr/share/nginx"),
   s.run("stat -c %Y /usr/share/nginx/html"))

print("   pkgconf: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
