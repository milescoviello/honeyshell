#!/usr/bin/env python3
"""An admin logged in right now, and the files the box's setup made.

An admin's login used to exist only once it was over: auth.log had its
lines as they happened while `w`, `who`, `last`, ps, loginctl and ss
showed nobody, so the box was never attended and an "Accepted publickey"
in auth.log named a login nothing else could see. And the files the
box's own setup wrote -- the fstab, the site config, wp-config -- were
dated a day before the first boot on record, a day with no login, no
dpkg run and nothing in any history, with 290 more on it and a dozen
other such days besides. These are the ways the two used to show.

Usage:  python3 tests/adminlivetest.py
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
import time

TMP = tempfile.mkdtemp(prefix="adminlive-")
os.environ.update(HONEY_LOG_DIR=TMP, HONEY_DOWNLOAD_DIR=TMP + "/dl",
                  HONEY_SSHDLOG=TMP + "/sshdlog",
                  HONEY_LOGIND_SEQ=TMP + "/logind_seq")
os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                     # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append("%s\n      got  %r\n      want %r" % (name, got, want))


REAL = time.time
NOW0 = REAL()
TL = F.admin_timeline()


def at(t):
    """Move the box's clock to t."""
    delta = t - NOW0
    F.time.time = lambda: REAL() + delta


def shell(vfs, user="root"):
    s = F.Shell(vfs=vfs, log=lambda **k: None, download=lambda u: None,
                store=lambda *a, **k: None, user=user,
                peer="198.51.100.23", peer_port=40888)
    return s


def run(s, cmd):
    s._err = []
    return s.run(cmd) or ""


# A root errand ahead of us, long enough to look at, with an su in it.
root_s = next(s for s in TL if s.t_in > NOW0 + 3600 and s.user == "root"
              and s.kind == "normal" and s.su and len(s.cmds) > 5)
su_in, su_out, su_tgt = root_s.su[0]
at(su_in + min(5.0, (su_out - su_in) / 2))
V = F.VFS()
me = shell(V)
view = me._admin_view()
check("the admin is under way", [v["s"].t_in for v in view], [root_s.t_in])
adm = view[0]
P = F.session_sshd_pid(adm["n"])

# ---- who's on
w = run(me, "w")
check("`w` counts two users", " 2 users," in w.splitlines()[0], True)
row = next((l for l in w.splitlines() if root_s.host in l), "")
check("...the admin's row is on their pty", row.split()[1:2], [adm["tty"]])
check("...and the visitor is on another", me.tty_name != adm["tty"], True)
check("`who` lists both", len(run(me, "who").splitlines()), 2)
check("`users` names root twice", run(me, "users").split(), ["root", "root"])
last = run(me, "last -n 5")
check("`last` has the admin still logged in",
      any(root_s.host in l and "still logged in" in l
          for l in last.splitlines()), True)

# ---- the processes, the session and the connection are one login
ps = run(me, "ps -eo pid,ppid,user,tty,args")
check("ps has the admin's monitor at auth.log's pid",
      bool(re.search(r"^\s*%d\s+%d\s+root\s+\?\s+sshd-session: root \[priv\]"
                     % (P, F.SSHD_PID), ps, re.M)), True)
check("...its session child on the admin's pty",
      bool(re.search(r"^\s*%d\s+%d\s+.*sshd-session: root@%s"
                     % (P + 1, P, adm["tty"]), ps, re.M)), True)
check("...the shell under it",
      bool(re.search(r"^\s*%d\s+%d\s+root\s+%s\s+-bash"
                     % (P + 2, P + 1, adm["tty"]), ps, re.M)), True)
check("...and the `su -` with the shell it runs",
      bool(re.search(r"su - %s" % su_tgt, ps))
      and bool(re.search(r"^\s*\d+\s+\d+\s+%s\s+%s\s+-bash" % (su_tgt,
                         adm["tty"]), ps, re.M)), True)
auth = run(me, "cat /var/log/auth.log")
check("su's pid in auth.log is the one ps shows",
      re.search(r"su\[(\d+)\]: \(to %s\)" % su_tgt, auth).group(1)
      in ps.split(), True)
check("one user manager for root, the admin's (the visitor joined it)",
      len(re.findall(r"/usr/lib/systemd/systemd --user", ps)), 1)
check("...the one auth.log's (systemd) line started",
      bool(re.search(r"^\s*%d\s+1\s+root\s+\?\s+/usr/lib/systemd/systemd "
                     r"--user" % (P + 4), ps, re.M)), True)
lc = run(me, "loginctl")
ids = [l.split()[0] for l in lc.splitlines()[1:] if l.strip()
       and l.split()[0].isdigit() and "listed" not in l]
check("loginctl: the admin's session and its manager, and the visitor's",
      sorted(ids), sorted([str(adm["n"]), str(adm["n"] + 1),
                           str(me.logind_session)]))
check("...numbered in the order they logged in",
      adm["n"] < me.logind_session, True)
check("the admin's `New session N` is the number loginctl shows",
      ("New session %d of user root." % adm["n"]) in auth, True)
ss = run(me, "ss -tnp")
check("ss has the admin's connection, held by its monitor",
      bool(re.search(r"%s:%d\s.*sshd-session\",pid=%d"
                     % (re.escape(root_s.host), root_s.port, P), ss)), True)
check("/dev has the admin's pty", ("/dev/" + adm["tty"]) in V.nodes, True)
check("/proc has the admin's shell",
      "/proc/%d/status" % (P + 2) in V.nodes or bool(
          run(me, "cat /proc/%d/status" % (P + 2))), True)

# ---- and when they log out, they are gone everywhere
at(root_s.t_out + 30)
run(me, "true")
check("after the logout `w` has the visitor alone",
      " 1 user," in run(me, "w").splitlines()[0], True)
check("...loginctl has the visitor's session and the manager it kept up",
      sorted(l.split()[0] for l in run(me, "loginctl").splitlines()[1:]
             if l.strip() and l.split()[0].isdigit() and "listed" not in l),
      sorted([str(adm["n"] + 1), str(me.logind_session)]))
check("...ps has no admin shell", ("%d " % (P + 2)) in
      " ".join(run(me, "ps -eo pid").split()) + " ", False)
last = run(me, "last -n 5")
check("...and `last` has their logout",
      any(root_s.host in l and "still logged in" not in l
          and time.strftime("%H:%M", time.localtime(root_s.t_out)) in l
          for l in last.splitlines()), True)
check("the session ended at its `exit`",
      root_s.cmds[-1][2] != "exit" or
      root_s.t_out - root_s.cmds[-1][0] < 2, True)
F.time.time = REAL

# ---- the setup's files, dated by what made them
V2 = F.VFS()
sh2 = shell(V2)
prov = next(s for s in TL if s.kind == "provision")
hist = run(sh2, "cat /root/.bash_history").splitlines()


def mt(path):
    n = V2.nodes.get(path)
    return n.mtime if n is not None else None


# The site and its checkout come with the WordPress and .git modules, which
# the public emulator does not ship; their files are checked where they are.
SITE = getattr(F, "wordpress", None) is not None
GIT = getattr(F, "gitbait", None) is not None
for path, cmd in (("/etc/fstab", "nano /etc/fstab"),
                  ("/etc/nginx/sites-available/default",
                   "nano /etc/nginx/sites-available/default"),
                  ("/etc/ssh/sshd_config", "nano /etc/ssh/sshd_config"),
                  ("/var/www/html/wp-config.php", "nano wp-config.php"),
                  ("/opt/scripts/backup.sh", "nano /opt/scripts/backup.sh")):
    if mt(path) is None and not SITE and path.startswith("/var/www/"):
        continue
    t = F.provision_cmd(cmd)
    check("%s is dated by the provisioning's `%s`" % (path, cmd),
          t is not None and t[0] < mt(path) <= t[1] + 1, True)
    check("...which is in root's history", cmd in hist, True)
bare = set(F.SETUP_TS - k * 86400 for k in range(0, 120)) | {
    F.SETUP_TS - 3600}
lo, hi = F.SETUP_TS - 86400 - 34201, F.SETUP_TS - 86400 + 34201
# What the boot makes is dated by the boot, and has its own check below.
# On a box that never rebooted the first boot *is* this boot, so SETUP_TS -
# 0 days is BOOT_TS and every /proc/N/task/N matched -- what CI's fresh
# container saw.
undated = sorted(p for p, n in V2.nodes.items()
                 if not p.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/",
                                      "/proc/", "/sys/", "/run/", "/dev/"))
                 and (n.mtime in bare))
check("no file carries a bare \"so many days before the first boot\"",
      undated[:5], [])
idle = sorted(p for p, n in V2.nodes.items()
              if p.startswith(("/etc/", "/var/www/", "/root/", "/home/"))
              and lo <= n.mtime <= hi
              and int(n.mtime) == n.mtime)
check("...nor the old day-before fallback", idle[:5], [])
for k in ("rsa", "ed25519", "ecdsa"):
    a = mt("/etc/ssh/ssh_host_%s_key" % k)
    b = mt("/etc/ssh/ssh_host_%s_key.pub" % k)
    check("the %s host key and its .pub were made together" % k,
          abs(a - b) < 1, True)
b0 = F.boot_spans()[0][0]
check("...at the first boot, before the first login",
      b0 < mt("/etc/ssh/ssh_host_rsa_key") < prov.t_in, True)
clone = F.webroot_clone_ts()
check("...which root's history has", any(l.startswith("git clone ")
                                         and l.endswith(" html")
                                         for l in hist), True)
if GIT:
    reflog = run(sh2, "cat /var/www/html/.git/logs/HEAD")
    check("the webroot's reflog clone is the provisioning's clone",
          int(reflog.split("> ", 1)[1].split()[0]), int(clone))
if SITE:
    check("the checkout's files are dated by it",
          abs(mt("/var/www/html/index.php") - clone) < 2, True)
for _e, kern, built in F.nvidia_builds():
    ko = "/usr/lib/modules/%s/kernel/drivers/video/nvidia.ko" % kern
    if ko in V2.nodes:
        check("NVIDIA's module for %s is dated by its build" % kern,
              abs(mt(ko) - built) < 1, True)
        check("...whose installer run is in root's history",
              ("sh %s -K --kernel-name=%s --silent" % (F.NVIDIA_RUN, kern))
              in hist, True)
check("/etc/passwd changed last at the provisioning's last useradd",
      abs(mt("/etc/passwd") - F.provision_cmd("useradd -r -M ")[1]) < 1,
      True)
check("nothing under /proc, /sys or /run predates this boot",
      sorted(p for p, n in V2.nodes.items()
             if (p.startswith(("/proc/", "/sys/", "/run/"))
                 or p in ("/proc", "/sys", "/run", "/dev"))
             and n.mtime < F.BOOT_TS)[:5], [])

for f in FAILS:
    print("  FAIL", f)
print("   adminlive: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
