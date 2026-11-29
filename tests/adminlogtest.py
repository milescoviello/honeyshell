#!/usr/bin/env python3
"""The admins' sessions: one schedule, and every record of them agreeing.

root's history was a generator cycling twenty canned blocks -- 480 lines,
83 distinct, the same three-line nginx check fifteen times -- and it
contradicted every other record of a login: twenty-six sessions in the
history against four root logins in `last`; nine `apt upgrade -y` with no
manual run in apt's history.log; the stack installed by root's `apt
install` where history.log says deploy's `sudo apt-get install`; a deploy
login and sudo in auth.log every week at the same offset that `last` never
saw; a history file dated a day nobody logged in, mode 0644 where bash
creates it 0600. adminlog decides each session once and everything reads
it; these are the ways it used to disagree.

Usage:  python3 tests/adminlogtest.py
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

TMP = tempfile.mkdtemp(prefix="adminlog-")
os.environ.update(HONEY_LOG_DIR=TMP, HONEY_DOWNLOAD_DIR=TMP + "/dl",
                  HONEY_SSHDLOG=TMP + "/sshdlog")
os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import adminlog                                           # noqa: E402
import fakeshell as F                                     # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append("%s\n      got  %r\n      want %r" % (name, got, want))


V = F.VFS()


def run(cmd, user="root"):
    s = F.Shell(vfs=V, log=lambda **k: None, download=lambda u: None,
                store=lambda *a, **k: None, user=user,
                peer="198.51.100.23", peer_port=40888)
    s.exec_mode = True
    return s.run(cmd) or ""


ML = F.persona.ML_USER
NOW = time.time()
TL = F.admin_timeline()
DONE = [s for s in TL if s.t_out <= NOW]

# ---- the histories, as bash writes them
for user, path in (("root", "/root/.bash_history"),
                   ("deploy", "/home/deploy/.bash_history"),
                   (ML, "/home/%s/.bash_history" % ML)):
    st = run("stat -c '%%a %%U %%Y' %s" % path).split()
    check("%s's history is 0600 and theirs, as bash creates it" % user,
          st[:2], ["600", user])
    # Written at the exit of the last shell that held it: the login shell
    # at logout, or an `su -` shell when it was left.
    exits = [s.t_out for s in DONE if s.user == user] + [
        t_out for s in DONE for _t, t_out, tgt in s.su if tgt == user]
    check("%s's history is dated its last exit" % user,
          abs(int(st[2]) - int(max(exits))) <= 1, True)

root_h = run("cat /root/.bash_history").splitlines()
dep_h = run("cat /home/deploy/.bash_history").splitlines()
check("root keeps bash's default 500 lines at most", len(root_h) <= 500,
      True)

# ---- not a loop of canned blocks
blocks = {}
for i in range(len(root_h) - 2):
    k = tuple(root_h[i:i + 3])
    if "exit" not in k:
        blocks[k] = blocks.get(k, 0) + 1
worst = max(blocks.values()) if blocks else 0
check("no three-line block repeats more than three times (was 15)",
      worst <= 3, True)
body = [l for l in root_h if l != "exit"]
check("most of root's lines are not repeats",
      len(set(body)) * 3 >= len(body), True)

# ---- apt: every install or upgrade typed is one apt's log recorded
hist = run("zcat -f /var/log/apt/history.log*")
cmdlines = re.findall(r"^Commandline: (.*)$", hist, re.M)
for who, lines in (("root", root_h), ("deploy", dep_h)):
    for ln in lines:
        for part in ln.split("&&"):
            part = part.strip()
            m = re.match(r"(?:sudo )?(apt(?:-get)? (?:install|upgrade|"
                         r"full-upgrade|dist-upgrade|remove|purge) .*)", part)
            if m:
                check("%s's %r is in apt's history.log" % (who, part[:40]),
                      m.group(1) in cmdlines, True)
check("the stack install is deploy's, with sudo, as apt records it",
      any(("sudo apt-get install -y " + c[len("apt-get install -y "):])
          in ln for ln in dep_h for c in cmdlines
          if c.startswith("apt-get install -y ")), True)
check("...and root's history has no install of it",
      any("apt install -y nginx" in l for l in root_h), False)
check("root installed git, tmux and jq, as history.log says",
      "apt install -y git tmux jq" in root_h, True)

# ---- wtmp and auth.log name the same logins
auth = run("zcat -f /var/log/auth.log*")
lo = F.cron_daily_last() - 7 * 86400
admin_users = ("root", "deploy", ML)
acc = []
for ln in auth.splitlines():
    m = re.search(r"Accepted (password|publickey) for (\S+) from (\S+) port",
                  ln)
    if m and m.group(2) in admin_users and m.group(3) in (
            F.persona.VPN_A, F.persona.VPN_B):
        acc.append((F.rsyslog_epoch(ln.split(" ", 1)[0]), m.group(2),
                    m.group(3)))
wtmp = [(u, h, t, d) for u, _tty, h, t, d in F.admin_sessions()]
# A login still in progress is in auth.log (its lines appear as they
# happen) but not yet in `last`, which shows a session once it is over.
ongoing = [(s.user, s.t_in) for s in TL if s.t_in <= NOW < s.t_out]
for t, u, h in acc:
    if any(u == ou and abs(t - ot) < 1 for ou, ot in ongoing):
        continue
    check("auth.log's %s login at %s is in `last`" % (u, time.strftime(
        "%m-%d %H:%M", time.gmtime(t))),
        any(u == wu and h == wh and abs(t - wt) < 1
            for wu, wh, wt, _d in wtmp), True)
for u, h, t, d in wtmp:
    if t >= lo + 3600 and t + d <= NOW - 60:
        check("`last`'s %s login at %s is in auth.log" % (u, time.strftime(
            "%m-%d %H:%M", time.gmtime(t))),
            any(u == au and abs(t - at) < 1 for at, au, _ah in acc), True)
check("no deploy login repeats at one weekly offset",
      len({int(t) % (7 * 86400) // 60 for t, u, _h in acc if u == "deploy"})
      == len([1 for _t, u, _h in acc if u == "deploy"]), True)

# ---- sudo and su inside the sessions that ran them
for ln in auth.splitlines():
    if " sudo: " in ln and "COMMAND=" in ln and " deploy : " in ln:
        t = F.rsyslog_epoch(ln.split(" ", 1)[0])
        check("deploy's sudo at %s falls in a deploy login" % ln[:16],
              any(u == "deploy" and wt <= t <= wt + d
                  for u, _h, wt, d in wtmp), True)
    m = re.search(r"su\[\d+\]: \(to (\S+)\) root on (pts/\d+)", ln)
    if m:
        t = F.rsyslog_epoch(ln.split(" ", 1)[0])
        check("root's su at %s falls in a root login" % ln[:16],
              any(u == "root" and wt <= t <= wt + d
                  for u, _h, wt, d in wtmp), True)
        check("...and is `su - %s` in root's history" % m.group(1),
              ("su - " + m.group(1)) in root_h, True)

# ---- the past stays put
later = adminlog.ended(TL, NOW + 4 * 86400)
check("sessions that had ended stay exactly as they were",
      [(s.user, s.t_in, s.t_out, [c for _t, _o, c in s.cmds])
       for s in later if s.t_out <= NOW],
      [(s.user, s.t_in, s.t_out, [c for _t, _o, c in s.cmds])
       for s in DONE])
h1 = adminlog.histories(TL, NOW, skel_users=(ML,))
h2 = adminlog.histories(TL, NOW + 0.001, skel_users=(ML,))
check("two reads of the histories agree", h1, h2)

for f in FAILS:
    print("  FAIL", f)
print("   adminlog: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
