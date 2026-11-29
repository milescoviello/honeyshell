#!/usr/bin/env python3
"""ps against a real trixie session, measured on the guest and pve-ultra.

ps is the command attackers run most (780 commands from 272 addresses in
the capture), and it differed from a real box in ways that need no tooling
to see:

  - `ps aux | grep x` never showed the grep, and `ps aux | tail -3` never
    ended on the ps -- the table did not contain the processes reading it.
    That is why every bot writes `grep -v grep`.
  - A root login was one `sshd-session: root@pts/0`. OpenSSH 10 keeps the
    [priv] monitor for root as for anyone.
  - No `systemd --user` / `(sd-pam)` for the logged-in user.
  - systemd's daemons ran from /lib/systemd/..., getty with bookworm's
    arguments, dbus with half its argv.
  - `ps axf` drew every daemon as a child of init; procps keeps init's
    children flush left (-H indents them).
  - `ps j` / `ps -ej` ignored j; pgid and sid were the pid for every row,
    kernel threads included; tname's header was TNAME and tpgid "-".
  - `ps ax` printed the login shell as `bash`, not `-bash`.

Usage:  python3 tests/pslisttest.py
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

TMP = tempfile.mkdtemp(prefix="pslist-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")
os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                         # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def shell(pty=True, user="root", peer="203.0.113.71", cmd=None):
    s = fs.Shell(fs.VFS(), peer=peer, user=user)
    if not pty:
        s.exec_mode = True
        s.set_channel_pty(False)
        if cmd is not None:
            s.exec_command = cmd
    return s


def run(s, cmd):
    try:
        out = s.run(cmd) or ""
    except Exception as exc:                                  # noqa: BLE001
        out = "EXCEPTION %s: %s" % (type(exc).__name__, exc)
    s._err.clear()
    return out


S = shell()

# --- the table contains whoever is reading it ------------------------------
o = run(S, "ps aux | grep grep")
check("ps aux | grep grep shows the grep", bool(re.search(
    r"^root +\d+ .* pts/0 +S\+ .* grep grep$", o, re.M)), True, o)
o = run(S, "ps -ef | grep -E 'ps -ef|grep -E'")
rows = [l for l in o.splitlines() if l.strip()]
check("ps -ef lists itself and its pipeline neighbour", (
    any(l.endswith(" ps -ef") for l in rows),
    any("grep -E ps -ef|grep -E" in l for l in rows)), (True, True), o)
o = run(S, "ps -o pid,ppid,pgid,sid,stat,args | cat")
lines = o.splitlines()[1:]
sh = [l for l in lines if l.rstrip().endswith("-bash")]
me = [l for l in lines if l.rstrip().endswith("ps -o pid,ppid,pgid,sid,"
                                             "stat,args")]
cat = [l for l in lines if l.rstrip().endswith(" cat")]
check("bash, the ps and the cat are all there", (len(sh), len(me), len(cat)),
      (1, 1, 1), o)
if sh and me and cat:
    bpid, _bpp, bpg, bsid, bst = sh[0].split()[:5]
    mpid, mpp, mpg, msid, mst = me[0].split()[:5]
    cpid, cpp, cpg, csid, cst = cat[0].split()[:5]
    check("the shell waits: Ss, a session leader, not foreground", bst, "Ss")
    check("the ps is the one R, in the foreground", mst, "R+")
    check("the cat sleeps in the foreground", cst, "S+")
    check("both stages are the shell's children", (mpp, cpp), (bpid, bpid))
    check("one job: the group is the first stage's pid",
          (mpg, cpg), (mpid, mpid))
    check("...in the shell's session", (msid, csid), (bsid, bsid))
    check("pipeline pids are consecutive", int(cpid) - int(mpid), 1)
o1 = run(S, "ps -o pid= -C nosuch; ps -o pid,args | grep -c 'ps -o pid,args'")
o2 = run(S, "ps -o pid,args | grep 'ps -o pid,args' | grep -v grep")
o3 = run(S, "ps -o pid,args | grep 'ps -o pid,args' | grep -v grep")
check("each run is a new process", o2.split()[:1] != o3.split()[:1], True,
      "%r %r" % (o2, o3))
check("the shell's own row is back to running once ps is done",
      run(S, "cat /proc/$$/stat").split()[2], "R")

# --- the login -------------------------------------------------------------
o = run(S, "ps -eo pid,ppid,user,tty,stat,args")
priv = [l for l in o.splitlines() if l.endswith("sshd-session: root [priv]")]
child = [l for l in o.splitlines() if l.endswith("sshd-session: root@pts/0")]
check("root's login has the [priv] monitor and the child",
      (len(priv), len(child)), (1, 1), o[-800:])
if priv and child:
    check("the child is the monitor's", child[0].split()[1],
          priv[0].split()[0])
    check("bash is the child's", run(S, "ps -o ppid= -p $$").strip(),
          child[0].split()[0])
    check("$PPID agrees with ps", run(S, "echo $PPID").strip(),
          child[0].split()[0])
um = [l for l in o.splitlines() if l.endswith("/usr/lib/systemd/systemd "
                                              "--user")]
sdp = [l for l in o.splitlines() if l.endswith("(sd-pam)")]
check("the user manager runs for the login", (len(um), len(sdp)), (1, 1))
if um and sdp:
    check("systemd --user is init's, (sd-pam) its own",
          (um[0].split()[1], sdp[0].split()[1]), ("1", um[0].split()[0]))
    check("...two pids apart, as on the guest",
          int(sdp[0].split()[0]) - int(um[0].split()[0]), 2)
E = shell(pty=False, cmd="ps -eo args")
o = run(E, "ps -eo args")
check("an exec channel's child is @notty",
      "sshd-session: root@notty" in o.splitlines(), True)
check("a lone exec command IS the shell's process: no bash, no -bash",
      ("-bash" in o.splitlines(), any(l.startswith("bash -c")
                                      for l in o.splitlines()),
       "ps -eo args" in o.splitlines()), (False, False, True), o[-400:])
E2 = shell(pty=False, cmd="ps -eo args | cat")
o = run(E2, "ps -eo args | cat")
check("an exec pipeline runs under bash -c, above its two stages",
      [l for l in o.splitlines() if l in ("bash -c ps -eo args | cat",
                                          "ps -eo args", "cat")],
      ["bash -c ps -eo args | cat", "ps -eo args", "cat"], o[-300:])
o = run(shell(user="deploy", peer="203.0.113.72"), "ps -eo user,args")
check("a non-root login: root's [priv], the user's child",
      ("root     sshd-session: deploy [priv]" in o,
       "deploy   sshd-session: deploy@pts/0" in o), (True, True), o[-600:])

# --- trixie's argv ---------------------------------------------------------
o = run(S, "ps -eo args")
for want in ("/usr/lib/systemd/systemd-journald",
             "/usr/lib/systemd/systemd-logind",
             "/usr/lib/systemd/systemd-udevd",
             "/sbin/agetty -o -- \\u --noreset --noclear - linux",
             "/usr/bin/dbus-daemon --system --address=systemd: --nofork "
             "--nopidfile --systemd-activation --syslog-only"):
    check("argv as trixie has it: %s" % want[:40], want in o.splitlines(),
          True)
check("no bookworm /lib/systemd paths left",
      [l for l in o.splitlines() if l.startswith("/lib/systemd/")], [])
check("getty@.service ExecStart is trixie's",
      "ExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear - ${TERM}"
      in run(S, "cat /usr/lib/systemd/system/getty@.service"), True)

# --- forest ----------------------------------------------------------------
o = run(S, "ps axf")
L = o.splitlines()
check("kthreadd's tree first", L[1].split()[-1], "[kthreadd]")
jr = [l for l in L if l.endswith("/usr/lib/systemd/systemd-journald")]
check("init's children flush left under f", bool(jr) and
      re.search(r"\d:\d\d /usr/lib", jr[0]) is not None, True, repr(jr))
check("sshd-session still drawn under the listener",
      any(re.search(r"\\_ sshd-session: root \[priv\]$", l) for l in L),
      True)
check("BSD args keep the login shell's dash",
      any(re.search(r"\\_ -bash$", l) for l in L), True)
o = run(S, "ps -ejH")
check("-H does indent init's children",
      bool(re.search(r"^ +194 +\S+ +\S+ +\S+ +\S+   systemd-journal$", o,
                     re.M)), True, "\n".join(o.splitlines()[:3]))
check("ps ax: -bash, not bash",
      bool(re.search(r" -bash$", run(S, "ps ax"), re.M)), True)

# --- job formats -----------------------------------------------------------
check("ps -ej header", run(S, "ps -ej").splitlines()[0],
      "    PID    PGID     SID TTY          TIME CMD")
o = run(S, "ps j")
check("ps j header", o.splitlines()[0],
      "   PPID     PID    PGID     SID TTY        TPGID STAT   UID   TIME "
      "COMMAND")
check("ps j: the shell's row, tpgid the running job", bool(re.search(
    r"^ +\d+ +(\d+) +\1 +\1 pts/0 +(\d+) Ss +0 +0:00 -bash$", o, re.M)),
    True, o)
o = run(S, "ps axj")
k = [l for l in o.splitlines() if l.endswith("[kthreadd]")]
check("a kernel thread is group 0, session 0, tpgid -1",
      k[0].split()[:6] if k else None, ["0", "2", "0", "0", "?", "-1"])
w = [l for l in o.splitlines() if l.endswith("nginx: worker process")]
check("a worker is in its master's group and session",
      sorted({tuple(l.split()[2:4]) for l in w}), [("701", "701")])
g = [l for l in o.splitlines() if "agetty" in l]
check("tty1's foreground is its own getty",
      g[0].split()[5] if g else None, g[0].split()[1] if g else "?")
check("tname heads its column TTY",
      run(S, "ps -o pid,tpgid,tname,tty,tt -p 1").splitlines(),
      ["    PID   TPGID TTY      TT       TT",
       "      1      -1 ?        ?        ?"])
check("/proc/<pid>/stat carries the same group and session",
      run(S, "cut -d' ' -f5,6 /proc/702/stat").strip(), "701 701")

for f in FAILS:
    print(" ", f)
print("   pslist: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
