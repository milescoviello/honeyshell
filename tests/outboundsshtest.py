#!/usr/bin/env python3
"""ssh, scp and sftp to a host that never answers fail the way OpenSSH 10 does.

`scp loot root@their.host:` "timed out" in a millisecond and then printed
scp's legacy-protocol "lost connection" -- two contradictions of the
OpenSSH 10.0 that `ssh -V` names (F76). Measured on hp-test: the client
waits out ConnectTimeout (the kernel's ~127 s without one), every line ends
in \\r\\n as OpenSSH's log lines do, scp adds "scp: Connection closed" and
sftp "Connection closed", and all three exit 255. With no destination
scp and sftp print their usage instead, without connecting anywhere.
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
os.environ.setdefault("HONEY_SLEEP_CAP", "10")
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


s = F.Shell(F.VFS(), peer="198.51.100.61")
s.exec_mode = True


def timed(cmd):
    del s._err[:]
    t0 = time.time()
    out = s.run(cmd)
    return out, "".join(s._err), time.time() - t0


TO = "ssh: connect to host 9.9.9.9 port %d: Connection timed out\r\n"
out, err, took = timed("scp -o ConnectTimeout=2 /etc/hostname "
                       "root@9.9.9.9:/tmp/x; echo rc=$?")
eq("scp: OpenSSH 10's lines and status", (out, err),
   ("rc=255\n", TO % 22 + "scp: Connection closed\r\n"))
eq("...after ConnectTimeout, not at once", 1.9 < took < 5, True)
out, err, took = timed("sftp -P 2222 -o ConnectTimeout=1 root@9.9.9.9; "
                       "echo rc=$?")
eq("sftp, on its -P port", (out, err),
   ("rc=255\n", TO % 2222 + "Connection closed\r\n"))
out, err, took = timed("ssh -oConnectTimeout=1 root@9.9.9.9 id; echo rc=$?")
eq("ssh", (out, err), ("rc=255\n", TO % 22))
eq("...waited its second", 0.9 < took < 4, True)

# ...and with nothing to connect to, the usage at once: `scp`, `scp FILE`
# and `sftp` waited out the whole timeout to a host named after their last
# word, which probesuite paid four times over (hp-test, all rc 1).
SCP_U = F._SSH_USAGE["scp"] + "\n"
for cmd, want in (("scp; echo rc=$?", ("rc=1\n", SCP_U)),
                  ("scp /etc/hostname; echo rc=$?", ("rc=1\n", SCP_U)),
                  ("scp -P 22; echo rc=$?", ("rc=1\n", SCP_U)),
                  ("sftp; echo rc=$?",
                   ("rc=1\n", F._SSH_USAGE["sftp"] + "\n")),
                  ("sftp -b; echo rc=$?",
                   ("rc=1\n", "option requires an argument -- b\r\n"
                    + F._SSH_USAGE["sftp"] + "\n"))):
    out, err, took = timed(cmd)
    eq(cmd, (out, err), want)
    eq(cmd + " does not wait", took < 0.5, True)

print("   outboundssh: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
