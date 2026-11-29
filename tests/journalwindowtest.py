#!/usr/bin/env python3
"""journalctl --since and --until select the window they name.

Both were accepted and ignored, so `journalctl --since today` printed the
box's whole 41-day journal, lines from October included (F116). Now -S/-U
and their long spellings take systemd.time's forms -- absolute dates with
or without a time, today/yesterday/tomorrow/now, and relative -2d / "1 hour
ago" -- and a spec it cannot read is journalctl's own refusal, "Failed to
parse timestamp: garbage", rc 1 (trixie).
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


s = F.Shell(F.VFS(), peer="198.51.100.45")
s.exec_mode = True


def stamps(args):
    """The epoch second of every line journalctl prints for args."""
    out = s.run("journalctl --no-pager -o short-unix %s" % args)
    got = []
    for ln in out.splitlines():
        try:
            got.append(float(ln.split()[0]))
        except (ValueError, IndexError):
            pass
    return got


whole = stamps("")
eq("the journal spans weeks", whole and (whole[-1] - whole[0]) > 20 * 86400,
   True)
now = time.time()
day = time.strftime("%Y-%m-%d", time.gmtime(now - 3 * 86400))
nxt = time.strftime("%Y-%m-%d", time.gmtime(now - 2 * 86400))
lo = time.mktime(time.strptime(day, "%Y-%m-%d")) - time.timezone
hi = lo + 86400
win = stamps("--since %s --until %s" % (day, nxt))
eq("--since/--until on dates select that day", bool(win), True)
eq("...and nothing outside it",
   [t for t in win if not lo <= t <= hi], [])
eq("...which is every line of the whole journal in that day",
   len(win), len([t for t in whole if lo <= t <= hi]))
eq("-S and -U are the same options", stamps("-S %s -U %s" % (day, nxt)),
   win)
recent = stamps("--since -2d")
eq("a relative --since starts two days back",
   bool(recent) and min(recent) >= now - 2 * 86400 - 5, True)
eq("--since today starts at midnight",
   [t for t in stamps("--since today")
    if t < time.mktime(time.strptime(time.strftime(
        "%Y-%m-%d", time.gmtime(now)), "%Y-%m-%d")) - time.timezone], [])
eq("a window in the future is empty",
   s.run("journalctl --no-pager --since tomorrow"), "-- No entries --\n")
eq("a window before the journal is empty",
   s.run("journalctl --no-pager --until 2000-01-01"), "-- No entries --\n")
eq("a spec it cannot read is refused, rc 1",
   s.run("journalctl -S garbage --no-pager 2>&1; echo rc=$?"),
   "Failed to parse timestamp: garbage\nrc=1\n")

print("   journalwindow: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
