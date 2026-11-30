#!/usr/bin/env python3
"""A box that forgot when it booted, and said nothing.

`/var/lib/honeypot/boot_ts` is what stops this box's boot time drifting.
`_load_boot_ts()` read it, and if it could not, derived one from the
clock and tried to write it back:

    val = time.time() - BOOT_AGO
    try:
        os.makedirs(os.path.dirname(_BOOT_TS_FILE), exist_ok=True)
        with open(_BOOT_TS_FILE, "w") as fh:
            fh.write("%.2f" % val)
    except OSError:
        pass                      # <-- the whole failure, swallowed

If that write failed, **nothing said so**, and every later process
recomputed `time.time() - BOOT_AGO`. Boot time then advances in lockstep
with the clock, which means **uptime never changes**. Measured with the
directory made unwritable, two processes 1.5 s apart:

    12:51:37 up 41 days,  2:05     BOOT_TS=1787568397.23
    12:51:38 up 41 days,  2:05     BOOT_TS=1787568398.73

`BOOT_AGO` is `41 * 86400 + 7500`, so the box answers **"up 41 days,
2:05"** to every `uptime`, forever, on a machine whose clock is plainly
moving. The SSH honeypot recycles itself under memory pressure, so fresh
processes are routine here rather than hypothetical.

It is also what made `timetest` redden a gate at random: its check
"seeded mtimes do not move with the wall clock" shifts the clock six
hours and reloads the module, and with no persisted stamp the reload
re-derives one. That passed nine times in isolation and failed once
inside a full run, which is how it was found.

## what it does now

Three things, which is what the note asked for:

1. **Say so.** `BOOT_TS_SOURCE` records the outcome and ssh_honeypot
   logs a `boot_ts_source` event at startup for anything but the normal
   case.
2. **Try somewhere else.** One unwritable directory should not cost the
   box its boot time; a honeypot always has a log directory, because
   otherwise it has nowhere to write at all.
3. **Only after the configured path fails.** Reading a fallback *first*
   would be worse than the bug: the last candidate is a shared path
   under /tmp, so a caller pointing HONEY_BOOT_TS at a fresh file would
   silently inherit another instance's stamp -- and the suites, which
   each use a scratch file precisely to stay independent, would begin
   agreeing with each other by accident. That was the first version of
   this fix and the isolation check below is what caught it.

The frozen case is now reached only when *nothing at all* is writable,
and it announces itself when it is.

Usage:  python3 tests/boottstest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import fakeshell as fs                                        # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


PROBE = ("import sys;sys.path.insert(0,%r);import fakeshell as f;"
         "s=f.Shell(f.VFS());"
         "print('%%s\\t%%s\\t%%.2f\\t%%s' %% (f.BOOT_TS_SOURCE,"
         " f.BOOT_TS_FILE_USED, f.BOOT_TS, s.run('uptime').strip()))"
         % HERE)


def spawn(env):
    """(source, path, boot_ts, uptime) from a fresh interpreter."""
    out = subprocess.run([sys.executable, "-c", PROBE], env=env,
                         capture_output=True, text=True, timeout=120).stdout
    parts = out.strip().split("\t")
    if len(parts) != 4:
        return ("?", "?", 0.0, out.strip()[:60])
    return parts[0], parts[1], float(parts[2]), parts[3]


def scratch(**over):
    tmp = tempfile.mkdtemp(prefix="boottst-")
    env = dict(os.environ,
               HONEY_LOG_DIR=tmp,
               HONEY_FS_EPOCH=os.path.join(tmp, "fs_epoch"),
               HONEY_DOWNLOAD_DIR=os.path.join(tmp, "dl"))
    env.setdefault("HONEY_BOOT_TS", os.path.join(tmp, "boot_ts"))
    env.update(over)
    return tmp, env


TRASH = []

# ---------------------------------------------------------------------------
# the outcome is recorded at all
# ---------------------------------------------------------------------------
check("the module records where the boot stamp came from",
      isinstance(getattr(fs, "BOOT_TS_SOURCE", None), str), True,
      "a failed write was swallowed by a bare `except OSError: pass`")
check("...and which file it used",
      hasattr(fs, "BOOT_TS_FILE_USED"), True)

# ---------------------------------------------------------------------------
# the normal case: write once, read it back, and do not drift
# ---------------------------------------------------------------------------
_t, _e = scratch()
TRASH.append(_t)
_t0 = time.time()
_first = spawn(_e)
time.sleep(1.1)
_second = spawn(_e)
_t1 = time.time()
check("a fresh box writes its stamp", _first[0], "written")
check("...and the next process reads it back", _second[0], "file")
check("...and they agree to the hundredth of a second",
      _first[2], _second[2],
      "this is the whole point: boot time must not move when the clock "
      "does")
def _dur(line):
    """The `up ...,` span of an uptime line, without the wall clock.

    Comparing the whole line is wrong and was the first version of these
    two checks: it begins with the current time, so a second between the
    two spawns fails a comparison that is really about the DURATION.
    """
    return line.split(",  1 user")[0].split("up", 1)[-1].strip()


def _mins(span):
    """Minutes in an uptime span: "6 days,  4:27", "1 day, 12 min", "4:27"."""
    m = re.match(r"(?:(\d+) days?,\s*)?(?:(\d+):(\d\d)|(\d+) min)$", span)
    if not m:
        return None
    d, h, mm, mi = m.groups()
    return int(d or 0) * 1440 + (int(h) * 60 + int(mm) if h else int(mi))


def _same_span(a, b, t0, t1):
    """The span of two uptime lines read between t0 and t1, a restart apart.

    The same, or a minute on for each minute boundary that can have fallen
    between the two reads: the span grows with the clock. Comparing the
    spans as text failed on GitHub's runner, where the two spawns took long
    enough to straddle one ("6 days,  4:26" against "4:27"), while BOOT_TS
    -- the actual question -- was identical.
    """
    ma, mb = _mins(_dur(a)), _mins(_dur(b))
    if ma is None or mb is None:
        return False
    return 0 <= mb - ma <= math.ceil((t1 - t0) / 60.0)


check("...so uptime reports the same span",
      _same_span(_first[3], _second[3], _t0, _t1), True,
      "%r then %r" % (_dur(_first[3]), _dur(_second[3])))
def _clock(line):
    """The wall clock an uptime line starts with, or "" if it has none.

    Guarded, because against HEAD the probe raises before printing
    anything and this must report a finding rather than an IndexError
    that takes the other sixteen checks with it.
    """
    bits = (line or "").split()
    return bits[0] if bits else ""


check("...and the wall clock in it did move",
      _clock(_first[3]) != _clock(_second[3]) and _clock(_first[3]) != "",
      True,
      "if the clock were frozen too, the span agreeing would prove "
      "nothing")

# ---------------------------------------------------------------------------
# isolation: a different configured file is a different box
# ---------------------------------------------------------------------------
_t2, _e2 = scratch()
TRASH.append(_t2)
_other = spawn(_e2)
check("a different scratch file gets its own stamp",
      _other[2] != _first[2], True,
      "reading the /tmp fallback before trying the configured path made "
      "every suite inherit one shared stamp")
check("...written to the file it was told to use",
      _other[1], _e2["HONEY_BOOT_TS"])

# ---------------------------------------------------------------------------
# the case that froze uptime
# ---------------------------------------------------------------------------
_t3, _e3 = scratch()
TRASH.append(_t3)
_ro = os.path.join(_t3, "ro")
if os.geteuid() == 0:
    # Root writes through a 0500 directory, so in a CI container the
    # "unwritable" primary was written and this case never ran. A file
    # where the directory should be refuses everyone (ENOTDIR).
    open(_ro, "w").close()
else:
    os.makedirs(_ro)
    os.chmod(_ro, 0o500)
_e3["HONEY_BOOT_TS"] = os.path.join(_ro, "boot_ts")
_t0 = time.time()
_a = spawn(_e3)
time.sleep(1.1)
_b = spawn(_e3)
_t1 = time.time()
if os.path.isdir(_ro):
    os.chmod(_ro, 0o700)
check("an unwritable primary falls back rather than giving up",
      (_a[0], _b[0]), ("fallback-written", "fallback-file"))
check("...to somewhere inside the log directory",
      _a[1].startswith(_t3), True,
      "a honeypot always has one, or it has nowhere to write at all")
check("...and the stamp survives the restart",
      _a[2], _b[2],
      "before this, two processes 1.5s apart had boot times 1.5s apart "
      "and both answered 'up 41 days, 2:05'")
check("...so uptime reports the same span after the restart",
      _same_span(_a[3], _b[3], _t0, _t1), True,
      "%r then %r -- the frozen bug looked like this too; the difference "
      "is that BOOT_TS above is now identical rather than 1.5s apart"
      % (_dur(_a[3]), _dur(_b[3])))

# ---------------------------------------------------------------------------
# and the shape of the frozen bug itself, asserted directly
# ---------------------------------------------------------------------------
check("BOOT_AGO is what the frozen uptime reported",
      (fs.BOOT_AGO // 86400, (fs.BOOT_AGO % 86400) // 3600,
       (fs.BOOT_AGO % 3600) // 60), (41, 2, 5),
      "'up 41 days, 2:05' is BOOT_AGO rendered, which is how a frozen "
      "uptime is recognised in a log")
check("the loader has a read helper of its own",
      callable(getattr(fs, "_read_boot_ts", None)), True,
      "reading and writing were inline in _load_boot_ts, so the write "
      "failure had nowhere to be reported from")
_t4, _e4 = scratch()
TRASH.append(_t4)
with open(_e4["HONEY_BOOT_TS"], "w") as _fh:
    _fh.write("%.2f" % (time.time() + 86400))
check("a stamp from the future is not believed",
      spawn(_e4)[0], "written",
      "0 < val < now was already there and is kept: a clock that went "
      "backwards must not make the box claim negative uptime")
with open(_e4["HONEY_BOOT_TS"], "w") as _fh:
    _fh.write("not a number")
check("...nor is a corrupt one", spawn(_e4)[0], "written")

for _d in TRASH:
    shutil.rmtree(_d, ignore_errors=True)

for f in FAILS:
    print(" ", f)
print("   bootts: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
