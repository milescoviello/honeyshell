r"""A scheduled job starting is a process-table change, and /proc missed it.

`render` runs 02:00-07:59 and is simply absent by day. Nothing told
`/proc` about either instant, so a session open across one of them had
its two readers disagreeing -- in opposite directions depending on which
boundary it crossed:

```
$ ps -eo pid,args | grep batch_infer
21428 python3 tools/batch_infer.py --shard 3 --gpus 4,5,6,7 ...
$ cat /proc/21428/status
cat: /proc/21428/status: No such file or directory
```

after 02:00, and after 08:00 the mirror image -- `/proc/21428` and
`/proc/21428/task/21428` still answering for a pid `ps` had dropped.
`ps -eL` and the task directories differed by exactly render's eight
threads: 598 against 606.

The gate found it by accident. `threadtest` and `threadidtest` both
straddled 02:00:00 during one run and failed with those two numbers,
then passed standalone twenty minutes later -- an intermittent suite
that was reporting a real thing.

## the ratchet

`_resync_proc` already runs wherever the table changes: session start,
process start, a kill. The clock was the one change with no trigger.
Rebuilding per command was costed and rejected in
`note-proc-self-is-the-shell-not-the-reader.md`; the numbers here are

| | |
|---|---|
| `workload.active()` -- the signature | 0.007 ms |
| `_resync_proc()` -- the rebuild | 27.9 ms |
| a whole trivial command | 6.5 ms |

so the question is asked every command and answered twice a day.

Run from `honeypot/`.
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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []
_REAL_TIME = time.time


def brief(x, n=90):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-52s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 40),
                                                 brief(got, 40)))


def at(h, m, s=0):
    """A local-time instant today, which is what the schedule is in."""
    lt = list(time.localtime(_REAL_TIME()))
    lt[3], lt[4], lt[5] = h, m, s
    return time.mktime(tuple(lt))


def freeze(t):
    time.time = lambda: t


def thaw():
    time.time = _REAL_TIME


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    s.run("true")
    return s


def counts(s):
    """(ps -eL rows, total task directories) -- one number, two readers."""
    # Less the ps itself: a real `ps -eL` lists its own (single) thread,
    # which no /proc/<pid>/task outlives.
    rows = len((s.run("ps -eL --no-headers") or "").splitlines()) - 1
    dirs = sum(len(s.fs.listdir("/proc/%s/task" % p) or [])
               for p in [x for x in (s.fs.listdir("/proc") or [])
                         if x.isdigit()])
    return rows, dirs


def infer_pid(s):
    # [b] so the grep, which a real ps lists, does not match itself.
    out = (s.run("ps -eo pid,args --no-headers | grep '[b]atch_infer' | "
                 "head -1") or "").split()
    return out[0] if out else None


def t_the_job_that_starts_at_two_reaches_proc():
    try:
        freeze(at(1, 59, 50))
        s = shell()
        before = counts(s)
        eq("before 02:00 the two readers agree", before[0], before[1])
        check("...and the overnight job is not running yet",
              infer_pid(s) is None, infer_pid(s))
        freeze(at(2, 0, 20))
        s.run("true")
        after = counts(s)
        check("crossing 02:00 adds threads", after[0] > before[0], after)
        eq("...to both readers", after[0], after[1])
        eq("...and it is exactly eight", after[0] - before[0], 8)
        pid = infer_pid(s)
        check("ps lists the job", pid is not None, "no batch_infer row")
        if pid:
            out = s.run("cat /proc/%s/status 2>&1 | head -1" % pid) or ""
            check("...and /proc does not disclaim it",
                  "No such file" not in out, out.strip())
            ents = s.fs.listdir("/proc/%s/task" % pid) or []
            eq("...with one task directory per thread", len(ents), 8)
    finally:
        thaw()


def t_the_job_that_ends_at_eight_leaves_proc():
    try:
        freeze(at(7, 59, 50))
        s = shell()
        before = counts(s)
        pid = infer_pid(s)
        check("before 08:00 the job is running", pid is not None, "absent")
        eq("...and the two readers agree", before[0], before[1])
        freeze(at(8, 0, 20))
        s.run("true")
        after = counts(s)
        eq("crossing 08:00 drops eight threads", before[0] - after[0], 8)
        eq("...from both readers", after[0], after[1])
        if pid:
            out = s.run("ls -d /proc/%s 2>&1" % pid) or ""
            check("...and /proc no longer answers for the pid",
                  "No such file" in out, out.strip())
            check("ps does not list it either", infer_pid(s) is None,
                  infer_pid(s))
    finally:
        thaw()


def t_it_rebuilds_on_a_change_and_not_otherwise():
    """27.9 ms is affordable twice a day and not once a command."""
    try:
        freeze(at(3, 0, 0))
        s = shell()
        calls = []
        real = s._resync_proc
        s._resync_proc = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
        for _ in range(4):
            s.run("true")
        eq("a steady clock rebuilds nothing", len(calls), 0)
        freeze(at(3, 30, 0))
        s.run("true")
        eq("...and so does an hour boundary inside the window",
           len(calls), 0)
        freeze(at(8, 0, 20))
        s.run("true")
        eq("the job ending rebuilds once", len(calls), 1)
        s.run("true")
        eq("...once, not again", len(calls), 1)
    finally:
        thaw()


def t_the_signature_is_cheap_enough_to_ask_every_time():
    """The whole reason this is a per-command question at all."""
    import workload
    t0 = _REAL_TIME()
    for _ in range(200):
        workload.active()
    per = (_REAL_TIME() - t0) / 200 * 1000
    check("workload.active() costs under a tenth of a millisecond",
          per < 0.1, "%.4f ms" % per)


TESTS = [t_the_job_that_starts_at_two_reaches_proc,
         t_the_job_that_ends_at_eight_leaves_proc,
         t_it_rebuilds_on_a_change_and_not_otherwise,
         t_the_signature_is_cheap_enough_to_ask_every_time]


def main():
    for t in TESTS:
        try:
            t()
        except Exception as exc:                              # noqa: BLE001
            check(t.__name__, False, "crashed: %r" % (exc,))
        finally:
            thaw()
    print("passed %d, failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("failed: " + ", ".join(FAIL[:8]))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
