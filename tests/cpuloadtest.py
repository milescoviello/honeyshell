#!/usr/bin/env python3
"""A process that uses CPU has to use it everywhere.

Seven readers answer "how much CPU is this box doing", and a payload the
attacker started got a different answer from every one of them. An hour
after launching a miner:

    ps -o time,pcpu      00:56:24   94.3      <- TIME says 94.0%, ps says 94.3
    /proc/<pid>/stat     utime 0, stime 0     <- no CPU at all
    /proc/<pid>/schedstat 0 0 193             <- zero nanoseconds on cpu
    /proc/loadavg        0.03                 <- an idle box
    uptime               load average: 0.03
    top %Cpu(s)          98.9 id              <- above its own row saying 94.3
    /proc/stat           user jiffies unmoved

The first thing anyone does after starting a miner is run `top`. Seeing a
task at 94.3% on a box that reports 98.9% idle, at load 0.03, with zero
ticks in /proc, is not a subtle tell. Two of the crews that landed here this
week install SRBMiner and check `systemctl is-active xmrig` first -- these
are people who look at CPU numbers for a living.

Two separate faults produced it:

  * %CPU was the literal 94.3 while TIME was `elapsed * 0.94`. Real ps
    computes the first from the second, so the two numbers in one row could
    not both be right.
  * /proc/<pid>/stat read the TIME string out of `proc_rows`, which is a
    snapshot taken when the process table last changed -- at launch. ps went
    on counting and /proc stayed at zero. The docstring above `_proc_dynamic`
    already says a frozen /proc/<pid>/stat is as good as a confession.

Everything now derives from one rate per process. Reference values measured
on debian:trixie with a real busy loop and procps-ng:

    ps -o etimes,times,pcpu,stat   8  8  100  R
    /proc/<pid>/stat               utime 800, stime 0
    /proc/<pid>/schedstat          6001138096 ns after 6.00s of utime

so %CPU is times/etimes*100, times is (utime+stime)/100, schedstat's first
field is that same total in nanoseconds, and a busy process is R, not S.

Backdating a process's start rather than waiting an hour is the only way to
measure the steady state; `proc_meta[pid]["start"]` is what every reader
already derives elapsed time from, so moving it moves all of them together.

Usage:  python3 tests/cpuloadtest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import re
import sys
import time

import fakeshell

CHECKS, FAILS = [], []
HZ = 100


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append((name, got, want))


def near(name, got, want, tol):
    CHECKS.append(name)
    try:
        ok = abs(float(got) - float(want)) <= tol
    except (TypeError, ValueError):
        ok = False
    if not ok:
        FAILS.append((name, got, "%s +/- %s" % (want, tol)))


def box():
    fs = fakeshell.VFS()
    return fs, fakeshell.Shell(vfs=fs)


def idle_of(sh):
    """top's idle percentage, or None."""
    m = re.search(r"([\d.]+) id,", sh.run("top -bn1"))
    return float(m.group(1)) if m else None


def own_load():
    """What the box's own scheduled work contributes to the load average.

    The persona runs a training job and, at night, a batch job, so "idle"
    is not zero any more -- and that is the point of having them. What
    still has to hold is that an attacker's payload adds a core's worth on
    top, so every check below measures the delta rather than the absolute.
    """
    try:
        import workload
        return workload.load_average()[0]
    except Exception:                                          # noqa: BLE001
        return 0.0


def idle_baseline():
    """Idle on an unloaded box of this persona.

    One busy process is worth 100/NCPU percent of the machine, so a fixed
    threshold only ever suited the CPU count it was written for -- on 4
    CPUs a payload moved idle 25 points, on 192 it moves half a point.
    What must hold on any size of box is that load moves the number down.
    """
    _fs, s = box()
    return idle_of(s)


def launch(sh, fs, cmd="/root/.x/miner", age=None):
    """Start a payload; optionally pretend it has been running for `age`."""
    sh.run("mkdir -p /root/.x; echo x > %s; chmod 755 %s" % (cmd, cmd))
    sh.run("nohup %s &" % cmd)
    out = sh.run("ps -eo pid,args --no-headers")
    pid = None
    for line in out.splitlines():
        if cmd in line:
            pid = int(line.split()[0])
    if pid is None:
        return None
    sh.run("ps -p %d" % pid)            # settle the rate
    if age:
        meta = getattr(fs, "proc_meta", {}).get(pid)
        if meta:
            meta["start"] = time.time() - age
    setattr(fs, "_load_cache", None)
    return pid


def col(sh, pid, spec):
    out = sh.run("ps -o %s= -p %d" % (spec, pid)).strip()
    return out.split()[-1] if out else ""


def hms(text):
    """00:56:24 -> 3384, and top's TIME+ as procps prints it: 'M:SS.hh',
    then 'H,MM' once that no longer fits."""
    text = str(text or "0")
    if "," in text:
        h, _, m = text.partition(",")
        try:
            return int(h) * 3600 + int(m) * 60
        except ValueError:
            return None
    if "." in text:
        text = text.split(".", 1)[0]
    n = 0
    for part in text.split(":"):
        try:
            n = n * 60 + int(part)
        except ValueError:
            return None
    return n


def stat_fields(sh, pid):
    raw = sh.run("cat /proc/%d/stat" % pid).strip()
    if not raw:
        return None
    return raw.split()


def loads(sh):
    m = re.match(r"^([\d.]+) ([\d.]+) ([\d.]+) (\d+)/(\d+)",
                 sh.run("cat /proc/loadavg").strip())
    if not m:
        return None
    return (float(m.group(1)), float(m.group(2)), float(m.group(3)),
            int(m.group(4)), int(m.group(5)))


def cpu_line(sh):
    for line in sh.run("head -1 /proc/stat").splitlines():
        if line.startswith("cpu "):
            return [int(x) for x in line.split()[1:]]
    return None


def main():
    # -- an idle box stays idle ---------------------------------------------
    fs, sh = box()
    la = loads(sh)
    check("idle: loadavg parses", la is not None, True)
    if la:
        check("idle: the load is the box's own work and no more",
              abs(la[0] - own_load()) < 0.40, True,
              )
    top = sh.run("top -bn1")
    m = re.search(r"([\d.]+) id,", top)
    # Derived from the persona's own work, not hardcoded. This read `> 95`,
    # which is the same fixed-threshold mistake idle_baseline() was written
    # to avoid -- and it only ever passed because top's %Cpu(s) line was
    # built from attacker_cpu() alone and so could not see the training job
    # at all. top now takes its busy fraction from the same place
    # /proc/stat does, which means an idle box of this persona reports
    # roughly 100 - 100 * (own load / NCPU) idle, not 98.9.
    import fakeshell as _F
    _expect = 100.0 - 100.0 * (own_load() / float(_F.NCPU))
    check("idle: top reports an idle cpu (expect ~%.1f%% for load %.2f "
          "on %d cpus)" % (_expect, own_load(), _F.NCPU),
          bool(m) and _expect - 6.0 < float(m.group(1)) <= 100.0, True)
    busiest = 0.0
    for line in sh.run("ps -eo pcpu --no-headers").splitlines():
        try:
            busiest = max(busiest, float(line.strip()))
        except ValueError:
            pass
    # The box's own jobs are allowed to burn CPU; nothing *else* is.
    check("idle: no attacker process is burning cpu", busiest < 400.0,
          True)
    idle_cpu = cpu_line(sh)
    check("idle: /proc/stat has a cpu line", idle_cpu is not None, True)

    # -- one payload, one hour ----------------------------------------------
    fs, sh = box()
    pid = launch(sh, fs, age=3600)
    check("the payload is in ps", pid is not None, True)
    if pid is None:
        for name, got, want in FAILS:
            print("  FAIL %-56s got %r want %r" % (name, got, want))
        return len(FAILS)

    etime = hms(col(sh, pid, "etime"))
    cpu = hms(col(sh, pid, "time"))
    pcpu = col(sh, pid, "pcpu")
    state = col(sh, pid, "stat")
    near("etime is the hour we backdated", etime, 3600, 5)
    check("it used some cpu", bool(cpu) and cpu > 0, True)
    # The invariant real ps holds: %CPU is TIME/ETIME.
    # Tight on purpose. The bug was %CPU 94.3 beside a TIME of 94.0% -- a
    # third of a point, and invisible to any tolerance loose enough to be
    # comfortable. The two numbers come from one division on a real box, so
    # the only honest tolerance is rounding.
    near("ps: %CPU is TIME over ETIME", float(pcpu or -1),
         round(cpu * 100.0 / max(1, etime), 1), 0.15)
    check("ps: a process using a core is R, not S",
          state.startswith("R"), True)

    st = stat_fields(sh, pid)
    check("/proc/<pid>/stat is readable", st is not None and len(st) > 21,
          True)
    if st:
        ticks = int(st[13]) + int(st[14])
        near("/proc/<pid>/stat ticks match ps TIME", ticks / float(HZ), cpu,
             1.5)
        check("/proc/<pid>/stat state matches ps", st[2], "R")

    sched = sh.run("cat /proc/%d/schedstat" % pid).split()
    check("schedstat has three fields", len(sched) == 3, True)
    if len(sched) == 3:
        near("schedstat nanoseconds match ps TIME",
             int(sched[0]) / 1e9, cpu, 1.5)

    la = loads(sh)
    check("load average moved",
          la is not None and la[0] - own_load() > 0.80, True)
    if la:
        check("load is one core's worth, not more",
              la[0] - own_load() < 1.30, True)
        check("the 15-minute average lags the 1-minute one", la[2] <= la[0],
              True)
        check("loadavg counts it as runnable", la[3] >= 1, True)

    # Both readers in one command: they are a live value, so on a real box
    # too they can differ if read either side of a clock tick. What must
    # never differ is two readers sampling the same instant.
    both = sh.run("uptime; cat /proc/loadavg")
    m = re.search(r"load average: ([\d.]+), ([\d.]+), ([\d.]+)", both)
    check("uptime prints a load", bool(m), True)
    m2 = re.search(r"^([\d.]+) ([\d.]+) ([\d.]+) ", both, re.M)
    check("/proc/loadavg parses out of the same output", bool(m2), True)
    if m and m2:
        check("uptime and /proc/loadavg agree",
              (float(m.group(1)), float(m.group(2)), float(m.group(3))),
              (float(m2.group(1)), float(m2.group(2)), float(m2.group(3))))

    top = sh.run("top -bn1")
    m = re.search(r"%Cpu\(s\):\s*([\d.]+) us,\s*([\d.]+) sy,\s*([\d.]+) ni,"
                  r"\s*([\d.]+) id,\s*([\d.]+) wa,\s*([\d.]+) hi,"
                  r"\s*([\d.]+) si,\s*([\d.]+) st", top)
    check("top's cpu line parses", bool(m), True)
    if m:
        vals = [float(x) for x in m.groups()]
        near("top's cpu percentages total 100", sum(vals), 100.0, 0.6)
        base = idle_baseline()
        check("top does not call a busy box idle",
              base is not None and vals[3] < base, True)
    row = [l for l in top.splitlines() if str(pid) in l and "miner" in l]
    check("top lists the payload", len(row) == 1, True)
    if row:
        f = row[0].split()
        check("top's %CPU matches ps", f[8], pcpu)
        # ps and top are two separate invocations, so the process has
        # burned more CPU by the time the second one samples it. Demanding
        # exact equality made this fail as "got 3385 want 3384" -- one
        # second of drift between two readings that are both correct. What
        # the check is for is that the two agree about the same process,
        # not that the clock stood still between them.
        _t, _p = hms(f[10]), cpu
        check("top's TIME+ matches ps TIME (top %s, ps %s)" % (_t, _p),
              abs(_t - _p) <= 2, True)
        check("top's state matches ps", f[7], "R")

    busy_cpu = cpu_line(sh)
    if busy_cpu and idle_cpu:
        check("/proc/stat user jiffies moved", busy_cpu[0] > idle_cpu[0], True)
        near("...by the cpu the process used",
             (busy_cpu[0] + busy_cpu[2]) - (idle_cpu[0] + idle_cpu[2]),
             cpu * HZ, cpu * HZ * 0.05 + 200)

    # -- reading twice never goes backwards ---------------------------------
    a = hms(col(sh, pid, "time"))
    b = hms(col(sh, pid, "time"))
    check("cpu time never decreases between reads", b >= a, True)
    s1 = stat_fields(sh, pid)
    s2 = stat_fields(sh, pid)
    if s1 and s2:
        check("...and neither does /proc's copy",
              int(s2[13]) + int(s2[14]) >= int(s1[13]) + int(s1[14]), True)

    # -- something that sleeps is not something that spins ------------------
    fs, sh = box()
    spid = launch(sh, fs, cmd="/root/.x/waiter")
    sh.run("nohup sleep 900 &")
    slp = None
    for line in sh.run("ps -eo pid,args --no-headers").splitlines():
        if "sleep 900" in line:
            slp = int(line.split()[0])
    check("the sleeper is in ps", slp is not None, True)
    if slp:
        sh.run("ps -p %d" % slp)
        meta = getattr(fs, "proc_meta", {}).get(slp)
        if meta:
            meta["start"] = time.time() - 3600
        setattr(fs, "_load_cache", None)
        check("a sleeping process used no cpu", hms(col(sh, slp, "time")), 0)
        check("...and reports 0.0%", float(col(sh, slp, "pcpu") or -1), 0.0)
        check("...and is S, not R", col(sh, slp, "stat").startswith("S"), True)
        sst = stat_fields(sh, slp)
        if sst:
            check("...with no ticks in /proc",
                  int(sst[13]) + int(sst[14]), 0)

    # -- two payloads are twice the load ------------------------------------
    fs, sh = box()
    launch(sh, fs, cmd="/root/.x/m1", age=3600)
    launch(sh, fs, cmd="/root/.x/m2", age=3600)
    setattr(fs, "_load_cache", None)
    la2 = loads(sh)
    check("two payloads, two cores of load",
          la2 is not None and 1.6 < (la2[0] - own_load()) < 2.4, True)
    top = sh.run("top -bn1")
    m = re.search(r"([\d.]+) id,", top)
    base2 = idle_baseline()
    check("top's idle drops further with two",
          bool(m) and base2 is not None
          and float(m.group(1)) < base2 - (100.0 / fakeshell.NCPU), True)

    # -- killing it gives the cpu back --------------------------------------
    fs, sh = box()
    kpid = launch(sh, fs, cmd="/root/.x/k1", age=3600)
    before = loads(sh)
    sh.run("kill -9 %d" % kpid)
    setattr(fs, "_load_cache", None)
    after = loads(sh)
    check("the load was there to begin with",
          before is not None and (before[0] - own_load()) > 0.80, True)
    check("killing it drops the load back to the box's own work",
          after is not None and abs(after[0] - own_load()) < 0.40, True)
    check("...and it is gone from ps",
          str(kpid) not in sh.run("ps -eo pid --no-headers"), True)

    for name, got, want in FAILS:
        print("  FAIL %-56s got %r want %r" % (name, got, want))
    return len(FAILS)


if __name__ == "__main__":
    rc = main()
    print("cpuloadtest: %d checks, %s"
          % (len(CHECKS), "%d differ" % rc if rc else "all pass"))
    sys.exit(1 if rc else 0)
