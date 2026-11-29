#!/usr/bin/env python3
"""Four memory columns, and what ps does with a number that does not fit.

`ps -eo pid,pmem,rss,args` on the box's own training process:

    PID %MEM   RSS COMMAND
  21422  1.0 10366 /usr/bin/python3 -u train.py ...

10366, where `ps aux` says 10366592 for the same pid in the same second.
The cell was cut to the column's five characters, so a 10 GB process
read as 10 MB -- and `ps -o time` on the same row read `5-23:24:`, which
is procps' own "%u-%02u:%02u:%02u" with the seconds sheared off.

procps does not cut numbers and does not widen columns. show_one_proc
(4.0.4, src/ps/output.c) passes the declared width to each field's print
function as a suggestion -- `max_rightward = fmt->width` -- and the
string printers honour it while the numeric ones, a bare
`snprintf(outbuf, COLWID, "%lu", ...)`, ignore it. Measured on a python3
holding 2.4 GiB in debian:trixie:

      RSS    VSZ    SZ  SIZE COMMAND
    2547464 2553484 638371 2543560 python3 -
     3800   6788  1697  1720 ps -eo rss,vsz,sz,size,args

-- the big row overflows every column, the small row keeps the header's
grid, and the two rows of one table do not line up with each other.

Three of those four columns were also wrong in value:

  - **SZ was an alias of VSZ.** procps prints VM_SIZE / (page_size/1024),
    the page count, which is also statm's first field -- so this column
    read four times the truth under a header that means something else.
  - **SIZE, DRS and TRS printed `-`**, which no ps prints for them.
    procps: `size` is pr_swapable, VM_DATA + VM_STACK; `trs` is
    (end_code - start_code) >> 10 from /proc/<pid>/stat; `drs` is
    (vsize_bytes - end_code + start_code) >> 10.
  - and the numbers they read did not exist coherently. One text
    segment had three readings: VmExe said 900 kB, statm's text field
    said 120 pages (480 kB), and stat's two code addresses were 1000
    bytes apart -- so TRS would have been 0 beside a status block
    claiming 900 kB of text. On a real kernel the three agree to within
    a page by construction (measured: statm "638371 636847 1392 800 0
    635890 0", VmExe 3200, TRS 3197). statm's data field was rss//2
    against a kernel where it is (VmData + VmStk)/4 exactly, and VmData
    itself was `vsz // 3` -- which made the shell's own status read
    "VmData: 3094 kB", not a whole number of pages, on a box where every
    Vm* line is a page count in kilobytes.

A kernel thread has no mm, so all of it is zero -- measured against
kthreadd on this host, procps 4.0.4:

        PID COMMAND            SZ  SIZE   DRS  TRS   RSS    VSZ %MEM
          2 kthreadd            0     0     0    0     0      0  0.0

and /proc/2/stat's fields 26-28 are "0 0 0" where ours carried the same
constant code range it gave every process.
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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: The declared widths, from procps 4.0.4's own format table, confirmed by
#: asking for one field at a time: `ps -o rss` prints "[  RSS]".
WIDTHS = {"rss": 5, "vsz": 6, "sz": 5, "size": 5, "drs": 5, "trs": 4,
          "time": 8, "etime": 11, "etimes": 7, "nlwp": 4, "pid": 7,
          "%mem": 4, "%cpu": 4}

#: The training process: the one row on this box whose numbers overflow.
BIG = 21422
KTHREAD = 2


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-54s %s" % (name, brief(detail)))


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


def cells(s, cmd):
    """Header and data rows of a ps listing, split on whitespace."""
    lines = [l for l in run(s, cmd)[0].split("\n") if l]
    return [l.split() for l in lines]


def one(s, field, pid):
    """One field's value for one pid, with no header."""
    return (run(s, "ps -o %s= -p %d" % (field, pid))[0] or "").strip()


def t_the_headers_are_the_declared_widths():
    """A single right-aligned column still pads to its own width."""
    s = shell()
    want = {"rss": "  RSS", "vsz": "   VSZ", "sz": "   SZ", "size": " SIZE",
            "drs": "  DRS", "trs": " TRS", "time": "    TIME",
            "etime": "    ELAPSED", "etimes": "ELAPSED", "nlwp": "NLWP",
            "pid": "    PID"}
    for field, head in sorted(want.items()):
        got = (run(s, "ps -o %s -p 1" % field)[0] or "").split("\n")[0]
        eq("ps -o %-6s heads the column %r" % (field, head), got, head)
        eq("...and it is %d wide" % WIDTHS[field], len(got), WIDTHS[field])


def t_a_number_too_wide_overflows_and_nothing_is_cut():
    s = shell()
    rows = cells(s, "ps -o rss,vsz,sz,size,drs,trs,pid -p %d" % BIG)
    check("the listing has a header and one row", len(rows) == 2, rows)
    if len(rows) != 2:
        return
    head, row = rows
    eq("the header names seven columns", head,
       ["RSS", "VSZ", "SZ", "SIZE", "DRS", "TRS", "PID"])
    for i, field in enumerate(("rss", "vsz", "sz", "size", "drs", "trs")):
        v = row[i]
        eq("%-5s is not cut to its %d columns"
           % (field, WIDTHS[field]), v, one(s, field, BIG))
        check("%-5s overflows rather than losing digits" % field,
              len(v) >= WIDTHS[field] or v == v.strip(), v)
    check("the row is longer than its own header",
          len(" ".join(row)) > len(" ".join(head)), (head, row))
    # The 1000x lie, stated as the cross-reader check that catches it.
    aux = [l.split() for l in run(s, "ps aux")[0].split("\n")
           if l.split() and l.split()[1] == str(BIG)]
    check("ps aux has the row", bool(aux), "no row for %d" % BIG)
    if aux:
        eq("ps -o rss agrees with ps aux's RSS", one(s, "rss", BIG), aux[0][5])
        eq("ps -o vsz agrees with ps aux's VSZ", one(s, "vsz", BIG), aux[0][4])


def t_a_cpu_time_past_a_day_keeps_its_seconds():
    """procps prints "%u-%02u:%02u:%02u" and lets it overflow the 8."""
    s = shell()
    # A busy process's TIME advances with the wall clock, so the two reads
    # are taken at one instant: a tick between them failed this under load
    # (5-23:24:39 against 5-23:24:38), with nothing wrong in ps.
    import time as _time
    _now = _time.time()
    _real = _time.time
    _time.time = lambda: _now
    try:
        t = one(s, "time", BIG)
        secs = int(one(s, "times", BIG))
    finally:
        _time.time = _real
    check("the process has burned more than a day of CPU", secs > 86400, secs)
    dd, hh = divmod(secs, 86400)
    hh, mm = divmod(hh, 3600)
    mm, ss = divmod(mm, 60)
    eq("ps -o time prints every field of it", t,
       "%u-%02u:%02u:%02u" % (dd, hh, mm, ss))
    check("...which is wider than the column", len(t) > WIDTHS["time"], t)
    check("...and does not end on a colon", not t.endswith(":"), t)


def t_sz_is_pages_and_size_is_the_swappable_part():
    s = shell()
    statm = (run(s, "cat /proc/%d/statm" % BIG)[0] or "").split()
    check("statm has seven fields", len(statm) == 7, statm)
    vm = dict(re.findall(r"^(Vm\w+):\s+(\d+) kB",
                         run(s, "cat /proc/%d/status" % BIG)[0] or "",
                         re.M))
    for k in ("VmSize", "VmRSS", "VmData", "VmStk", "VmExe", "VmLib",
              "VmPTE", "VmPeak", "VmHWM"):
        check("%s is a whole number of pages" % k,
              k in vm and int(vm[k]) % 4 == 0, vm.get(k))
    if len(statm) == 7 and vm:
        eq("sz is statm's first field", one(s, "sz", BIG), statm[0])
        eq("...which is VmSize in pages", int(statm[0]) * 4, int(vm["VmSize"]))
        eq("statm's text field is VmExe in pages",
           int(statm[3]) * 4, int(vm["VmExe"]))
        eq("statm's data field is VmData + VmStk in pages",
           int(statm[5]) * 4, int(vm["VmData"]) + int(vm["VmStk"]))
        eq("statm's lib field is 0, as every modern kernel reports it",
           statm[4], "0")
        eq("size is VmData + VmStk", one(s, "size", BIG),
           str(int(vm["VmData"]) + int(vm["VmStk"])))


def t_every_vm_line_is_a_page_count():
    """Including the shell's own, which is where `vsz // 3` showed."""
    s = shell()
    for who in ("self", str(BIG), "1", "884"):
        txt = run(s, "cat /proc/%s/status" % who)[0] or ""
        vm = re.findall(r"^(Vm\w+):\s+(\d+) kB", txt, re.M)
        check("/proc/%s/status has a Vm block" % who, len(vm) >= 9, len(vm))
        bad = [(k, v) for k, v in vm if int(v) % 4]
        eq("...and every line of it is a multiple of 4 kB for %s" % who,
           bad, [])
        statm = (run(s, "cat /proc/%s/statm" % who)[0] or "").split()
        d = dict(vm)
        if len(statm) == 7 and d:
            eq("statm and status agree about text for %s" % who,
               int(statm[3]) * 4, int(d["VmExe"]))
            eq("statm and status agree about data for %s" % who,
               int(statm[5]) * 4, int(d["VmData"]) + int(d["VmStk"]))


def t_trs_and_drs_come_from_stats_code_addresses():
    s = shell()
    st = (run(s, "cat /proc/%d/stat" % BIG)[0] or "").split()
    check("stat has at least 52 fields", len(st) >= 52, len(st))
    if len(st) < 52:
        return
    start, end = int(st[25]), int(st[26])
    vsz = int(one(s, "vsz", BIG))
    check("the code range is a real span, not a round thousand bytes",
          end - start > 100000, end - start)
    eq("trs is (end_code - start_code) >> 10", one(s, "trs", BIG),
       str((end - start) >> 10))
    eq("drs is (vsize - end_code + start_code) >> 10", one(s, "drs", BIG),
       str((vsz * 1024 - end + start) >> 10))
    vm = dict(re.findall(r"^(Vm\w+):\s+(\d+) kB",
                         run(s, "cat /proc/%d/status" % BIG)[0] or "",
                         re.M))
    check("VmExe is at or above trs, because it rounds the range out",
          int(vm.get("VmExe", -1)) >= (end - start) >> 10,
          (vm.get("VmExe"), (end - start) >> 10))
    check("...by less than a page",
          int(vm.get("VmExe", 0)) - ((end - start) >> 10) < 4,
          (vm.get("VmExe"), (end - start) >> 10))


def t_a_kernel_thread_has_none_of_it():
    s = shell()
    row = cells(s, "ps -o pid,comm,sz,size,drs,trs,rss,vsz,pmem -p %d"
                % KTHREAD)
    eq("every memory column of kthreadd is zero", row[-1] if row else [],
       [str(KTHREAD), "kthreadd", "0", "0", "0", "0", "0", "0", "0.0"])
    st = (run(s, "cat /proc/%d/stat" % KTHREAD)[0] or "").split()
    eq("stat's code and stack addresses are 0 0 0",
       st[25:28] if len(st) > 28 else st, ["0", "0", "0"])
    eq("status carries no Vm block at all",
       re.findall(r"^Vm\w+", run(s, "cat /proc/%d/status" % KTHREAD)[0] or "",
                  re.M), [])


def t_the_columns_procps_does_cut_are_still_cut():
    """The cut rule is narrow, not absent."""
    s = shell()
    run(s, "cp /bin/sleep /tmp/averyverylongcommandname")
    run(s, "nohup /tmp/averyverylongcommandname 300 >/dev/null 2>&1 &")
    pid = (run(s, "pgrep -f averyverylongcommandname")[0] or "").strip()
    pid = pid.split("\n")[0]
    check("the long-named process is running", pid.isdigit(), pid)
    if pid.isdigit():
        eq("/proc/<pid>/comm is 15 characters, as the kernel keeps it",
           (run(s, "cat /proc/%s/comm" % pid)[0] or "").strip(),
           "averyverylongco")
        eq("stat's comm field matches it",
           (run(s, "awk '{print $2}' /proc/%s/stat" % pid)[0] or "").strip(),
           "(averyverylongco)")
        for order in ("comm,pid", "pid,comm"):
            check("ps -o %-9s cuts comm at 15 either way" % order,
                  "averyverylongco" in run(s, "ps -o %s -p %s"
                                           % (order, pid))[0]
                  and "averyverylongcommandname" not in
                  run(s, "ps -o %s -p %s" % (order, pid))[0],
                  run(s, "ps -o %s -p %s" % (order, pid))[0])
    # cmd is cut at 27 when something follows it and runs whole when last
    first = (run(s, "ps -o cmd,pid -p %d" % BIG)[0] or "").split("\n")[1]
    eq("cmd is 27 characters when it is not last", first[:27].rstrip(),
       "/usr/bin/python3 -u train.p".rstrip())
    last = (run(s, "ps -o pid,cmd -p %d" % BIG)[0] or "").split("\n")[1]
    check("...and the whole command line when it is",
          last.endswith("--out /data/runs/sft-70b"), last)
    # and a user name longer than eight keeps procps' '+'
    long_user = [u for u in fs.UID_NAMES.values() if len(u) > 8]
    check("the box has a user name longer than eight", bool(long_user),
          sorted(fs.UID_NAMES.values()))
    if long_user:
        row = cells(s, "ps -eo user,pid")
        marked = [r[0] for r in row if r[0].endswith("+")]
        check("a long user name is cut to seven and marked", bool(marked),
              "no '+' in %r" % sorted({r[0] for r in row}))


def t_vsize_is_vsz_under_vszs_own_title():
    s = shell()
    rows = cells(s, "ps -o vsz,vsize,pid -p %d" % BIG)
    eq("vsize heads the column VSZ", rows[0] if rows else [],
       ["VSZ", "VSZ", "PID"])
    if len(rows) > 1:
        eq("...and prints the same number", rows[1][0], rows[1][1])


TESTS = [t_the_headers_are_the_declared_widths,
         t_every_vm_line_is_a_page_count,
         t_a_number_too_wide_overflows_and_nothing_is_cut,
         t_a_cpu_time_past_a_day_keeps_its_seconds,
         t_sz_is_pages_and_size_is_the_swappable_part,
         t_trs_and_drs_come_from_stats_code_addresses,
         t_a_kernel_thread_has_none_of_it,
         t_the_columns_procps_does_cut_are_still_cut,
         t_vsize_is_vsz_under_vszs_own_title]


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
