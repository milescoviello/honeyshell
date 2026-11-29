
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""ps had its header and its rows written by different hands.

The most-run command on a compromised box, and its own header does not
line up with its own output:

    USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
    root          1  0.0  0.0 167436 12996 ?        Ss   Jul08   0:41 /sbin/init

The header reserves seven columns for PID and the row prints five, so
every row of `ps aux` sits one column left of where the header says it
does. The header is byte-identical to the guest's -- it was copied from
there -- and the row format string was not: `"%-9s %5d"` against procps'
8 and 7. Measured on the guest, the same two lines:

    root           1  0.0  0.7  24200 14664 ?        Ss   00:02   0:08 /sbin/init

Worse on the rows that carry a long user name. procps caps the user
column at eight characters and marks the cut with a '+'; this box prints
the whole name and shoves every later column right:

    ours     systemd-timesync   289  0.0  0.0  90788  4884 ?
    guest    systemd+     328  0.0  0.7  23572 14648 ?

`ps -eo user | sort -u` on this box answered with systemd-network,
systemd-resolve, systemd-timesync, messagebus and prometheus -- five
names no procps anywhere will print. That is a one-command, no-second-
host contradiction: /etc/passwd holds those names and ps may not show
them.

## the rule underneath

Every column except the last is printed at the width procps *declares*
for that field -- padded when the value is short, TRUNCATED when it is
long -- and the last column is neither padded nor cut. Our `-o` path
sized each column to the widest cell it held, which is how

    ps -o user,pid,comm -p 1

came out as `USER PID COMMAND` on a box where procps prints
`USER         PID COMMAND` for the same one row.

The declared widths below were measured on the guest (procps 4.0.4,
systemd 257) by asking for each field with `pid` after it, so the field
is never last and must pad to its own width. Truncation was measured the
same way: a 50-character command line asked for as `-o args,pid` comes
back cut to 27 with no marker, where a long user name is cut to 7 and
marked.

Run from `honeypot/`, or on the guest.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: field -> the width procps pads it to when it is not the last column.
#: Measured on the guest; `pid` is seven because pid_max is 4194304.
DECLARED = {
    "user": 8, "ruser": 8, "group": 8, "egroup": 8,
    "pid": 7, "ppid": 7, "pgid": 7, "sid": 7, "lwp": 7,
    "uid": 5, "gid": 5,
    "comm": 15, "args": 27,
    "stat": 4, "%cpu": 4, "%mem": 4, "nlwp": 4,
    "vsz": 6, "rss": 5, "wchan": 6,
    "time": 8, "start": 8, "tty": 8,
    "etime": 11, "nice": 3, "pri": 3, "psr": 3,
}


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-50s %s" % (name, detail))


def eq(name, got, want):
    check(name, got == want, "want %r got %r" % (want, got))


def run(s, cmd):
    o = s.run(cmd) or ""
    o += "".join(s._err)
    s._err.clear()
    return o.rstrip("\n")


def lines(s, cmd):
    return [ln for ln in run(s, cmd).split("\n") if ln]


# -- ps aux and ps -ef, the two everybody runs ----------------------------

def t_aux_rows_line_up_with_the_aux_header():
    s = shell()
    out = lines(s, "ps aux")
    head = out[0]
    check("there are rows", len(out) > 20, "%d lines" % len(out))
    pid_end = head.index("PID") + 3
    cpu_end = head.index("%CPU") + 4
    bad = []
    for ln in out[1:]:
        # The PID column is right-aligned, so its value must end exactly
        # where the header's label does.
        if not (ln[pid_end - 1].isdigit() and ln[pid_end] == " "):
            bad.append(ln[:pid_end + 6])
    eq("every ps aux row ends PID under the header", bad[:3], [])
    bad = [ln[:cpu_end + 2] for ln in out[1:]
           if not (ln[cpu_end - 1].isdigit() and ln[cpu_end] == " ")]
    eq("...and %CPU likewise", bad[:3], [])


def t_ef_rows_line_up_with_the_ef_header():
    s = shell()
    out = lines(s, "ps -ef")
    head = out[0]
    pid_end = head.index("PID") + 3
    bad = [ln[:pid_end + 6] for ln in out[1:]
           if not (ln[pid_end - 1].isdigit() and ln[pid_end] == " ")]
    eq("every ps -ef row ends PID under the header", bad[:3], [])


def t_no_user_column_is_longer_than_eight():
    """procps caps it and marks the cut with '+'. This box has five names
    that are longer, so the cap is not theoretical here."""
    s = shell()
    for cmd, col in (("ps aux", 0), ("ps -ef", 0)):
        bad = []
        for ln in lines(s, cmd)[1:]:
            u = ln.split()[col]
            if len(u) > 8:
                bad.append(u)
        eq("%s user cells fit in eight" % cmd, sorted(set(bad))[:4], [])
    # The cap belongs to the *column*, not to the name. Asked for on its
    # own -- last, so neither padded nor cut -- procps gives the whole
    # thing back, and that is how a script gets a name it can look up.
    # Measured on the guest: `ps -o pid,user -p 328` -> systemd-resolve.
    alone = {ln.strip() for ln in lines(s, "ps -eo user")[1:]}
    check("user asked for alone is not cut",
          any(len(n) > 8 for n in alone), sorted(alone)[:6])
    check("...and carries no marker",
          not any(n.endswith("+") for n in alone), sorted(alone)[:6])
    capped = {ln.split()[1] for ln in lines(s, "ps -eo pid,user,comm")[1:]}
    check("but capped the moment something follows it",
          not any(len(n) > 8 for n in capped), sorted(capped)[:6])
    check("...and marked when it is",
          any(n.endswith("+") for n in capped), sorted(capped)[:6])


def t_the_passwd_name_is_still_the_long_one():
    """The cap is a display rule, not a change to the box. A truncated
    name in the table would make `ps -eo user,uid` unresolvable."""
    s = shell()
    pw = run(s, "getent passwd systemd-timesync")
    check("passwd still holds the full name", pw.startswith("systemd-timesync:"),
          pw[:40])
    uid = run(s, "ps -eo user,uid --no-headers | grep '^systemd+' | head -1")
    check("...and its uid still resolves",
          bool(uid.strip()) and uid.split()[-1].isdigit(), repr(uid[:40]))


# -- the declared widths --------------------------------------------------

def t_each_field_pads_to_its_declared_width():
    s = shell()
    for f, want in sorted(DECLARED.items()):
        if f == "pid":
            continue
        head = lines(s, "ps -o %s,pid -p 1" % f)[0]
        # pid is the last column: 7 wide, one separating space.
        eq("declared width of %-6s" % f, len(head) - 8, want)


def t_pid_is_seven_because_pid_max_says_so():
    s = shell()
    head = lines(s, "ps -o pid,comm -p 1")[0]
    eq("the PID column is seven wide", head.index("PID") + 3, 7)
    eq("...which is the width of pid_max",
       len(run(s, "cat /proc/sys/kernel/pid_max").strip()), 7)


def t_a_long_cell_is_truncated_not_widened():
    """procps cuts args to 27 when something follows it, with no marker."""
    s = shell()
    long_pid = None
    for ln in lines(s, "ps -eo pid,args --no-headers"):
        parts = ln.strip().split(None, 1)
        if len(parts) == 2 and len(parts[1]) > 40:
            long_pid = parts[0]
            break
    check("the box has a command line longer than 40", long_pid is not None)
    if long_pid is None:
        return
    out = lines(s, "ps -o args,pid -p %s" % long_pid)
    eq("the header is the declared width", len(out[0]) - 8, 27)
    eq("the row is cut to it, not widened", len(out[1]) - 8, 27)
    check("and not marked", not out[1][:27].rstrip().endswith("+"),
          repr(out[1][:30]))


def t_the_last_column_is_neither_padded_nor_cut():
    s = shell()
    full = run(s, "ps -o args -p 1 --no-headers").strip()
    cut = lines(s, "ps -o args,pid -p 1")[1][:27].rstrip()
    check("args alone is the whole command line", len(full) > 0, full)
    check("...and is not padded", not full.endswith(" "), repr(full[-6:]))
    check("args before pid is the declared width",
          len(cut) <= 27, repr(cut))


def t_an_explicit_width_overrides_the_declared_one():
    s = shell()
    head = lines(s, "ps -o user:20,pid -p 1")[0]
    check("the colon is a width, not part of the name",
          "USER:20" not in head, head[:30])
    eq("...and it is honoured", len(head) - 8, 20)
    row = lines(s, "ps -o user:20,pid -p 1")[1]
    check("the value is there", row.split()[0] == "root", row[:30])


# -- selection ------------------------------------------------------------

def t_selectors_add_rows_they_do_not_replace_them():
    """-e means every process; a -p beside it cannot subtract."""
    s = shell()
    every = len(lines(s, "ps -eo pid --no-headers"))
    with_p = len(lines(s, "ps -eo pid -p 1 --no-headers"))
    eq("-e with -p is still every process", with_p, every)
    one = len(lines(s, "ps -o pid -p 1 --no-headers"))
    eq("...and -p alone is one", one, 1)
    users = len(lines(s, "ps -o pid -u www-data --no-headers"))
    check("the box has www-data processes", users > 0, "%d" % users)
    both = len(lines(s, "ps -o pid -p 1 -u www-data --no-headers"))
    eq("-p and -u are unioned", both, users + 1)


def t_a_busy_process_still_fits_its_column():
    """%CPU is four columns wide and procps keeps it that way.

    One decimal below a hundred, a whole number at a hundred or more --
    measured in debian:trixie, procps 4.0.4, where a busy process reads
    " 100" and a 29.9% one reads "29.9". We printed "%.1f" always, so
    the box's own miner at 212% came out "212.0" and shifted the rest of
    that row. It is load-dependent, which is why it reached the gate as
    an intermittent failure of this suite rather than as a finding.
    """
    f = getattr(fs.Shell, "_ps_pct", None)
    check("there is a percent formatter", callable(f),
          "a four-column field cannot hold %.1f of 212")
    if not callable(f):
        return
    for v, want in ((0.0, "0.0"), (2.5, "2.5"), (29.9, "29.9"),
                    (99.9, "99.9"), (100.0, "100"), (212.0, "212")):
        eq("%%CPU of %s" % v, f(v), want)
    s = shell()
    bad = [c for c in (ln.split()[2] for ln in lines(s, "ps aux")[1:])
           if len(c) > 4]
    eq("no %CPU cell is wider than its column", bad[:3], [])


def t_top_caps_the_user_the_same_way():
    """top's column has room for nine and it still caps at eight.

    Measured on the guest: `top -bn1` prints systemd+ and message+, the
    same two names ps prints, in a USER column one character wider. Ours
    cut to nine with no marker -- "systemd-t", a name neither procps nor
    /etc/passwd has.
    """
    s = shell()
    out = lines(s, "top -bn1")
    head = next(i for i, ln in enumerate(out) if "PID USER" in ln)
    users = {ln.split()[1] for ln in out[head + 1:]
             if ln.split() and ln.split()[0].isdigit()}
    check("top has rows", len(users) > 1, sorted(users)[:4])
    eq("top prints no user longer than eight",
       sorted(u for u in users if len(u) > 8), [])
    check("...and marks the ones it cut",
          any(u.endswith("+") for u in users), sorted(users)[:6])


TESTS = [t_aux_rows_line_up_with_the_aux_header,
         t_a_busy_process_still_fits_its_column,
         t_top_caps_the_user_the_same_way,
         t_ef_rows_line_up_with_the_ef_header,
         t_no_user_column_is_longer_than_eight,
         t_the_passwd_name_is_still_the_long_one,
         t_each_field_pads_to_its_declared_width,
         t_pid_is_seven_because_pid_max_says_so,
         t_a_long_cell_is_truncated_not_widened,
         t_the_last_column_is_neither_padded_nor_cut,
         t_an_explicit_width_overrides_the_declared_one,
         t_selectors_add_rows_they_do_not_replace_them]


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
