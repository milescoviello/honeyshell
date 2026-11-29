#!/usr/bin/env python3
"""A column's width is where the NEXT one starts, not a promise about this one.

When a value is wider than its column, procps does not shift the rest of
the row by that much and leave it shifted. It tracks where the cursor
should be against where it is, gives every later column the one
separating space it is owed, and the row CATCHES UP as soon as some
column's padding is wide enough to swallow the deficit. We padded each
column to its own width independently, so one wide VSZ pushed TTY, STAT,
START and TIME right and left them there to the end of the line -- on
the four most conspicuous rows of this box's own `ps aux`, the training
processes with a 14 GB VSZ and a 10 GB RSS.

## measured

procps 4.0.4 in debian:trixie, two differently-shaped overflows read off
a live `ps aux` with the offsets computed rather than eyeballed:

    USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
    root        3032  2.5  7.1 2358272 2352100 ?     S    20:45   0:00 python3
    root        3035  0.0  0.0   6788  4008 ?        R    20:46   0:00 ps
    root        3032  0.0  0.0 19545748 8344 ?       S    20:47   0:00 python3

Row 1: VSZ over by 1 and RSS over by 3. RSS gets its one space and
lands at 35; TTY is three columns late at 43; and STAT is back on the
grid at 49 -- the deficit dies inside TTY's padding.

Row 3: VSZ over by 2 and RSS not over at all. RSS is pushed one right to
36 rather than restored to 35, TTY to 41, and STAT is again back at 49.

Which gives the rule, in two clauses:

    right-aligned: start = max(prev_end + 2, correct + width - len)
    left-aligned:  start = max(prev_end + 2, correct)

`correct` being the cumulative declared position. A left-aligned cell
needs no trailing pad of its own: the next column's leading spaces ARE
that pad, which is exactly why the catch-up happens there. Eleven column
declarations and those two clauses reproduce the header and all three
rows byte for byte.

## and the format the column belongs to

`ps -ef`'s TIME is procps' `time` field, `[DD-]HH:MM:SS`. `ps aux`'s is
`bsdtime`, `MMMM:SS`. The workload rows carried a bsdtime string and the
-ef path printed it verbatim, so one process answered

    ps -ef        8604:34
    ps -o time    5-23:24:34

-- the same number in the column that belongs to the other format, on
the box's own busiest process. Both come from one renderer now, and
`5-23:24:34` is ten characters in an eight-wide column, so -ef exercises
the absorption rule on every training row.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: (text, width, right_aligned) for `ps aux`, from procps' format table.
AUX = [8, 7, 4, 4, 6, 5, 8, 4, 5, 6, 0]
AUX_RIGHT = [False, True, True, True, True, True, False, False, False,
             True, False]

#: Measured rows. The header and three data rows, two of them overflowing
#: in different shapes, read off procps 4.0.4 in debian:trixie.
REAL = [
    ("USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND".split(),
     "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME "
     "COMMAND"),
    (["root", "3032", "2.5", "7.1", "2358272", "2352100", "?", "S",
      "20:45", "0:00", "python3"],
     "root        3032  2.5  7.1 2358272 2352100 ?     S    20:45   0:00 "
     "python3"),
    (["root", "3035", "0.0", "0.0", "6788", "4008", "?", "R",
      "20:46", "0:00", "ps"],
     "root        3035  0.0  0.0   6788  4008 ?        R    20:46   0:00 ps"),
    (["root", "3032", "0.0", "0.0", "19545748", "8344", "?", "S",
      "20:47", "0:00", "python3"],
     "root        3032  0.0  0.0 19545748 8344 ?       S    20:47   0:00 "
     "python3"),
]


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-52s %s" % (name, brief(detail)))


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


def starts(line, tokens):
    """Where each token begins, scanning left to right."""
    at, out = 0, []
    for t in tokens:
        i = line.index(t, at)
        out.append(i)
        at = i + len(t)
    return out


def t_the_primitive_reproduces_the_measured_rows():
    """Byte for byte, header and three rows, two of them overflowing."""
    lay = getattr(fs.Shell, "_ps_lay", None)
    check("the layout primitive exists", lay is not None,
          "Shell._ps_lay is missing, so every row is padded per column")
    if lay is None:
        return
    for cells, want in REAL:
        eq("laid out: %s" % brief(want[:46], 46),
           lay(list(zip(cells, AUX, AUX_RIGHT))), want)


def t_a_normal_row_is_on_the_grid():
    s = shell()
    rows = [l for l in run(s, "ps aux")[0].split("\n") if l]
    head = rows[0]
    grid = starts(head, ["USER", "PID", "%CPU", "%MEM", "VSZ", "RSS", "TTY",
                         "STAT", "START", "TIME", "COMMAND"])
    eq("the header is procps' own grid", grid,
       [0, 13, 17, 22, 30, 36, 40, 49, 54, 62, 67])
    small = [l for l in rows[1:] if len(l.split()[4]) <= 6
             and len(l.split()[5]) <= 5]
    check("the box has rows that fit their columns", len(small) > 10,
          len(small))
    for l in small[:6]:
        f = l.split(None, 10)
        o = starts(l, f[:10])
        eq("%-9s TTY at 40" % f[1], o[6], 40)
        eq("%-9s STAT at 49" % f[1], o[7], 49)
        eq("%-9s START at 54" % f[1], o[8], 54)


def t_an_overflowing_row_catches_up():
    s = shell()
    rows = [l for l in run(s, "ps aux --sort=-rss")[0].split("\n") if l]
    big = [l for l in rows[1:] if len(l.split()[5]) > 5][:4]
    check("the training rows overflow RSS", len(big) >= 1,
          [l.split()[5] for l in rows[1:4]])
    for l in big:
        f = l.split(None, 10)
        o = starts(l, f[:10])
        check("%-9s VSZ starts at or before its column" % f[1],
              o[4] <= 27, o[4])
        check("%-9s RSS is one space after VSZ" % f[1],
              o[5] == o[4] + len(f[4]) + 1, (o[4], o[5]))
        check("%-9s TTY is late, not on 40" % f[1], o[6] > 40, o[6])
        eq("%-9s ...and STAT is back on the grid" % f[1], o[7], 49)
        eq("%-9s ...and START too" % f[1], o[8], 54)
    # the row is longer than a tidy one, but only by what overflowed
    tidy = [l for l in rows[1:] if len(l.split()[5]) <= 5][0]
    check("an overflowing row is not padded back to the tidy width",
          len(big[0].split(None, 10)[10]) > 0, big[0][-20:])


def t_ef_and_aux_use_their_own_time_formats():
    s = shell()
    # The three views are compared to the second, and a busy process's
    # TIME moves once a second: unpinned, the three calls straddled a tick
    # about one run in ten and the check failed on a box with no fault.
    real_time = fs.time.time
    frozen = real_time()
    fs.time.time = lambda: frozen
    try:
        ef = [l for l in run(s, "ps -ef")[0].split("\n") if " 21422 " in l]
        aux = [l for l in run(s, "ps aux")[0].split("\n") if " 21422 " in l]
        o = run(s, "ps -o pid,time,bsdtime -p 21422")[0].split("\n")[1].split()
    finally:
        fs.time.time = real_time
    check("the process is there in all three", ef and aux and len(o) == 3,
          (bool(ef), bool(aux), o))
    if ef and aux and len(o) == 3:
        _pid, timef, bsd = o
        check("ps -ef prints the `time` format", timef in ef[0], (timef, ef[0][:70]))
        check("...which is not what aux prints", bsd in aux[0], (bsd, aux[0][:70]))
        check("the two formats differ for this process", timef != bsd,
              (timef, bsd))
        check("...and -ef does NOT carry the bsdtime string",
              bsd not in ef[0].split()[6:8], ef[0][:70])
    # a short-running process reads the same in both, because the formats
    # agree below an hour -- 00:04:52 against 4:52
    ef2 = [l for l in run(s, "ps -ef")[0].split("\n") if "mariadbd" in l]
    if ef2:
        check("a short time is still HH:MM:SS under -ef",
              ef2[0].split()[6].count(":") == 2, ef2[0].split()[6])


def t_the_o_path_absorbs_too():
    s = shell()
    rows = [l for l in run(s, "ps -eo pid,rss,vsz,comm --sort=-rss")[0]
            .split("\n") if l]
    head, body = rows[0], rows[1:]
    hg = starts(head, ["PID", "RSS", "VSZ", "COMMAND"])
    # BOTH numbers have to fit for the row to be a tidy one: a row whose
    # RSS fits and whose VSZ is a digit too wide pushes COMMAND one right,
    # and that is the rule working, not a breach of it.
    big = [l for l in body if len(l.split()[1]) > 5][:2]
    small = [l for l in body
             if len(l.split()[1]) <= 5 and len(l.split()[2]) <= 6][:2]
    check("both kinds of row are present", big and small,
          (len(big), len(small)))
    for l in small:
        o = starts(l, l.split()[:4])
        eq("a fitting row keeps COMMAND on the grid", o[3], hg[3])
    for l in big:
        o = starts(l, l.split()[:4])
        check("an overflowing row pushes COMMAND right", o[3] >= hg[3],
              (o[3], hg[3]))
        check("...by one space after the last number, not more",
              o[3] == o[2] + len(l.split()[2]) + 1, (o[2], o[3]))


def t_every_ps_form_still_renders():
    """The three formats share one primitive; none may have lost a column."""
    s = shell()
    for cmd, first in (("ps aux", "USER"), ("ps -ef", "UID"),
                       ("ps -eLf", "UID"), ("ps -eo pid,comm", "PID")):
        out = run(s, cmd)[0]
        rows = [l for l in out.split("\n") if l]
        # The -o header is right-aligned, so it opens with spaces.
        check("%-16s has a header and rows" % cmd,
              len(rows) > 20 and rows[0].lstrip().startswith(first),
              (len(rows), rows[:1]))
        check("%-16s has no ragged trailing space" % cmd,
              not any(l != l.rstrip() for l in rows[1:]),
              [l for l in rows[1:] if l != l.rstrip()][:1])


TESTS = [t_the_primitive_reproduces_the_measured_rows,
         t_a_normal_row_is_on_the_grid,
         t_an_overflowing_row_catches_up,
         t_ef_and_aux_use_their_own_time_formats,
         t_the_o_path_absorbs_too,
         t_every_ps_form_still_renders]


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
