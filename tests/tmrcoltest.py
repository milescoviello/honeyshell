r"""The timer table was laid out by hand, and two flags lied about it.

Live verification of sweep 306 -- which taught `_systemd_span` systemd's
ladder, so a week-old timer reads "6 days" and not "6 days 21h" -- put
the shortened string into a column that had been eight characters wide
since it was written, and the row came out ragged:

    ... 22h ago  dpkg-db-backup.timer         dpkg-db-backup.service
    ... 6 days ago fstrim.timer                 fstrim.service

Nothing in systemd's table can do that. It sizes every column to the
widest cell it is actually printing, so the rows cannot disagree about
where a column starts. Ours was `"%s %-8s %-27s %-8s %-28s %s"`, a
format string with the widths typed into it, which is the same bug the
verb immediately below this one -- list-unit-files -- had fixed four
sweeps earlier and left a comment about.

The fixed widths were only the visible half. Measured against the guest
(systemd 257, 257.13-1~deb13u1):

  - LEFT and PASSED are right-aligned, header included, and ours were
    left-aligned: `7h      ` where the guest prints `      7h`.
  - The operands were thrown away. `systemctl list-timers nosuch.timer`
    answered with all eight timers and "8 timers listed."; the guest
    prints a header collapsed to `NEXT LEFT LAST PASSED UNIT ACTIVATES`
    and "0 timers listed.", rc 0.
  - A bare name takes the verb's own suffix -- `list-timers man-db`
    finds man-db.timer -- but a pattern holding a glob character is used
    verbatim, so `man-d?` and `*-db` match nothing. That is the opposite
    of list-unit-files, where a bare `ssh` matches nothing, and the two
    verbs are a few lines apart.
  - The last line of the legend, `Pass --all to see loaded but inactive
    timers, too.`, was missing, and `--all`/`-a` is what suppresses it.
  - `--no-legend` was not read at all here, so it printed the header and
    the trailing block anyway. When the header is not printed it also
    stops setting the width floor: with one row the guest prints PASSED
    one character wide.

And the flag that was read was read wrongly, in the neighbouring verb.
`--plain` was treated as a second spelling of `--no-legend`, while the
box's own `systemctl --help` -- helpdb.py line 3842 -- says what it
actually does:

    --plain   Print unit dependencies as a list instead of a tree

Measured: `list-units --plain` and `list-units --no-legend` are 127 and
119 lines on the guest, and list-timers is 11 and 7. Our help text and
our behaviour were describing different programs, which is the cheapest
kind of contradiction to find -- both halves ship in the same binary.

Run from `honeypot/`, or on the guest.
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

HINT = "Pass --all to see loaded but inactive timers, too."


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-52s %s" % (name, detail))


def eq(name, got, want):
    check(name, got == want, "want %r got %r" % (want, got))


def run(s, cmd):
    o = s.run(cmd) or ""
    o += "".join(s._err)
    s._err.clear()
    return o.rstrip("\n"), s.last_rc


def rows_of(text):
    """The data rows: everything between the header and the blank line."""
    lines = text.split("\n")
    body = []
    for ln in lines[1:]:
        if not ln.strip():
            break
        body.append(ln)
    return lines[0], body


def units_in(text):
    _, body = rows_of(text)
    return [ln.split()[-1].replace(".service", ".timer") for ln in body]


# -- the table is sized to what it prints ---------------------------------

def t_every_row_puts_a_column_in_the_same_place():
    """A ragged row is a thing systemd's table cannot produce."""
    s = shell()
    text, _ = run(s, "systemctl list-timers --no-pager")
    head, body = rows_of(text)
    check("there are rows to check", len(body) >= 4, "%d rows" % len(body))
    u_at, a_at = head.index("UNIT"), head.index("ACTIVATES")
    last_at = head.index("LAST")
    for ln in body:
        # Named from the trailing service rather than the UNIT column,
        # because the column is what is in question here.
        nm = ln.split()[-1]
        check("UNIT starts at the header's column: %s" % nm,
              len(ln) > a_at and ln[u_at - 1] == " " and ln[u_at] != " ",
              repr(ln[max(0, u_at - 12):u_at + 14]))
        check("ACTIVATES starts at the header's column: %s" % nm,
              len(ln) > a_at and ln[a_at - 1] == " " and ln[a_at] != " ",
              repr(ln[max(0, a_at - 12):a_at + 14]))
        check("LAST starts at the header's column: %s" % nm,
              ln[last_at - 1] == " " and ln[last_at] != " ",
              repr(ln[last_at - 10:last_at + 10]))


def t_left_and_passed_are_right_aligned():
    """`7h` sits at the right of its column, the way the guest prints it."""
    s = shell()
    text, _ = run(s, "systemctl list-timers --no-pager")
    head, body = rows_of(text)
    # A right-aligned column ends where the next one begins, less the
    # single separating space -- that is true of the header too, which is
    # how a left-aligned header gives itself away.
    eq("the LEFT header is flush with its column",
       head.index("LEFT") + 4, head.index("LAST") - 1)
    eq("the PASSED header is flush with its column",
       head.index("PASSED") + 6, head.index("UNIT") - 1)
    l_end, p_end = head.index("LEFT") + 4, head.index("PASSED") + 6
    # The LEFT column starts after the 27-character NEXT timestamp and one
    # separator. This counted back a hardcoded EIGHT from the right edge
    # instead, which reached into the timestamp whenever the column was
    # narrower than that -- and it is, whenever no timer is between an
    # hour and a day away. The check then measured "UTC 6 days" and went
    # red for a reason that had nothing to do with alignment. A structural
    # check has to take both edges from the table, not one edge and a
    # guess.
    l_start = 28
    short = 0
    for ln in body:
        nm = ln.split()[-1]
        check("LEFT is right-aligned: %s" % nm,
              ln[l_end - 1] != " " and ln[l_end] == " ",
              repr(ln[l_end - 9:l_end + 1]))
        check("PASSED is right-aligned: %s" % nm,
              ln[p_end - 1] != " " and ln[p_end] == " ",
              repr(ln[p_end - 11:p_end + 1]))
        if ln[l_start:l_end].startswith(" "):
            short += 1
    check("at least one LEFT value is shorter than its column",
          short > 0, "otherwise alignment is untested")


def t_a_column_is_no_wider_than_its_widest_cell():
    """One timer named, and the UNIT column is that name wide."""
    s = shell()
    text, _ = run(s, "systemctl list-timers --no-pager fstrim.timer")
    head, body = rows_of(text)
    eq("one row", len(body), 1)
    eq("the UNIT column fits fstrim.timer exactly",
       head.index("ACTIVATES") - head.index("UNIT") - 1, len("fstrim.timer"))
    # LAST is a fixed-width timestamp, so the column is 27 and the cell
    # after it starts immediately -- no padding anywhere, which is what
    # "sized to the widest cell" means when there is only one cell. The
    # PASSED value itself is not spelled out here: how long ago fstrim
    # last ran moves with the clock.
    last_at, row = head.index("LAST"), body[0]
    check("the LAST column is a timestamp wide",
          row[last_at:last_at + 27].endswith(" UTC")
          and row[last_at + 27] == " ",
          repr(row[last_at:last_at + 30]))
    check("the PASSED column fits its one cell",
          row[last_at + 28] != " ",
          repr(row[last_at + 28:head.index("PASSED") + 6]))


def t_nothing_matched_collapses_every_column():
    s = shell()
    text, rc = run(s, "systemctl list-timers --no-pager nosuch.timer")
    head, body = rows_of(text)
    eq("the header is all that is left", head,
       "NEXT LEFT LAST PASSED UNIT ACTIVATES")
    eq("no rows", body, [])
    check("counted as none", "0 timers listed." in text, text[-60:])
    eq("still succeeds", rc, 0)


# -- the operands are operands --------------------------------------------

def t_a_pattern_selects_timers():
    s = shell()
    for pat, want in (("fstrim.timer", ["fstrim.timer"]),
                      ("man-db.timer", ["man-db.timer"]),
                      ("fstrim.timer man-db.timer",
                       ["fstrim.timer", "man-db.timer"])):
        text, _ = run(s, "systemctl list-timers --no-pager %s" % pat)
        eq("selects: %s" % pat, sorted(units_in(text)), sorted(want))
        check("count agrees: %s" % pat,
              "%d timers listed." % len(want) in text, text[-40:])


def t_a_bare_name_takes_the_timer_suffix():
    """`list-timers man-db` finds man-db.timer. list-unit-files does not."""
    s = shell()
    for bare in ("fstrim", "man-db", "logrotate"):
        text, _ = run(s, "systemctl list-timers --no-pager %s" % bare)
        eq("bare name matches: %s" % bare, units_in(text),
           [bare + ".timer"])


def t_a_glob_is_used_verbatim():
    """No suffix is appended to a pattern, so `man-d?` matches nothing."""
    s = shell()
    for pat, want in (("man-d?", 0), ("*-db", 0), ("e2scrub_al?", 0),
                      ("*scrub*", 1), ("fstri*", 1), ("*daily*", 2)):
        text, _ = run(s, "systemctl list-timers --no-pager '%s'" % pat)
        eq("glob %-12s matches" % pat, len(units_in(text)), want)


def t_a_wrong_suffix_matches_nothing():
    s = shell()
    for pat in ("fstrim.service", "man-db.timer.timer", "FSTRIM"):
        text, _ = run(s, "systemctl list-timers --no-pager %s" % pat)
        eq("no match: %s" % pat, units_in(text), [])


# -- the legend -----------------------------------------------------------

def t_the_legend_ends_with_the_all_hint():
    s = shell()
    text, _ = run(s, "systemctl list-timers --no-pager")
    eq("the hint is the last line", text.split("\n")[-1], HINT)
    text, _ = run(s, "systemctl list-timers --no-pager nosuch.timer")
    eq("printed even when nothing matched", text.split("\n")[-1], HINT)


def t_all_suppresses_the_hint():
    s = shell()
    for flag in ("--all", "-a"):
        text, _ = run(s, "systemctl list-timers --no-pager %s" % flag)
        check("%s drops the hint" % flag, HINT not in text,
              text.split("\n")[-1])
        check("%s keeps the count" % flag, "timers listed." in text,
              text.split("\n")[-1])


def t_no_legend_drops_the_header_and_the_block():
    s = shell()
    full, _ = run(s, "systemctl list-timers --no-pager")
    _, body = rows_of(full)
    text, _ = run(s, "systemctl list-timers --no-pager --no-legend")
    lines = text.split("\n")
    eq("rows only", len(lines), len(body))
    check("no header", "NEXT" not in text, lines[0][:40])
    check("no count", "timers listed." not in text, lines[-1][:40])
    check("no hint", HINT not in text, lines[-1][:40])


def t_a_hidden_header_sets_no_width():
    """With the header gone the columns shrink to the cells, so a single
    row has no padding left in it anywhere."""
    s = shell()
    text, _ = run(s, "systemctl list-timers --no-pager --no-legend "
                     "fstrim.timer")
    eq("one row", len(text.split("\n")), 1)
    check("no column is padded", "  " not in text, repr(text))


def t_plain_is_not_a_spelling_of_no_legend():
    """The box's own --help says --plain is about dependency trees."""
    s = shell()
    for verb in ("list-timers", "list-units"):
        plain, _ = run(s, "systemctl %s --no-pager --plain" % verb)
        full, _ = run(s, "systemctl %s --no-pager" % verb)
        eq("--plain changes nothing: %s" % verb,
           len(plain.split("\n")), len(full.split("\n")))
        check("--plain keeps the header: %s" % verb,
              plain.split("\n")[0].split()[0] in ("NEXT", "UNIT"),
              plain.split("\n")[0][:40])
    helptext, _ = run(s, "systemctl --help")
    check("and --help still describes the tree",
          "tree" in helptext and "--plain" in helptext,
          helptext[:60])


TESTS = [t_every_row_puts_a_column_in_the_same_place,
         t_left_and_passed_are_right_aligned,
         t_a_column_is_no_wider_than_its_widest_cell,
         t_nothing_matched_collapses_every_column,
         t_a_pattern_selects_timers,
         t_a_bare_name_takes_the_timer_suffix,
         t_a_glob_is_used_verbatim,
         t_a_wrong_suffix_matches_nothing,
         t_the_legend_ends_with_the_all_hint,
         t_all_suppresses_the_hint,
         t_no_legend_drops_the_header_and_the_block,
         t_a_hidden_header_sets_no_width,
         t_plain_is_not_a_spelling_of_no_legend]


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
