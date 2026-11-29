r"""`w`'s flags, its FROM column, and the three it read and dropped.

```python
short = any(x.startswith("-") and ("h" in x or "s" in x) for x in a)
```

`short` was computed on that line and never used again, so `-s` did
nothing. The header test beside it matched any argument containing an
`h`, so `--short` was read as `--no-header` as well and printed a long
row with no header at all. `-f` was not looked at, `PROCPS_FROMLEN` was
not read, and an unknown option was accepted in silence with rc 0.

## measured against the Debian binary, not this host's

procps-ng 4.0.4 from `procps_4.0.4-9_amd64.deb`, unpacked in a
debian:trixie container. **Not** this host's `w`, which is Ubuntu's build
of the same version and is not the same program: Debian's `--help` lists
`-t, --terminal` and Ubuntu's does not. One version is not one binary,
and our help text -- which has the `-t` line -- is right.

| invocation | header |
|---|---|
| `w` | `USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT` |
| `w -s` | `USER     TTY      FROM               IDLE WHAT` |
| `w -f` | `USER     TTY       LOGIN@   IDLE   JCPU   PCPU  WHAT` |
| `w -sf` | `USER     TTY         IDLE WHAT` |

`-f` is documented as "show remote hostname field" and on Debian it
*hides* it, because the field is shown by default: the flag is a toggle.
Taking it out moves everything after it sixteen columns left and leaves
both separators behind.

`PROCPS_FROMLEN` sets that width -- 8, 16, 24, 30 and 100 all measured.
Outside [8, 256], or not a number at all, it warns on stderr and keeps
16, with rc still 0. `USERLEN` is read by the same code and changes
nothing visible at any value, so nothing here claims anything about it:
what it would change is the row, and a container has no logind sessions
for `w` to print rows from. That is also why the row's own internal
columns are not pinned here -- the only rows available came from the
wrong distribution's build.

Run from `honeypot/`.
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

HEADERS = {
    "": "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT",
    "-s": "USER     TTY      FROM               IDLE WHAT",
    "-f": "USER     TTY       LOGIN@   IDLE   JCPU   PCPU  WHAT",
    "-sf": "USER     TTY         IDLE WHAT",
    "--short": "USER     TTY      FROM               IDLE WHAT",
    "--from": "USER     TTY       LOGIN@   IDLE   JCPU   PCPU  WHAT",
}
WIDE = ("USER     TTY      FROM                     LOGIN@   IDLE   JCPU"
        "   PCPU  WHAT")
WIDE_SHORT = "USER     TTY      FROM                       IDLE WHAT"
FROMWARN = ("w: from length environment PROCPS_FROMLEN must be between "
            "8 and 256, ignoring")


def brief(x, n=90):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-50s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 44),
                                                 brief(got, 44)))


def run(cmd):
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = s.run(cmd) or ""
    err = "".join(s._err)
    return out, err, s.last_rc


def header_of(out):
    for ln in out.split("\n"):
        if ln.startswith("USER "):
            return ln
    return None


def row_of(out):
    for ln in out.split("\n"):
        if ln.startswith("root "):
            return ln
    return None


def t_every_flag_spelling_gets_its_own_header():
    for flag, want in sorted(HEADERS.items()):
        out, err, rc = run(("w " + flag).strip())
        eq("w %-8s header" % (flag or "(none)"), header_of(out), want)
        eq("w %-8s rc" % (flag or "(none)"), rc, 0)
        eq("w %-8s says nothing on stderr" % (flag or "(none)"), err, "")


def t_the_header_flag_is_not_every_flag_with_an_h_in_it():
    """--short contains an h, and used to be read as --no-header too."""
    check("--short keeps its header",
          header_of(run("w --short")[0]) is not None, run("w --short")[0][:80])
    check("-h drops it", header_of(run("w -h")[0]) is None,
          run("w -h")[0][:80])
    check("--no-header drops it",
          header_of(run("w --no-header")[0]) is None, "")
    check("...but keeps the row", row_of(run("w -h")[0]) is not None,
          run("w -h")[0][:80])


def t_the_from_column_is_what_procps_fromlen_says():
    eq("PROCPS_FROMLEN=24 widens it",
       header_of(run("PROCPS_FROMLEN=24 w")[0]), WIDE)
    eq("...in the short form too",
       header_of(run("PROCPS_FROMLEN=24 w -s")[0]), WIDE_SHORT)
    out, err, rc = run("PROCPS_FROMLEN=8 w")
    check("PROCPS_FROMLEN=8 narrows it",
          header_of(out) == "USER     TTY      FROM     LOGIN@   IDLE   "
                            "JCPU   PCPU  WHAT", header_of(out))
    # the row moves with it, or the table is not a table
    for n in (8, 24, 30):
        out = run("PROCPS_FROMLEN=%d w" % n)[0]
        h, r = header_of(out), row_of(out)
        check("at %d the row's LOGIN@ starts where the header's does" % n,
              bool(h and r) and h.index("LOGIN@") == r.index(":") - 2,
              (h, r))


def t_an_out_of_range_width_warns_and_keeps_sixteen():
    for v in ("7", "0", "abc", "1000", "-5"):
        out, err, rc = run("PROCPS_FROMLEN=%s w" % v)
        eq("PROCPS_FROMLEN=%s keeps the default" % v, header_of(out),
           HEADERS[""])
        eq("...and warns", err.strip(), FROMWARN)
        eq("...with rc 0", rc, 0)
    for v in ("8", "256"):
        eq("PROCPS_FROMLEN=%s is in range" % v,
           run("PROCPS_FROMLEN=%s w" % v)[1], "")


def t_an_unexported_assignment_is_not_in_the_environment():
    """`X=1; w` does not put X in w's environment; `export` does."""
    eq("a plain assignment is ignored",
       header_of(run("PROCPS_FROMLEN=30; w")[0]), HEADERS[""])
    check("an exported one is not",
          header_of(run("export PROCPS_FROMLEN=30; w")[0]) != HEADERS[""],
          header_of(run("export PROCPS_FROMLEN=30; w")[0]))
    check("and the command prefix form is not either",
          header_of(run("PROCPS_FROMLEN=30 w")[0]) != HEADERS[""], "")


def t_an_unknown_option_is_refused_the_way_procps_refuses_it():
    out, err, rc = run("w -x")
    eq("a bad short option exits 1", rc, 1)
    eq("...prints nothing on stdout", out, "")
    eq("...and names the letter", err.split("\n")[0],
       "w: invalid option -- 'x'")
    out, err, rc = run("w --bogus")
    eq("a bad long option exits 1", rc, 1)
    eq("...prints nothing on stdout", out, "")
    eq("...and names the option", err.split("\n")[0],
       "w: unrecognized option '--bogus'")
    # the usage that follows is the same text --help prints
    helptext = run("w --help")[0]
    check("...followed by the usage --help gives",
          helptext.strip() and helptext.strip() in err,
          err[-120:])


def t_the_rows_line_up_under_their_own_headers():
    for flag in ("", "-s", "-f", "-sf"):
        out = run(("w " + flag).strip())[0]
        h, r = header_of(out), row_of(out)
        check("w %-4s has both a header and a row" % (flag or "-"),
              bool(h and r), out[:80])
        if not (h and r):
            continue
        if "f" not in flag:
            # the row's third field starts in the header's FROM column
            check("w %-4s starts FROM where the header does" % (flag or "-"),
                  r[h.index("FROM")] != " ", (h, r))
        else:
            check("w %-4s has no FROM column" % flag, "FROM" not in h, h)
        if "s" in flag:
            # IDLE is right aligned, so its last character is under the
            # last character of the label
            # WHAT is the command line ("w -s"), so find IDLE by its shape
            # rather than by position from the end.
            idle = next((t for t in r.split()
                         if re.fullmatch(r"\d+\.\d\ds|\d+:\d\d[ms]?|\d+days",
                                         t)), r.split()[-2])
            eq("w %-4s ends IDLE under its label" % flag,
               r.rindex(idle) + len(idle), h.index("IDLE") + 4)


def t_f_removes_exactly_sixteen_columns():
    long_h = HEADERS[""]
    nofrom_h = HEADERS["-f"]
    eq("the tail moves left by the width of the field",
       long_h.index("LOGIN@") - nofrom_h.index("LOGIN@"), 16)
    eq("...and the short tail with it",
       HEADERS["-s"].index("IDLE") - HEADERS["-sf"].index("IDLE"), 16)


TESTS = [t_every_flag_spelling_gets_its_own_header,
         t_the_header_flag_is_not_every_flag_with_an_h_in_it,
         t_the_from_column_is_what_procps_fromlen_says,
         t_an_out_of_range_width_warns_and_keeps_sixteen,
         t_an_unexported_assignment_is_not_in_the_environment,
         t_an_unknown_option_is_refused_the_way_procps_refuses_it,
         t_the_rows_line_up_under_their_own_headers,
         t_f_removes_exactly_sixteen_columns]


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
