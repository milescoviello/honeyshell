r"""netstat's header sat one column left of its own rows.

```
Proto Recv-Q Send-Q Local Address           Foreign Address         State      PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd
```

Count the spaces after `State`: six in the header, which puts
`PID/Program name` at column 79, and the rows put their pid at 80. Real
net-tools writes seven, measured against net-tools 2.10 in
debian:trixie -- the same version this box reports -- with and without
`-p`:

    -tuln    ...Foreign Address         State      |
    -tulpn   ...Foreign Address         State       PID/Program name    |

(the `|` marks end-of-line; the trailing spaces are real). Without `-p`
the State field is eleven wide and the header's six trailing spaces fill
it exactly. With `-p` a separator space follows, so the header needs
seven. One command, and the only recon command more common than
`ss -tlnp`, disagreeing with itself about where its last column starts.

## the rows lost their padding

`line.rstrip()` before the newline. net-tools pads: the State field to
eleven, and `PID/Program name` to twenty with the pid/name string
truncated to nineteen first --

    2953/python3        |
    2956/a-very-long-pr |

-- which is `%-20.19s`. A row that ends in spaces looks like nothing at
all until something diffs it, and `netstat -tulpn | cut -c80-` is not an
exotic thing for a script to do.

## -A was accepted and thrown away

`netstat -A unix` printed the **Internet** table. `-A` takes an address
family and the value went nowhere, so:

| | real | ours |
|---|---|---|
| `-A inet` | IPv4 rows only | every row |
| `-A inet6` | IPv6 rows only | every row |
| `-A unix` | the UNIX domain sockets table | the Internet table |
| `-A nosuchfam` | `Unknown address family \`nosuchfam'.` on stderr, rc 1 | the table, rc 0 |

`--inet` had the same hole from the other direction: `_NETSTAT_LONGS`
mapped it to the empty string, so it was recognised and did nothing,
while `--inet6` mapped to `6` and worked. The short forms `-4` and `-6`
were already right -- which is how the gap survived, because the flag
everyone types works.

Run from `honeypot/`, or on the guest.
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


def brief(x, n=88):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 42),
                                                 brief(got, 42)))


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err.clear()
    return out, err, s.last_rc


def table(out):
    lines = out.split("\n")
    hdr = next(l for l in lines if l.startswith("Proto"))
    body = [l for l in lines if l.startswith(("tcp", "udp"))]
    return hdr, body


# -- the header and the rows ---------------------------------------------

def t_the_header_starts_the_pid_column_where_the_rows_do():
    s = shell()
    out, _, _ = run(s, "netstat -tulpn")
    hdr, body = table(out)
    check("there are rows", len(body) >= 3, len(body))
    at = hdr.index("PID/")
    bad = []
    for ln in body:
        m = re.search(r"\d+/\S", ln)
        if not m or m.start() != at:
            bad.append(ln[at - 4:at + 10])
    eq("every row's pid starts under PID/Program name", bad[:3], [])


def t_the_state_field_is_eleven_wide_either_way():
    """Six trailing spaces without -p, seven before PID/ with it."""
    s = shell()
    out, _, _ = run(s, "netstat -tuln")
    hdr, _ = table(out)
    eq("-tuln header ends State + six spaces", hdr[hdr.index("State"):],
       "State      ")
    out, _, _ = run(s, "netstat -tulpn")
    hdr, _ = table(out)
    eq("-tulpn header has seven before PID/",
       hdr[hdr.index("State"):hdr.index("PID/")], "State       ")


def t_rows_keep_their_padding():
    s = shell()
    out, _, _ = run(s, "netstat -tuln")
    _, body = table(out)
    bad = [ln for ln in body if not ln.endswith(" ")]
    eq("without -p a row ends in the State field's padding", bad[:2], [])
    out, _, _ = run(s, "netstat -tulpn")
    hdr, body = table(out)
    at = hdr.index("PID/")
    widths = {len(ln) - at for ln in body}
    eq("with -p the program field is twenty wide", sorted(widths), [20])
    long_ = [ln[at:].rstrip() for ln in body if len(ln[at:].rstrip()) > 19]
    eq("...and nothing exceeds nineteen characters", long_, [])


# -- -A ------------------------------------------------------------------

def protos(out):
    return sorted({l.split()[0] for l in out.split("\n")
                   if l.startswith(("tcp", "udp"))})


def t_A_selects_an_address_family():
    s = shell()
    allp = protos(run(s, "netstat -tuln")[0])
    check("the box has both families", "tcp" in allp and "tcp6" in allp, allp)
    for flag, want6 in (("-A inet", False), ("--inet", False),
                        ("-A inet6", True), ("--inet6", True),
                        ("-4", False), ("-6", True)):
        got = protos(run(s, "netstat -tuln %s" % flag)[0])
        has6 = any(p.endswith("6") for p in got)
        has4 = any(not p.endswith("6") for p in got)
        eq("%-9s selects v6 only" % flag, (has6, has4),
           (True, False) if want6 else (False, True))


def t_A_unix_is_the_other_table():
    s = shell()
    out, _, rc = run(s, "netstat -A unix")
    first = out.split("\n")[0]
    check("the unix table, not the internet one",
          first.startswith("Active UNIX domain sockets"), first[:60])
    eq("rc", rc, 0)
    ref, _, _ = run(s, "netstat -x")
    eq("and the same table -x gives", out.split("\n")[0],
       ref.split("\n")[0])


def t_an_unknown_family_is_refused():
    s = shell()
    out, err, rc = run(s, "netstat -tuln -A nosuchfam")
    eq("nothing on stdout", out, "")
    eq("the message net-tools prints", err.rstrip("\n"),
       "Unknown address family `nosuchfam'.")
    eq("rc", rc, 1)


def t_the_short_forms_still_work():
    """-4 and -6 were already right; the fix must not disturb them."""
    s = shell()
    for flag, want in (("-4", "tcp"), ("-6", "tcp6")):
        got = protos(run(s, "netstat -tln %s" % flag)[0])
        eq("netstat -tln %s" % flag, got, [want])


TESTS = [t_the_header_starts_the_pid_column_where_the_rows_do,
         t_the_state_field_is_eleven_wide_either_way,
         t_rows_keep_their_padding,
         t_A_selects_an_address_family,
         t_A_unix_is_the_other_table,
         t_an_unknown_family_is_refused,
         t_the_short_forms_still_work]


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
