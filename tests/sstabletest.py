
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""ss laid out three tables by hand and answered -V with a socket list.

```
$ ss -V
State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
ESTAB   0       0        172.31.24.87:22       10.8.0.6:46409
```

`-V` is not read at all, so the flag everyone uses to find out what they
are talking to prints the connection table instead of

    ss utility, iproute2-6.14.0

-- the version from this box's own package list, which is what `dpkg -l
iproute2` already says.

## the address column is right-aligned

Measured against iproute2 6.15.0 in debian:trixie and on the guest,
which runs the same:

    State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
    LISTEN 0      5          127.0.0.1:3306      0.0.0.0:*    users:(("python3",pid=3223,fd=4))
    LISTEN 0      5            0.0.0.0:80        0.0.0.0:*    users:(("python3",pid=3223,fd=3))

The **address is right-aligned and the port left-aligned**, so every
colon in a column falls in one place. Ours left-aligned the whole
`addr:port` token and the colons came out ragged.

The widths, measured over a grid of addresses and ports:

  - the address pads to `max(13, widest address)` -- 13 even when every
    address is shorter, and it grows for a bracketed IPv6 literal;
  - the port pads to `max(4, widest port)`;
  - the header label is right-aligned over the address the same way, so
    `Local Address:Port` with a 29-character address sits far to the
    right of where it sits with a 9-character one;
  - `State`, `Recv-Q` and `Send-Q` are left-aligned with a floor of six,
    which is why `TIME-WAIT` widens the first column to nine;
  - with `-p`, `Process` is appended to the header with **no separating
    space** -- `Peer Address:PortProcess` -- while the rows have one.

## the unix table

`ss -x` is the same layout with a space where the colon goes, the path
as the address and the inode as the port. Ours printed `unix` and
`LISTENING`, which no ss prints; the guest's own output says:

    Netid State  Recv-Q Send-Q      Local Address:Port   Peer Address:Port
    u_dgr UNCONN 0      0       /run/user/1001/systemd/notify 311538  * 0
    u_str LISTEN 0      4096   /run/user/1001/systemd/private 311545  * 0

and ours overran its `%-19s` on any path longer than that, pushing the
peer column right on that row alone.

Run from `honeypot/`, or on the guest.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []


def brief(x, n=92):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 44),
                                                 brief(got, 44)))


def run(s, cmd):
    o = s.run(cmd) or ""
    o += "".join(s._err)
    s._err.clear()
    return [ln for ln in o.split("\n") if ln.strip()]


def colons(lines, sep=":", which=0):
    """Index of the `which`-th separator that opens an address column,
    per row. For the local column the separator is the one that ends the
    address; rows disagreeing about it is the defect."""
    out = []
    for ln in lines:
        hits = [m.start() for m in re.finditer(re.escape(sep), ln)]
        out.append(hits[which] if len(hits) > which else None)
    return out


# -- -V ------------------------------------------------------------------

def t_V_reports_a_version_not_a_socket_table():
    s = shell()
    out = run(s, "ss -V")
    eq("one line", len(out), 1)
    if out:
        check("and it names ss and iproute2",
              re.match(r"^ss utility, iproute2-\d+\.\d+\.\d+$", out[0]),
              out[0])
        ver = fs.Shell._upstream(s, "iproute2")
        check("with this box's own package version", ver in out[0],
              "%s vs %s" % (ver, out[0]))
    check("no socket table", not any("Recv-Q" in l for l in out), out[:2])


# -- the address columns -------------------------------------------------

def addr_port(cell_line, start, width, sep=":"):
    return cell_line[start:start + width]


def local_sep(ln, nfields_before=3):
    """Absolute index of the separator inside the local address cell.

    Found from the token itself rather than from the header, so the
    check does not assume what it is testing -- and with rfind, because
    `[::]:22` has three colons and only the last one is the separator.
    """
    f = ln.split()
    tok = f[nfields_before]
    at = ln.index(tok, sum(len(x) for x in f[:nfields_before]))
    return at + tok.rfind(":")


def t_every_colon_in_a_column_lines_up():
    s = shell()
    for cmd, nb in (("ss -tlnp", 3), ("ss -tan", 3), ("ss -tln", 3)):
        lines = run(s, cmd)
        body = lines[1:]
        check("%s has rows" % cmd, len(body) >= 3, len(body))
        if len(body) < 3:
            continue
        loc = [local_sep(ln, nb) for ln in body]
        eq("%-10s local colons share a column" % cmd,
           sorted(set(loc)), [loc[0]])


def t_the_address_is_right_aligned_and_the_port_left():
    s = shell()
    body = run(s, "ss -tlnp")[1:]
    col = None
    for ln in body:
        m = re.match(r"^\S+\s+\S+\s+\S+\s+", ln)
        col = ln.index(":", m.end() - 1)
        break
    # a short address must be left-padded up to the colon
    check("at least one address is left-padded",
          any(ln[:col].startswith(" ") or "  " in ln[:col][-12:]
              for ln in body), body[0][:col + 6])
    # and the port side must not be padded on its left
    check("no port is right-aligned", all(ln[col + 1] != " " for ln in body),
          [ln[col:col + 6] for ln in body][:3])


def t_the_floors_are_thirteen_and_four():
    s = shell()
    lines = run(s, "ss -tlnp")
    head = lines[0]
    hc = head.index(":", head.index("Local"))
    start = head.index("Local")
    # "Local Address" is 13 characters, so with the floor in force the
    # label is flush and the colon sits exactly 13 past the column start.
    eq("the address column is at least 13 wide",
       hc - start >= 13, True)
    tail = head[hc + 1:]
    eq("and the port column at least 4", len(tail.split()[0]) >= 4, True)


def t_the_header_lines_up_with_the_rows():
    s = shell()
    for cmd in ("ss -tlnp", "ss -tln"):
        lines = run(s, cmd)
        head, body = lines[0], lines[1:]
        hc = head.index(":", head.index("Local"))
        m = re.match(r"^\S+\s+\S+\s+\S+\s+", body[0])
        rc = body[0].index(":", m.end() - 1)
        eq("%-9s header colon over the rows'" % cmd, hc, rc)


def t_process_is_glued_to_the_header():
    """And the column is padded, so the header no longer ENDS there.

    Measured in debian:trixie, iproute2 6.15.0: every line of `ss -lntp`
    is the same length -- 99 characters with a 41-character process
    string -- because the process column is padded like every other one.
    The glue is still real: `Peer Address:PortProcess` with no space
    between them.
    """
    s = shell()
    head = run(s, "ss -tlnp")[0]
    check("the header glues Process to Port",
          "Peer Address:PortProcess" in head, head[-40:])
    rows = run(s, "ss -tlnp")
    widths = {len(ln) for ln in rows}
    check("every line of the table is the same length", len(widths) == 1,
          sorted(widths))
    check("...and the padding is trailing space, not content",
          head.rstrip() + " " * (len(head) - len(head.rstrip())) == head,
          repr(head[-12:]))
    head = run(s, "ss -tln")[0]
    check("and without -p there is no Process column",
          head.endswith("Peer Address:Port"), head[-28:])


def t_a_v6_row_does_not_break_the_column():
    s = shell()
    lines = run(s, "ss -tlnp")
    v6 = [ln for ln in lines[1:] if ln.lstrip().startswith("[")
          or "[::]" in ln.split()[3:4] or "[::]" in ln]
    check("there is a v6 listener", bool(v6), lines[-1][:50])
    if v6:
        check("its address is bracketed", "[::]" in v6[0], v6[0][:50])


# -- the unix table ------------------------------------------------------

def t_the_unix_table_uses_ss_names():
    s = shell()
    lines = run(s, "ss -xl")
    body = lines[1:]
    check("there are unix rows", len(body) >= 2, len(body))
    if len(body) < 2:
        return
    kinds = {ln.split()[0] for ln in body}
    eq("netid is u_str or u_dgr", sorted(k for k in kinds
                                         if not k.startswith("u_")), [])
    states = {ln.split()[1] for ln in body}
    eq("state is LISTEN or UNCONN, never LISTENING",
       sorted(st for st in states if st not in ("LISTEN", "UNCONN", "ESTAB")),
       [])


def t_the_unix_path_column_is_sized_to_the_longest_path():
    s = shell()
    lines = run(s, "ss -xl")
    head, body = lines[0], lines[1:]
    check("there are rows", len(body) >= 2, len(body))
    if len(body) < 2:
        return
    # The inode follows the path after a single space, and every row puts
    # it in the same column -- that is the whole point of the padding.
    # netid state recv-q send-q <path> <inode> <peer-addr> <peer-port>
    starts = []
    for ln in body:
        f = ln.split()
        after = ln.index(f[4], sum(len(x) for x in f[:4])) + len(f[4])
        starts.append(ln.index(f[5], after))
    eq("the inode column is shared", sorted(set(starts)), [starts[0]])


def t_netstat_still_says_unix():
    """Two tools, two names for one socket family. ss says u_str; netstat
    says unix in its Proto column, and correcting ss must not touch it."""
    s = shell()
    rows = [ln for ln in run(s, "netstat -xa") if ln.startswith("unix")]
    check("netstat -xa still says unix", len(rows) >= 2, len(rows))
    srows = [ln for ln in run(s, "ss -xa") if ln.split()[:1]
             and ln.split()[0].startswith("u_")]
    check("and ss says u_str/u_dgr for the same sockets",
          len(srows) >= 2, len(srows))


TESTS = [t_V_reports_a_version_not_a_socket_table,
         t_netstat_still_says_unix,
         t_every_colon_in_a_column_lines_up,
         t_the_address_is_right_aligned_and_the_port_left,
         t_the_floors_are_thirteen_and_four,
         t_the_header_lines_up_with_the_rows,
         t_process_is_glued_to_the_header,
         t_a_v6_row_does_not_break_the_column,
         t_the_unix_table_uses_ss_names,
         t_the_unix_path_column_is_sized_to_the_longest_path]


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
