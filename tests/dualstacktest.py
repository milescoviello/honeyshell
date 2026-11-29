#!/usr/bin/env python3
"""A Go daemon's listening socket is one socket, and it is in the v6 table.

This box ran two Go exporters and gave them IPv4 sockets:

    LISTEN 0 4096   0.0.0.0:9100   0.0.0.0:*  users:(("node_exporter",...))
    tcp    0    0   0.0.0.0:9100   0.0.0.0:*  LISTEN  21407/node_exporter

Go's `net.Listen("tcp", ":9100")` opens an AF_INET6 socket with
IPV6_V6ONLY **off**, which serves both families through one descriptor.
Measured by running Debian's own prometheus-node-exporter in a
debian:trixie container, iproute2 6.15.0 / net-tools 2.10, beside a
v4 listener and a v6only listener for contrast:

    ss -lnt     LISTEN 0 128       0.0.0.0:8888      0.0.0.0:*
                LISTEN 0 128          [::]:8889         [::]:*
                LISTEN 0 4096            *:9100            *:*
    netstat     tcp   0 0 0.0.0.0:8888  0.0.0.0:*  LISTEN
                tcp6  0 0 :::8889       :::*       LISTEN
                tcp6  0 0 :::9100       :::*       LISTEN
    lsof        prometheu 4328 root 3u IPv6 215337681 0t0 TCP *:9100 (LISTEN)
    /proc/net/tcp6    00000000000000000000000000000000:238C ... 0A
    /proc/net/tcp     (nothing)
    ss -lntpe   ... cgroup:/ v6only:0 <->

So the bare asterisk is the tell, and it is the only thing on a box that
renders that way: a 0.0.0.0 socket prints 0.0.0.0 and a v6only socket
prints [::]. `ss -lnt -6` lists it and `ss -lnt -4` does not.

Three more things came out of the same session:

  - **`ss -e` printed `uid:0`.** iproute2 prints the uid field under
    `if (s->uid)`, so a root-owned socket has no uid at all -- and this
    box printed it on every row. mariadbd's 106 is still printed.
  - **`v6only:` did not exist here.** It is the one place in the box's
    output where sshd's [::]:22 and an exporter's *:9100 are told apart.
  - **the peer column was one wider than the real one.** Every column in
    an ss table has its own header's length as its floor, and the floor
    was a shared constant 13: `len("Local Address")`. The peer column's
    is `len("Peer Address")` = 12, so `Peer Address:Port` begins at
    column 40 on a real box and began at 41 here, taking `Process` and
    the whole process string with it. The same rule gives State 5, not
    the 6 that was typed in -- visible on an ESTAB-only table, where the
    widest state is five characters.
  - **the process column is a column**, so it is padded and every line
    of the table is the same length: 99 characters for `ss -lntp` with a
    41-character process string, 144 for `ss -lntpe`. Ours ran from 64
    to 98 in one table.

And the state vocabulary, measured with an ESTAB and a TIME-WAIT socket
open: `state established`, `listening`, `closing`, `closed` and
`unconnected` print without a State column even when the result is
empty, while the five GROUP words -- `all`, `connected`,
`synchronized`, `bucket`, `big` -- keep it. A word that is not a state
at all is `ss: wrong state name: X` on stderr, rc **255**, and nothing
on stdout.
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

#: The training job's listeners (all v4), beside the stock seven.
WL_LIS = fs.workload_sockets()[0]

PASS, FAIL = [], []

#: The dual-stack pair, and what every reader has to say about them.
GO_PORTS = (9100, 9400)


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


def lines(s, cmd):
    return [l for l in run(s, cmd)[0].split("\n") if l]


def t_ss_renders_the_dual_stack_socket_with_asterisks():
    s = shell()
    rows = [l.split() for l in lines(s, "ss -lntp")[1:]]
    for port in GO_PORTS:
        row = [r for r in rows if r[3] == "*:%d" % port]
        eq("ss has one *:%d row" % port, len(row), 1)
        if row:
            eq("...and its peer is *:*", row[0][4], "*:*")
            eq("...with the Go backlog", row[0][2], "4096")
    eq("no 0.0.0.0 row survives for either exporter",
       [r[3] for r in rows if r[3].startswith("0.0.0.0:9")], [])
    # the three spellings are all present and all distinct
    spellings = {r[3].rsplit(":", 1)[0] for r in rows}
    for want in ("0.0.0.0", "[::]", "*"):
        check("the table still has a %s socket" % want, want in spellings,
              sorted(spellings))


def t_netstat_calls_them_tcp6():
    s = shell()
    rows = [l.split() for l in lines(s, "netstat -lntp")
            if l.startswith("tcp")]
    for port in GO_PORTS:
        row = [r for r in rows if r[3] == ":::%d" % port]
        eq("netstat has one :::%d row" % port, len(row), 1)
        if row:
            eq("...labelled tcp6", row[0][0], "tcp6")
            eq("...with a v6 wildcard peer", row[0][4], ":::*")
    eq("netstat -4 and -6 partition the table",
       (len([l for l in lines(s, "netstat -lnt -4") if l.startswith("tcp")]),
        len([l for l in lines(s, "netstat -lnt -6") if l.startswith("tcp")])),
       # ...the training job's listeners are all v4 (workload_sockets)
       (4 + len(WL_LIS), 3))


def t_only_the_v6_table_has_them():
    s = shell()
    v4 = run(s, "cat /proc/net/tcp")[0]
    v6 = run(s, "cat /proc/net/tcp6")[0]
    for port in GO_PORTS:
        hexp = "%04X" % port
        check("/proc/net/tcp6 carries :%s" % hexp, hexp in v6, v6[-200:])
        check("/proc/net/tcp does not", hexp not in v4, v4[-200:])
    # and the one socket is one row, not two
    eq("three v6 listeners, one row each",
       len([l for l in v6.split("\n")[1:] if l.split()]), 3)


def t_the_family_flags_select_it():
    s = shell()
    n4 = lines(s, "ss -lnt -4")[1:]
    n6 = lines(s, "ss -lnt -6")[1:]
    eq("-4 and -6 partition the table", (len(n4), len(n6)),
       (4 + len(WL_LIS), 3))
    check("the asterisk rows are in the v6 half",
          sorted(r.split()[3] for r in n6 if r.split()[3].startswith("*")),
          ["*:9100", "*:9400"])
    eq("...and in neither of the v4 ones",
       [r for r in n4 if "*:" in r.split()[3]], [])
    eq("-f inet6 is the same as -6",
       [l.split()[3] for l in lines(s, "ss -lnt -f inet6")[1:]],
       [l.split()[3] for l in n6])
    eq("-f inet is the same as -4",
       [l.split()[3] for l in lines(s, "ss -lnt -f inet")[1:]],
       [l.split()[3] for l in n4])


def t_ss_e_states_the_v6only_bit_and_hides_a_zero_uid():
    s = shell()
    for l in lines(s, "ss -lntpe")[1:]:
        f = l.split()
        local = f[3]
        host = local.rsplit(":", 1)[0]
        if host == "*":
            check("%-11s says v6only:0" % local, " v6only:0 " in l, l[-60:])
        elif host == "[::]":
            check("%-11s says v6only:1" % local, " v6only:1 " in l, l[-60:])
        else:
            check("%-11s has no v6only field" % local, "v6only" not in l,
                  l[-60:])
        if "mariadbd" in l:
            check("a non-root socket keeps its uid", "uid:103 " in l, l[-70:])
        else:
            check("%-11s has no uid field" % local, "uid:" not in l, l[-70:])
        check("%-11s ends with the <-> terminator" % local,
              l.rstrip().endswith("<->"), l[-20:])


def t_one_inode_per_socket_across_three_readers():
    """ss -e, /proc/net/tcp{,6} and /proc/<pid>/fd, for both families."""
    s = shell()
    v4 = dict((int(l.split()[1].rsplit(":", 1)[1], 16), l.split()[9])
              for l in run(s, "cat /proc/net/tcp")[0].split("\n")[1:]
              if len(l.split()) > 9 and l.split()[3] == "0A")
    v6 = dict((int(l.split()[1].rsplit(":", 1)[1], 16), l.split()[9])
              for l in run(s, "cat /proc/net/tcp6")[0].split("\n")[1:]
              if len(l.split()) > 9 and l.split()[3] == "0A")
    check("both tables parsed", bool(v4) and bool(v6), (v4, v6))
    seen = 0
    for l in lines(s, "ss -lntpe")[1:]:
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+),fd=(\d+)\)\).*ino:(\d+)',
                      l)
        check("the row carries a process and an inode", bool(m), l[:80])
        if not m:
            continue
        _nm, pid, fd, ino = m.group(1), m.group(2), m.group(3), m.group(4)
        local = l.split()[3]
        host, port = local.rsplit(":", 1)
        table = v6 if (":" in host or host == "*") else v4
        eq("%-11s ss -e's inode is the table's" % local, ino,
           table.get(int(port)))
        fdl = run(s, "readlink /proc/%s/fd/%s" % (pid, fd))[0].strip()
        eq("%-11s /proc/%s/fd/%s names it too" % (local, pid, fd), fdl,
           "socket:[%s]" % ino)
        seen += 1
    check("every listening row was joined", seen >= 7, seen)


def t_the_grid_is_iproute2s_grid():
    s = shell()
    rows = lines(s, "ss -lntp")
    head = rows[0]
    # Each address column is as wide as its widest address and port, with
    # the header's own words as the floor (iproute2, measured): 40 and 57
    # on the stock listeners, one further right when NCCL's five-digit
    # ports are on show.
    loc = [r.split()[3] for r in rows[1:] if len(r.split()) > 4]
    aw = max([13] + [len(x.rsplit(":", 1)[0]) for x in loc])
    pw = max([4] + [len(x.rsplit(":", 1)[1]) for x in loc])
    peer = 21 + aw + 1 + pw + 1
    for label, at in (("State", 0), ("Recv-Q", 7), ("Send-Q", 14),
                      ("Local Address:Port", 21), ("Peer Address:Port", peer),
                      ("Process", peer + 17)):
        eq("%-18s begins at column %d" % (label, at), head.index(label), at)
    allrows = lines(s, "ss -lntp")
    eq("every line of the table is one length",
       sorted({len(l) for l in allrows}),
       [max(len(l) for l in allrows)])
    check("Process is glued to the peer header",
          "Peer Address:PortProcess" in head, head[30:70])
    # State is five wide when nothing in the column is wider
    est = lines(s, "ss -tn")
    check("an ESTAB-only table has an ESTAB row", len(est) > 1, est)
    if len(est) > 1:
        eq("...and State is five wide there", est[0].index("Recv-Q"), 6)
    eq("...where a LISTEN table makes it six",
       lines(s, "ss -ltn")[0].index("Recv-Q"), 7)


def t_the_state_vocabulary():
    s = shell()
    for word in ("established", "listening", "closed", "closing",
                 "unconnected"):
        out, err, rc = run(s, "ss -tn state %s" % word)
        head = out.split("\n")[0]
        check("state %-12s drops the State column" % word,
              head.startswith("Recv-Q"), head)
        eq("state %-12s exits 0" % word, rc, 0)
    for word in ("all", "connected", "synchronized", "bucket", "big"):
        out, err, rc = run(s, "ss -tn state %s" % word)
        head = out.split("\n")[0]
        check("state %-12s keeps it" % word, head.startswith("State"), head)
        eq("state %-12s exits 0" % word, rc, 0)
    out, err, rc = run(s, "ss -tn state bogus")
    eq("a word that is not a state prints nothing", out, "")
    eq("...says so on stderr", err.strip(), "ss: wrong state name: bogus")
    eq("...and exits 255", rc, 255)
    # the filters still select
    eq("state listening is the listening rows",
       len(lines(s, "ss -tn state listening")) - 1, 7 + len(WL_LIS))
    eq("state established is the established one",
       # ours, and the training job's store and NCCL connections
       len(lines(s, "ss -tn state established")) - 1,
       1 + len(fs.workload_sockets()[1]))
    eq("state closed selects nothing",
       len(lines(s, "ss -tn state closed")) - 1, 0)


def t_a_dual_stack_socket_still_answers_over_v4():
    """The reason this is a single socket at all."""
    s = shell()
    for port in GO_PORTS:
        body = run(s, "curl -s http://127.0.0.1:%d/metrics" % port)[0]
        check("127.0.0.1:%d serves metrics" % port,
              "# HELP" in body, body[:80])
        # A bracketed literal is a host: this used to fall through to
        # the capture path and hand back the placeholder ELF header.
        body6 = run(s, "curl -s http://[::1]:%d/metrics" % port)[0]
        check("[::1]:%d serves them too" % port, "# HELP" in body6,
              body6[:80])
    refused = run(s, "curl -s http://127.0.0.1:9443/")
    check("an unbound port is still refused", "# HELP" not in refused[0],
          refused[0][:60])


def t_lsof_calls_the_descriptor_IPv6():
    """lsof is not installed on this box; an attacker installs it."""
    s = shell()
    run(s, "apt-get install -y lsof")
    out = run(s, "lsof -p 21407")[0]
    rows = [l.split() for l in out.split("\n")
            if l.split()[3:4] == ["3u"]]
    check("node_exporter's listening descriptor is listed", bool(rows),
          out[-200:])
    if rows:
        eq("...typed IPv6", rows[0][4], "IPv6")
        eq("...named *:9100 (LISTEN)", rows[0][-3:],
           ["TCP", "*:9100", "(LISTEN)"])
        eq("...carrying the socket's own inode", rows[0][5], "24101")
    # and the same row through -i, which is the form an attacker types
    inet = [l.split() for l in run(s, "lsof -i")[0].split("\n")
            if "9100" in l]
    check("lsof -i lists it too", bool(inet), run(s, "lsof -i")[0][:200])
    if inet:
        eq("...as the same IPv6 row", inet[0][4], "IPv6")
    # lsof prints an any-address socket as *, in BOTH families -- so the
    # family column is the only place the difference shows
    v4 = [l.split() for l in run(s, "lsof -i")[0].split("\n")
          if ":80 " in l or l.split()[-2:-1] == ["*:80"]]
    if v4:
        eq("a v4 wildcard is also printed with an asterisk",
           v4[0][-2:], ["*:80", "(LISTEN)"])
        eq("...and typed IPv4", v4[0][4], "IPv4")


TESTS = [t_ss_renders_the_dual_stack_socket_with_asterisks,
         t_netstat_calls_them_tcp6,
         t_only_the_v6_table_has_them,
         t_the_family_flags_select_it,
         t_ss_e_states_the_v6only_bit_and_hides_a_zero_uid,
         t_one_inode_per_socket_across_three_readers,
         t_the_grid_is_iproute2s_grid,
         t_the_state_vocabulary,
         t_a_dual_stack_socket_still_answers_over_v4,
         t_lsof_calls_the_descriptor_IPv6]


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
