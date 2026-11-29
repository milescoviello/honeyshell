#!/usr/bin/env python3
"""ss's extended columns and filters, against the socket underneath.

`ss -tulpn` is the single most common thing an attacker types on a box
they have just taken, and the detail flags are what they reach for next.
Every one of them was accepted and ignored:

    ss -e    no uid, ino, sk or cgroup -- the columns the flag exists for
    ss -o    no timer:(keepalive,...)
    ss -m    no skmem: line
    ss -i    no congestion-control line
    ss -tlnp '( sport = :22 )'
             printed every listener, so narrowing the question did not
             narrow the answer -- the same shape as `ip link show eth0`
             listing lo in sweep 92
    ss -tan state established
             kept the State column, which ss drops when the filter names
             exactly one state, so `... | awk '{print $1}'` read "ESTAB"
             where a real box gives the receive queue

And the number that matters most: `ss -e`'s ino must be the one
/proc/<pid>/fd and /proc/net/tcp already give for that socket, because
joining them on it is the whole basis of socket-to-process attribution.

Reference output measured on the guest (Debian 13, iproute2 6.x).
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import re
import sys

import fakeshell as F

FAILS, CHECKS = [], []


def check(label, got, want):
    CHECKS.append(label)
    if got != want:
        FAILS.append((label, got, want))


def sh():
    v = F.VFS()
    s = F.Shell(v, peer="203.0.113.44")
    s.exec_mode = True
    return v, s


def rows(text):
    """Data rows -- not the header, not the indented detail lines."""
    return [l for l in text.splitlines()
            if l.strip() and not l.startswith(("State", "Recv-Q", "\t"))]


def main():
    v, s = sh()

    # -- the IPv6 socket every reader but ss and netstat already knew about --
    # sshd -T advertised `listenaddress [::]:22`, /proc/net/tcp6 carried the
    # row, and ss's own summary counted it -- while `ss -tln` and `netstat
    # -tln` listed the v4 table only. Five readers, one socket, two of them
    # silent about it. And -4/-6/-f were accepted and ignored, so `ss -tln -6`
    # printed the six IPv4 listeners.
    v6 = [l for l in rows(s.run("ss -tlnp")) if "[::]:22" in l]
    check("ss lists the v6 listener", len(v6), 1)
    if v6:
        check("...as sshd, on its own fd", "sshd" in v6[0]
              and "fd=4" in v6[0], True)
        check("...with a bracketed peer", "[::]:*" in v6[0], True)
    # Three v6 sockets now, not one: sshd's [::]:22 and the two Go
    # exporters, which are single dual-stack sockets in the v6 table
    # alone. Counts rather than a literal 1, because the point of the
    # block is that the readers agree with each other.
    n4 = len(rows(s.run("ss -tln -4")))
    n6 = len(rows(s.run("ss -tln -6")))
    # ...plus the training job's: torchrun's store on 29500 and NCCL's
    # two listeners a rank (fakeshell.workload_sockets), all v4.
    WL_LIS, WL_EST = F.workload_sockets()
    check("-4 and -6 partition the table", (n4, n6), (4 + len(WL_LIS), 3))
    check("-f inet6 is the same as -6",
          len(rows(s.run("ss -tln -f inet6"))), n6)
    check("-f inet is the same as -4",
          len(rows(s.run("ss -tln -f inet"))), n4)
    check("...and unfiltered is both", len(rows(s.run("ss -tln"))), n4 + n6)

    # The five readers have to agree on the count, which is the whole point.
    tcp6_rows = [l for l in s.run("cat /proc/net/tcp6").split("\n")[1:]
                 if l.split()]
    check("/proc/net/tcp6 has the same ones", len(tcp6_rows), n6)
    summary = [l for l in s.run("ss -s").split("\n") if l.startswith("TCP\t")]
    check("ss -s counts the same IPv6 TCP sockets",
          summary and summary[0].split()[-1], str(n6))
    check("netstat labels them tcp6",
          len([l for l in s.run("netstat -tln").split("\n")
               if l.startswith("tcp6")]), n6)
    # net-tools has BOTH spellings and the flag decides. This asserted
    # the bracketed one on `netstat -tln`, which is the numeric form, on
    # the reasoning that 2.10's binary carries the literal "[::]" and no
    # ":::" -- true of its strings and false of its behaviour, because
    # ":::22" is formatted by getnameinfo rather than stored. Measured
    # with a real sshd bound to both families:
    #
    #   netstat -ltn   tcp6  :::22      :::*
    #   netstat -lt    tcp6  [::]:22    [::]:*
    check("numeric netstat writes the address as :::22",
          any(":::22" in l for l in s.run("netstat -tln").split("\n")), True)
    check("...and its peer as :::*",
          any(":::*" in l for l in s.run("netstat -tln").split("\n")), True)
    check("resolving netstat brackets it instead",
          any("[::]:22" in l for l in s.run("netstat -tl").split("\n")), True)
    check("ss brackets it either way",
          any("[::]:22" in l for l in s.run("ss -tln").split("\n")), True)
    check("...and ss never writes the ::: form",
          ":::22" in s.run("ss -tln"), False)

    # /proc/net listed three socket files while six more were readable --
    # `cat /proc/net/tcp6` worked and `ls /proc/net` denied it existed.
    listed = set(s.run("ls /proc/net").split())
    for f in ("tcp", "tcp6", "udp", "udp6", "raw", "raw6", "udplite",
              "udplite6", "unix"):
        check("ls /proc/net shows %s" % f, f in listed, True)
        check("...and it reads", "No such file" not in
              s.run("cat /proc/net/%s" % f), True)

    # -- -e: uid, inode, cookie, cgroup ---------------------------------------
    line = [l for l in rows(s.run("ss -tlnpe")) if ":22 " in l][0]
    for field in ("ino:", "sk:", "cgroup:"):
        check("ss -e has %s" % field, field in line, True)
    check("...and the <-> terminator", line.rstrip().endswith("<->"), True)
    _cg = re.search(r"cgroup:(\S+)", line)
    check("the cgroup is the unit's", _cg and _cg.group(1),
          "/system.slice/ssh.service")
    # NOT uid:0. iproute2 prints the uid field under `if (s->uid)`, so a
    # root-owned socket has no uid at all -- measured in debian:trixie,
    # iproute2 6.15.0: `users:(("python3",pid=4287,fd=3)) ino:215365548
    # sk:11091 cgroup:/ <->` for a socket owned by root. This suite had
    # frozen the uid:0 this box used to print on every row.
    check("a root-owned socket has no uid field at all",
          "uid:" in line, False)
    # A daemon that does not run as root says so.
    dns = [l for l in rows(s.run("ss -ulnpe")) if "systemd-resolve" in l]
    if dns:
        _u = re.search(r"uid:(\d+)", dns[0])
        check("a non-root listener has its own uid",
              bool(_u) and _u.group(1) != "0", True, dns[0])
    check("without -e the columns are absent",
          "ino:" in s.run("ss -tlnp"), False)

    # -- the inode is *the* inode ----------------------------------------------
    ino = re.search(r"ino:(\d+)", line).group(1)
    check("/proc/<pid>/fd names the same socket",
          any("socket:[%s]" % ino in l
              for l in s.run("ls -l /proc/412/fd").splitlines()), True)
    check("/proc/net/tcp names it too",
          any(f.split()[9] == ino
              for f in s.run("cat /proc/net/tcp").splitlines()[1:]
              if len(f.split()) > 9), True)
    # ...and the same again for a connected socket, which uses the other
    # inode function.
    est = [l for l in rows(s.run("ss -tne")) if "ESTAB" in l]
    NEST = 1 + len(WL_EST)
    check("the established sockets are listed: ours and the job's",
          len(est), NEST)
    eino = re.search(r"ino:(\d+)", est[0]).group(1)
    check("its inode differs from the listener's", eino == ino, False)
    check("and /proc/net/tcp has that one as well",
          any(f.split()[9] == eino
              for f in s.run("cat /proc/net/tcp").splitlines()[1:]
              if len(f.split()) > 9), True)

    # -- -o, -m, -i -------------------------------------------------------------
    out = s.run("ss -tno")
    check("ss -o gives the established socket a timer",
          bool(re.search(r"timer:\(keepalive,\d+min,0\)", out)), True)
    check("...and a listener does not get one",
          "timer:" in s.run("ss -tlno"), False)

    out = s.run("ss -tnm")
    mem = [l for l in out.splitlines() if l.startswith("\t")]
    check("ss -m adds one indented line per socket", len(mem), NEST)
    check("...in skmem form",
          bool(re.match(r"^\t skmem:\(r\d+,rb\d+,t\d+,tb\d+,f\d+,w\d+,"
                        r"o\d+,bl\d+,d\d+\)$", mem[0])), True)
    check("without -m there is no such line",
          any(l.startswith("\t") for l in s.run("ss -tn").splitlines()),
          False)

    out = s.run("ss -tni")
    info = [l for l in out.splitlines() if l.startswith("\t")]
    check("ss -i adds a tcp_info line per socket", len(info), NEST)
    check("...naming the congestion control",
          info[0].strip().startswith("cubic "), True)
    for field in ("rto:", "rtt:", "mss:", "cwnd:", "bytes_sent:",
                  "bytes_acked:", "segs_out:", "minrtt:"):
        check("tcp_info has %s" % field, field in info[0], True)
    check("the two detail flags compose",
          len([l for l in s.run("ss -tnmi").splitlines()
               if l.startswith("\t")]), 2 * NEST)

    # -- filters filter ---------------------------------------------------------
    only22 = rows(s.run("ss -tlnp '( sport = :22 )'"))
    # Two, not one: sshd binds both families on 22, so a port filter that
    # returned a single row would be hiding one of them. This asserted 1
    # while the v6 listener was missing from ss's table entirely.
    check("a sport filter returns both sshd sockets", len(only22), 2)
    check("...both on port 22",
          all(":22" in l for l in only22), True)
    check("...one per family",
          sorted("[::]" in l for l in only22), [False, True])
    check("a different port returns that one",
          [":80 " in l for l in rows(s.run("ss -tlnp '( sport = :80 )'"))],
          [True])
    check("a port nothing listens on returns nothing",
          rows(s.run("ss -tlnp '( sport = :9999 )'")), [])
    check("dport selects on the peer",
          len(rows(s.run("ss -tn '( dport = :%d )'" % s.peer_port))), 1)
    check("dst selects on the peer address",
          len(rows(s.run("ss -tn '( dst = 203.0.113.44 )'"))), 1)
    check("...and a dst nobody is talking to returns nothing",
          rows(s.run("ss -tn '( dst = 10.9.9.9 )'")), [])
    check("no filter still lists everything",
          len(rows(s.run("ss -tln"))) > 1, True)

    # -- a single-state filter drops the State column ---------------------------
    est_out = s.run("ss -tan state established")
    check("the header loses State",
          est_out.splitlines()[0].split()[:2], ["Recv-Q", "Send-Q"])
    check("...and so do the rows",
          rows(est_out)[0].split()[0], "0")
    check("the plain form keeps it",
          s.run("ss -tan").splitlines()[0].split()[0], "State")
    check("...and its rows lead with the state",
          rows(s.run("ss -tan"))[0].split()[0] in ("LISTEN", "ESTAB",
                                                   "UNCONN"), True)

    # -- and the rest of the box still agrees -----------------------------------
    check("ss and netstat report the same listeners",
          sorted(l.split()[3].rsplit(":", 1)[-1] for l in rows(s.run("ss -tln"))),
          sorted(l.split()[3].rsplit(":", 1)[-1]
                 for l in s.run("netstat -tln").splitlines()
                 if l.startswith("tcp")))
    check("-H drops the header",
          len(s.run("ss -H -tln").splitlines()),
          len(s.run("ss -tln").splitlines()) - 1)
    check("the process column names a pid ps knows",
          all(pid in s.run("ps -eo pid --no-headers").split()
              for pid in re.findall(r"pid=(\d+)", s.run("ss -tlnp"))), True)

    for label, got, want in FAILS:
        print("FAIL %s\n  got  %r\n  want %r" % (label, got, want))
    return len(FAILS)


if __name__ == "__main__":
    rc = main()
    print("sstest: %d checks, %s"
          % (len(CHECKS), "%d differ" % rc if rc else "all pass"))
    sys.exit(1 if rc else 0)
