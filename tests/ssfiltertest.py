#!/usr/bin/env python3
"""ss filters: what iproute2 accepts, what it refuses, and what it selects.

Leftover words were dropped, so `ss -tn established` printed the table with
rc 0 (F147); `sport :22` without an operator and `dst ADDR` filtered
nothing; `( a or b )` was read as `a and b`; and -H kept the header's
column floors. The refusals below are trixie's iproute2, byte for byte;
the selections are checked against this box's own sockets.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import json
import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                                # noqa: E402

GOLDEN = json.loads('[["ss -tn established; echo rc=$?", "rc=1\\n", "Error: an inet prefix is expected rather than \\"established\\".\\nCannot parse dst/src address.", 0], ["ss -tuln x; echo rc=$?", "rc=1\\n", "Error: an inet prefix is expected rather than \\"x\\".\\nCannot parse dst/src address.", 0], ["ss -tn 10.20.22.41 | head -3; echo rc=$?", "rc=0\\n", "ss: bison bellows (while parsing filter): \\"syntax error!\\" Sorry.\\nUsage: ss [ OPTIONS ]\\n       ss [ OPTIONS ] [ FILTER ]\\n   -h, --help          this message\\n   -V, --version       output version information\\n   -n, --numeric       don\'t resolve service names\\n   -r, --resolve       resolve host names\\n   -a, --all           display all sockets\\n   -l, --listening     display listening sockets\\n   -B, --bound-inactive display TCP bound but inactive sockets\\n   -o, --options       show timer information\\n   -e, --extended      show detailed socket information\\n   -m, --memory        show socket memory usage\\n   -p, --processes     show process using socket\\n   -T, --threads       show thread using socket\\n   -i, --info          show internal TCP information\\n       --tipcinfo      show internal tipc socket information\\n   -s, --summary       show socket usage summary\\n       --tos           show tos and priority information\\n       --cgroup        show cgroup information\\n   -b, --bpf           show bpf filter socket information\\n       --bpf-maps      show all BPF socket-local storage maps\\n       --bpf-map-id=MAP-ID    show a BPF socket-local storage map\\n   -E, --events        continually display sockets as they are destroyed\\n   -Z, --context       display task SELinux security contexts\\n   -z, --contexts      display task and socket SELinux security contexts\\n   -N, --net           switch to the specified network namespace name\\n\\n   -4, --ipv4          display only IP version 4 sockets\\n   -6, --ipv6          display only IP version 6 sockets\\n   -0, --packet        display PACKET sockets\\n   -t, --tcp           display only TCP sockets\\n   -M, --mptcp         display only MPTCP sockets\\n   -S, --sctp          display only SCTP sockets\\n   -u, --udp           display only UDP sockets\\n   -d, --dccp          display only DCCP sockets\\n   -w, --raw           display only RAW sockets\\n   -x, --unix          display only Unix domain sockets\\n       --tipc          display only TIPC sockets\\n       --vsock         display only vsock sockets\\n       --xdp           display only XDP sockets\\n   -f, --family=FAMILY display sockets of type FAMILY\\n       FAMILY := {inet|inet6|link|unix|netlink|vsock|tipc|xdp|help}\\n\\n   -K, --kill          forcibly close sockets, display what was closed\\n   -H, --no-header     Suppress header line\\n   -Q, --no-queues     Suppress sending and receiving queue columns\\n   -O, --oneline       socket\'s data printed on a single line\\n       --inet-sockopt  show various inet socket options\\n\\n   -A, --query=QUERY, --socket=QUERY\\n       QUERY := {all|inet|tcp|mptcp|udp|raw|unix|unix_dgram|unix_stream|unix_seqpacket|packet|packet_raw|packet_dgram|netlink|dccp|sctp|vsock_stream|vsock_dgram|tipc|xdp}[,QUERY]\\n\\n   -D, --diag=FILE     Dump raw information about TCP sockets to FILE\\n   -F, --filter=FILE   read filter information from FILE\\n       FILTER := [ state STATE-FILTER ] [ EXPRESSION ]\\n       STATE-FILTER := {all|connected|synchronized|bucket|big|TCP-STATES}\\n         TCP-STATES := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|closed|close-wait|last-ack|listening|closing}\\n          connected := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\\n       synchronized := {established|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\\n             bucket := {syn-recv|time-wait}\\n                big := {established|syn-sent|fin-wait-{1,2}|closed|close-wait|last-ack|listening|closing}", 0], ["ss -x lnp 2>&1 | head -3; echo rc=$?", "ss: bison bellows (while parsing filter): \\"syntax error!\\" Sorry.\\nUsage: ss [ OPTIONS ]\\n       ss [ OPTIONS ] [ FILTER ]\\nrc=0\\n", "", 0], ["ss -tln state bogus; echo rc=$?", "rc=255\\n", "ss: wrong state name: bogus", 0]]')
CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


def sh():
    s = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                        peer_port=40999)
    s.exec_mode = True
    return s


for case, out, err, rc in GOLDEN:
    s = sh()
    got = s.run(case + "\n")
    check("stdout: " + case, got, out)
    check("stderr: " + case, "".join(s._err).rstrip("\n"), err)


def ports(text):
    return sorted({ln.split()[3].rsplit(":", 1)[1]
                   for ln in text.splitlines()[1:] if ln.strip()})


s = sh()
check("`sport :22` is `sport = :22`", s.run("ss -tln sport :22"),
      s.run("ss -tln sport = :22"))
check("...and selects only :22", ports(s.run("ss -tln sport :22")), ["22"])
check("`or` is a union", ports(s.run(
    "ss -tln '( sport = :22 or sport = :3306 )'")), ["22", "3306"])
check("`not` excludes", "22" in ports(s.run("ss -tln not sport = :22")),
      False)
check("a service name is its port", ports(s.run("ss -tln sport = :ssh")),
      ["22"])
check("dst on an address nobody talks to selects nothing",
      len(s.run("ss -tn dst 1.2.3.4").splitlines()), 1)
bare = s.run("ss -H -tln").splitlines()
# State, Recv-Q and Send-Q are each six wide with one space after, so the
# widest local address starts at column 21. Under the header's floor of
# 13 ("Local Address") a nine-character address would start four later.
check("-H sizes the address column by its data",
      min(len(ln) - len(ln[21:].lstrip()) for ln in bare), 21)

passed = sum(CHECKS)
for f in FAILS:
    print(f)
print("   ssfilter: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
