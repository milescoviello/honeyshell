
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""Every listener on this box claimed a backlog of 4096.

`ss` prints a LISTEN row's Send-Q as the number the daemon passed to
`listen()`. It is not a constant, and this box printed 4096 for all
twelve of its sockets.

## measured by running the daemons

`apt-get` works inside a debian:trixie container, so the real services
can be installed, started, and read with `ss` — at the versions this box
claims, where they exist:

| socket | daemon | Send-Q |
|---|---|---|
| `0.0.0.0:22`, `[::]:22` | sshd 10.0p1-7+deb13u4 — **our exact version** | **128** |
| `0.0.0.0:80` | nginx 1.26.3 | **511** |
| `127.0.0.1:3306` | mariadbd 11.8 | **80** |
| `/run/mysqld/mysqld.sock` | the same server, the same number | **80** |
| `127.0.0.1:8888` | jupyter, i.e. python3-tornado | **128** |
| `*:9100` | prometheus-node-exporter 1.9.0 — one dual-stack socket | 4096 |
| `/run/php/php8.4-fpm.sock` | php-fpm 8.4 | 4096 |
| `/run/dbus/system_bus_socket` | dbus | 4096 |

Three of those were already right and the rest were not. The two
interesting ones:

- **php-fpm's 4096.** `www.conf` ships `;listen.backlog = 511`
  commented out and the compiled default is `-1`, which means SOMAXCONN.
  Reading the config file would have given 511 and been wrong.
- **mariadbd's 80** is its `back_log` variable, and `SHOW VARIABLES`
  agrees with what `ss` shows. It applies to the TCP socket and the unix
  socket alike.

A bare `socket.listen()` in python is 128 as well, which is where
tornado's default comes from, and Go passes the sysctl — so the default
for anything not in the table is SOMAXCONN, read from the value this box
publishes at `/proc/sys/net/core/somaxconn` rather than written twice.

Backlogs themselves were confirmed to be what Send-Q reports by binding
six AF_UNIX listeners with `listen(1)`, `listen(5)`, `listen(64)`,
`listen(128)`, `listen(4096)` and `listen(0)`: Send-Q read 1, 5, 64,
128, 4096, 0.

## netstat disagrees on purpose

`netstat -ltn` prints `0` for a listener's Send-Q, not the backlog, and
this box already had that right. Two tools, one fact, two answers.

Run from `honeypot/`.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

# address:port -> the Send-Q the real daemon showed
# `*:9100`, not `0.0.0.0:9100`: both exporters are Go programs, and Go's
# net.Listen("tcp", ":9100") is a single AF_INET6 socket with
# IPV6_V6ONLY off, which ss renders with an asterisk. Measured by running
# Debian's own prometheus-node-exporter in a container -- the same run
# that produced the 4096 below.
TCP = {"0.0.0.0:22": "128", "[::]:22": "128", "0.0.0.0:80": "511",
       "127.0.0.1:3306": "80", "127.0.0.1:8888": "128",
       "*:9100": "4096", "*:9400": "4096"}
# ...and the training job's (fakeshell.workload_sockets): torchrun's store
# listens with SOMAXCONN, NCCL asks for 16384 and gets SOMAXCONN.
TCP.update(("%s:%d" % (a, p), "4096")
           for a, p, _n, _pid, _fd in fs.workload_sockets()[0])
UNIX = {"/run/systemd/private": "4096",
        "/run/systemd/journal/stdout": "4096",
        "/run/dbus/system_bus_socket": "4096",
        "/run/mysqld/mysqld.sock": "80",
        "/run/php/php8.4-fpm.sock": "4096",
        # journald's varlink socket (F146): sd-varlink listens with
        # SOMAXCONN, as the sockets systemd itself opens do.
        "/run/systemd/journal/io.systemd.journal": "4096",
        # ...and the manager's, networkd's and resolved's varlink services
        # (VM 940's /run/systemd, refdiff batch 47).
        "/run/systemd/io.systemd.Credentials": "4096",
        "/run/systemd/io.systemd.ManagedOOM": "4096",
        "/run/systemd/io.systemd.sysext": "4096",
        "/run/systemd/io.systemd.Hostname": "4096",
        "/run/systemd/userdb/io.systemd.DynamicUser": "4096",
        "/run/systemd/netif/io.systemd.Network": "4096",
        "/run/systemd/resolve/io.systemd.Resolve": "4096",
        "/run/systemd/resolve/io.systemd.Resolve.Monitor": "4096"}


def brief(x, n=90):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 40),
                                                 brief(got, 40)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def t_each_listener_carries_its_own_backlog():
    s = shell()
    rows = {}
    for ln in (s.run("ss -ltn") or "").split("\n"):
        f = ln.split()
        if len(f) >= 4 and f[0] == "LISTEN":
            rows[f[3]] = f[2]
    eq("every listener is accounted for", sorted(rows), sorted(TCP))
    for addr, want in sorted(TCP.items()):
        eq("%-16s Send-Q" % addr, rows.get(addr), want)
    check("they are not all the same number", len(set(rows.values())) > 1,
          sorted(set(rows.values())))


def t_the_unix_listeners_too():
    s = shell()
    rows = {}
    for ln in (s.run("ss -xl") or "").split("\n"):
        f = ln.split()
        if len(f) >= 5 and f[1] == "LISTEN":
            rows[f[4]] = f[3]
    eq("every unix listener is accounted for", sorted(rows), sorted(UNIX))
    for path, want in sorted(UNIX.items()):
        eq("%-28s Send-Q" % path, rows.get(path), want)


def t_one_server_one_number():
    """mariadbd's back_log is the same on both of its sockets."""
    s = shell()
    tcp = [l.split()[2] for l in (s.run("ss -ltn") or "").split("\n")
           if l.split()[3:4] == ["127.0.0.1:3306"]]
    unx = [l.split()[3] for l in (s.run("ss -xl") or "").split("\n")
           if l.split()[4:5] == ["/run/mysqld/mysqld.sock"]]
    eq("the TCP socket says 80", tcp, ["80"])
    eq("the unix socket says the same", unx, ["80"])


def t_the_default_is_the_sysctl_this_box_publishes():
    s = shell()
    sysctl = (s.run("cat /proc/sys/net/core/somaxconn") or "").strip()
    eq("somaxconn is what the table defaults to", sysctl, "4096")
    rows = [l.split()[2] for l in (s.run("ss -ltn") or "").split("\n")
            if l.split()[3:4] in (["*:9100"], ["*:9400"])]
    eq("the Go exporters show it", rows, [sysctl, sysctl])


def t_netstat_still_says_zero():
    """Two readers of one fact, disagreeing on purpose."""
    s = shell()
    sq = [l.split()[2] for l in (s.run("netstat -ltn") or "").split("\n")
          if l.startswith(("tcp ", "tcp6"))]
    check("netstat prints 0 for every listener", set(sq) == {"0"}, sq)
    check("...and there are as many rows as ss has",
          len(sq) == len(TCP), (len(sq), len(TCP)))


def t_the_ipv6_wildcard_has_two_spellings():
    """The flag decides, and -n is the one everybody types."""
    s = shell()
    num = s.run("netstat -ltn") or ""
    res = s.run("netstat -lt") or ""
    check("numeric writes :::22", any(":::22" in l for l in num.split("\n")),
          [l for l in num.split("\n") if "22" in l][:2])
    check("...and :::* beside it", ":::*" in num, num[-120:])
    check("...with no brackets anywhere", "[::]" not in num, num[-120:])
    check("resolving writes [::]:22",
          any("[::]:22" in l for l in res.split("\n")),
          [l for l in res.split("\n") if "22" in l][:2])
    check("...and [::]:* beside it", "[::]:*" in res, res[-120:])
    ss_out = s.run("ss -ltn") or ""
    check("ss brackets it either way", "[::]:22" in ss_out, ss_out[-90:])
    check("...and never writes :::22", ":::22" not in ss_out, ss_out[-90:])


TESTS = [t_each_listener_carries_its_own_backlog,
         t_the_unix_listeners_too,
         t_one_server_one_number,
         t_the_default_is_the_sysctl_this_box_publishes,
         t_netstat_still_says_zero,
         t_the_ipv6_wildcard_has_two_spellings]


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
