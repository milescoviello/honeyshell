
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""`netstat -i` and ifconfig's byte counts, against the real net-tools.

Two readers of the interface table that nobody had compared with
net-tools 2.10 -- the version this box claims and the version the
measurement used.

```
                       ours                     net-tools 2.10
header   Iface      MTU    RX-OK ...   Iface             MTU    RX-OK ...
eth0     eth0       1500   5111818963  eth0             1500 5111818951
MTU      hardcoded 1500 / 65536        follows the interface
Flg      hardcoded BMRU / LRU          BM when the interface is down
down     listed anyway                 not listed at all without -a
bytes    (825.7 GiB)                   (825.6 GiB)
```

## how it was measured

net-tools reads `/proc/net/dev`, so the real binary can be shown any
counters at all: in a privileged debian:trixie container, a file with
this box's own numbers is mounted over the whole of `/proc`

    mkdir -p /fp/net && cp fake /fp/net/dev && mount --bind /fp /proc

-- the whole directory, because `/proc/net` is a symlink to
`/proc/self/net` and a bind onto `/proc/net/dev` resolves per process:
it reports success and the next process still reads the kernel's own
file. That is why the first attempt "worked" and changed nothing.

With that, `netstat -i` and `ifconfig` print real net-tools output for
arbitrary counters, which is what every expectation below is: recorded
output, not a second copy of our own format string.

## the format

    %-15.15s %5d %8llu %6llu %6llu %-6llu %8llu %6llu %6llu %6llu %s

RX-OVR is the odd one: **left** aligned in six, so a zero there sits
five columns left of its own header and everything after it still lines
up. Measured by giving each column a value of a different width, which
is the only way that quirk is visible -- with every error counter zero
it reads as a column that is simply in the wrong place.

Run from `honeypot/`.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

HEAD = ("Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK "
        "TX-ERR TX-DRP TX-OVR Flg")

# Recorded from net-tools 2.10 with these exact counters in /proc/net/dev.
CASES = {
    "small": (dict(rx_packets=1, tx_packets=1),
              "eth0             1500        1      0      0 0             "
              "1      0      0      0 BMRU",
              "lo              65536        1      0      0 0             "
              "1      0      0      0 LRU"),
    "mid": (dict(rx_packets=851976, tx_packets=851976),
            "eth0             1500   851976      0      0 0        "
            "851976      0      0      0 BMRU",
            "lo              65536   851976      0      0 0        "
            "851976      0      0      0 LRU"),
    "huge": (dict(rx_packets=5111818951, tx_packets=3753992038),
             "eth0             1500 5111818951      0      0 0      "
             "3753992038      0      0      0 BMRU",
             "lo              65536 5111818951      0      0 0      "
             "3753992038      0      0      0 LRU"),
    "distinct": (dict(rx_packets=11111111, rx_errors=222222,
                      rx_dropped=3333333, rx_fifo_errors=44444444,
                      tx_packets=555555555, tx_errors=66, tx_dropped=7,
                      tx_fifo_errors=888888),
                 "eth0             1500 11111111 222222 3333333 44444444 "
                 "555555555     66      7 888888 BMRU",
                 "lo              65536 11111111 222222 3333333 44444444 "
                 "555555555     66      7 888888 LRU"),
}

# ifconfig's human form, same instrument. net-tools multiplies by ten,
# divides by the unit and prints d.d -- so it TRUNCATES -- and its unit
# thresholds are strictly greater, which is why 1024 bytes is not 1 KiB.
HUMAN = [(0, "0.0 B"), (1023, "1023.0 B"), (1024, "1024.0 B"),
         (1025, "1.0 KiB"), (1048576, "1024.0 KiB"), (1048577, "1.0 MiB"),
         (1073741824, "1024.0 MiB"), (1073741825, "1.0 GiB"),
         (886581099416, "825.6 GiB"), (301916806491, "281.1 GiB"),
         (1099511627776, "1024.0 GiB")]

ZERO = dict((k, 0) for k in (
    "rx_bytes", "rx_packets", "rx_errors", "rx_dropped", "rx_fifo_errors",
    "rx_missed_errors", "rx_over_errors", "rx_crc_errors",
    "rx_frame_errors", "rx_length_errors", "rx_compressed", "rx_nohandler",
    "tx_bytes", "tx_packets", "tx_errors", "tx_dropped", "tx_fifo_errors",
    "tx_carrier_errors", "tx_aborted_errors", "tx_heartbeat_errors",
    "tx_window_errors", "tx_compressed", "collisions", "multicast"))


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 46),
                                                 brief(got, 46)))


def shell(stats=None):
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    if stats is not None:
        vals = dict(ZERO)
        vals.update(stats)
        s._ifstats_at = lambda iface, _v=vals: dict(_v)
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err.clear()
    return out, err, s.last_rc


def t_every_column_lands_where_net_tools_puts_it():
    """Four magnitudes, including one with a different width per column."""
    for name, (stats, eth_row, lo_row) in sorted(CASES.items()):
        s = shell(stats)
        out = run(s, "netstat -i")[0].split("\n")
        eq("%s: the table still says what it is" % name, out[0],
           "Kernel Interface table")
        eq("%s: the header is net-tools'" % name, out[1], HEAD)
        rows = dict((r.split()[0], r) for r in out[2:] if r.strip())
        eq("%s: the eth0 row" % name, rows.get(fs.IFACE), eth_row)
        eq("%s: the lo row" % name, rows.get("lo"), lo_row)


def t_rx_ovr_is_left_aligned_where_everything_else_is_not():
    """The quirk that is invisible unless the counters differ in width."""
    s = shell(CASES["distinct"][0])
    row = [r for r in run(s, "netstat -i")[0].split("\n")
           if r.startswith(fs.IFACE)][0]
    ends = [m.end() for m in re.finditer(r"\S+", row)]
    eq("the columns end where the real ones do", ends,
       [4, 21, 30, 37, 45, 54, 64, 71, 78, 85, 90])
    s = shell(CASES["small"][0])
    row = [r for r in run(s, "netstat -i")[0].split("\n")
           if r.startswith(fs.IFACE)][0]
    ends = [m.end() for m in re.finditer(r"\S+", row)]
    eq("...and a zero RX-OVR sits five columns left of its header", ends,
       [4, 21, 30, 37, 44, 46, 60, 67, 74, 81, 86])
    check("which is left of where the header ends", ends[5] < 51, ends)


def t_the_mtu_column_is_the_interface_s_own():
    s = shell(CASES["mid"][0])
    out = run(s, "ifconfig %s mtu 9000; ip link show %s; netstat -i"
              % (fs.IFACE, fs.IFACE))[0]
    link = [l for l in out.split("\n") if " mtu " in l][:1]
    row = [r for r in out.split("\n") if r.startswith(fs.IFACE + " ")][:1]
    check("ip link took the new mtu", link and "mtu 9000" in link[0], link)
    check("...and netstat -i says the same number",
          row and row[0].split()[1] == "9000", row)


def t_a_down_interface_is_not_in_the_table():
    """netstat -i lists what is up; -a is what lists the rest."""
    s = shell(CASES["mid"][0])
    out = run(s, "ifconfig %s down; netstat -i; echo ---; netstat -ia"
              % fs.IFACE)[0]
    short, long_ = out.split("---")
    check("a down interface is gone from -i",
          not any(r.startswith(fs.IFACE + " ") for r in short.split("\n")),
          short)
    check("lo is still there", any(r.startswith("lo ")
                                   for r in short.split("\n")), short)
    row = [r for r in long_.split("\n") if r.startswith(fs.IFACE + " ")][:1]
    check("-a brings it back", bool(row), long_)
    if row:
        eq("...with the flags of something that is down",
           row[0].split()[-1], "BM")


def t_ifconfig_truncates_the_way_net_tools_does():
    for n, want in HUMAN:
        s = shell(dict(rx_bytes=n, tx_bytes=n))
        line = [l for l in run(s, "ifconfig %s" % fs.IFACE)[0].split("\n")
                if "RX packets" in l][:1]
        check("%d bytes reads as %s" % (n, want),
              bool(line) and line[0].endswith("(%s)" % want),
              line[0] if line else "no RX line")


TESTS = [t_every_column_lands_where_net_tools_puts_it,
         t_rx_ovr_is_left_aligned_where_everything_else_is_not,
         t_the_mtu_column_is_the_interface_s_own,
         t_a_down_interface_is_not_in_the_table,
         t_ifconfig_truncates_the_way_net_tools_does]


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
