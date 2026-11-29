#!/usr/bin/env python3
"""netstat -s, nstat and /proc/net/snmp count the traffic the interfaces carried.

`netstat -s` claimed ~27 million IP packets received while /proc/net/dev
showed eth0 at 17 billion -- its Ip block had constants of its own -- and
nstat printed its usage with rc 1 (F89 F90). Now one model, derived from
the interface counters, feeds /proc/net/snmp, /proc/net/netstat,
/proc/net/snmp6, netstat -s and nstat. Layouts are trixie's (iproute2's
nstat columns of 32 and 19, netstat's Forwarding and OutTransmits lines,
/proc/net/snmp's header-and-value pairs).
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

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402
import netcounterdata                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.40")
s.exec_mode = True

dev = {}
for ln in s.run("cat /proc/net/dev").splitlines()[2:]:
    n, _, rest = ln.partition(":")
    f = rest.split()
    dev[n.strip()] = int(f[1])
rx = dev["lo"] + dev["eth0"]

ns = s.run("netstat -s")
m = re.search(r"(\d+) total packets received", ns)
got = int(m.group(1)) if m else 0
eq("netstat -s receives what the interfaces received, within 1%",
   abs(got - rx) <= rx // 100, True)
eq("...with trixie's Forwarding line", "    Forwarding: 2\n" in ns, True)
eq("...and its OutTransmits line", "    OutTransmits: " in ns, True)

snmp = s.run("cat /proc/net/snmp").splitlines()
eq("/proc/net/snmp is header/value pairs, Ip first",
   [ln.split(":")[0] for ln in snmp[:2]], ["Ip", "Ip"])
hdr, val = snmp[0].split()[1:], snmp[1].split()[1:]
eq("...every header has its value", len(hdr), len(val))
ip = dict(zip(hdr, val))
eq("...and the same InReceives as netstat -s, within a breath",
   abs(int(ip["InReceives"]) - got) < 1000, True)
for f in ("/proc/net/netstat", "/proc/net/snmp6"):
    eq("%s exists" % f, bool(s.run("cat %s" % f).strip()), True)

first = s.run("nstat")
eq("nstat starts with #kernel", first.splitlines()[0], "#kernel")
eq("...in columns of 32 and 19",
   bool(re.match(r"^IpInReceives {20}\d+ +0\.0$", first.splitlines()[1])),
   True)
eq("...and its rc is 0", s.last_rc, 0)
az = s.run("nstat -az").splitlines()
eq("nstat -az lists every counter, in the kernel's order",
   [ln.split()[0] for ln in az[1:]], list(netcounterdata.NSTAT))
eq("a pattern selects names", [ln.split()[0] for ln in
                               s.run("nstat -az 'TcpIn*'").splitlines()[1:]],
   [n for n in netcounterdata.NSTAT if n.startswith("TcpIn")])
again = s.run("nstat -z 'IpInReceives'").splitlines()
eq("a second bare nstat prints what changed, not the total",
   len(again) == 2 and int(again[1].split()[1]) < 10 ** 6, True)

print("   netcounter: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
