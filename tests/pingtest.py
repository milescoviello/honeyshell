#!/usr/bin/env python3
"""ping answers from the box's own addresses, and takes the time it takes.

Measured on trixie (iputils 20240905, the hp-test container): loopback,
::1 and the hostname's 127.0.1.1 reply with ttl=64; an unreachable host is
silent loss that lasts (count-1) x -i plus -W; -w caps the probes; the
statistics `time` is the span between the first and last probe. Every
ping here said 100% loss -- loopback included -- finished at once, and
printed count x 1000 ms (F88 F187). Round-trip times and the few
milliseconds of jitter in `time` are masked; their shape is checked.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import json
import os
import re
import sys
import time

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                                # noqa: E402

GOLDEN = json.loads('[["ping -c 2 127.0.0.1; echo rc=$?", "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.025 ms\\n64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.032 ms\\n\\n--- 127.0.0.1 ping statistics ---\\n2 packets transmitted, 2 received, 0% packet loss, time 1057ms\\nrtt min/avg/max/mdev = 0.025/0.028/0.032/0.003 ms\\nrc=0\\n", "", 0], ["ping -c 1 localhost; echo rc=$?", "PING localhost (::1) 56 data bytes\\n64 bytes from localhost (::1): icmp_seq=1 ttl=64 time=0.017 ms\\n\\n--- localhost ping statistics ---\\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\\nrtt min/avg/max/mdev = 0.017/0.017/0.017/0.000 ms\\nrc=0\\n", "", 0], ["ping -c 2 -i 0.2 127.0.0.1; echo rc=$?", "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.012 ms\\n64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.018 ms\\n\\n--- 127.0.0.1 ping statistics ---\\n2 packets transmitted, 2 received, 0% packet loss, time 202ms\\nrtt min/avg/max/mdev = 0.012/0.015/0.018/0.003 ms\\nrc=0\\n", "", 0], ["ping -q -c 2 127.0.0.1; echo rc=$?", "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n\\n--- 127.0.0.1 ping statistics ---\\n2 packets transmitted, 2 received, 0% packet loss, time 1060ms\\nrtt min/avg/max/mdev = 0.008/0.019/0.030/0.011 ms\\nrc=0\\n", "", 0], ["s=$(date +%s.%N); ping -c 1 -W 1 192.0.2.1; echo rc=$?; e=$(date +%s.%N); echo \\"took $(echo \\"$e - $s\\" | bc | cut -c1-3)\\"", "PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\\n\\n--- 192.0.2.1 ping statistics ---\\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\\n\\nrc=1\\ntook 1.0\\n", "", 0], ["s=$(date +%s.%N); ping -c 2 -W 1 192.0.2.1; echo rc=$?; e=$(date +%s.%N); echo \\"took $(echo \\"$e - $s\\" | bc | cut -c1-3)\\"", "PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\\n\\n--- 192.0.2.1 ping statistics ---\\n2 packets transmitted, 0 received, 100% packet loss, time 1037ms\\n\\nrc=1\\ntook 2.0\\n", "", 0], ["ping -c 1 127.0.1.1; echo rc=$?", "PING 127.0.1.1 (127.0.1.1) 56(84) bytes of data.\\n64 bytes from 127.0.1.1: icmp_seq=1 ttl=64 time=0.012 ms\\n\\n--- 127.0.1.1 ping statistics ---\\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\\nrtt min/avg/max/mdev = 0.012/0.012/0.012/0.000 ms\\nrc=0\\n", "", 0], ["ping -c 1 ::1; echo rc=$?", "PING ::1 (::1) 56 data bytes\\n64 bytes from ::1: icmp_seq=1 ttl=64 time=0.014 ms\\n\\n--- ::1 ping statistics ---\\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\\nrtt min/avg/max/mdev = 0.014/0.014/0.014/0.000 ms\\nrc=0\\n", "", 0], ["ping -c 0 127.0.0.1; echo rc=$?", "rc=1\\n", "ping: invalid argument: \'0\': out of range: 1 <= value <= 9223372036854775807", 0], ["ping -c 2 -w 1 192.0.2.1; echo rc=$?", "PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\\n\\n--- 192.0.2.1 ping statistics ---\\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\\n\\nrc=1\\n", "", 0]]')

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


def mask(s):
    s = re.sub(r"time=\d+\.\d{3} ms", "time=T ms", s)
    s = re.sub(r"= \d+\.\d{3}/\d+\.\d{3}/\d+\.\d{3}/\d+\.\d{3} ms",
               "= R ms", s)
    # `time Nms`: the span, to the 100 ms -- the jitter on top is noise.
    return re.sub(r"time (\d+)ms",
                  lambda m: "time %dms" % (int(m.group(1)) // 100 * 100), s)


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40999)
    sh.exec_mode = True
    sh.run("mkdir -p /tmp/g")
    sh.cwd = "/tmp/g"
    run = case
    if "took" in case:
        # The real shell timed itself with date and bc (bc is not on a
        # stock Debian); here the ping alone is run and the call timed.
        run = re.search(r"ping [^;]*; echo rc=\$\?", case).group(0)
    t0 = time.time()
    got = sh.run(run + "\n")
    took = time.time() - t0
    gerr = "".join(sh._err).rstrip("\n")
    if "took" in case:
        out = re.sub(r"took .*\n", "", out)
        want_s = int(re.search(r"-c (\d) -W 1", case).group(1))
        check("wall clock: " + case[:40], round(took), want_s)
    check("stdout: " + case[:50], mask(got), mask(out))
    check("stderr: " + case[:50], gerr, err)

passed = sum(CHECKS)
for f in FAILS:
    print(f)
print("   ping: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
