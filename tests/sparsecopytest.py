#!/usr/bin/env python3
"""A copy keeps the logical size of a sparse file.

`truncate -s 10G f; cp f g; ls -l g` said 32 MiB -- the blob read cap --
beside a 10 GiB f: a self-contradiction any attacker finds in three
commands, and the same failure class as the download that was once shorter
than the Content-Length wget printed. cp read the bytes a read could reach
and wrote them back.

Sparse ("zero"-kind) sources are now copied as their logical size through
_alloc_file, the funnel truncate/fallocate/dd already use: cp keeps the
holes (GNU --sparse=auto) and honours --sparse=always|never, dd writes
every zero it reads (allocated) unless conv=sparse, and mv -- a cp -p plus
an unlink -- inherits it.

Usage:  python3 -W ignore sparsecopytest.py      (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                               # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


SH = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                     peer_port=40888)


def run(cmd):
    out = SH.run(cmd)
    return (out[0] if isinstance(out, tuple) else out) or ""


G10 = 10 * 1024 ** 3
run("cd /root && truncate -s 10G f")


def sizes(*names):
    """{name: (ls -l size, du -k, stat %s)} for files in /root."""
    out = {}
    for n in names:
        ls = run("ls -l /root/%s" % n).split()
        du = run("du -k /root/%s" % n).split()
        st = run("stat -c %%s /root/%s" % n).strip()
        out[n] = (int(ls[4]) if len(ls) > 4 else None,
                  int(du[0]) if du else None,
                  int(st) if st.isdigit() else None)
    return out


check("the sparse source: 10 GiB long, nothing allocated",
      sizes("f")["f"], (G10, 0, G10))

run("cd /root && cp f g")
check("cp keeps the logical size and the holes", sizes("g")["g"],
      (G10, 0, G10))

run("cd /root && cp --sparse=never f gn")
check("cp --sparse=never fills them", sizes("gn")["gn"],
      (G10, G10 // 1024, G10))

run("cd /root && cp --sparse=always f ga")
check("cp --sparse=always keeps them", sizes("ga")["ga"], (G10, 0, G10))

run("cd /root && cp g m0 && mv m0 m")
check("mv keeps the logical size", sizes("m")["m"], (G10, 0, G10))
check("...and the source of the mv is gone",
      run("ls /root/m0 2>&1 | head -1").strip().endswith(
          "No such file or directory"), True)

# dd's summary is stderr written after the copy; read it the way a
# caller does, through 2>&1.
errs = run("cd /root && dd if=f of=h bs=1M 2>&1").splitlines()
check("dd writes every zero: full size, allocated", sizes("h")["h"],
      (G10, G10 // 1024, G10))
check("dd reports the whole copy",
      [e for e in errs if "records out" in e or "copied" in e][:1],
      ["10240+0 records out"])
check("...in bytes too",
      any(e.startswith("10737418240 bytes (11 GB, 10 GiB) copied")
          for e in errs), True)

run("cd /root && dd if=f of=hs bs=1M conv=sparse")
check("dd conv=sparse seeks over the holes", sizes("hs")["hs"],
      (G10, 0, G10))

run("cd /root && dd if=f of=hc bs=1M count=3")
check("dd count= copies only what was asked", sizes("hc")["hc"],
      (3 << 20, 3072, 3 << 20))

run("cd /root && dd if=f of=hk bs=1M skip=10238")
check("dd skip= copies the rest", sizes("hk")["hk"],
      (2 << 20, 2048, 2 << 20))

# A small file is still copied byte for byte, as before.
run("cd /root && printf 'hello' > s && cp s s2")
check("a small file copies byte-exactly", run("cat /root/s2"), "hello")
check("...at its own size", sizes("s2")["s2"][0], 5)

# ls -l across the lot agrees with stat for every one of them.
listing = {}
for line in run("ls -l /root").splitlines():
    parts = line.split()
    if len(parts) >= 9:
        listing[parts[8]] = int(parts[4])
check("ls -l of the directory agrees with each file",
      dict((n, listing.get(n)) for n in ("f", "g", "h", "m", "hs")),
      {"f": G10, "g": G10, "h": G10, "m": G10, "hs": G10})

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   sparsecopy: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
