#!/usr/bin/env python3
"""ssh-keygen draws OpenSSH's randomart for the fingerprint it prints.

It drew one shuffled string rotated down nine rows, every cell filled, in
characters ssh never uses (F186). OpenSSH's is the "drunken bishop" walk
over the fingerprint's digest, sparse, with S and E marking where it began
and ended. Both keys below were generated on hp-test (OpenSSH 10.0) and
their pictures are its output, byte for byte.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


#: (public key line, ssh-keygen -l line, its randomart), from hp-test.
KEYS = [('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID1C4+ybM3vupzv5db7WguXSCEkXXXo0QeRXygr7nrp1 root@2a4a41c94ed1', '256 SHA256:z9cuWv0qiQmqy2Q1FrupnpM0FgG/FWQsb5UzOzWGU4M root@2a4a41c94ed1 (ED25519)', '+--[ED25519 256]--+\n|  .. o+  =o      |\n|   .o...E +.     |\n|    .+o. B .     |\n|    .oooo        |\n|    .o= S.       |\n|    +o +.o   o   |\n|   oooo. .ooo.o  |\n|   +oo.   oo+. . |\n|   .B+    .. oo..|\n+----[SHA256]-----+'), ('ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCi5MwGgMBq/MeT61VK9pBTc3HcH0QqWp2e7zsb8wMtgSlv3L372XRfd4FbMuaXOpgWWYfLXftVLpyXvjlzDus2rb5DsycRXs7Pr6wDhZLJ5qVmFCyB9OqRMAFvTDvohWDBa3M3sA74nHFW7S8+MU6tgrPN+5+Pq6yHxpk/Yb92vtx1YtqpBAQ4IFWcYHVZKGqoltsP5R4AzyT7+JKY3BgrReDbJ7Aj9vMEM1aIKjtu+LCJGQ070tBgL7KyKBcCWiixIylzLIPuPhIAyb/+4f3liN1DqGPQz9fpf18i79uVoACkMeO2FI4xilndkgnttZW2bAMoXnd/6c1OpWbK08I5 root@2a4a41c94ed1', '2048 SHA256:anjFxXyWjGuElnEWs/npZnv/n8uqeAIkn73v8WwAcgw root@2a4a41c94ed1 (RSA)', '+---[RSA 2048]----+\n|        . =.     |\n|       E O * .   |\n|        * O =    |\n|     . = * = .   |\n|      + S + o    |\n|     . * o o     |\n|    . + . ..=    |\n|     o   o.++oo .|\n|         .=++=.=B|\n+----[SHA256]-----+')]

s = F.Shell(F.VFS(), peer="198.51.100.54")
s.exec_mode = True
for i, (pub, line, art) in enumerate(KEYS):
    s.fs.write("/tmp/rk%d.pub" % i, (pub + "\n").encode())
    eq("key %d: -lv prints the fingerprint line" % i,
       s.run("ssh-keygen -lv -f /tmp/rk%d.pub | head -1" % i), line + "\n")
    eq("key %d: ...and trixie's randomart for it" % i,
       s.run("ssh-keygen -lv -f /tmp/rk%d.pub | tail -n +2" % i), art + "\n")
out = s.run("ssh-keygen -t ed25519 -N '' -f /tmp/fresh")
art = out.split("randomart image is:\n", 1)[-1].splitlines()
eq("a new key's picture is 11 lines, 19 wide", (len(art), {len(x) for x in art}),
   (11, {19}))
eq("...in ssh's alphabet, with one S and one E",
   (set("".join(x[1:-1] for x in art[1:-1])) <= set(" .o+=*BOX@%&#/^SE"),
    "".join(art[1:-1]).count("S"), "".join(art[1:-1]).count("E")),
   (True, 1, 1))
eq("...and its borders", (art[0], art[-1]),
   ("+--[ED25519 256]--+", "+----[SHA256]-----+"))

print("   randomart: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
