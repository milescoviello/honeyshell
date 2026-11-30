#!/usr/bin/env python3
"""file, ldd and timed reads: the commands that triage a dropped payload.

Measured on trixie (file 5.46, glibc 2.41 ldd). file called any ELF it
could not fully parse "data" and ignored --mime-type, -i, --mime-encoding
and --version (F31 F194 F196); it did not pad its answers, called UTF-8
text ASCII and a dangling link a plain one. ldd called anything starting
\\177ELF "linked against libc" and listed every binary's libraries sorted
rather than in load order (F195). A timed read of /dev/zero to EOF
"finished" at 64 KiB (F198), and `timeout N tail -f` returned at once
with 0 (F237).

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

The timed cases are run a second time with every sleep ending a
millisecond early. timeout decided 124 by reading the clock afterwards,
so a wait that came back a hair short -- "%.3f" rounding it down, a cloud
VM's clock nudged by time sync -- made `timeout 1 md5sum /dev/urandom`
exit 0 now and then on GitHub's runner. A command blocked until the
deadline is killed whatever the clock reads; one that finished is not.

Usage:  python3 -W ignore triagetest.py      (expect N/N)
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


GOLDEN = [
    ('timeout 1 wc -c < /dev/zero; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('timeout 1 md5sum /dev/urandom; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('timeout 1 sha256sum < /dev/zero; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('timeout 1 head -c 10 /dev/zero | wc -c; echo rc=$?',
     '10\nrc=0\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\003\\000>\\000\\001\\000\\000\\000' > t24; file t24; file --mime-type t24; file -i t24",
     't24: ELF 64-bit LSB shared object, x86-64, version 1 (SYSV)\nt24: application/x-sharedlib\nt24: application/x-sharedlib; charset=binary\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\002\\000>\\000\\001\\000\\000\\000' > e24; file e24; file --mime-type e24",
     'e24: ELF 64-bit LSB executable, x86-64, version 1 (SYSV)\ne24: application/x-executable\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001\\000>\\000\\001\\000\\000\\000' > r24; file r24; file --mime-type r24",
     'r24: ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV)\nr24: application/x-object\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\004\\000>\\000\\001\\000\\000\\000' > c24; file c24; file --mime-type c24",
     'c24: ELF 64-bit LSB core file, x86-64, version 1 (SYSV)\nc24: application/x-coredump\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000' > h8; file h8; file --mime-type h8",
     'h8: ELF 64-bit LSB (SYSV)\nh8: application/octet-stream\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000' > h12; file h12; file --mime-type h12",
     'h12: ELF 64-bit LSB (SYSV)\nh12: application/octet-stream\n',
     '', 0),
    ("printf '\\177ELF' > h4; file h4; file --mime-type h4",
     'h4: ELF\nh4: text/plain\n',
     '', 0),
    ("printf '\\177ELF\\002' > h5; file h5",
     'h5: ELF 64-bit\n',
     '', 0),
    ("printf '\\177ELF\\002\\001' > h6; file h6",
     'h6: ELF 64-bit LSB\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001' > h7; file h7",
     'h7: ELF 64-bit LSB\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\003\\000' > h18; file h18",
     'h18: ELF 64-bit LSB shared object, (SYSV)\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\003\\000>\\000' > h20; file h20",
     'h20: ELF 64-bit LSB shared object, x86-64, (SYSV)\n',
     '', 0),
    ("printf '\\177ELF\\001\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\002\\000\\003\\000\\001\\000\\000\\000' > i32; file i32; file --mime-type i32",
     'i32: ELF 32-bit LSB executable, Intel i386, version 1 (SYSV)\ni32: application/x-executable\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\003\\000\\000\\000\\000\\000\\000\\000\\000\\002\\000>\\000\\001\\000\\000\\000' > g24; file g24",
     'g24: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux)\n',
     '', 0),
    ("printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\002\\000\\267\\000\\001\\000\\000\\000' > a24; file a24",
     'a24: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV)\n',
     '', 0),
    ('file --mime /etc/hostname',
     '/etc/hostname: text/plain; charset=us-ascii\n',
     '', 0),
    ('file --mime-encoding /etc/hostname /bin/ls',
     '/etc/hostname: us-ascii\n/bin/ls:       binary\n',
     '', 0),
    ("printf '' > em; file --mime-type em; file -i em",
     'em: inode/x-empty\nem: inode/x-empty; charset=binary\n',
     '', 0),
    ("printf 'caf\\303\\251\\n' > u8; file u8; file --mime-type u8; file -i u8",
     'u8: Unicode text, UTF-8 text\nu8: text/plain\nu8: text/plain; charset=utf-8\n',
     '', 0),
    ("printf '<html><body>x</body></html>\\n' > h.html; file --mime-type h.html; file -i h.html",
     'h.html: text/html\nh.html: text/html; charset=us-ascii\n',
     '', 0),
    ('printf \'<?xml version="1.0"?>\\n<a/>\\n\' > x.xml; file --mime-type x.xml',
     'x.xml: text/xml\n',
     '', 0),
    ("printf '#!/bin/bash\\necho\\n' > s.sh; file --mime-type s.sh; file -i s.sh",
     's.sh: text/x-shellscript\ns.sh: text/x-shellscript; charset=us-ascii\n',
     '', 0),
    ("printf '#!/usr/bin/python3\\nprint(1)\\n' > p.py; file --mime-type p.py",
     'p.py: text/x-script.python\n',
     '', 0),
    ("printf '#!/usr/bin/perl\\nprint 1;\\n' > p.pl; file --mime-type p.pl",
     'p.pl: text/x-perl\n',
     '', 0),
    ("printf 'x\\000y' > bin; file --mime-type bin; file -i bin",
     'bin: application/octet-stream\nbin: application/octet-stream; charset=binary\n',
     '', 0),
    ('echo hi | gzip > z.gz; file --mime-type z.gz',
     'z.gz: application/gzip\n',
     '', 0),
    ('mkfifo ff; file --mime-type ff',
     'ff: inode/fifo\n',
     '', 0),
    ('ln -s /nope dl; file dl; file --mime-type dl',
     'dl: broken symbolic link to /nope\ndl: inode/symlink\n',
     '', 0),
    ('file --mime-type nonexist; echo rc=$?',
     "nonexist: cannot open `nonexist' (No such file or directory)\nrc=0\n",
     '', 0),
    ('file --version; echo rc=$?',
     'file-5.46\nmagic file from /etc/magic:/usr/share/misc/magic\nrc=0\n',
     '', 0),
    ('file -v; echo rc=$?',
     'file-5.46\nmagic file from /etc/magic:/usr/share/misc/magic\nrc=0\n',
     '', 0),
    ('file -b --mime-type /etc/hostname',
     'text/plain\n',
     '', 0),
    ('file /etc/hostname /etc/passwd /etc',
     '/etc/hostname: ASCII text\n/etc/passwd:   ASCII text\n/etc:          directory\n',
     '', 0),
    ('file -N /etc/hostname /etc',
     '/etc/hostname: ASCII text\n/etc: directory\n',
     '', 0),
    ('file -b /etc/hostname /etc',
     'ASCII text\ndirectory\n',
     '', 0),
    ('file /etc/hostname nonexist /etc',
     "/etc/hostname: ASCII text\nnonexist:      cannot open `nonexist' (No such file or directory)\n/etc:          directory\n",
     '', 0),
    ('printf "caf\\303\\251 <html>\\n" > a.txt; printf "<html>\\303\\251</html>\\n" > b.html; file a.txt b.html',
     'a.txt:  HTML document, Unicode text, UTF-8 text\nb.html: HTML document, Unicode text, UTF-8 text\n',
     '', 0),
    ('file -bi /etc/hostname',
     'text/plain; charset=us-ascii\n',
     '', 0),
    ('file --mime-encoding -b /etc',
     'binary\n',
     '', 0),
    ('printf "note <head> x\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "x <script src=y>\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "see <a href=x>\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "a <table>\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "a <TITLE>t\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "a <htmlx>\\n" > a; file -b a',
     'ASCII text\n',
     '', 0),
    ('printf "a <body>\\n" > a; file -b a',
     'ASCII text\n',
     '', 0),
    ('printf "a <style>\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ('printf "x\\n<?xml version=\\"1.0\\"?>\\n" > a; file -b a',
     'ASCII text\n',
     '', 0),
    ('printf "<!DOCTYPE html>\\n" > a; file -b a',
     'HTML document, ASCII text\n',
     '', 0),
    ("mkdir -p hpf; printf '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\003\\000>\\000\\001\\000\\000\\000' > hpf/tiny.elf; ldd hpf/tiny.elf; echo rc=$?",
     'rc=1\n',
     '\tnot a dynamic executable', 0),
    ("printf '\\177ELF\\002\\001\\001\\000' > hdr.bin; ldd ./hdr.bin; echo rc=$?",
     'rc=1\n',
     '\tnot a dynamic executable', 0),
    ("ldd /bin/bash | awk '{print $1}'",
     'linux-vdso.so.1\nlibtinfo.so.6\nlibc.so.6\n/lib64/ld-linux-x86-64.so.2\n',
     '', 0),
    ("ldd /bin/ls | awk '{print $1}'",
     'linux-vdso.so.1\nlibselinux.so.1\nlibcap.so.2\nlibc.so.6\nlibpcre2-8.so.0\n/lib64/ld-linux-x86-64.so.2\n',
     '', 0),
    ("ldd /usr/bin/ssh | awk '{print $1}'",
     'linux-vdso.so.1\nlibselinux.so.1\nlibgssapi_krb5.so.2\nlibcrypto.so.3\nlibz.so.1\nlibc.so.6\nlibpcre2-8.so.0\n/lib64/ld-linux-x86-64.so.2\nlibkrb5.so.3\nlibk5crypto.so.3\nlibcom_err.so.2\nlibkrb5support.so.0\nlibzstd.so.1\nlibkeyutils.so.1\nlibresolv.so.2\n',
     '', 0),
    ("ldd /usr/bin/sudo | awk '{print $1}'",
     'linux-vdso.so.1\nlibaudit.so.1\nlibselinux.so.1\nlibapparmor.so.1\nlibsudo_util.so.0\nlibc.so.6\nlibcap-ng.so.0\nlibpcre2-8.so.0\n/lib64/ld-linux-x86-64.so.2\nlibcrypto.so.3\nlibz.so.1\nlibzstd.so.1\n',
     '', 0),
    ("ldd /bin/ps | awk '{print $1}'",
     'linux-vdso.so.1\nlibproc2.so.0\nlibc.so.6\nlibsystemd.so.0\n/lib64/ld-linux-x86-64.so.2\nlibcap.so.2\nlibm.so.6\n',
     '', 0),
    ('ldd /etc/passwd; echo rc=$?',
     'rc=1\n',
     '\tnot a dynamic executable', 0),
    ('ldd /tmp; echo rc=$?',
     'rc=1\n',
     'ldd: /tmp: not regular file', 0),
    ('timeout 2 tail -f /etc/hostname > /dev/null; echo rc=$?',
     'rc=124\n',
     '', 0),
    ('timeout 1 sleep infinity; echo rc=$?',
     'rc=124\n',
     '', 0),
]


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.run("mkdir -p /tmp/g; cd /tmp/g")
    sh._err[:] = []
    sh.exec_mode = True
    got = sh.run(case)
    got_err = "\n".join(str(e).rstrip("\n") for e in sh._err)
    check("stdout:  %s" % case[:60], got, out)
    check("stderr:  %s" % case[:60], got_err, err)
    check("status:  %s" % case[:60], sh.last_rc or 0, rc)

# The same answers when every wait ends a millisecond short.
_sleep = fakeshell.time.sleep
fakeshell.time.sleep = lambda d: _sleep(max(0.0, d - 0.001))
try:
    for case, out, err, rc in GOLDEN:
        if not case.startswith("timeout "):
            continue
        sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                             peer_port=40888)
        sh.run("mkdir -p /tmp/g; cd /tmp/g")
        sh._err[:] = []
        sh.exec_mode = True
        check("a wait 1 ms short:  %s" % case[:50], sh.run(case), out)
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.exec_mode = True
    check("a wait 1 ms short:  what finishes in time still exits 0",
          sh.run("timeout 1 sleep 0.2; echo rc=$?"), "rc=0\n")
finally:
    fakeshell.time.sleep = _sleep

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   triage: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
