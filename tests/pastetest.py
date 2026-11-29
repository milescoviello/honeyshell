#!/usr/bin/env python3
"""Pasted text is refused whole: bash's parser, not command-not-found.

From miles-23's full replay of the capture against real Debian 13 (trixie
bash 5.2): attackers paste log lines and tool output into the shell --
`Oct  4 23:17:00 web01 CRON[21820]: pam_unix(cron:session): ...`, apt's
"Unpacking x (1.2-3)", `ldd`'s "(0x7f...)", top's `%Cpu(s):`. bash refuses
each line before running any of it: "syntax error near unexpected token
`('" for a `(` after a command's first word, the token after `(` when the
first word reads as a function name, and "unexpected EOF while looking for
matching `]'" for `name[` with no `]`. Ours ran them and said "Oct: command
not found" (122 commands). Interactively the same errors carry `-bash:` and
no line number.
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

CASES = json.loads('[["if [ -d /etc/profile.d ]; then", "bash: -c: line 2: syntax error: unexpected end of file", 2], [";s", "bash: -c: line 1: syntax error near unexpected token `;\'\\nbash: -c: line 1: `;s\'", 2], ["uyusad[ou", "bash: -c: line 1: unexpected EOF while looking for matching `]\'", 2], ["root@web01:~# /dev/sda1 on / type ext4 (ro,...)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `root@web01:~# /dev/sda1 on / type ext4 (ro,...)\'", 2], ["Oct  4 23:17:00 web01 CRON[21820]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Oct  4 23:17:00 web01 CRON[21820]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)\'", 2], ["Oct  5 02:47:01 web01 sshd-session[1712]: pam_unix(sshd:session): session opened for user deploy(uid=1000) by deploy(uid=0)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Oct  5 02:47:01 web01 sshd-session[1712]: pam_unix(sshd:session): session opened for user deploy(uid=1000) by deploy(uid=0)\'", 2], ["Oct  5 03:47:01 web01 sudo[18902]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Oct  5 03:47:01 web01 sudo[18902]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)\'", 2], ["/usr/bin/passwd: setuid ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=de77c3bf17f4bf4308ea4fa63d670f661d3eeaf1, for GNU/Linux 3.2.0, stripped", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `/usr/bin/passwd: setuid ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=de77c3bf17f4bf4308ea4fa63d670f661d3eeaf1, for GNU/Linux 3.2.0, stripped\'", 2], ["libpam-modules is already the newest version (1.7.0-5).", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `libpam-modules is already the newest version (1.7.0-5).\'", 2], ["%Cpu(s):  8.1 us,  0.4 sy,  0.0 ni, 91.3 id,  0.1 wa,  0.0 hi,  0.1 si,  0.0 st", "bash: -c: line 1: syntax error near unexpected token `s\'\\nbash: -c: line 1: `%Cpu(s):  8.1 us,  0.4 sy,  0.0 ni, 91.3 id,  0.1 wa,  0.0 hi,  0.1 si,  0.0 st\'", 2], ["/home/admin2/myapp: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `/home/admin2/myapp: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped\'", 2], ["admin2@web01:~$         linux-vdso.so.1 (0x00007fde301d0000)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `admin2@web01:~$         linux-vdso.so.1 (0x00007fde301d0000)\'", 2], ["E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\'", 2], ["E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\'", 2], ["./myapp: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `./myapp: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped\'", 2], ["root@web01:/home/admin2#        linux-vdso.so.1 (0x00007f47a9f73000)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `root@web01:/home/admin2#        linux-vdso.so.1 (0x00007f47a9f73000)\'", 2], ["libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007fa7fb1a3000)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007fa7fb1a3000)\'", 2], ["Fetched 259 kB in 1s (259 kB/s)", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Fetched 259 kB in 1s (259 kB/s)\'", 2], ["Unpacking binutils (2.44-3) ...", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Unpacking binutils (2.44-3) ...\'", 2], ["Setting up binutils (2.44-3) ...", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Setting up binutils (2.44-3) ...\'", 2], ["Processing triggers for man-db (2.13.1-1) ...", "bash: -c: line 1: syntax error near unexpected token `(\'\\nbash: -c: line 1: `Processing triggers for man-db (2.13.1-1) ...\'", 2]]')
CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


for cmd, err, rc in CASES:
    s = fakeshell.Shell(fakeshell.VFS(), peer="198.51.100.23")
    s.exec_mode = True
    out = s.run(cmd)
    check("refused: " + cmd[:50], (out, "".join(s._err).rstrip("\n"),
                                    s.last_rc), ("", err, rc))

s = fakeshell.Shell(fakeshell.VFS(), peer="198.51.100.23")
s.run("Oct  4 23:17:01 web01 CRON[21820]: pam_unix(cron:session): x")
check("interactively: -bash and no line number", "".join(s._err),
      "-bash: syntax error near unexpected token `('\n"
      "-bash: `Oct  4 23:17:01 web01 CRON[21820]: pam_unix(cron:session): "
      "x'\n")
del s._err[:]
for ok_cmd, want in (("a=(1 2); echo ${a[1]}", "2\n"),
                     ("f () { echo q; }; f", "q\n"),
                     ("if (true); then echo ok; fi", "ok\n"),
                     ("[[ ab =~ (a|b) ]] && echo m", "m\n"),
                     ("diff <(echo a) <(echo a) && echo same", "same\n"),
                     ("arr[0]=x; echo ${arr[0]}", "x\n")):
    e = fakeshell.Shell(fakeshell.VFS(), peer="198.51.100.23")
    e.exec_mode = True
    check("still runs: " + ok_cmd, e.run(ok_cmd), want)

passed = sum(CHECKS)
for f in FAILS:
    print(f)
print("   paste: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
