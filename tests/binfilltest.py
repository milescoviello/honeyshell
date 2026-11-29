#!/usr/bin/env python3
"""/usr/bin and /usr/sbin as trixie fills them, and what that brought in.

The box had 596 entries there where VM 940 has 988 (refdiff batches 14, 35):
292 of the missing ones belonged to packages dpkg said were installed --
rbash, the bz/xz/lz links, debconf's tools, grub's, iproute2's lnstat
links, setarch's i386/x86_64, python3's pdb3, coreutils' [ and pinky.
Their packages now carry trixie's whole lists (closuredata, OWN), the
alternatives are VM 940's database (altdata), and with gawk installed
(mariadb-server depends on it) /usr/bin/awk is gawk, which answers as gawk.

Every expectation here is VM 940's (batches 35-37) unless it says otherwise.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("HONEY_SLEEP_CAP", "2")
import fakeshell as fs  # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append(name)
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))
    else:
        print("  ok   %s" % name)


V = fs.VFS()


def run(cmd, user="root"):
    sh = fs.Shell(vfs=V, user=user)
    sh.exec_mode = True
    out = sh.run(cmd)
    return out, "".join(sh._err).rstrip("\n"), sh.last_rc


def main():
    n = run("ls /usr/bin /usr/sbin | grep -vc ':$'")[0].strip()
    check("bin and sbin hold what the installed packages ship",
          int(n) >= 880, True)
    check("rbash is bash's link", run("readlink /usr/bin/rbash")[0],
          "bash\n")
    check("setarch's links", run("readlink /usr/bin/x86_64 /usr/bin/i386")
          [0], "setarch\nsetarch\n")
    check("debconf's tools are perl, as packaged",
          run("head -1 /usr/bin/debconf-show")[0], "#!/usr/bin/perl\n")
    check("unix_chkpwd keeps its group (root:shadow 2755)",
          run("stat -c '%a %U:%G' /usr/sbin/unix_chkpwd")[0],
          "2755 root:shadow\n")
    check("/usr/bin/[ is test with its bracket",
          run("/usr/bin/[ 1 = 1 ]; echo $?")[0], "0\n")
    check("...and without it, coreutils' complaint",
          run("/usr/bin/[ 1 = 1")[1:], ("[: missing ‘]’", 2))
    check("pinky, over no terminal",
          run("pinky | head -1")[0],
          "Login    Name                 TTY      Idle   When             "
          "Where\n")
    check("pinky -l", run("pinky -l root")[0],
          "Login name: root                        In real life:  root\n"
          "Directory: /root                        Shell:  /bin/bash\n\n")

    # The alternatives database, as VM 940 holds it.
    groups = run("update-alternatives --get-selections")[0].split("\n")
    names = [g.split()[0] for g in groups if g.strip()]
    check("the alternative groups this box has candidates for",
          sorted(names),
          sorted(["arptables", "awk", "ebtables", "editor", "ex",
                  "ip6tables", "iptables", "jsondiff", "lft", "lzma", "mt",
                  "my.cnf", "nc", "pager", "phar", "phar.phar", "php", "php-fpm.sock",
                  "pico", "rmt", "rview", "rvim", "tcptraceroute",
                  "traceproto", "traceroute", "traceroute6", "vi", "view",
                  "vim", "vimdiff", "which"]))
    check("awk is gawk", run("readlink -f /usr/bin/awk")[0], "/usr/bin/gawk\n")
    check("lzcmp is three hops to xzdiff",
          run("readlink /usr/bin/lzcmp /etc/alternatives/lzcmp; "
              "readlink -f /usr/bin/lzcmp")[0],
          "/etc/alternatives/lzcmp\n/usr/bin/xzcmp\n/usr/bin/xzdiff\n")
    check("...and runs with $0 the link it was called by",
          run("lzcmp")[1:],
          ("/usr/bin/lzcmp: Invalid number of operands; try 'lzcmp --help' "
           "for help", 2))
    check("/usr/bin/awk is in no package's list",
          run("dpkg -S /usr/bin/awk")[2], 1)
    check("php-fpm.sock's link is in /run after boot",
          run("readlink /run/php/php-fpm.sock")[0],
          "/etc/alternatives/php-fpm.sock\n")

    # gawk, by every name it answers to.
    check("awk --version", run("awk --version | head -1")[0],
          "GNU Awk 5.2.1, API 3.2, PMA Avon 8-g1, (GNU MPFR 4.2.2, "
          "GNU MP 6.3.0)\n")
    check("awk -W version is the same",
          run("awk -W version | head -1")[0],
          run("awk --version | head -1")[0])
    check("awk -h names itself", run("awk -h | head -1")[0],
          "Usage: awk [POSIX or GNU style options] -f progfile [--] "
          "file ...\n")
    check("gawk bare: usage on stderr, rc 1",
          (run("gawk")[1].split("\n")[0], run("gawk")[2]),
          ("Usage: gawk [POSIX or GNU style options] -f progfile [--] "
           "file ...", 1))
    check("gawk runs programs (it printed its usage for every one)",
          run("echo a b | gawk '{print $2}'")[0], "b\n")
    check("a syntax error, with the line and a caret",
          run("awk '{print $1'")[1:],
          ("awk: cmd. line:1: {print $1\nawk: cmd. line:1:          ^ "
           "unexpected newline or end of string", 1))
    check("...and an error mid-line",
          run("echo x | awk '{ if ($1 == ) print }'")[1:],
          ("awk: cmd. line:1: { if ($1 == ) print }\nawk: cmd. line:1:   "
           "          ^ syntax error", 1))
    check("1/0 folded while parsing",
          run("awk 'BEGIN{print 1/0}'")[1:],
          ("awk: cmd. line:1: error: division by zero attempted", 1))
    check("an undefined function",
          run("awk 'BEGIN{foo(1)}'")[1:],
          ("awk: cmd. line:1: fatal: function `foo' not defined", 2))
    check("-f a file that is not there",
          run("awk -f /nonexistent")[1:],
          ("awk: fatal: cannot open source file `/nonexistent' for reading: "
           "No such file or directory", 2))
    check("gensub and strftime",
          run("awk 'BEGIN{print gensub(/a/,\"b\",\"g\",\"aaa\"), "
              "strftime(\"%Y\", 0, 1)}'")[0], "bbb 1970\n")
    check("gawk's substr",
          run("awk 'BEGIN{print substr(\"hello\",0,2) substr(\"hello\",-1)"
              " substr(\"hello\",2.6,1)}'")[0], "hehelloe\n")
    check("ENVIRON[\"_\"]", run("awk 'BEGIN{print ENVIRON[\"_\"]}'")[0],
          "/usr/bin/awk\n")
    check("mawk is still mawk by name",
          run("mawk -W version | head -1")[0], "mawk 1.3.4 20250131\n")

    # Found on the way.
    check("a lone [ leaves the line's redirects alone",
          run("ls -l /usr/bin/[ 2>&1 | wc -l")[0], "1\n")
    check("...as does a stray ]", run("echo a] >/tmp/bf.o; cat /tmp/bf.o")[0],
          "a]\n")
    check("a packaged script with a native handler answers --help by path",
          run("/usr/bin/gunzip --help | head -1")[0],
          "Usage: /usr/bin/gunzip [OPTION]... [FILE]...\n")
    check("dpkg -S names each path once",
          run("dpkg -S /usr/sbin/ip")[0], "iproute2: /usr/sbin/ip\n")
    # php runs on the HTTP side's interpreter, which the public emulator
    # does not ship (phpclitest stays private for the same reason); there
    # a script prints nothing and this check would only measure that.
    # Asked by name, not imported: publish.sh leaves out any suite that
    # imports a module it does not ship, and this one should still go.
    if importlib.util.find_spec("http_honeypot") is not None:
        check("php skips a script's #! line",
              run("printf '#!/usr/bin/php8.4\\n<?php echo 7;\\n' > /tmp/bf.php;"
                  " chmod +x /tmp/bf.php; /tmp/bf.php")[0], "7")

    # Phase 1b: every installed package's measured list (batches 36-38).
    check("the python stdlib is on the disk json.__file__ names",
          run("test -f /usr/lib/python3.13/json/__init__.py && echo y")[0],
          "y\n")
    check("/etc/host.conf is base-files'", run("dpkg -S /etc/host.conf")[0],
          "base-files: /etc/host.conf\n")
    check("a changelog names this box's version, not the VM's",
          run("zcat /usr/share/doc/curl/changelog.Debian.gz | head -1")[0]
          .split(")")[0] + ")", "curl (%s)" % run(
              "dpkg-query -W -f='${Version}' curl")[0])
    check("...and a binNMU's is this box's rebuild",
          run("zcat /usr/share/doc/bash/changelog.Debian.amd64.gz | head -1")
          [0].split(")")[0] + ")", "bash (%s)" % run(
              "dpkg-query -W -f='${Version}' bash")[0])
    check("a native package's changelog.gz is its Debian changelog",
          run("zcat /usr/share/doc/apt/changelog.gz | head -1")[0]
          .startswith("apt (%s) " % run("dpkg-query -W -f='${Version}' apt")
                      [0]), True)
    check("dpkg -V finds nothing missing but the excluded man pages",
          [l for l in run("dpkg -V")[0].splitlines()
           if not l.startswith("missing     /usr/share/man")], [])
    check("kernel modules are there, xz behind their magic",
          run("head -c 5 /usr/lib/modules/$(uname -r)/kernel/fs/btrfs/"
              "btrfs.ko.xz | od -An -c | tr -s ' '")[0].strip(),
          "375 7 z X Z")
    check("a boot oneshot is active (exited), from its unit file",
          run("systemctl status systemd-sysctl | sed -n 2,3p")[0]
          .split("since")[0],
          "     Loaded: loaded (/usr/lib/systemd/system/systemd-sysctl."
          "service; static)\n     Active: active (exited) ")
    check("hwclock reads the RTC", bool(__import__("re").match(
        r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6}\+00:00$",
        run("hwclock")[0].strip())), True)
    check("[ without its ] (bash's builtin)", run("[ 1 = 1")[1:],
          ("bash: line 1: [: missing `]'", 2))
    check("resolvconf bare, as measured",
          run("resolvconf")[1:],
          ("Expected either -a or -d on the command line.", 1))
    check("/usr/sbin/arptables bare answers as arptables",
          run("/usr/sbin/arptables")[1:],
          ("arptables v1.8.11 (nf_tables): no command specified\n"
           "Try `arptables -h' or 'arptables --help' for more information.",
           2))
    check("c_rehash is openssl's perl script",
          run("head -1 /usr/bin/c_rehash")[0], "#!/usr/bin/perl\n")

    print("binfilltest: %d checks, %d failed" % (len(CHECKS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
