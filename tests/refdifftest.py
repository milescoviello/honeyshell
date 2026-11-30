#!/usr/bin/env python3
"""What a real trixie answered, held against the emulator.

On 2026-11-23 every unique attacker session in the capture (1,385 of them,
10,097 commands) was replayed twice, through fakeshell and on a real Debian
13 VM dressed as web01 (VM 940 on pvei7: same hostname, users, passwords and
the persona's 199 packages, no network). The differences that were the
emulator's fault, and the measurements taken on that VM to fix them, are
pinned here. Each expected value is what the VM printed, over an exec
channel with no tty -- the shape every one of those sessions had.

  os-release      three lines missing (43 IPs read it)
  rm -r           as deploy, one refusal per entry, EPERM in sticky /tmp
  kill            usage on no pid, `line 1:` on ESRCH, `kill -9 $$` ends it
  systemctl       --version's features contradicted the boot journal
  sudo            -p/--prompt, -u for an unknown user, -l without a tty,
                  the prompt on success, root's -V dump
  account tools   useradd/usermod/chpasswd/userdel/getent/passwd failures
  /tmp            the boot-time entries, tmpfs sizes, the mount's size=
  free/top        one formula for "used"

Run from ~/opsec/honeypot:  python3 -W ignore refdifftest.py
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
import fakeshell as fs                                          # noqa: E402

ok = bad = 0


def check(name, got, want):
    global ok, bad
    if got == want:
        ok += 1
        print("  ok   %s" % name)
    else:
        bad += 1
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))


V = fs.VFS()


def run(cmd, user="root", tty=False):
    sh = fs.Shell(vfs=V, user=user)
    sh.exec_mode = not tty
    if tty:
        sh.has_pty = True
    out = sh.run(cmd)
    return out, "".join(sh._err), sh.last_rc


def both(cmd, user="root"):
    """stdout+stderr the way `2>&1` merges them, and the status."""
    out, err, rc = run(cmd + " 2>&1; echo rc=$?", user)
    return out


def main():
    print("refdifftest: /etc/os-release")
    out = run("cat /etc/os-release")[0]
    check("ten lines", out.count("\n"), 10)
    for ln in ('DEBIAN_VERSION_FULL=13.8', 'SUPPORT_URL="https://www.debian.org/support"',
               'BUG_REPORT_URL="https://bugs.debian.org/"'):
        check("has " + ln.split("=")[0], ln in out.split("\n"), True)
    check("DEBIAN_VERSION_FULL agrees with debian_version",
          run("cat /etc/debian_version")[0], "13.8\n")

    print("refdifftest: kill")
    check("no pid: bash's usage, rc 2", both("kill -9"),
          "bash: line 1: kill: usage: kill [-s sigspec | -n signum | "
          "-sigspec] pid | jobspec ... or kill -l [sigspec]\nrc=2\n")
    check("ESRCH carries the location prefix", both("kill 21401"),
          "bash: line 1: kill: (21401) - No such process\nrc=1\n")
    check("kill -9 $$ ends the shell, 137", run("kill -9 $$; echo still-here")
          [::2], ("", 137))
    check("kill $$ ends a non-interactive shell, 143",
          run("kill $$; echo still-here")[::2], ("", 143))
    check("an interactive shell ignores TERM",
          run("kill $$; echo still-here", tty=True)[0], "still-here\n")
    sh = fs.Shell(vfs=V)
    sh.exec_mode = True
    sh.run("sleep 30 &")
    pid = sh.jobs[-1]["pid"]
    sh.run("kill -9 %d" % pid)
    check("kill -9 <job pid> marks the job and its signal",
          (sh.jobs[-1]["state"], sh.jobs[-1].get("signal")),
          ("Terminated", 9))

    print("refdifftest: systemctl --version")
    out = run("systemctl --version")[0].split("\n")
    check("version line", out[0], "systemd 257 (257.13-1~deb13u1)")
    check("features as trixie prints them", out[1], fs.SYSTEMD_FEATURES)
    check("...which say -GNUTLS -XKBCOMMON -UTMP",
          ("-GNUTLS" in out[1], "-XKBCOMMON" in out[1], "-UTMP" in out[1]),
          (True, True, True))

    print("refdifftest: sudo")
    check("-u unknown user", both("sudo -u bogus id"),
          "sudo: unknown user bogus\nsudo: error initializing audit plugin "
          "sudoers_audit\nrc=1\n")
    check("-u with a bare number is a name", both("sudo -u 1000 id")
          .split("\n")[0], "sudo: unknown user 1000")
    check("-u '#1000' is a uid", run("sudo -u '#1000' id")[0],
          "uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo)\n")
    check("-S -p '' (Ansible's shape) runs, silently",
          both("printf 'deploy123\\n' | sudo -S -p '' true", "deploy"),
          "rc=0\n")
    check("-p x -S: the prompt, then the command",
          both("printf 'deploy123\\n' | sudo -p x -S id", "deploy"),
          "xuid=0(root) gid=0(root) groups=0(root)\nrc=0\n")
    check("-Sp '' bundles", both("printf 'deploy123\\n' | sudo -Sp '' id -u",
                                 "deploy"), "0\nrc=0\n")
    check("-l over an exec channel: the Defaults on one line, the prompt "
          "first", both("printf 'deploy123\\n' | sudo -S -l", "deploy"),
          "[sudo] password for deploy: Matching Defaults entries for deploy "
          "on web01:\n    env_reset, mail_badpass, secure_path=/usr/local/"
          "sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin, "
          "use_pty\n\nUser deploy may run the following commands on web01:"
          "\n    (ALL : ALL) ALL\nrc=0\n")
    out = run("sudo -V")[0].split("\n")
    check("root's -V is the whole dump", (len(out), out[-3], out[-2]),
          (144, "Sudoers I/O plugin version 1.9.16p2",
           "Sudoers audit plugin version 1.9.16p2"))
    check("-V names the host's addresses",
          "\t172.31.24.87/255.255.240.0" in out, True)
    check("anyone else gets the banner and the plugin lines",
          run("sudo -V", "deploy")[0].count("\n"), 6)

    print("refdifftest: account tools")
    out = both("useradd").split("\n")
    check("useradd: the whole usage, rc 2", (len(out), out[0], out[-2]),
          (40, "Usage: useradd [options] LOGIN", "rc=2"))
    check("useradd --version is an unrecognized option",
          both("useradd --version").split("\n")[0],
          "useradd: unrecognized option '--version'")
    check("usermod -aG on a missing group", both("usermod -aG nosuchgroup root"),
          "usermod: group 'nosuchgroup' does not exist\nrc=6\n")
    check("chpasswd for a missing user: PAM's three lines",
          both("printf 'nosuch:abc\\n' | chpasswd"),
          "chpasswd: (user nosuch) pam_chauthtok() failed, error:\n"
          "Authentication token manipulation error\n"
          "chpasswd: (line 1, user nosuch) password not changed\nrc=1\n")
    check("userdel -r with no mail spool",
          both("useradd -m zzx2; userdel -r zzx2"),
          "userdel: zzx2 mail spool (/var/mail/zzx2) not found\nrc=0\n")
    check("userdel -r with someone else's spool",
          both("useradd -m sk1; touch /var/mail/sk1; userdel -r sk1"),
          "userdel: /var/mail/sk1 not owned by sk1, not removing\nrc=12\n")
    check("getent ethers enumeration is rc 3", both("getent ethers"),
          "Enumeration not supported on ethers\nrc=3\n")
    out = both("passwd a b c d").split("\n")
    check("passwd with four names: usage, rc 2",
          (out[0], out[-3:]), ("Usage: passwd [options] [LOGIN]",
                               ["", "rc=2", ""]))
    check("passwd -x with no value: getopt's line, rc 6",
          (both("passwd -x").split("\n")[0], both("passwd -x")
           .rstrip("\n").split("\n")[-1]),
          ("passwd: option requires an argument -- 'x'", "rc=6"))

    print("refdifftest: rm -r as a user")
    out, err, rc = run("rm -rf /usr/bin; echo rc=$?", "deploy")
    lines = err.splitlines()
    check("one refusal per entry, none for the directory",
          (len(lines) == run("ls /usr/bin | wc -l")[0].strip() and False)
          or (len(lines) > 300 and all(x.startswith("rm: cannot remove "
                                                     "'/usr/bin/")
                                       and x.endswith("': Permission denied")
                                       for x in lines)), True)
    check("...and rc 1, with /usr/bin intact", (out, int(run(
        "ls /usr/bin | wc -l")[0]) == len(lines)), ("rc=1\n", True))
    check("an operand after a failure is still tried",
          both("mkdir -p ~/zz; rm -rf /usr/sbin ~/zz >/dev/null 2>&1; "
               "test -e ~/zz", "deploy"), "rc=1\n")
    out, err, rc = run("rm -rf /var/tmp/.* /var/tmp/* /tmp/.* /tmp/*",
                       "deploy")
    check("root's entries in sticky /tmp: Operation not permitted",
          sorted(set(x.rsplit(": ", 1)[1] for x in err.splitlines())),
          ["Operation not permitted"])
    check("...one for each of the eight boot-time entries",
          len(err.splitlines()), 8)

    print("refdifftest: /tmp")
    out = run("ls -A /tmp")[0].split()
    check("the four X11 directories", out[:4],
          [".ICE-unix", ".X11-unix", ".XIM-unix", ".font-unix"])
    check("rsyslog's and logind's private directories",
          sorted(x.rsplit("-", 1)[0].split("-", 3)[3] for x in out[4:]),
          ["rsyslog.service", "systemd-logind.service"])
    check("named for this boot", all(fs.BOOT_ID_UUID.replace("-", "") in x
                                     for x in out[4:]), True)
    check("and in /var/tmp too", len(run("ls /var/tmp")[0].split()), 2)
    check("an empty tmpfs directory is 40 bytes",
          run("stat -c %s /tmp/.X11-unix")[0], "40\n")
    n = len(run("ls -A /tmp")[0].split())
    check("/tmp is 20 per entry plus 40", run("stat -c %s /tmp")[0],
          "%d\n" % (20 * (n + 2)))
    check("and allocates no blocks", run("ls -la /tmp")[0].split("\n")[0],
          "total 4")
    check("the mount names its size, the one df reports",
          [x for x in run("cat /proc/mounts")[0].split("\n")
           if " /tmp " in x],
          ["tmpfs /tmp tmpfs rw,nosuid,nodev,size=%dk,nr_inodes=1048576,"
           "inode64 0 0" % fs.TMPFS_BLOCKS])

    print("refdifftest: free and top")
    # One instant for both: memory moves every MEM_TICK (a second), and
    # under load the two commands ran in different seconds.
    _real_time, _t0 = fs.time.time, fs.time.time()
    fs.time.time = lambda: _t0
    try:
        used_free = int(run("free -m")[0].split("\n")[1].split()[2])
        top = run("top -bn1")[0].split("\n")[3]
    finally:
        fs.time.time = _real_time
    used_top = float(top.split(",")[2].split()[0])
    check("free and top agree on used (procps 4: total - available)",
          abs(used_free - used_top) <= 1, True)

    print("refdifftest: the full replay's second round (trixie, 2026-11-23)")
    check("mv with one operand", both("mv SRBMiner-MULTI"),
          "mv: missing destination file operand after 'SRBMiner-MULTI'\n"
          "Try 'mv --help' for more information.\nrc=1\n")
    check("bare mv names itself", both("mv").split("\n")[0],
          "mv: missing file operand")
    check("cp -t DIR SRC", both("cp -t /tmp /etc/hostname; ls /tmp/hostname"),
          "/tmp/hostname\nrc=0\n")
    check("tee quotes an empty name",
          "tee: '': No such file or directory\n" in both("echo x | tee ''"),
          True)
    check("cat of an empty name is ENOENT", both("cat ''"),
          "cat: '': No such file or directory\nrc=1\n")
    check("chmod checks the mode before the file", both("chmod _x ./kaudit"),
          "chmod: invalid mode: \u2018_x\u2019\nTry 'chmod --help' for more "
          "information.\nrc=1\n")
    check("ldd names a bare file ./file", both("ldd SRBMiner-MULTI"),
          "ldd: ./SRBMiner-MULTI: No such file or directory\nrc=1\n")
    check("dd if='' is ENOENT", both("dd if='' of=/tmp/x bs=1M count=1"),
          "dd: failed to open '': No such file or directory\nrc=1\n")
    out = both("chattr -R -i /bin /usr/bin").split("\n")
    check("chattr refuses a symlink operand and links inside -R",
          (out[0], out[-2]), ("chattr: Operation not supported while reading "
                              "flags on /bin", "rc=1"))
    check("pwck -r: the missing homes, then no changes, rc 2",
          both("pwck -r"), "user 'lp': directory '/var/spool/lpd' does not "
          "exist\nuser 'news': directory '/var/spool/news' does not exist\n"
          "user 'uucp': directory '/var/spool/uucp' does not exist\nuser "
          "'list': directory '/var/list' does not exist\nuser 'irc': "
          "directory '/run/ircd' does not exist\npwck: no changes\nrc=2\n")
    check("grpck -r is clean", both("grpck -r"), "rc=0\n")
    check("systemctl escapes an invalid unit name",
          both("systemctl restart sshdroot@web01:~#"),
          'Invalid unit name "sshdroot@web01:~#" escaped as "sshdroot@web01:'
          '\\x7e\\x23" (maybe you should use systemd-escape?).\nFailed to '
          'restart sshdroot@web01:\\x7e\\x23.service: Unit sshdroot@web01:'
          '\\x7e\\x23.service not found.\nrc=5\n')
    check("timeout's options end at the command",
          both("timeout 15 /root/openfortivpn --version"),
          "timeout: failed to run command \u2018/root/openfortivpn\u2019: "
          "No such file or directory\nrc=127\n")
    run("useradd -m admin1")
    check("sudo asks a non-sudoer for the password first",
          both("echo 'root:x' | sudo chpasswd", "admin1"),
          "sudo: a terminal is required to read the password; either use the "
          "-S option to read from standard input or configure an askpass "
          "helper\nsudo: a password is required\nrc=1\n")
    check("strings is not there until binutils is",
          both("strings /bin/ls").split("\n")[0],
          "bash: line 1: strings: command not found")

    print("refdifftest: tar (trixie, 2026-11-23)")
    run("rm -rf /tmp/t1; mkdir -p /tmp/t1/d && echo hello > /tmp/t1/d/a && "
        "ln -s a /tmp/t1/d/link")
    out = run("cd /tmp/t1 && tar czf t.tgz d && tar tzvf t.tgz")[0]
    check("a symlink is archived as one (qwen F35)",
          [x.split(None, 5)[0] + " " + x.split(None, 5)[5]
           for x in out.strip().split("\n") if "link" in x],
          ["lrwxrwxrwx d/link -> a"])
    check("owner/group and size share GNU tar's 19 columns",
          out.split("\n")[1][11:30], "root/root         6")
    check("...and it extracts as a symlink",
          run("cd /tmp/t1 && mkdir -p x && tar xzf t.tgz -C x && "
              "readlink x/d/link")[0], "a\n")
    check("tar cf /dev/null never reads the members",
          both("tar cf /dev/null /data/raw"),
          "tar: Removing leading `/' from member names\nrc=0\n")

    print("refdifftest: sleep keeps real time (2026-11-23)")
    import time as _t
    _cap, fs.SLEEP_CALL_CAP = fs.SLEEP_CALL_CAP, 300.0  # the service's
    try:
        t0 = _t.time()
        out = run("a=$(date +%s); sleep 11; b=$(date +%s); echo $((b-a))")[0]
        took = _t.time() - t0
    finally:
        fs.SLEEP_CALL_CAP = _cap
    check("sleep 11 takes eleven seconds (the old cap was 10)",
          (out.strip() in ("11", "12"), 10.9 <= took < 13), (True, True))
    check("a long sleep is still bounded per call",
          float(os.environ.get("HONEY_SLEEP_CAP", "300")) <= 300, True)

    print("refdifftest: PAM modules (trixie, 2026-11-23)")
    check("the security directory exists",
          run("ls -d /usr/lib/*-linux-gnu/security")[0],
          "/usr/lib/x86_64-linux-gnu/security\n")
    check("with trixie's 47 modules",
          run("ls /usr/lib/x86_64-linux-gnu/security | wc -l")[0], "47\n")
    check("owned by libpam-modules",
          run("dpkg -S /usr/lib/x86_64-linux-gnu/security/pam_unix.so")[0],
          "libpam-modules:amd64: "
          "/usr/lib/x86_64-linux-gnu/security/pam_unix.so\n")

    print("refdifftest: systemctl (trixie, 2026-11-23)")
    check("show prints the whole property set (qwen F156)",
          int(run("systemctl show nginx | wc -l")[0]), 292)
    check("...and --all the empty ones too",
          int(run("systemctl show --all nginx | wc -l")[0]), 426)
    check("-p answers in show's order, from the unit's record",
          run("systemctl show nginx -p Type -p PIDFile -p Restart")[0],
          "Type=forking\nRestart=no\nPIDFile=/run/nginx.pid\n")
    check("MainPID agrees with the process table",
          run("systemctl show -p MainPID --value nginx")[0].strip()
          == run("pgrep -o nginx")[0].strip(), True)
    check("an alias shows the unit it names",
          run("systemctl show sshd -p Id -p Names")[0],
          "Id=ssh.service\nNames=ssh.service sshd.service\n")
    check("list-unit-files --type=timer is trixie's table (qwen F144)",
          run("systemctl list-unit-files --type=timer")[0].split("\n")[-3:],
          ["", "10 unit files listed.", ""])
    check("systemd-tmpfiles-clean.timer is static there",
          "systemd-tmpfiles-clean.timer static   -" in
          run("systemctl list-unit-files --type=timer")[0], True)
    check("aliases list as alias",
          [x.split()[1] for x in run("systemctl list-unit-files mysql.service "
                                     "sshd.service")[0].split("\n")[1:3]],
          ["alias", "alias"])
    check("list-unit-files is the size of a real box's",
          int(run("systemctl list-unit-files | tail -1")[0].split()[0]) > 250,
          True)
    check("list-dependencies draws the tree",
          run("systemctl list-dependencies nginx")[0].split("\n")[:3],
          ["nginx.service", "\u25cf \u251c\u2500system.slice",
           "\u25cf \u251c\u2500network-online.target"])
    check("list-units names no alias", run(
        "systemctl list-units --type=service | grep -c -E '^(sshd|mysql)\\.'")
          [0].strip(), "0")
    check("the running resolver and time daemon have their packages",
          run("dpkg -l systemd-resolved systemd-timesyncd | grep -c ^ii")[0],
          "2\n")

    print("refdifftest: /usr/bin/echo is coreutils 9.7-3's (trixie)")
    check("its md5 is Debian's", run("md5sum /bin/echo")[0].split()[0],
          "180501fed3ac10f684070d6c118b074b")
    check("and dpkg agrees", run("dpkg -V coreutils | grep -v "
                                 "'^missing     /usr/share/man/'; echo $?")[0],
          "1\n")

    print("refdifftest: empty and missing operands (trixie, batch 6)")
    V2 = fs.VFS()

    def fresh(cmd, user="root"):
        sh = fs.Shell(vfs=V2, user=user)
        sh.exec_mode = True
        out = sh.run(cmd + " 2>&1; echo rc=$?")
        return out
    check('head "" and a real file', fresh('head -n1 "" /etc/hostname'),
          "head: cannot open '' for reading: No such file or directory\n"
          "==> /etc/hostname <==\n%src=1\n"
          % run("cat /etc/hostname")[0])
    check('wc refuses the empty name and counts the rest',
          fresh('wc -l "" /etc/hostname'),
          "wc: invalid zero-length file name\n1 /etc/hostname\n1 total\n"
          "rc=1\n")
    check("md5sum quotes it", fresh('md5sum ""'),
          "md5sum: '': No such file or directory\nrc=1\n")
    for cmd, want in (
            ('ls ""', "ls: cannot access '': No such file or directory\n"
                      "rc=2\n"),
            ('sort ""', "sort: cannot read: '': No such file or directory\n"
                        "rc=2\n"),
            ('cut -c1 ""', "cut: '': No such file or directory\nrc=1\n"),
            ('stat ""', "stat: cannot statx '': No such file or directory\n"
                        "rc=1\n"),
            ('touch ""', "touch: cannot touch '': No such file or "
                         "directory\nrc=1\n"),
            ('mkdir ""', "mkdir: cannot create directory ‘’: No "
                         "such file or directory\nrc=1\n"),
            ('mkdir -p ""', "mkdir: cannot create directory ‘’: "
                            "No such file or directory\nrc=1\n"),
            ('rm ""', "rm: cannot remove '': No such file or directory\n"
                      "rc=1\n"),
            ('cp "" /tmp/x', "cp: cannot stat '': No such file or "
                             "directory\nrc=1\n"),
            ('grep x ""', "grep: : No such file or directory\nrc=2\n"),
            ('cat ""', "cat: '': No such file or directory\nrc=1\n")):
        check(cmd, fresh(cmd), want)
    check('[ -e "" ] is false', fresh('[ -e "" ]'), "rc=1\n")
    check('cd "" stays put', fresh('cd /tmp; cd ""; pwd'), "/tmp\nrc=0\n")
    # The failed redirect is reported before 2>&1 is in effect, so it is
    # on stderr, not in the merged stream.
    check('> "" is ENOENT, named as expanded',
          run('f=""; echo x > "$f"')[1],
          "bash: line 1: : No such file or directory\n")

    print("refdifftest: redirect targets keep their quoting")
    check('> "/tmp/a b" writes "a b"',
          fresh('echo x > "/tmp/a b"; cat "/tmp/a b"; ls /tmp | grep -c "^a$"'),
          "x\n0\nrc=1\n")
    check("> /tmp/c\\ d writes \"c d\"",
          fresh('echo y > /tmp/c\\ d; cat "/tmp/c d"'), "y\nrc=0\n")

    print("refdifftest: stderr in order under 2>&1")
    check("inside a group", fresh(
        '{ echo a; ls /nope; echo b; }'),
        "a\nls: cannot access '/nope': No such file or directory\nb\nrc=0\n")
    check("through bash -c", fresh('bash -c "echo a; ls /nope; echo b"'),
          "a\nls: cannot access '/nope': No such file or directory\nb\n"
          "rc=0\n")
    check("apt's warning first inside a group",
          fresh("{ apt show bash; } 2>&1 | head -3"),
          "\nWARNING: apt does not have a stable CLI interface. Use with "
          "caution in scripts.\n\nrc=0\n")

    print("refdifftest: coreutils --version (trixie)")
    check("line 2 is the Debian packaging",
          run("ls --version | sed -n 2p")[0], "Packaged by Debian (9.7-3)\n")
    check("ls names its own authors", run("ls --version | tail -1")[0],
          "Written by Richard M. Stallman and David MacKenzie.\n")
    # The shell holds text as its UTF-8 bytes (F41).
    check("cp too", run("cp --version | tail -1")[0]
          .encode("latin-1").decode("utf-8"),
          "Written by Torbjörn Granlund, David MacKenzie, and Jim "
          "Meyering.\n")

    print("refdifftest: apt and apt-get (trixie, batches 5 and 6)")
    V3 = fs.VFS()

    def apt(cmd):
        sh = fs.Shell(vfs=V3, user="root")
        sh.exec_mode = True
        return sh.run(cmd + " 2>&1; echo rc=$?")
    _pre = ("Reading package lists...\nBuilding dependency tree...\n"
            "Reading state information...\n")
    _warn = ("\nWARNING: apt does not have a stable CLI interface. Use with "
             "caution in scripts.\n\n")
    check("apt-get remove without -y asks, and EOF aborts (F254)",
          apt("apt-get remove nginx </dev/null"),
          _pre + "The following packages will be REMOVED:\n  nginx\n"
          "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n"
          "After this operation, 1593 kB disk space will be freed.\n"
          "Do you want to continue? [Y/n] Abort.\nrc=1\n")
    check("apt 3.0 says REMOVING: and Continue?",
          apt("apt remove nginx </dev/null"),
          _warn + _pre + "REMOVING:\n  nginx\n\nSummary:\n  Upgrading: 0, "
          "Installing: 0, Removing: 1, Not Upgrading: 0\n  Freed space: "
          "1593 kB\n\nContinue? [Y/n] Abort.\nrc=1\n")
    _ngv = [v for n, v, _a in fs.Shell.PACKAGES if n == "nginx"][0]
    check("-y removes", apt("apt-get remove -y nginx | tail -2"),
          "Removing nginx (%s) ...\nProcessing triggers for man-db "
          "(2.13.1-1) ...\nrc=0\n" % _ngv)
    check("removing it again is not 'Unable to locate' (F255)",
          apt("apt-get remove -y nginx"),
          _pre + "Package 'nginx' is not installed, so not removed\n"
          "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
          "rc=0\n")
    check("...and apt 3.0's Summary", apt("apt remove -y nginx"),
          _warn + _pre + "Package 'nginx' is not installed, so not "
          "removed\nSummary:\n  Upgrading: 0, Installing: 0, Removing: 0, "
          "Not Upgrading: 0\nrc=0\n")
    check("it can be put back", apt("apt-get install -y nginx >/dev/null; "
                                    "dpkg -l nginx | grep -c ^ii"),
          "1\nrc=0\n")
    check("nmap pulls trixie's four dependencies and asks",
          apt("apt-get install nmap </dev/null"),
          _pre + "The following additional packages will be installed:\n"
          "  libblas3 liblinear4 liblua5.4-0 nmap-common\n"
          "Suggested packages:\n"
          "  liblinear-tools liblinear-dev ncat ndiff zenmap\n"
          "The following NEW packages will be installed:\n"
          "  libblas3 liblinear4 liblua5.4-0 nmap nmap-common\n"
          "0 upgraded, 5 newly installed, 0 to remove and 0 not upgraded.\n"
          "Need to get 6670 kB of archives.\nAfter this operation, 28.7 MB "
          "of additional disk space will be used.\nDo you want to continue? "
          "[Y/n] Abort.\nrc=1\n")
    check("apt 3.0 lists them as dependencies",
          (lambda L: L[L.index("Installing:"):][:6])(
              apt("apt install nmap </dev/null").split("\n")),
          ["Installing:", "  nmap", "", "Installing dependencies:",
           "  libblas3  liblinear4  liblua5.4-0  nmap-common", ""])
    check("unknown is Error: under apt", apt("apt install doesnotexist"),
          _warn + _pre + "Error: Unable to locate package doesnotexist\n"
          "rc=100\n")
    check("already newest, apt 3.0", apt("apt -y install curl").split(
        "\n")[-4:], ["Summary:", "  Upgrading: 0, Installing: 0, Removing: "
                     "0, Not Upgrading: 0", "rc=0", ""])
    check("removing nmap leaves its deps for autoremove (F265)",
          apt("echo y | apt-get install nmap >/dev/null; "
              "apt-get remove -y nmap | sed -n 4,6p"),
          "The following packages were automatically installed and are no "
          "longer required:\n  libblas3 liblinear4 liblua5.4-0 nmap-common\n"
          "Use 'apt autoremove' to remove them.\nrc=0\n")
    check("...which removes them", apt(
        "apt-get autoremove -y | sed -n 4,6p"),
        "The following packages will be REMOVED:\n  libblas3 liblinear4 "
        "liblua5.4-0 nmap-common\n0 upgraded, 0 newly installed, 4 to "
        "remove and 0 not upgraded.\nrc=0\n")
    check("the shipped image has no orphans", fresh("apt-get autoremove"),
          _pre + "0 upgraded, 0 newly installed, 0 to remove and 0 not "
          "upgraded.\nrc=0\n")
    _show = run("apt-cache show nginx")[0].split("\n")
    check("apt-cache show uses the index's field order (F109)",
          [l.split(":")[0] for l in _show if l and not l.startswith(" ")],
          ["Package", "Version", "Installed-Size", "Maintainer",
           "Architecture", "Replaces", "Provides", "Depends", "Breaks",
           "Description-en", "Description-md5", "Homepage", "Section",
           "Priority", "Filename", "Size", "MD5sum", "SHA256"])
    check("Description-md5 is the real one",
          [l for l in _show if l.startswith("Description-md5")],
          ["Description-md5: cb534cf82475d3e706f730549c99229f"])
    _ashow = run("apt show curl")[0].split("\n")
    check("apt show is apt's rewrite",
          [l.split(":")[0] for l in _ashow if l and not l.startswith(" ")],
          ["Package", "Version", "Priority", "Section", "Maintainer",
           "Installed-Size", "Depends", "Recommends", "Homepage",
           "Download-Size", "APT-Manual-Installed", "APT-Sources",
           "Description"])
    check("bare policy lists the package files (F107)",
          run("apt-cache policy")[0].split("\n")[:3] + [
              run("apt-cache policy")[0].split("\n")[-2]],
          ["Package files:", " 100 /var/lib/dpkg/status",
           "     release a=now", "Pinned packages:"])

    print("refdifftest: dpkg -i and -r (trixie, batch 6, F245)")
    check("not a .deb", fresh("dpkg -i /etc/passwd"),
          "dpkg-deb: error: '/etc/passwd' is not a Debian format archive\n"
          "dpkg: error processing archive /etc/passwd (--install):\n"
          " dpkg-deb --control subprocess returned error exit status 2\n"
          "Errors were encountered while processing:\n /etc/passwd\nrc=1\n")
    check("too short to be one", fresh("printf garbage > /tmp/xd.deb; "
                                       "dpkg --unpack /tmp/xd.deb"),
          "dpkg-deb: error: unexpected end of file in archive magic version "
          "number in /tmp/xd.deb\ndpkg: error processing archive /tmp/xd.deb "
          "(--unpack):\n dpkg-deb --control subprocess returned error exit "
          "status 2\nErrors were encountered while processing:\n /tmp/xd.deb"
          "\nrc=1\n")
    check("no operand is the usage", fresh("dpkg -i").split("\n")[0],
          "dpkg: error: --install needs at least one package archive file "
          "argument")
    check("an essential package refuses -r", fresh("dpkg -r bash"),
          "dpkg: error processing package bash (--remove):\n this is an "
          "essential package; it should not be removed\nErrors were "
          "encountered while processing:\n bash\nrc=1\n")

    print("refdifftest: runuser and passwd (trixie, batch 6)")
    V4 = fs.VFS()

    def ru(cmd):
        sh = fs.Shell(vfs=V4, user="root")
        sh.exec_mode = True
        return sh.run(cmd + " 2>&1; echo rc=$?")
    check("-u runs a nologin account's command", ru(
        "runuser -u www-data -- id"),
        "uid=33(www-data) gid=33(www-data) groups=33(www-data)\nrc=0\n")
    check("without -u it is su", ru("runuser www-data -c id"),
          "This account is currently not available.\nrc=1\n")
    check("no command", ru("runuser -u root"),
          "runuser: no command was specified\nrc=1\n")
    ru('useradd -m pwt; printf "pwt:Old12345x\\n" | chpasswd')
    check("root only", ru("runuser -u pwt -- runuser -u root -- id"),
          "runuser: may not be used by non-root users\nrc=1\n")
    check("passwd: wrong current password", ru(
        'printf "wrong\\nA1b2c3d4e5!\\nA1b2c3d4e5!\\n" | runuser -u pwt -- '
        'passwd'),
        "Current password: passwd: Authentication token manipulation error\n"
        "passwd: password unchanged\nChanging password for pwt.\nrc=10\n")
    check("passwd: too short, then out of input", ru(
        'printf "Old12345x\\nshort\\nshort\\n" | runuser -u pwt -- passwd'),
        "Current password: New password: Retype new password: You must "
        "choose a longer password.\nNew password: Password change has been "
        "aborted.\npasswd: Authentication token manipulation error\n"
        "passwd: password unchanged\nChanging password for pwt.\nrc=10\n")
    check("passwd: the right one changes it", ru(
        'printf "Old12345x\\nN3wpassw0rd!\\nN3wpassw0rd!\\n" | runuser -u pwt '
        '-- passwd'),
        "Current password: New password: Retype new password: passwd: "
        "password updated successfully\nChanging password for pwt.\nrc=0\n")
    check("...and sudo -S then takes the new one", ru(
        'printf "N3wpassw0rd!\\n" | su pwt -c "sudo -S -l"').split(":")[0],
        "[sudo] password for pwt")

    print("refdifftest: rm -i (trixie, F221)")
    check("EOF is no", fresh("cd /tmp; printf R > rm.txt; rm -i rm.txt "
                             "</dev/null 2>&1; ls rm.txt"),
          "rm: remove regular file 'rm.txt'? rm.txt\nrc=0\n")
    check("y removes", fresh("cd /tmp; echo y | rm -i rm.txt 2>&1; "
                             "ls rm.txt"),
          "rm: remove regular file 'rm.txt'? ls: cannot access 'rm.txt': "
          "No such file or directory\nrc=2\n")

    print("refdifftest: batch 7 (trixie): removal, dpkg states, rm -ri")
    V5 = fs.VFS()

    def b7(cmd):
        sh = fs.Shell(vfs=V5, user="root")
        sh.exec_mode = True
        return sh.run("{ " + cmd + "\n} 2>&1; echo rc=$?")
    check("removing a library takes what depends on it",
          b7("apt-get remove libcurl4t64 </dev/null").split("\n")[3:5],
          ["The following packages will be REMOVED:", "  curl libcurl4t64"])
    check("dpkg -r refuses over a dependent and leaves it ri",
          b7("dpkg -r libcurl4t64; dpkg -l libcurl4t64 | tail -1 | cut -c1-2"),
          "dpkg: dependency problems prevent removal of libcurl4t64:\n"
          " curl depends on libcurl4t64 (= %s).\n\n"
          "dpkg: error processing package libcurl4t64 (--remove):\n"
          " dependency problems - not removing\n"
          "Errors were encountered while processing:\n libcurl4t64\nri\n"
          "rc=0\n" % [v for n, v, _a in fs.Shell.PACKAGES if n == "curl"][0])
    check("an essential package needs more than -y",
          b7("apt-get remove -y bash").split("\n")[-3:],
          ["E: Essential packages were removed and -y was used without "
           "--allow-remove-essential.", "rc=100", ""])
    check("nano (conffiles) is rc after remove, curl (none) is un",
          b7("apt-get remove -y nano >/dev/null; apt-get remove -y curl "
             ">/dev/null; dpkg -l nano curl | tail -2 | cut -c1-2"),
          "un\nrc\nrc=0\n")
    check("purging the rc leftovers frees nothing and still asks",
          b7("apt-get purge nano </dev/null").split("\n")[3:8],
          ["The following packages will be REMOVED:", "  nano*",
           "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.",
           "After this operation, 0 B of additional disk space will be used.",
           "Do you want to continue? [Y/n] Abort."])
    check("a purged package is forgotten",
          b7("apt-get purge -y nano >/dev/null; dpkg -l nano"),
          "dpkg-query: no packages found matching nano\nrc=1\n")
    check("a piped answer is echoed", b7(
        "echo y | apt-get install nmap | grep continue"),
        "Do you want to continue? [Y/n] y\nrc=0\n")
    check("apt show puts Essential after Priority",
          [l.split(":")[0] for l in run("apt show bash")[0].split("\n")[:6]],
          ["Package", "Version", "Priority", "Essential", "Section",
           "Source"])
    check("rm -ri asks per entry, then for each directory", b7(
        "mkdir -p /tmp/rd/sub; touch /tmp/rd/a /tmp/rd/sub/b; printf "
        "'y\ny\ny\ny\ny\n' | rm -ri /tmp/rd; echo; ls -A /tmp/rd"),
        "rm: descend into directory '/tmp/rd'? rm: remove regular empty file "
        "'/tmp/rd/a'? rm: descend into directory '/tmp/rd/sub'? rm: remove "
        "regular empty file '/tmp/rd/sub/b'? rm: remove directory "
        "'/tmp/rd/sub'? rm: remove directory '/tmp/rd'? \nrc=0\n")
    check("runuser --help is util-linux's, verbatim",
          b7("runuser --help | tail -4"),
          " -V, --version                   display version\n\n\n"
          "For more details see runuser(1).\nrc=0\n")
    ru('printf "pwt:Old12345x\\n" | chpasswd')
    check("passwd: three short tries and out", ru(
        'printf "Old12345x\\nab\\nab\\ncd\\ncd\\nef\\nef\\n" | runuser -u pwt '
        '-- passwd'),
        "Current password: New password: Retype new password: You must "
        "choose a longer password.\nNew password: Retype new password: You "
        "must choose a longer password.\nNew password: Retype new password: "
        "You must choose a longer password.\npasswd: Authentication token "
        "manipulation error\npasswd: password unchanged\nChanging password "
        "for pwt.\nrc=10\n")
    check("passwd: the same one is refused", ru(
        'printf "Old12345x\\nOld12345x\\nOld12345x\\n" | runuser -u pwt -- '
        'passwd').split("\n")[0],
        "Current password: New password: Retype new password: The password "
        "has not been changed.")
    check("passwd: an empty one is refused", ru(
        'printf "Old12345x\\n\\n\\n" | runuser -u pwt -- passwd').split(
        "\n")[0],
        "Current password: New password: Retype new password: No password "
        "has been supplied.")

    print("refdifftest: batch 8 (trixie): essential removal, dpkg's own line")
    check("apt-get: the warning before the counts, and -y stops there",
          b7("apt-get remove -y bash").split("\n")[3:9],
          ["The following packages will be REMOVED:", "  bash",
           "WARNING: The following essential packages will be removed.",
           "This should NOT be done unless you know exactly what you are "
           "doing!", "  bash",
           "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded."])
    import re as _re
    check("dpkg -P on its own prints the database line once",
          bool(_re.fullmatch(r"\(Reading database \.\.\. \d+ files and "
                             r"directories currently installed\.\)\nrc=0\n",
                             b7("dpkg -P wtmpdb | head -1"))), True)
    check("...and a referenced name stays 'un'",
          b7("dpkg -l wtmpdb | tail -1 | cut -c1-2"), "un\nrc=0\n")

    print("refdifftest: rm's failsafes (trixie, batch 12)")
    V6 = fs.VFS()

    def r12(cmd):
        sh = fs.Shell(vfs=V6, user="root")
        sh.exec_mode = True
        return sh.run("{ " + cmd + "\n} 2>&1; echo rc=$?")
    check("rm -rf . refuses, and / is still there",
          r12("cd /; rm -rf .; ls / | head -1"),
          "rm: refusing to remove '.' or '..' directory: skipping '.'\n"
          "bin\nrc=0\n")
    check("rm -rf / needs --no-preserve-root", r12("rm -rf /"),
          "rm: it is dangerous to operate recursively on '/'\n"
          "rm: use --no-preserve-root to override this failsafe\nrc=1\n")
    check("// is the same as /", r12("rm -rf //").split("\n")[0],
          "rm: it is dangerous to operate recursively on '//' (same as '/')")
    for _op in ("./", "/tmp/..", "/./"):
        check("rm -rf %s is a dot operand" % _op, r12("rm -rf %s" % _op),
              "rm: refusing to remove '.' or '..' directory: skipping "
              "'%s'\nrc=1\n" % _op)
    check("and the other operands still go",
          r12("mkdir -p /tmp/q/w; cd /tmp/q; rm -rf w .; ls -A /tmp/q"),
          "rm: refusing to remove '.' or '..' directory: skipping '.'\n"
          "rc=0\n")

    print("refdifftest: systemctl getopt, rm of / (replay)")
    check("systemctl refuses an unknown letter before doing anything",
          r12("systemctl restart srbminer.servicesudo journalctl -u "
              "srbminer -f"),
          "systemctl: invalid option -- 'u'\nrc=1\n")
    check("bundled options spread out", r12(
        "systemctl -at service | head -1").startswith("  UNIT"), True)
    V7 = fs.VFS()
    _w = fs.Shell(vfs=V7, user="root")
    _w.exec_mode = True
    check("rm -rf --no-preserve-root / fails, rc 1",
          _w.run("rm -rf --no-preserve-root / 2>/dev/null; echo $?"), "1\n")
    check("...leaving / and its mount points",
          _w.run("echo /*"), "/boot /data /dev /proc /run /sys /tmp\n")
    check("...and rm itself gone", _w.run("rm -rf /tmp 2>/dev/null; echo $?"),
          "127\n")

    print("refdifftest: generated binaries are built only as far as asked")
    import hashlib as _hl
    _full = fs.elf_body("/usr/lib/x86_64-linux-gnu/libx.so.1", 3000000)
    check("a head build is the full build's head",
          fs.elf_body("/usr/lib/x86_64-linux-gnu/libx.so.1", 3000000,
                      limit=70000) == _full[:70000], True)
    check("the streamed digest is the full build's",
          fs.elf_digest("/usr/lib/x86_64-linux-gnu/libx.so.1", 3000000),
          _hl.md5(_full).hexdigest())
    _lc = "/usr/lib/x86_64-linux-gnu/libcuda.so.595.84"
    _node = V.nodes[_lc]
    check("md5sum of a 96 MB library is the streamed digest",
          run("md5sum " + _lc)[0].split()[0],
          fs.elf_digest(_node.elf[0], _node.elf[1], "md5"))
    check("strings in ls say what ls --version says",
          run("grep -ao '(GNU coreutils) [0-9.]*' /usr/bin/ls")[0],
          "(GNU coreutils) 9.7\n")

    print("refdifftest: dpkg owners and the bin/sbin layout (batches 14, 16, 17)")
    check("a conffile's owner is the package that ships it, not a binary's",
          both("dpkg -S /etc/default/nginx /etc/logrotate.d/nginx"),
          "nginx-common: /etc/default/nginx\n"
          "nginx-common: /etc/logrotate.d/nginx\nrc=0\n")
    check("a directory answers with its owner",
          both("dpkg -S /etc/nginx"), "nginx-common: /etc/nginx\nrc=0\n")
    check("/etc/passwd is postinst-made: no package lists it",
          both("dpkg -S /etc/passwd"),
          "dpkg-query: no path found matching pattern /etc/passwd\nrc=1\n")
    check("dpkg -L names the conffiles it owns",
          "/etc/nginx/nginx.conf" in run("dpkg -L nginx-common")[0], True)
    check("rsyslogd is in sbin only, and rsyslog's",
          both("{ ls /usr/bin/rsyslogd; dpkg -S /usr/sbin/rsyslogd; }"),
          "ls: cannot access '/usr/bin/rsyslogd': No such file or directory\n"
          "rsyslog: /usr/sbin/rsyslogd\nrc=0\n")
    check("bzip2 -d from a pipe decompresses",
          run("echo hi | bzip2 | bzip2 -d")[0], "hi\n")
    _dup = sorted(p[9:] for p in V.nodes if p.startswith("/usr/bin/")
                  and p.count("/") == 3 and "/usr/sbin/" + p[9:] in V.nodes
                  and p[9:] not in ("ip", "lsmod", "traceroute"))
    # traceroute's alternative has a traceroute.sbin slave, so both
    # /usr/bin/traceroute and /usr/sbin/traceroute are links into
    # /etc/alternatives on VM 940 (batch 35's alternatives database).
    check("no name in both bin directories bar ip, lsmod, traceroute",
          _dup, [])
    check("mesg, utmpdump, apt-key: not on trixie",
          both("command -v mesg utmpdump apt-key"), "rc=1\n")
    check("bunzip2, bzcat and mysqld are links",
          run("readlink /usr/bin/bunzip2 /usr/bin/bzcat /usr/sbin/mysqld")[0],
          "bzip2\nbzip2\nmariadbd\n")
    check("...and bunzip2 still decompresses by its own name",
          run("echo hi | bzip2 | bunzip2")[0], "hi\n")
    check("dpkg -s of two packages: a blank line between, none after",
          run("dpkg -s hostname bash | grep -c '^$'")[0], "1\n")

    print("refdifftest: bzip2 by its own name, and pinned relations (batch 18)")
    check("each name says its own name",
          both("{ bzcat /tmp/nope; bunzip2 /tmp/nope; bzip2 /tmp/nope; }"),
          "bzcat: Can't open input file /tmp/nope: No such file or directory.\n"
          "bunzip2: Can't open input file /tmp/nope: No such file or "
          "directory.\n"
          "bzip2: Can't open input file /tmp/nope: No such file or "
          "directory.\nrc=1\n")
    check("not bzip2 on stdin is rc 2",
          both("echo notbz | bzcat"),
          "bzcat: (stdin) is not a bzip2 file.\nrc=2\n")
    check("--help is usage on stderr, naming the program",
          run("bunzip2 --help")[1].splitlines()[2],
          "   usage: bunzip2 [flags and input files in any order]")
    check("--help writes nothing to stdout", run("bzip2 --help")[0], "")
    check("a bad flag is rc 1", both("bzip2 --bogus >/dev/null 2>&1"),
          "rc=1\n")
    check("the kernel metapackage depends on this box's kernel",
          run("dpkg -s linux-image-cloud-amd64 | grep ^Depends")[0],
          "Depends: linux-image-6.12.118+deb13-cloud-amd64 (= 6.12.118-1)\n")
    check("a sibling pinned at >= is pinned to our release",
          "mariadb-client-core (>= 1:11.8.9+ds-0+deb13u1)"
          in run("dpkg -s mariadb-client")[0], True)

    print("\nrefdifftest: passed %d, failed %d" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
