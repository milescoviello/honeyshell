#!/usr/bin/env python3
"""/etc beyond the package lists, and masked units, as VM 940 has them.

Refdiff batches 67-70.

  * The files maintainer scripts and the image build leave in /etc
    (/etc/shells, the xml catalogs, .updated, .pwd.lock, cloud-release),
    with the guest's bytes and modes.
  * update-rc.d's links in /etc/rc?.d and deb-systemd-helper's in
    /etc/systemd (the image's timers linked through /lib); no
    /etc/systemd/system/mysql.service, which only /usr/lib has.
  * Dates on this box's clock: the guest's image build counted from our
    root's birth, its stack install from PKG_INSTALL_TS. No VM 940 date
    survives when the box booted long before it.
  * The subordinate ids of both accounts, and shadow's backups at a
    whole second.
  * screen-cleanup's mask in /usr/lib: status, start, stop, cat,
    is-active; a mask made in a session refuses a start.
  * /var/lib beyond ours (batches 70, 78): MariaDB's system tables, ucf,
    the timer stamps as list-timers dates them, no cloud-init state on a
    box whose cloud-init is disabled.
  * /var/backups as dpkg-db-backup rotates it; dpkg's own files dated by
    its runs (batch 79).

Every expectation names its batch. Run from honeypot/.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("HONEY_PERSONA", "default")
os.environ.setdefault("HONEY_SLEEP_CAP", "2")
# Booted in March, months before the reference VM existed: any date from
# its install week that survives here is the guest's clock leaking in.
_T = tempfile.mkdtemp(prefix="etcx-")
with open(os.path.join(_T, "boot_ts"), "w") as _fh:
    _fh.write("1772323200.25\n")
with open(os.path.join(_T, "fs_epoch"), "w") as _fh:
    _fh.write("1762000000.5\n")
os.environ["HONEY_BOOT_TS"] = os.path.join(_T, "boot_ts")
os.environ["HONEY_FS_EPOCH"] = os.path.join(_T, "fs_epoch")
import fakeshell as fs  # noqa: E402
import etcextradata as X  # noqa: E402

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
    # -- the files (batch 68)
    # tmux's postinst adds itself with the admin's second apt run
    # (gitinstdata): VM 940 after the same install, 148 bytes (refdiff 104).
    check("/etc/shells: add-shell's list",
          run("cat /etc/shells")[0],
          "# /etc/shells: valid login shells\n/bin/sh\n/usr/bin/sh\n"
          "/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n"
          "/usr/bin/dash\n/usr/bin/screen\n/usr/bin/tmux\n")
    check("...148 bytes, as the guest's", run("stat -c %s /etc/shells")[0],
          "148\n")
    for p, (mode, _t, data) in sorted(X.FILES.items()):
        if p == "/etc/shells":
            data += b"/usr/bin/tmux\n"
        n = V.nodes.get(p)
        check("%s: the guest's bytes and mode" % p,
              (V.read(p), n.mode if n else None), (data, mode))
    check("/etc/kernel-img.conf", run("cat /etc/kernel-img.conf")[0],
          "do_symlinks = no\n")
    check(".pwd.lock is root's alone and empty",
          run("stat -c '%a %s %U' /etc/.pwd.lock")[0], "600 0 root\n")
    check("inputrc keeps its package's whole second",
          run("stat -c %y /etc/inputrc")[0],
          "2024-12-13 13:31:14.000000000 +0000\n")
    # -- the links (batches 68, 69)
    rc = run("ls /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rc4.d "
             "/etc/rc5.d /etc/rc6.d /etc/rcS.d | grep -c '^[SK]01'")[0]
    check("update-rc.d's 95 links", rc, "95\n")
    check("S01nginx is relative into init.d",
          run("readlink /etc/rc2.d/S01nginx")[0], "../init.d/nginx\n")
    check("K01 in runlevel 0 for mariadb",
          run("readlink /etc/rc0.d/K01mariadb")[0], "../init.d/mariadb\n")
    check("the sshd alias in /etc",
          run("readlink /etc/systemd/system/sshd.service")[0],
          "/usr/lib/systemd/system/ssh.service\n")
    check("sshd-keygen wanted by four units",
          run("ls -d /etc/systemd/system/*/sshd-keygen.service | wc -l")[0],
          "4\n")
    check("the image's apt timers are linked through /lib",
          run("readlink /etc/systemd/system/timers.target.wants/"
              "apt-daily.timer")[0], "/lib/systemd/system/apt-daily.timer\n")
    check("...and logrotate's, installed with the stack, through /usr/lib",
          run("readlink /etc/systemd/system/timers.target.wants/"
              "logrotate.timer")[0],
          "/usr/lib/systemd/system/logrotate.timer\n")
    check("the user ssh-agent socket",
          run("readlink /etc/systemd/user/sockets.target.wants/"
              "ssh-agent.socket")[0],
          "/usr/lib/systemd/user/ssh-agent.socket\n")
    check("vconsole.conf points at default/keyboard",
          run("readlink /etc/vconsole.conf")[0], "default/keyboard\n")
    check("no mysql.service in /etc (batch 67)",
          run("ls /etc/systemd/system/mysql.service")[2], 2)
    check("...the alias is mariadb-server's, in /usr/lib",
          run("readlink /usr/lib/systemd/system/mysql.service")[0],
          "mariadb.service\n")
    check("the harness unit is not ours",
          run("ls /etc/systemd/system | grep -c hp-fake")[0], "0\n")
    # -- my.cnf: the admin's file, the group intact (batch 69)
    check("/etc/mysql/my.cnf is a file", run("test -L /etc/mysql/my.cnf")[2],
          1)
    check("/etc/alternatives/my.cnf -> mariadb.cnf",
          run("readlink /etc/alternatives/my.cnf")[0],
          "/etc/mysql/mariadb.cnf\n")
    check("update-alternatives knows the group",
          run("update-alternatives --display my.cnf")[0],
          "my.cnf - auto mode\n  link best version is /etc/mysql/mariadb.cnf\n"
          "  link currently points to /etc/mysql/mariadb.cnf\n"
          "  link my.cnf is /etc/mysql/my.cnf\n"
          "/etc/mysql/mariadb.cnf - priority 200\n"
          "/etc/mysql/my.cnf.fallback - priority 100\n")
    check("...and its state file is dpkg's",
          run("cat /var/lib/dpkg/alternatives/my.cnf")[0],
          "auto\n/etc/mysql/my.cnf\n\n/etc/mysql/mariadb.cnf\n200\n"
          "/etc/mysql/my.cnf.fallback\n100\n\n")
    # -- dates (batches 68-70)
    rb = V.nodes["/"].btime
    upd = V.nodes["/etc/.updated"].mtime
    check(".updated: 29.56 s after the root was made, as on the guest",
          round(upd - rb, 3), 29.556)
    out = run("tail -1 /etc/.updated; stat -c %.9Y /etc/.updated /usr "
              "/var/.updated")[0].split()
    check(".updated holds its own date, which is /usr's",
          (out[0].split("=")[1], out[2], out[3]),
          (out[1].replace(".", ""), out[1], out[1]))
    check("nginx's links when dpkg.log says it was configured",
          int(V.nodes["/etc/rc2.d/S01nginx"].mtime), fs.PKG_INSTALL_TS)
    check("mariadb's postinst 17 s later",
          int(V.nodes["/etc/rc2.d/S01mariadb"].mtime), fs.PKG_INSTALL_TS + 17)
    leak = sorted(p for p, n in V.nodes.items()
                  if (p.startswith("/etc") or p.startswith("/usr")
                      or p in ("/var", "/var/lib"))
                  and any(X.VM_ROOT_BIRTH - 60 <= t < X.VM_ROOT_BIRTH + 600
                          or X.VM_STACK_T0 - 600 <= t < X.VM_STACK_T0 + 14000
                          for t in (n.mtime, n.ctime, n.btime)))
    check("no date from the guest's install week", leak[:5], [])
    d = V.nodes["/etc/systemd/system"]
    newest = max(n.mtime for p, n in V.nodes.items()
                 if os.path.dirname(p) == "/etc/systemd/system"
                 and n.link is not None)
    check("/etc/systemd/system is as new as its newest link",
          d.mtime >= newest, True)
    # -- subordinate ids and shadow's backups (batch 69)
    check("/etc/subuid: one range per account",
          run("cat /etc/subuid")[0],
          "deploy:100000:65536\nmlops:165536:65536\n")
    check("/etc/subuid-: the file before mlops was added",
          run("cat /etc/subuid- /etc/subgid-")[0],
          "deploy:100000:65536\ndeploy:100000:65536\n")
    for b in ("/etc/subuid-", "/etc/subgid-", "/etc/passwd-",
              "/etc/shadow-"):
        check("%s is dated to the second" % b,
              run("stat -c %%y %s" % b)[0].split()[1][9:], "000000000")
    check("subuid and subgid written in the same second",
          int(V.nodes["/etc/subuid"].mtime), int(V.nodes["/etc/subgid"].mtime))
    # -- the masked unit (batch 70)
    check("status of a masked unit",
          run("systemctl status screen-cleanup"),
          ("○ screen-cleanup.service\n     Loaded: masked (Reason: Unit "
           "screen-cleanup.service is masked.)\n     Active: inactive (dead)\n",
           "", 3))
    check("start is refused",
          run("systemctl start screen-cleanup"),
          ("", "Failed to start screen-cleanup.service: Unit "
           "screen-cleanup.service is masked.", 1))
    check("cat says what it is",
          run("systemctl cat screen-cleanup"),
          ("# Unit screen-cleanup.service is masked.\n", "", 0))
    check("is-active: loaded, so inactive and 3",
          run("systemctl is-active screen-cleanup"), ("inactive\n", "", 3))
    check("is-enabled", run("systemctl is-enabled screen-cleanup")[0],
          "masked\n")
    check("stop of a masked, dead unit is quiet",
          run("systemctl stop screen-cleanup"), ("", "", 0))
    check("the mask is in /usr/lib",
          run("readlink /usr/lib/systemd/system/screen-cleanup.service; "
              "ls /etc/systemd/system/screen-cleanup.service")[:2],
          ("/dev/null\n", "ls: cannot access '/etc/systemd/system/"
           "screen-cleanup.service': No such file or directory"))
    sh = fs.Shell(vfs=V, user="root")
    sh.exec_mode = True
    sh.run("systemctl mask rsync")
    sh._err[:] = []
    sh.run("systemctl start rsync")
    check("a unit masked in a session will not start",
          ("".join(sh._err).strip(), sh.last_rc),
          ("Failed to start rsync.service: Unit rsync.service is masked.", 1))
    out = run("systemctl status rsync")[0].splitlines()[:2]
    check("...and its status has no description",
          [l.split(" - ")[0] for l in out][:1] + out[1:],
          [out[0].split(" - ")[0],
           "     Loaded: masked (Reason: Unit rsync.service is masked.)"])
    check("...the first line names only the unit",
          out[0][2:], "rsync.service")
    run("systemctl unmask rsync")
    # -- /var/lib (batches 70, 78)
    check("MariaDB's system tables are there",
          run("ls /var/lib/mysql/mysql | wc -l; ls /var/lib/mysql/sys | wc -l")[0],
          "88\n105\n")
    check("...owned by mysql", run("stat -c '%U %G %a' /var/lib/mysql/mysql/db.frm")[0],
          "mysql mysql 660\n")
    check("ucf's registry names its conffiles",
          "/etc/ssh/sshd_config" in run("cat /var/lib/ucf/registry")[0], True)
    st = run("stat -c %Y /var/lib/systemd/timers/stamp-phpsessionclean.timer")[0]
    lt = [l for l in run("systemctl list-timers --all")[0].splitlines()
          if "phpsessionclean.timer" in l]
    check("a timer's stamp is its LAST in list-timers",
          bool(lt) and fs.time.strftime("%H:%M:%S", fs.time.gmtime(int(st)))
          in lt[0], True)
    check("no cloud-init state: it is disabled and never ran",
          run("ls -d /var/lib/cloud")[2], 2)
    # -- /var/backups and dpkg's dates (batch 79)
    check("dpkg.status.0 is the status file, as cp -p left it",
          run("cmp /var/lib/dpkg/status /var/backups/dpkg.status.0 && "
              "stat -c %Y /var/lib/dpkg/status /var/backups/dpkg.status.0 "
              "| uniq | wc -l")[0], "1\n")
    check("...and the rotations before it decompress to status files",
          run("zcat /var/backups/dpkg.status.1.gz | head -1 | cut -c1-9")[0],
          "Package: \n")
    check("savelog keeps seven", run("ls /var/backups/dpkg.status.* | wc -l")[0],
          "7\n")
    check("the alternatives are a tar of their directory",
          run("tar tf /var/backups/alternatives.tar.0 | head -1")[0],
          "alternatives/\n")
    st = int(run("stat -c %Y /var/lib/dpkg/status")[0])
    ll = int(run("stat -c %Y /var/lib/dpkg/info/adduser.list")[0])
    check("a .list carries its own unpack, not the last run's", ll < st, True)
    print("   etcextra: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
