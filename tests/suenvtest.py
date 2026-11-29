#!/usr/bin/env python3
"""su hands the target the environment util-linux su builds, and root's .bashrc is Debian's.

`su - train -c 'pwd; echo $PWD $MAIL'` printed /home/train, then
PWD=/root and MAIL=/var/mail/root, with root's PATH (F81). Measured on
hp-test: a login clears the environment but TERM and sets HOME SHELL USER
LOGNAME, PATH from login.defs (ENV_PATH unless the target is root), MAIL,
LANG from /etc/default/locale (pam_env), PWD = the home and no OLDPWD;
without - only PATH and PWD stay the caller's; -s lets root use a nologin
account; nothing the command sets comes back. And /root/.bashrc was a
five-line stub with Ubuntu's skel aliases (F52) where trixie's is
base-files' dot.bashrc, byte for byte.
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


s = F.Shell(F.VFS(), peer="198.51.100.52")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


USERPATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
ROOTPATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
eq("su - deploy: PWD, MAIL and PATH are deploy's",
   s.run("cd /root; su - deploy -c 'pwd; echo $PWD; echo $MAIL; echo $PATH;"
         " echo [$OLDPWD]'"),
   "/home/deploy\n/home/deploy\n/var/mail/deploy\n%s\n[]\n" % USERPATH)
eq("...and its environment is su's, not the caller's",
   s.run("su - deploy -c 'env | sort' | grep -vE '^(HOSTNAME|_)=' | cut -d= -f1"
         " | tr '\\n' ' '"),
   "HOME LANG LOGNAME MAIL PATH PWD SHELL SHLVL TERM USER ")
eq("su without - keeps PATH and the directory",
   s.run("cd /root; su deploy -c 'pwd; echo $PATH; echo $HOME $MAIL $USER'"),
   "/root\n%s\n/home/deploy /var/mail/deploy deploy\n" % ROOTPATH)
eq("su - to root gets ENV_SUPATH", s.run("su - -c 'echo $PATH'"),
   ROOTPATH + "\n")
eq("a nologin account refuses", both("su nobody -c id; echo rc=$?"),
   ("This account is currently not available.\nrc=1\n", ""))
eq("...unless root names a shell", s.run("su -s /bin/sh nobody -c 'id -un'"),
   "nobody\n")
eq("a home that is not there is a warning, not a failure",
   both("cd /tmp; su - nobody -s /bin/sh -c pwd; echo rc=$?"),
   ("/tmp\nrc=0\n", "su: warning: cannot change directory to /nonexistent:"
    " No such file or directory\n"))
eq("nothing su's command sets survives",
   s.run("cd /tmp; su - deploy -c 'X=1; export Y=2; cd /'; "
         "echo $PWD [$X] [$Y] $HOME $USER $PATH; whoami"),
   "/tmp [] [] /root root %s\nroot\n" % ROOTPATH)
eq("-m keeps the caller's environment",
   s.run("su -m deploy -c 'echo $HOME'"), "/root\n")

eq("/root/.bashrc is base-files' dot.bashrc",
   s.run("cmp /usr/share/base-files/dot.bashrc /root/.bashrc && echo same;"
         " md5sum < /root/.bashrc"),
   "same\na900ca45b16bdadb3ad5e5177710d3a7  -\n")
eq("...with none of Ubuntu's skel aliases",
   s.run("grep -c '^alias' /root/.bashrc"), "0\n")
eq("base-files owns /usr/share/base-files",
   s.run("dpkg -S /usr/share/base-files/profile; "
         "cmp /usr/share/base-files/profile /etc/profile && echo same"),
   "base-files: /usr/share/base-files/profile\nsame\n")

print("   suenv: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
