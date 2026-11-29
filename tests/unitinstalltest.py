"""systemd will not guess a target, and this box guessed one.

On 2026-10-04 at 03:56, 203.0.113.95 dropped a systemd *user* unit:

    sh -lc 'mkdir -p ~/.config/systemd/user && cat > \
      ~/.config/systemd/user/watcher-netai.service && \
      systemctl --user daemon-reload && \
      systemctl --user enable --now watcher-netai.service'

203.0.113.86 did the same an hour later. Driving that path turned up
three things, all measured on the guest, for a user unit and a system one
alike.

## enable, on a unit with no [Install]

systemd refuses, in three lines on **stderr**, and creates nothing:

    The unit files have no installation config (WantedBy=, RequiredBy=, UpheldBy=,
    Also=, or Alias= settings in the [Install] section, and DefaultInstance= for
    template units). This means they are not meant to be enabled or disabled using systemctl.

rc 0, no symlink. This box created one anyway, under
`multi-user.target.wants`, because the `WantedBy=` parse fell through to a
hardcoded default when there was no [Install] section to read. So a unit
systemd refuses came back "Created symlink", and an actor checking their
persistence took saw a link no systemd has ever written -- under a target
the unit does not name, in a scope (`--user`) where `multi-user.target`
does not even exist.

## disable, on the same unit

The same three lines. The message says "enabled or disabled" because
systemd gives it for both, and the guest confirms it does.

## is-enabled

`static` is not a failure. It means the unit has no [Install] section and
was never meant to be enabled. Measured, one unit per state:

    enabled  rc 0        static  rc 0
    disabled rc 1        masked  rc 1

This returned **1** for `static`, so `systemctl is-enabled foo || ...`
took the error branch on 95 of the guest's 156 unit files.

## what was already right

`WantedBy=` is honoured when it is there: a user unit with
`WantedBy=default.target` is linked into
`~/.config/systemd/user/default.target.wants`, not under
`/etc/systemd/system`, which a user manager never writes to. Asserted
here so the fix above cannot regress it.

Usage:  python3 tests/unitinstalltest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import sys

import fakeshell

CHECKS, FAILS = [], []
NO_INSTALL = (
    "The unit files have no installation config (WantedBy=, RequiredBy=, "
    "UpheldBy=,\nAlso=, or Alias= settings in the [Install] section, and "
    "DefaultInstance= for\ntemplate units). This means they are not meant "
    "to be enabled or disabled using systemctl.")


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def new_shell(port):
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.155",
                         peer_port=port)
    sh.exec_mode = True
    sh.run("true")
    return sh


def run(sh, cmd):
    o = sh.run(cmd)
    out = ((o[0] if isinstance(o, tuple) else o) or "").rstrip("\n")
    err = "".join(sh._err).rstrip("\n")
    sh._err = []
    return out, err, sh.last_rc


NOINST = ("[Unit]\\nDescription=ni\\n[Service]\\nExecStart=/bin/true\\n")
WITHINST = ("[Unit]\\nDescription=wi\\n[Service]\\nExecStart=/bin/true\\n"
            "[Install]\\nWantedBy=default.target\\n")

# ---- a user unit with no [Install]
sh = new_shell(44300)
sh.run("mkdir -p ~/.config/systemd/user")
sh.run("printf '%s' > ~/.config/systemd/user/p-ni.service" % NOINST)
out, err, rc = run(sh, "systemctl --user enable p-ni.service")
check("enable refuses a unit with no [Install]", err, NO_INSTALL,
      "it answered 'Created symlink' for a unit systemd will not enable")
check("...with nothing on stdout", out, "")
check("...and rc 0, because this is not an error", rc, 0)
check("...and creates no .wants directory",
      run(sh, "find ~/.config/systemd/user -name '*.wants'")[0], "",
      "the link it made was under multi-user.target, which does not exist "
      "in user scope at all")

out, err, rc = run(sh, "systemctl --user disable p-ni.service")
check("disable says the same thing", err, NO_INSTALL,
      "the message names both verbs because systemd gives it for both")
check("...and rc 0", rc, 0)

out, err, rc = run(sh, "systemctl --user is-enabled p-ni.service")
check("is-enabled calls it static", out, "static")
check("...and static is not a failure", rc, 0,
      "this returned 1, so `is-enabled foo || ...` took the error branch "
      "on 95 of the guest's 156 unit files")

# ---- the same refusal for a system unit
sh2 = new_shell(44301)
sh2.run("printf '%s' > /etc/systemd/system/p-sys.service" % NOINST)
out, err, rc = run(sh2, "systemctl enable p-sys.service")
check("a system unit with no [Install] is refused too", err, NO_INSTALL)
check("...and no link appears under multi-user.target.wants",
      run(sh2, "test -e /etc/systemd/system/multi-user.target.wants/"
               "p-sys.service && echo y")[0], "")

# ---- and a unit that DOES say where it belongs still works
sh3 = new_shell(44302)
sh3.run("mkdir -p ~/.config/systemd/user")
sh3.run("printf '%s' > ~/.config/systemd/user/p-wi.service" % WITHINST)
out, err, rc = run(sh3, "systemctl --user enable p-wi.service")
check("a unit with [Install] is enabled",
      err.startswith("Created symlink"), True, err[:90])
check("...into the target it names, in the user's own tree",
      run(sh3, "readlink ~/.config/systemd/user/default.target.wants/"
               "p-wi.service")[0],
      "/root/.config/systemd/user/p-wi.service",
      "a user manager does not write to /etc/systemd/system")
check("...and systemd's arrow is U+2192, not ->",
      "→" in err, True, err[:60])

# ---- Alias= and Also= count as an install config too
for key, val in (("Alias", "p-alias.service"), ("Also", "other.service")):
    s = new_shell(44310 + len(key))
    s.run("mkdir -p ~/.config/systemd/user")
    s.run("printf '[Unit]\\nDescription=a\\n[Service]\\n"
          "ExecStart=/bin/true\\n[Install]\\n%s=%s\\n' > "
          "~/.config/systemd/user/p-%s.service" % (key, val, key.lower()))
    _o, e, _rc = run(s, "systemctl --user enable p-%s.service" % key.lower())
    check("%s= is an install config, so enable does not refuse" % key,
          e == NO_INSTALL, False, e[:80])

# ---- the units this box really ships are untouched
sh4 = new_shell(44320)
check("is-enabled on a real enabled unit still says enabled",
      run(sh4, "systemctl is-enabled ssh.service")[0], "enabled")
check("...with rc 0", run(sh4, "systemctl is-enabled ssh.service")[2], 0)
out, err, rc = run(sh4, "systemctl disable nginx.service")
check("disabling a real unit still removes its link",
      err.startswith("Removed '"), True, err[:80])
check("...and it reads disabled afterwards",
      run(sh4, "systemctl is-enabled nginx.service")[0], "disabled")
check("...with rc 1, because disabled is a failure for this verb",
      run(sh4, "systemctl is-enabled nginx.service")[2], 1)

for f in FAILS:
    print(" ", f)
print("   unitinstall: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
