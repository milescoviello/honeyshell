#!/usr/bin/env python3
"""Aliases that were not aliases.

`cmd_zegrep = cmd_zgrep` dropped the -E and was caught in sweep 302,
the same way `cmd_egrep = cmd_grep` had dropped it a family earlier.
So this sweep read all twenty-two `cmd_x = cmd_y` lines in fakeshell.py
and asked, of each, whether the two names really are the same program.

Six were not.

| spelling | ours, before | the guest |
|---|---|---|
| `iptables-legacy --version` | `(nf_tables)` | `(legacy)` |
| `ip6tables-legacy --version` | `(nf_tables)` | `(legacy)` |
| `iptables-legacy-save -V` | `(nf_tables)` | `(legacy)` |
| `logout` | ended the session | refuses, rc 1 |
| `ping6 127.0.0.1` | pinged it | refuses, rc 2 |
| `dpkg -W bash` | printed the version | `unknown option -W`, rc 2 |
| `dpkg-query --install x` | spoke as dpkg | `dpkg-query: ... unknown option` |
| `apt policy bash` | silent on stderr | warns it has no stable CLI |

## the one that contradicts itself

`readlink /usr/sbin/iptables-legacy` answers **xtables-legacy-multi** on
this box -- sweep 298 put that symlink there -- while
`iptables-legacy --version` answered **(nf_tables)**. One file, two
answers, and the one an attacker reads before deciding which backend to
write a rule into was the wrong one. No external reference needed to
call that wrong.

The name in the banner stays canonical, though: the guest answers
`iptables-legacy --version` with `iptables v1.8.11 (legacy)` and **not**
`iptables-legacy v1.8.11 (legacy)`, because xtables-multi reports the
family it implements rather than the symlink it was reached by. Getting
that wrong was the first version of this fix, and comparing the whole
list rather than the part I had changed is what caught it.

## logout

`cmd_logout = cmd_exit`, so `logout` ended the session. Measured on the
guest **both** ways -- an exec channel and an interactive one with a pty
-- `shopt -q login_shell` is false and bash answers

    bash: line 1: logout: not login shell: use `exit'

with rc 1 and stays up. Worth checking rather than assuming, because
SSH often *does* give a login shell; here it does not, and a bot that
types `logout` out of habit was being disconnected by us and by nothing
else.

## dpkg and dpkg-query

Aliasing them meant each front-end silently acquired the other's option
set. `dpkg -W` worked here and is rc 2 on the guest; `dpkg-query
--install x` reached cmd_dpkg and answered *in dpkg's voice* about an
archive it cannot access. They share `-l -L -S -s -p`; `-W`/`--show` are
query-only and the action options are dpkg-only, and each refuses the
other's with its own name and its own help tail.

## still broken, not an alias problem

`whatis ls` and `apropos ls` both answer `ls: nothing appropriate.`
where the guest has `ls (1) - list directory contents` and a keyword
index. `cmd_whatis = cmd_apropos` is *also* wrong -- whatis is an exact
name lookup and apropos is a keyword search -- but both are empty at the
data level, so unpicking the alias alone would change nothing visible.
That is a man-page database, and a separate sweep.

Usage:  python3 tests/aliastest.py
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

TMP = tempfile.mkdtemp(prefix="alias-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                        # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


S = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
S.exec_mode = True


def run(cmd):
    """(stdout, stderr, rc) -- never raises."""
    try:
        out = S.run(cmd)
        err = "".join(S._err)
        S._err.clear()
        return (out or ""), err, S.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


# ---------------------------------------------------------------------------
# the backend follows the spelling, the program name does not
# ---------------------------------------------------------------------------
V = fs.Shell.IPTABLES_VERSION
for _name, _want in (
        ("iptables", "iptables v%s (nf_tables)" % V),
        ("iptables-nft", "iptables v%s (nf_tables)" % V),
        ("iptables-legacy", "iptables v%s (legacy)" % V),
        ("ip6tables", "ip6tables v%s (nf_tables)" % V),
        ("ip6tables-nft", "ip6tables v%s (nf_tables)" % V),
        ("ip6tables-legacy", "ip6tables v%s (legacy)" % V),
        ("iptables-save", "iptables-save v%s (nf_tables)" % V),
        ("iptables-nft-save", "iptables-save v%s (nf_tables)" % V),
        ("iptables-legacy-save", "iptables-save v%s (legacy)" % V),
        ("ip6tables-save", "ip6tables-save v%s (nf_tables)" % V),
        ("ip6tables-legacy-save", "ip6tables-save v%s (legacy)" % V)):
    check("%s --version" % _name,
          run("%s --version" % _name)[::2], (_want + "\n", 0))

check("the legacy link and the legacy banner agree",
      (run("readlink /usr/sbin/iptables-legacy")[0].strip(),
       "(legacy)" in run("iptables-legacy --version")[0]),
      ("xtables-legacy-multi", True),
      "the symlink said legacy and the banner said nf_tables -- one "
      "file, two answers")
check("...and so do the nft ones",
      (run("readlink /usr/sbin/iptables-nft")[0].strip(),
       "(nf_tables)" in run("iptables-nft --version")[0]),
      ("xtables-nft-multi", True))

# ---------------------------------------------------------------------------
# logout is not exit
# ---------------------------------------------------------------------------
check("logout refuses outside a login shell",
      run("logout")[1:],
      ("bash: line 1: logout: not login shell: use `exit'\n", 1),
      "aliased to cmd_exit, it ended the session -- measured on the "
      "guest with a pty as well, where shopt -q login_shell is false")
_s2 = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
_s2.exec_mode = False
_s2.run("logout")
_s2._err.clear()
check("...and does not end the session",
      bool(getattr(_s2, "_exiting", False)), False,
      "this is the one that costs a capture: the bot leaves and the "
      "rest of its script never arrives")
check("exit still exits",
      bool(getattr(_s2, "_exiting", False)) or
      (_s2.run("exit") is not None and getattr(_s2, "_exiting", False)),
      True)

# ---------------------------------------------------------------------------
# ping6 is ping with the family pinned
# ---------------------------------------------------------------------------
check("ping6 refuses an IPv4 literal",
      run("ping6 -c1 127.0.0.1")[1:],
      ("ping6: 127.0.0.1: Address family for hostname not supported\n", 2),
      "aliased to cmd_ping, it pinged it")
check("...and still pings a name",
      run("ping6 -c1 localhost")[2] in (0, 1), True,
      "only the dotted-quad is refused; the alias is right for the rest")
# ...and the guard must not have touched ping. Loopback answers, as on
# the guest, where `ping -c1 127.0.0.1` needs no network and exits 0 (F88).
_p = run("ping -c1 127.0.0.1")
check("ping itself still answers in ping's voice",
      (_p[0].startswith("PING 127.0.0.1 (127.0.0.1)"),
       "1 received, 0% packet loss" in _p[0], _p[2]),
      (True, True, 0),
      "the ping6 guard must not have changed ping")
check("...and ping still accepts a dotted quad that ping6 refuses",
      run("ping -c1 8.8.8.8")[0].startswith("PING 8.8.8.8"), True)

# ---------------------------------------------------------------------------
# dpkg and dpkg-query do not share an option set
# ---------------------------------------------------------------------------
check("dpkg refuses -W, which is dpkg-query's",
      run("dpkg -W bash")[1].split("\n")[0],
      "dpkg: error: unknown option -W",
      "the alias let each front-end acquire the other's options")
check("...with rc 2", run("dpkg -W bash")[2], 2)
check("...and dpkg's own help tail",
      "Type dpkg-deb --help" in run("dpkg -W bash")[1], True)
check("dpkg refuses --show too",
      run("dpkg --show bash")[1].split("\n")[0],
      "dpkg: error: unknown option --show")
check("dpkg-query keeps -W",
      run("dpkg-query -W bash")[::2],
      ("bash\t%s\n" % S._pkg_version("bash"), 0),
      "the first fix broke this, because the refusal was put where both "
      "front-ends ran")
check("dpkg-query refuses an action option, in its own voice",
      run("dpkg-query --install x")[1],
      "dpkg-query: error: unknown option --install\n\n"
      "Use --help for help about querying packages.\n",
      "it answered as dpkg about an archive it cannot access")
check("...with rc 2", run("dpkg-query --install x")[2], 2)
check("...and -i as well",
      run("dpkg-query -i x")[1].split("\n")[0],
      "dpkg-query: error: unknown option -i")
for _shared in ("-l", "-L", "-s"):
    check("both still take %s" % _shared,
          (run("dpkg %s bash" % _shared)[2],
           run("dpkg-query %s bash" % _shared)[2]), (0, 0))

# ---------------------------------------------------------------------------
# apt is not apt-cache
# ---------------------------------------------------------------------------
_apt = run("apt policy bash")
_cache = run("apt-cache policy bash")
check("apt warns that its CLI is not stable",
      _apt[1], "\nWARNING: apt does not have a stable CLI interface. "
               "Use with caution in scripts.\n\n",
      "a blank line on each side, as trixie writes it (refdiff batch 5)")
check("...and apt-cache does not", _cache[1], "")
check("...while both print the same policy", _apt[0], _cache[0],
      "the warning is the whole visible difference")
check("apt-get does not warn either", run("apt-get --version")[1], "")

for f in FAILS:
    print(" ", f)
print("   alias: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
