
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""`netstat` printed one table where the real one prints two.

Bare `netstat` -- the most typed spelling of the command there is --
answers with the Internet table and stops. net-tools prints **both**:

```
Active Internet connections (w/o servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
Active UNIX domain sockets (w/o servers)
Proto RefCnt Flags       Type       State         I-Node   Path
```

`-x` was an early return that could only ever *replace* the Internet
table, so no invocation at all produced the real default.

## the rule, measured over twenty-one invocations

A protocol or family selector narrows; a modifier does not, and they are
additive:

| | |
|---|---|
| `-t -u -w -S -U -4 -6`, `-A inet`, `-A inet6` | Internet |
| `-x`, `-A unix`, `-A local` | UNIX |
| `-a -l -n -e -p` | neither -- modifiers |
| nothing at all | **both** |
| `-tx`, `-A unix -t`, `-A inet,unix` | **both** |

## the three families the kernel does not have

```
$ netstat -A ax25
netstat: no support for `AF AX25' on this system.      (rc 1, stdout empty)
```

Sweep 319 mapped ax25, ipx and netrom to "recognised and ignored", with
a note that this was right only because the box has no such sockets. It
is not: refusing a real object is a stronger claim than having none of
it, and this box already makes that claim three other ways --
`modinfo ax25` says the module is not found, `/lib/modules` holds no
ax25 object, and `/proc/net/ax25` does not exist. A netstat that quietly
printed the TCP table was the one reader here that thought AX.25 might
work.

`ddp` is the odd one out and is genuinely ignored: `netstat -A ddp` is
byte-identical to bare `netstat`, and `-A ddp,unix` selects unix alone.
A table is the only honest way to hold a family that disagrees.

The value is a comma list. `-A ax25,unix` prints the UNIX table **and**
the refusal and exits 1; `-A ax25,ipx` names only IPX, so it is the last
unsupported family that gets named. Names are case sensitive: `-A AX25`
is `Unknown address family \`AX25'.`

## the long spellings

`--protocol=ax25` and `--ax25` both reach the same refusal, and
`--protocol=unix` the same table as `-x`. They were flag letters before,
so `--ax25` was ignored and `--protocol` was not recognised at all --
rc 3, "unrecognized option", where the real one exits 1 saying the
kernel has no AF AX25.

Measured against net-tools 2.10, which is the version on both boxes.

Run from `honeypot/`.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

INET = "Active Internet connections"
UNIX = "Active UNIX domain sockets"

# invocation -> the section headers it prints, in order
SECTIONS = [
    ("netstat", [INET, UNIX]),
    ("netstat -a", [INET, UNIX]),
    ("netstat -l", [INET, UNIX]),
    ("netstat -n", [INET, UNIX]),
    ("netstat -e", [INET, UNIX]),
    ("netstat -p", [INET, UNIX]),
    ("netstat -an", [INET, UNIX]),
    ("netstat -lp", [INET, UNIX]),
    ("netstat -t", [INET]),
    ("netstat -u", [INET]),
    ("netstat -w", [INET]),
    ("netstat -4", [INET]),
    ("netstat -6", [INET]),
    ("netstat -46", [INET]),
    ("netstat -tn", [INET]),
    ("netstat -x", [UNIX]),
    ("netstat -tx", [INET, UNIX]),
    ("netstat -A unix -t", [INET, UNIX]),
    ("netstat -A inet,unix", [INET, UNIX]),
    ("netstat -A ddp", [INET, UNIX]),
    ("netstat -A ddp,unix", [UNIX]),
]

NOSUP = {"ax25": "AX25", "ipx": "IPX", "netrom": "NETROM"}


def brief(x, n=88):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 42),
                                                 brief(got, 42)))


def run(cmd):
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = s.run(cmd) or ""
    err = "".join(s._err)
    return out, err, s.last_rc


def run_many(cmds):
    """Several invocations in ONE session.

    The byte-for-byte comparisons below have to be: each session gets its
    own unix socket, so two shells differ by one inode number in the UNIX
    table and nothing else -- which is session noise, not an asymmetry
    between two spellings of the same question.
    """
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = []
    for c in cmds:
        out.append(s.run(c) or "")
        s._err[:] = []
    return out


def heads(out):
    return [l.split(" (")[0] for l in out.split("\n") if l.startswith("Active ")]


def t_a_selector_narrows_and_a_modifier_does_not():
    for cmd, want in SECTIONS:
        out, err, rc = run(cmd)
        eq("%-22s sections" % cmd, heads(out), want)
        eq("%-22s rc" % cmd, rc, 0)
        eq("%-22s is quiet" % cmd, err, "")


def t_the_default_is_both_halves():
    """The most typed spelling there is, and it was missing a section."""
    out, ddp, pddp = run_many(["netstat", "netstat -A ddp",
                               "netstat --protocol=ddp"])
    check("bare netstat has an Internet section", INET in out, out[:60])
    check("...and a UNIX section", UNIX in out, out[-200:])
    eq("...in that order", heads(out), [INET, UNIX])
    # -A ddp selects nothing, so it is the default, byte for byte
    eq("-A ddp is bare netstat", ddp, out)
    eq("--protocol=ddp too", pddp, out)


def t_the_unix_only_spellings_agree():
    x, au, al, lu, pu = run_many(["netstat -x", "netstat -A unix",
                                  "netstat -A local", "netstat --unix",
                                  "netstat --protocol=unix"])
    eq("-A unix is -x", au, x)
    eq("-A local is -x", al, x)
    eq("--unix is -x", lu, x)
    eq("--protocol=unix is -x", pu, x)
    eq("...and it is the UNIX table alone", heads(x), [UNIX])


def t_a_family_the_kernel_lacks_is_refused():
    for fam, label in sorted(NOSUP.items()):
        want = "netstat: no support for `AF %s' on this system." % label
        for spelling in ("netstat -A %s" % fam, "netstat --%s" % fam,
                         "netstat --protocol=%s" % fam):
            out, err, rc = run(spelling)
            eq("%-26s rc" % spelling, rc, 1)
            eq("%-26s prints nothing" % spelling, out, "")
            eq("%-26s says why" % spelling, err.strip(), want)


def t_the_box_already_said_it_has_no_ax25():
    """Three other readers agree, which is what makes the refusal right."""
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = s.run("modinfo ax25 2>&1; find /lib/modules -name 'ax25*' | wc -l; "
                "cat /proc/net/ax25 2>&1") or ""
    check("modinfo does not find the module",
          "not found" in out, out[:70])
    check("...there is no ax25 object under /lib/modules",
          "\n0\n" in out, out[:90])
    check("...and /proc/net/ax25 does not exist",
          "No such file" in out, out[-70:])


def t_a_comma_list_keeps_what_it_can():
    out, err, rc = run("netstat -A ax25,unix")
    eq("the supported half still prints", heads(out), [UNIX])
    eq("...and it still exits 1", rc, 1)
    eq("...with the refusal beside it", err.strip(),
       "netstat: no support for `AF AX25' on this system.")
    out, err, rc = run("netstat -A ax25,ipx")
    eq("two unsupported families print nothing", out, "")
    eq("...exit 1", rc, 1)
    eq("...and the last one is the one named", err.strip(),
       "netstat: no support for `AF IPX' on this system.")


def t_an_unknown_family_is_a_different_refusal():
    for fam in ("bogus", "AX25", "Unix", "inet4"):
        out, err, rc = run("netstat -A %s" % fam)
        eq("-A %-6s rc" % fam, rc, 1)
        eq("-A %-6s prints nothing" % fam, out, "")
        eq("-A %-6s names it" % fam, err.strip(),
           "Unknown address family `%s'." % fam)


def t_an_unknown_option_is_still_the_other_refusal():
    """rc 3 and the usage -- not to be confused with the family refusals."""
    out, err, rc = run("netstat --bogus")
    eq("an unknown option exits 3", rc, 3)
    check("...and names the option",
          err.startswith("netstat: unrecognized option '--bogus'"), err[:60])


TESTS = [t_a_selector_narrows_and_a_modifier_does_not,
         t_the_default_is_both_halves,
         t_the_unix_only_spellings_agree,
         t_a_family_the_kernel_lacks_is_refused,
         t_the_box_already_said_it_has_no_ax25,
         t_a_comma_list_keeps_what_it_can,
         t_an_unknown_family_is_a_different_refusal,
         t_an_unknown_option_is_still_the_other_refusal]


def main():
    for t in TESTS:
        try:
            t()
        except Exception as exc:                              # noqa: BLE001
            check(t.__name__, False, "crashed: %r" % (exc,))
    print("passed %d, failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("failed: " + ", ".join(FAIL[:8]))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
