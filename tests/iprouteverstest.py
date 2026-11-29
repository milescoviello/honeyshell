
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""Five tools from one package, two version formats, and ss answered as ip.

```
$ ss --version
ip utility, iproute2-6.14.0
```

`_version_text` had one branch for the whole family --

    if base in ("ip", "ss"):
        return "ip utility, iproute2-6.14.0\n"

-- so `ss --version` printed another program's name, the number was a
literal rather than the package table's, and the three tools the branch
did not mention fell through to the generic `name version` fallback:
`tc 6.14.0`, `bridge 6.14.0`, `nstat 6.14.0`, none of which is a string
iproute2 prints.

Measured against iproute2 6.15.0 in debian:trixie. Every one of the five
is different, and three of them reject `--version` outright:

| tool | `-V` | `--version` |
|---|---|---|
| ip | `ip utility, iproute2-V, libbpf 1.5.0` | refused, rc 255 |
| ss | `ss utility, iproute2-V` | same as -V |
| tc | `tc utility, iproute2-V, libbpf 1.5.0` | refused, rc 255 |
| bridge | `bridge utility, V` | refused, rc 255 |
| nstat | `nstat utility, iproute2-V` | same as -V |

`bridge` is the odd one: no `iproute2-` before the number. And the three
refusals do not share a sentence either --

    ip      Option "-version" is unknown, try "ip -help".
    tc      Option "--version" is unknown, try "tc -help".
    bridge  Option "-version" is unknown, try "bridge help".

-- one dash or two depending on the tool, and `bridge help` without the
dash that `ip -help` has.

The shape to copy was already in the tree: `helpdb.NETTOOLS_VERSION`
holds stdout, stderr and rc per tool for exactly this reason, because
net-tools' `-V` is not one shape either. iproute2 now has the same
table.

The number is this box's own: `iproute2 6.14.0-2` from the package list,
not the guest's 6.15.0. A drifted package blocks pinning its bytes, not
copying the format.

Run from `honeypot/`, or on the guest.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: tool -> (-V stdout template, --version accepted?)
SHAPE = {
    "ip":     "ip utility, iproute2-%s, libbpf 1.5.0",
    "ss":     "ss utility, iproute2-%s",
    "tc":     "tc utility, iproute2-%s, libbpf 1.5.0",
    "bridge": "bridge utility, %s",
    "nstat":  "nstat utility, iproute2-%s",
}
TAKES_LONG = ("ss", "nstat")
REFUSAL = {
    "ip":     'Option "-version" is unknown, try "ip -help".',
    "tc":     'Option "--version" is unknown, try "tc -help".',
    "bridge": 'Option "-version" is unknown, try "bridge help".',
}


def brief(x, n=74):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-44s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 40),
                                                 brief(got, 40)))


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err.clear()
    return out, err, s.last_rc


def ver(s):
    return fs.Shell._upstream(s, "iproute2")


# -- -V ------------------------------------------------------------------

def t_each_tool_names_itself():
    s = shell()
    v = ver(s)
    for tool, shape in sorted(SHAPE.items()):
        out, err, rc = run(s, "%s -V" % tool)
        eq("%-6s -V" % tool, out.rstrip("\n"), shape % v)
        eq("%-6s -V rc" % tool, rc, 0)
        eq("%-6s -V says nothing on stderr" % tool, err, "")


def t_bridge_is_the_one_without_the_prefix():
    """Not a typo in the table: bridge really prints `bridge utility,
    6.15.0` where its four siblings print `iproute2-6.15.0`."""
    s = shell()
    out, _, _ = run(s, "bridge -V")
    check("bridge omits the iproute2- prefix",
          "iproute2-" not in out, out.strip())
    out, _, _ = run(s, "nstat -V")
    check("and nstat keeps it", "iproute2-" in out, out.strip())


def t_the_number_comes_from_the_package_list():
    s = shell()
    v = ver(s)
    dpkg = run(s, "dpkg-query -W -f='${Version}' iproute2")[0]
    check("dpkg and the banner agree", v and v in dpkg,
          "%s vs %s" % (v, dpkg))
    for tool in sorted(SHAPE):
        out, _, _ = run(s, "%s -V" % tool)
        check("%-6s quotes the package version" % tool, v in out, out.strip())


# -- --version -----------------------------------------------------------

def t_only_two_of_them_take_the_long_spelling():
    s = shell()
    v = ver(s)
    for tool in TAKES_LONG:
        out, err, rc = run(s, "%s --version" % tool)
        eq("%-6s --version" % tool, out.rstrip("\n"), SHAPE[tool] % v)
        eq("%-6s --version rc" % tool, rc, 0)
    for tool, msg in sorted(REFUSAL.items()):
        out, err, rc = run(s, "%s --version" % tool)
        eq("%-6s --version is refused" % tool, out, "")
        eq("%-6s --version wording" % tool, err.rstrip("\n"), msg)
        eq("%-6s --version rc" % tool, rc, 255)


def t_ss_does_not_answer_as_ip():
    """The whole branch said "ip utility" for both programs."""
    s = shell()
    for cmd in ("ss -V", "ss --version"):
        out, _, _ = run(s, cmd)
        check("%s names ss" % cmd, out.startswith("ss utility,"), out.strip())
        check("%s does not name ip" % cmd, not out.startswith("ip "),
              out.strip())


# -- the neighbour that must stay strict ---------------------------------

def t_net_tools_still_has_its_own_shapes():
    """NETTOOLS_VERSION is the table this one was modelled on, and
    net-tools' -V is a different format again -- correcting iproute2
    must not pull it along."""
    s = shell()
    out, _, _ = run(s, "ifconfig -V")
    check("ifconfig says net-tools", out.startswith("net-tools "),
          out.strip())
    out, err, _ = run(s, "nameif -V")
    check("nameif still refuses on stderr", "invalid option" in err,
          (out + err).strip())


def t_the_two_spellings_agree():
    """`bridge -V` reaches the central version hook; `/usr/sbin/bridge -V`
    lands in the stock-binary handler. pkgtest checks that every stock
    binary answers both spellings the same way, and the first cut of this
    sweep wired only the first of the two -- which is how it caught it.
    """
    s = shell()
    paths = {"ip": "/usr/sbin/ip", "ss": "/usr/bin/ss",
             "tc": "/usr/sbin/tc", "bridge": "/usr/sbin/bridge",
             "nstat": "/usr/bin/nstat"}
    for tool, path in sorted(paths.items()):
        where = run(s, "command -v %s" % tool)[0].strip()
        eq("%-6s is where we think it is" % tool, where, path)
        for flag in ("-V", "--version"):
            a = run(s, "%s %s" % (tool, flag))
            b = run(s, "%s %s" % (path, flag))
            eq("%-6s %-9s by name and by path" % (tool, flag), a, b)


TESTS = [t_each_tool_names_itself,
         t_the_two_spellings_agree,
         t_bridge_is_the_one_without_the_prefix,
         t_the_number_comes_from_the_package_list,
         t_only_two_of_them_take_the_long_spelling,
         t_ss_does_not_answer_as_ip,
         t_net_tools_still_has_its_own_shapes]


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
