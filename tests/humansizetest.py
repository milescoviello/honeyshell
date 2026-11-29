r"""Two families round sizes differently and this box had one humaniser.

`head -c 10239 /dev/zero > f; ls -lh f` prints **10.0K** here and **10K**
on a real box. Four bytes of difference, in the command everyone runs
after dropping a payload.

Underneath it are two separate mistakes and one conflation.

## coreutils rounds UP

df, du and ls -lh all go through GNU's `human_readable()` with the
ceiling flag set. Ours rounded to nearest. Measured in a debian:trixie
container against coreutils 9.7 -- the guest's own version, 9.7-3 -- so
these are bytes to pin, not behaviour to approximate:

    10,956,800 B    ls -lh 11M     ours 10M
     3,376,640 B    ls -lh 3.3M    ours 3.2M
     3,300,000 KB   df -h 3.2G     ours 3.1G
        10,700 KB   df -h 11M      ours 10M

The seeded filesystem sizes happened to round the same way both
directions, which is why `df -h /` looked right: 1,922,859,008 KB is
1.79079 T and both rules give 1.8T. The *available* figure does not --
1,424,062,360 KB is 1.32626 T, which rounds to 1.3T and ceils to 1.4T.
One column of `df -h /` was right and the one beside it was wrong.

Two more edges came out of the same reading. The "ten or more prints as
an integer" test is made against the value *after* rounding, so
10,443,161 B (9.9594 M) prints "10M" and not "10.0M". And a value that
reaches 1024 after rounding up moves to the next unit: 1,048,575 B is
1023.999 K and prints "1.0M", where this box printed "1024K".

## util-linux rounds to nearest, and keeps the decimal

lsblk, swapon and lsmem are not coreutils and do not share the rule.
util-linux rounds to nearest, keeps one decimal at any magnitude, and
drops a trailing ".0". Measured on loop devices in the same container
(util-linux 2.41.5, the guest's version):

    bytes          lsblk     du -h
    10,956,800     10.4M     11M
     4,194,304     4M        4.0M
     4,404,019     4.2M      4.2M
    11,811,160,064 11G       11G

`10.4M` against `11M` for one device is the whole point: these two
commands are *supposed* to disagree, and a box where they agree is as
wrong as a box where they both round the wrong way. Ours printed 10M for
both.

Run from `honeypot/`, or on the guest.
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

PASS, FAIL = [], []

#: bytes -> what coreutils -h prints. Measured with ls -lh and
#: `du -h --apparent-size` in debian:trixie, coreutils 9.7.
COREUTILS_BYTES = [
    (0, "0"), (100, "100"), (999, "999"),
    (1024, "1.0K"), (1536, "1.5K"), (5000, "4.9K"),
    (10239, "10K"), (10240, "10K"),
    (1048575, "1.0M"), (1048576, "1.0M"),
    (3376640, "3.3M"), (10443161, "10M"), (10956800, "11M"),
]

#: kilobytes -> what `df -h` prints, same container.
COREUTILS_KB = [
    (1536, "1.5M"), (9900, "9.7M"), (10700, "11M"),
    (3300000, "3.2G"), (4098932, "4.0G"), (16395728, "16G"),
    (1922859008, "1.8T"), (1424062360, "1.4T"),
]

#: bytes -> what lsblk prints, measured on loop devices,
#: util-linux 2.41.5.
UTIL_LINUX_BYTES = [
    (4194304, "4M"), (4404019, "4.2M"), (10956800, "10.4M"),
    (1181116006, "1.1G"), (11811160064, "11G"), (123456789012, "115G"),
]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, detail))


def eq(name, got, want):
    check(name, got == want, "want %r got %r" % (want, got))


def run(s, cmd):
    o = s.run(cmd) or ""
    o += "".join(s._err)
    s._err.clear()
    return o.rstrip("\n")


def _fn(name):
    f = getattr(fs.Shell, name, None)
    return f if callable(f) else None


# -- the two rules, read straight off the helpers -------------------------

def t_coreutils_rounds_up_from_bytes():
    f = _fn("_human")
    check("there is a byte humaniser", f is not None)
    if f is None:
        return
    for n, want in COREUTILS_BYTES:
        eq("coreutils %d B" % n, f(n), want)


def t_coreutils_rounds_up_from_kilobytes():
    f = _fn("_df_human")
    check("there is a df humaniser", f is not None)
    if f is None:
        return
    for kb, want in COREUTILS_KB:
        eq("coreutils %d KB" % kb, f(kb), want)


def t_util_linux_rounds_to_nearest_and_keeps_a_decimal():
    """Not the same function. 10.4M against 11M for one device."""
    f = _fn("_ul_human")
    check("there is a util-linux humaniser", f is not None,
          "lsblk and df are not the same program")
    if f is None:
        return
    for n, want in UTIL_LINUX_BYTES:
        eq("util-linux %d B" % n, f(n), want)


def t_the_two_rules_actually_differ():
    cu, ul = _fn("_human"), _fn("_ul_human")
    if not (cu and ul):
        check("both humanisers exist", False, "cannot compare")
        return
    disagree = [n for n, _ in UTIL_LINUX_BYTES if cu(n) != ul(n)]
    check("the families disagree where they should", 10956800 in disagree,
          "cu=%r ul=%r" % (cu(10956800), ul(10956800)))


# -- and through the commands that use them -------------------------------

def t_ls_lh_is_the_coreutils_rule():
    s = shell()
    for n, want in ((10956800, "11M"), (3376640, "3.3M"), (10239, "10K"),
                    (5000, "4.9K"), (1048575, "1.0M")):
        run(s, "head -c %d /dev/zero > /tmp/h_%d" % (n, n))
        row = run(s, "ls -lh /tmp/h_%d" % n).split()
        eq("ls -lh of %d B" % n, row[4] if len(row) > 4 else row, want)
    run(s, "rm -f /tmp/h_*")


def t_du_h_is_the_coreutils_rule():
    s = shell()
    run(s, "mkdir -p /tmp/duh && head -c 10956800 /dev/zero > /tmp/duh/a")
    eq("du -h of 10,956,800 B",
       run(s, "du -h /tmp/duh/a").split()[0], "11M")
    run(s, "rm -rf /tmp/duh")


def t_df_h_rounds_both_columns_up():
    """Size was right by luck; Avail was not."""
    s = shell()
    row = run(s, "df -h /").split("\n")[-1].split()
    check("df -h / has a row", len(row) >= 4, row)
    if len(row) < 4:
        return
    eq("df -h / Size", row[1], "1.8T")
    eq("df -h / Avail", row[3], "1.4T")


def t_swapon_show_is_the_util_linux_rule():
    """A miner adding swap reads this back, and swapon is util-linux."""
    s = shell()
    run(s, "fallocate -l 10956800 /swapt && mkswap /swapt && swapon /swapt")
    out = run(s, "swapon --show")
    row = [ln for ln in out.split("\n") if "/swapt" in ln]
    check("the swap file is listed", bool(row), out[:80])
    if row:
        eq("swapon --show SIZE", row[0].split()[2], "10.4M")
    run(s, "swapoff /swapt; rm -f /swapt")


def t_lsblk_is_the_util_linux_rule():
    """lsblk still drops the trailing .0 -- 4M, not 4.0M."""
    s = shell()
    sizes = {ln.split()[3] for ln in run(s, "lsblk").split("\n")[1:]
             if len(ln.split()) > 4}
    check("lsblk prints sizes", len(sizes) > 1, sorted(sizes)[:5])
    eq("no size carries a .0", sorted(x for x in sizes if ".0" in x), [])


TESTS = [t_coreutils_rounds_up_from_bytes,
         t_coreutils_rounds_up_from_kilobytes,
         t_util_linux_rounds_to_nearest_and_keeps_a_decimal,
         t_the_two_rules_actually_differ,
         t_ls_lh_is_the_coreutils_rule,
         t_du_h_is_the_coreutils_rule,
         t_df_h_rounds_both_columns_up,
         t_swapon_show_is_the_util_linux_rule,
         t_lsblk_is_the_util_linux_rule]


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
