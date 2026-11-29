r"""`ip -s link`'s counters were left-aligned in typed-in widths.

iproute2 prints every statistic through `print_num()`, whose format is
`"%*llu "` -- the value right-aligned in a computed width, then **one
space that belongs to the field**. Six fields, widths 14, 7, 6, 7, 7, 7,
so the columns end at 14, 22, 29, 37, 45, 53 and the row ends in a
space. The `-s -s` error rows are the same shape with widths 22, 6, 7, 7,
7, the first one being the width of `    RX errors:  length` rather than
an indent plus a field.

This box printed:

```
    RX: bytes  packets  errors  dropped  missed   mcast   $
    1926516292241 11107841684 0       0        0        2314$
```

against the real

```
    RX:  bytes packets errors dropped  missed   mcast           $
      29924217  215755      0       0       0       0 $
```

-- every header wrong, no right-alignment, no trailing space, and the
error-block headers one column right of where they belong.

## measured, and the version checked first

This box reports iproute2 **6.14.0** and the guest runs **6.15.0**, so
the guest alone could not settle it. The 6.14.0-2, 6.15.0-1 and 6.16.0-1
`ip` binaries were each unpacked from their own snapshot.debian.org deb
and run in a debian:trixie container: all three print the identical grid,
and it is the guest's. Not version drift.

## the space belongs to the field

Summing the widths and putting one space at the end of the row prints the
same thing for every value that fits -- and this box's counters do not
fit. 12 digits of bytes in a column of 14 is fine; 11 digits of packets
in a column of 7 is not, and with the space moved to the end of the row
`886581099416` and `5111818951` come out glued into one 22-digit number.
printf never does that, so neither does this.

Run from `honeypot/`.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

# Captured from `ip -s -s link show lo` run against the real 6.14.0-2
# binary, and byte-identical under 6.15.0-1 and 6.16.0-1.
HEADS = {
    "rx": "    RX:  bytes packets errors dropped  missed   mcast           ",
    "tx": "    TX:  bytes packets errors dropped carrier collsns           ",
    "rxe": "    RX errors:  length    crc   frame    fifo overrun",
    "txe": "    TX errors: aborted   fifo  window heartbt transns",
}
ENDS = [14, 22, 29, 37, 45, 53]
ERR_ENDS = [22, 29, 37, 45, 53]


def brief(x, n=86):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 42),
                                                 brief(got, 42)))


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err.clear()
    return out, err, s.last_rc


def ends(line):
    return [m.end() for m in re.finditer(r"\S+", line)]


def t_the_four_headers_are_the_ones_iproute2_prints():
    """Including their trailing padding, which `cat -A` is the only way to see.

    The RX:/TX: headers carry eleven trailing spaces and the error
    headers carry none -- 64 and 53 characters.
    """
    s = shell()
    out = run(s, "ip -s -s link show lo")[0].split("\n")
    got = {}
    for ln in out:
        t = ln.strip()
        if t.startswith("RX:"):
            got["rx"] = ln
        elif t.startswith("TX:"):
            got["tx"] = ln
        elif t.startswith("RX errors:"):
            got["rxe"] = ln
        elif t.startswith("TX errors:"):
            got["txe"] = ln
    for key in ("rx", "tx", "rxe", "txe"):
        eq("the %s header, padding and all" % key, got.get(key), HEADS[key])
    eq("the RX:/TX: headers are 64 characters",
       (len(got.get("rx", "")), len(got.get("tx", ""))), (64, 64))
    eq("the error headers are 53, with nothing after the last word",
       (len(got.get("rxe", "")), len(got.get("txe", ""))), (53, 53))


def t_the_counters_are_right_aligned_under_them():
    s = shell()
    out = run(s, "ip -s -s link show lo")[0].split("\n")
    rows = [ln for ln in out if ln[:1] == " " and ln.strip()[:1].isdigit()]
    check("four value rows for one interface under -s -s", len(rows) == 4,
          rows)
    for i, ln in enumerate(rows):
        want = ENDS if i in (0, 2) else ERR_ENDS
        eq("row %d ends its columns where the header does" % i,
           ends(ln), want)
        eq("row %d ends in a space" % i, ln[-1:], " ")
        eq("row %d is 54 characters" % i, len(ln), 54)


def t_a_value_wider_than_its_column_is_not_glued_to_the_next():
    """The case this box is actually in.

    eth0's byte counter is 12 digits in a column of 14 and its packet
    counter 11 in a column of 7. The space belongs to the field, so the
    columns after an overflowing one shift right and every number stays
    a number. Summing the widths instead prints `8865810994165111818951`.
    """
    s = shell()
    out = run(s, "ip -s link show %s" % fs.IFACE)[0].split("\n")
    rows = [ln for ln in out if ln[:1] == " " and ln.strip()[:1].isdigit()]
    check("two value rows under -s", len(rows) == 2, rows)
    for i, ln in enumerate(rows):
        nums = re.findall(r"\d+", ln)
        eq("row %d still has six numbers in it" % i, len(nums), 6)
        check("row %d: no two columns run together" % i,
              " " in ln and not re.search(r"\d{15}", ln), ln)
        eq("row %d still ends in a space" % i, ln[-1:], " ")
    # and the overflow really is happening, or this proves nothing
    if rows:
        first = re.findall(r"\d+", rows[0])
        check("the packet counter is wider than its seven columns",
              len(first[1]) > 7, first[1])


def t_the_numbers_are_the_ones_proc_net_dev_has():
    """One command, so the per-command sample cannot drift between them."""
    s = shell()
    out = run(s, "ip -s link show %s; cat /proc/net/dev"
              % fs.IFACE)[0].split("\n")
    rows = [ln for ln in out if ln[:1] == " " and ln.strip()[:1].isdigit()]
    dev = [ln for ln in out if ln.strip().startswith(fs.IFACE + ":")]
    check("both readings are present", bool(rows and dev), (rows, dev))
    if rows and dev:
        f = dev[0].split(":", 1)[1].split()
        rx, tx = re.findall(r"\d+", rows[0]), re.findall(r"\d+", rows[1])
        eq("rx bytes and packets agree", (rx[0], rx[1]), (f[0], f[1]))
        eq("tx bytes and packets agree", (tx[0], tx[1]), (f[8], f[9]))


def t_minus_s_once_does_not_print_the_error_rows():
    s = shell()
    one = run(s, "ip -s link show lo")[0]
    two = run(s, "ip -s -s link show lo")[0]
    check("-s alone has no error rows", "RX errors:" not in one, one[-80:])
    check("-s -s has both", "RX errors:" in two and "TX errors:" in two,
          two[-120:])
    eq("and -s -s adds exactly four lines",
       len(two.rstrip("\n").split("\n")) - len(one.rstrip("\n").split("\n")),
       4)


TESTS = [t_the_four_headers_are_the_ones_iproute2_prints,
         t_the_counters_are_right_aligned_under_them,
         t_a_value_wider_than_its_column_is_not_glued_to_the_next,
         t_the_numbers_are_the_ones_proc_net_dev_has,
         t_minus_s_once_does_not_print_the_error_rows]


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
