r"""One unreachable path took the whole `df` answer with it.

```
$ df /data /mnt/gone
df: /mnt/gone: No such file or directory          (rc 1, and nothing else)
```

coreutils reports the path it could not stat, **skips it, and prints the
rest**:

```
df: /mnt/gone: No such file or directory
Filesystem     1K-blocks  Used Available Use% Mounted on
t1                 65536     0     65536   0% /data
```

So a script reading the one filesystem it cares about got an empty table
from this box whenever any other operand on the line was gone -- and
`df /data /mnt/backup` after a backup mount drops off is a normal thing
to type.

With **no** operand left standing it really does print nothing, which is
the case this already had right, and the exit status is 1 either way.

## measured

coreutils 9.7 -- the version this box claims -- in a privileged
debian:trixie container with two tmpfs mounts:

| invocation | rc | stdout |
|---|---|---|
| `df /m1 /nonexistent` | 1 | header + the /m1 row |
| `df /nonexistent /m1` | 1 | header + the /m1 row (order does not matter) |
| `df /nonexistent` | 1 | nothing |
| `df /nonexistent /alsogone` | 1 | nothing, and **both** errors |

`--total` sums only the rows that printed. The total row carries `total`
in the Filesystem column, a recomputed percentage, and **`-`** under
"Mounted on" -- and under `--output=file` the total's File cell is `-`
too, while each real row carries the operand it was asked about.

Run from `honeypot/`.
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
GONE = "df: %s: No such file or directory"


def brief(x, n=92):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 42),
                                                 brief(got, 42)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return [l for l in out.split("\n") if l], err, s.last_rc


def t_a_missing_operand_does_not_take_the_others():
    s = shell()
    good = run(s, "df /")[0]
    check("a plain df / has a header and a row", len(good) == 2, good)
    for cmd in ("df / /nonexistent", "df /nonexistent /"):
        rows, err, rc = run(s, cmd)
        eq("%-22s keeps the row it could stat" % cmd, rows, good)
        eq("%-22s exits 1" % cmd, rc, 1)
        eq("%-22s names the path" % cmd, err.strip(), GONE % "/nonexistent")


def t_every_missing_operand_is_named():
    s = shell()
    rows, err, rc = run(s, "df /nonexistent /alsogone")
    eq("nothing survives, so nothing prints", rows, [])
    eq("...rc 1", rc, 1)
    eq("...and both are named", err.strip().split("\n"),
       [GONE % "/nonexistent", GONE % "/alsogone"])
    rows, err, rc = run(s, "df /nonexistent")
    eq("one missing operand alone prints nothing", rows, [])
    eq("...rc 1", rc, 1)


def t_the_survivors_keep_their_shape_in_every_mode():
    """-h, -i, --total and --output all go through the same filter."""
    s = shell()
    for mode in ("", "-h", "-i", "-T", "--output=source,target",
                 "--output=file"):
        a = run(s, ("df %s / /boot/efi" % mode).strip())
        b = run(s, ("df %s / /nonexistent /boot/efi" % mode).strip())
        eq("%-24s same rows" % ("df " + mode), b[0], a[0])
        eq("%-24s rc 1" % ("df " + mode), b[2], 1)
        eq("%-24s rc 0 without it" % ("df " + mode), a[2], 0)


def t_the_total_covers_what_printed():
    s = shell()
    one = run(s, "df --total /")[0]
    two = run(s, "df --total / /nonexistent")[0]
    eq("the total row survives the skip", two, one)
    check("...and there is a total row", len(one) == 3, one)
    check("...with a dash under Mounted on", one[-1].endswith(" -"), one[-1])
    check("...and `total` in the first column",
          one[-1].startswith("total"), one[-1])
    # the sum is of the rows that printed, not of every filesystem
    two_fs = run(s, "df --total / /boot/efi")[0]
    size1 = int(one[1].split()[1])
    sizes2 = sum(int(r.split()[1]) for r in two_fs[1:-1])
    eq("one filesystem totals itself", int(one[-1].split()[1]), size1)
    eq("two filesystems total both", int(two_fs[-1].split()[1]), sizes2)


def t_the_total_row_under_output_file():
    s = shell()
    rows = run(s, "df --total --output=file / /boot/efi")[0]
    eq("the header", rows[0], "File")
    eq("each row carries the operand", rows[1:3], ["/", "/boot/efi"])
    eq("...and the total carries a dash", rows[3], "-")


def t_the_percentage_is_recomputed_not_copied():
    """ceil(used / (used + avail) * 100), the coreutils rule."""
    s = shell()
    rows = run(s, "df --total / /boot/efi /data")[0]
    tot = rows[-1].split()
    used, avail = int(tot[2]), int(tot[3])
    want = -(-used * 100 // (used + avail))          # ceiling
    eq("the total's Use%", tot[4], "%d%%" % want)
    check("...and it is not just the first row's",
          tot[4] != rows[1].split()[4] or want == int(
              rows[1].split()[4].rstrip("%")), (tot[4], rows[1]))


TESTS = [t_a_missing_operand_does_not_take_the_others,
         t_every_missing_operand_is_named,
         t_the_survivors_keep_their_shape_in_every_mode,
         t_the_total_covers_what_printed,
         t_the_total_row_under_output_file,
         t_the_percentage_is_recomputed_not_copied]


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
