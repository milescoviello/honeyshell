
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""df had three renderers and only one of them had learned.

An attacker can make a mount, and the name is theirs to choose:

    mount -t tmpfs a-source-name-far-longer-than-fourteen /mnt/x

`df -h` on it is correct -- the source column grows to fit. `df -i` on
the same mount is not:

    Filesystem        Inodes IUsed     IFree IUse% Mounted on
    a-source-name-far-longer-than-fourteen 132101881     1 132101880    1% /mnt/x

One command, two subcommands, opposite behaviour. `-i` is an early-return
branch of its own that lays the source column out with a literal
`"%-14s"`, and it was written before the main path learned to size
columns to content. coreutils has one table: 14 is a floor, not a width.

The same branch never learned two flags either. Measured in a
debian:trixie container against coreutils 9.7 -- the guest's own version:

    df -iT /mnt/b      Filesystem     Type   Inodes IUsed   IFree IUse% ...
    df -ih /mnt/b      Filesystem     Inodes IUsed IFree IUse% ...
                       shortfs          4.0M     1  4.0M    1% /mnt/b

Ours ignored both: `-T` added no Type column and `-h` printed raw counts.

## the third renderer

`--output=` is a renderer of its own, and it has the opposite half of the
same bug -- no 14-character floor at all, so a short source gives a
narrow column where coreutils pads:

    coreutils   Filesystem     Mounted on
    ours        Filesystem Mounted on

And it keeps the block header under `-h`, so the header and the value in
one cell describe different units:

    Filesystem                             1K-blocks
    a-source-name-far-longer-than-fourteen      1.0M

The main path has said `Size` under `-h` for a long time. Three
renderers, one table, and the lesson learned in only one of them.

## --total

Accepted and silently ignored. coreutils adds a row whose source is
`total`, whose target is `-`, and whose figures are the columns summed:

    Filesystem                             1K-blocks  Used Available Use% Mounted on
    a-source-name-far-longer-than-fourteen  16395728     0  16395728   0% /mnt/a
    shortfs                                 16395728     0  16395728   0% /mnt/b
    total                                   32791456     0  32791456   0% -

It works with -i and -h too, summing whichever columns are on show.

Run from `honeypot/`, or on the guest.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

LONG = "a-source-name-far-longer-than-fourteen"       # 38 characters
HUMAN = re.compile(r"^\d+(\.\d)?[KMGTP]?$")


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    s.run("mkdir -p /mnt/x")
    s.run("mount -t tmpfs %s /mnt/x" % LONG)
    s._err.clear()
    return s


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-46s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 46),
                                                 brief(got, 46)))


def rows(s, cmd):
    o = s.run(cmd) or ""
    o += "".join(s._err)
    s._err.clear()
    return [ln for ln in o.rstrip("\n").split("\n") if ln]


def aligned(name, lines):
    """Header and rows agree about column two.

    A left-aligned column shares its START with the header label and a
    right-aligned one shares its END, so accept either -- what is being
    tested is that the row and the header are describing the same table
    at all. In the broken output neither holds: the 38-character source
    overran a 14-wide column and pushed everything right.
    """
    head = lines[0]
    tok = head.split()[1]
    h_start = head.index(tok)
    h_end = h_start + len(tok)
    bad = []
    for ln in lines[1:]:
        f = ln.split()[1]
        start = ln.index(f, len(ln.split()[0]))
        if start != h_start and start + len(f) != h_end:
            bad.append(ln[:h_end + 4])
    check(name, not bad, bad[:2])


# -- -i is the same table ------------------------------------------------

def t_df_i_grows_its_source_column_like_df_h_does():
    s = shell()
    h = rows(s, "df -h /mnt/x")
    i = rows(s, "df -i /mnt/x")
    check("df -h fits the long name", h[1].startswith(LONG + " "), h[1][:50])
    check("df -i fits it too", i[1].startswith(LONG + " "), i[1][:50])
    aligned("every df -i row starts column two under the header", i)


def src_width(lines):
    """Where the source column ends, read off the data row rather than
    the header: the second header may be right-aligned in a wider column
    and so does not start where the column does."""
    row = lines[1]
    src = row.split()[0]
    i = len(src)
    while i < len(row) and row[i] == " ":
        i += 1
    return i - 1            # the column, not counting the separator


def t_fourteen_is_a_floor_not_a_width():
    """Read off --output=source,target, where both columns are
    left-aligned and the width is unambiguous: a nine-character source
    still pads to fourteen, a 38-character one makes the column 38."""
    s = shell()
    for path, want in (("/", 14), ("/mnt/x", len(LONG))):
        line = rows(s, "df --output=source,target %s" % path)[0]
        eq("source column for %s" % path,
           line.index("Mounted on") - 1, want)


def t_every_renderer_lines_its_rows_up():
    s = shell()
    for cmd in ("df -h /mnt/x", "df -i /mnt/x", "df -iT /mnt/x",
                "df --output=source,target /mnt/x",
                "df -h /", "df -i /"):
        aligned("%-34s rows sit under the header" % cmd, rows(s, cmd))


def t_df_iT_has_a_type_column():
    s = shell()
    r = rows(s, "df -iT /mnt/x")
    check("the header names Type", "Type" in r[0].split(), r[0][:60])
    if "Type" in r[0].split():
        check("and the row carries the filesystem type",
              "tmpfs" in r[1].split(), r[1][:70])
        eq("Type sits between Filesystem and Inodes",
           [c for c in r[0].split() if c in ("Filesystem", "Type", "Inodes")],
           ["Filesystem", "Type", "Inodes"])


def t_df_ih_is_human_readable():
    s = shell()
    raw = rows(s, "df -i /mnt/x")[1].split()[1]
    hum = rows(s, "df -ih /mnt/x")[1].split()[1]
    check("the raw count is a plain number", raw.isdigit(), raw)
    check("-h shortens it", hum != raw and HUMAN.match(hum), hum)
    check("...and it is not just the same digits", not hum.isdigit() or
          len(hum) < len(raw), "%s -> %s" % (raw, hum))


# -- --output is the same table too --------------------------------------

def t_output_h_says_Size_not_1K_blocks():
    """The header and the value in one cell described different units."""
    s = shell()
    head, row = rows(s, "df -h --output=source,size /mnt/x")[:2]
    eq("the header is Size", head.split()[-1], "Size")
    check("and the value is human", HUMAN.match(row.split()[-1]),
          row.split()[-1])
    head, _ = rows(s, "df --output=source,size /mnt/x")[:2]
    eq("without -h it is the block header", head.split()[-1], "1K-blocks")
    head, _ = rows(s, "df -B1 --output=source,size /mnt/x")[:2]
    eq("and -B1 says bytes", head.split()[-1], "1B-blocks")


# -- --total -------------------------------------------------------------

def t_total_adds_a_row_that_sums():
    s = shell()
    r = rows(s, "df --total /")
    check("there is a total row", any(ln.startswith("total") for ln in r),
          r[-1][:60])
    tot = [ln for ln in r if ln.startswith("total")]
    if not tot:
        return
    eq("its mount point is a dash", tot[0].split()[-1], "-")
    body = [ln for ln in r[1:] if not ln.startswith("total")]
    want = sum(int(ln.split()[1]) for ln in body)
    eq("and its size is the sum", int(tot[0].split()[1]), want)


def t_total_works_with_i_and_h():
    s = shell()
    for cmd, col in (("df -i --total /", 1), ("df -h --total /", 1)):
        r = rows(s, cmd)
        check("%s has a total row" % cmd,
              any(ln.startswith("total") for ln in r), r[-1][:50])
        tot = [ln for ln in r if ln.startswith("total")]
        if tot:
            eq("%s total ends in a dash" % cmd, tot[0].split()[-1], "-")


def t_the_three_renderers_agree_about_one_mount():
    """The point of the sweep: the same filesystem, three ways of asking."""
    s = shell()
    for cmd in ("df -h /mnt/x", "df -i /mnt/x",
                "df --output=source,target /mnt/x"):
        r = rows(s, cmd)
        check("%-34s puts the name in column one" % cmd,
              r[1].startswith(LONG + " "), r[1][:48])
        aligned("%-34s and the rest under the header" % cmd, r)


def t_a_filesystem_without_inodes_shows_one_dash():
    """vfat: three zeroes and a dash, and the dash is in IUse% alone.

    The deleted `df -i` branch put a dash in every inode column, and
    disktest had frozen that. The guest's own /dev/sda15 says otherwise:

        /dev/sda15          0     0     0     - /boot/efi
    """
    s = shell()
    r = rows(s, "df -i /boot/efi")
    check("there is a vfat row", len(r) > 1, r)
    if len(r) > 1:
        eq("three zeroes and one dash", r[1].split()[1:5],
           ["0", "0", "0", "-"])
    r = rows(s, "df --output=source,itotal,ipcent /boot/efi")
    if len(r) > 1:
        eq("and --output agrees", r[1].split()[1:3], ["0", "-"])


TESTS = [t_df_i_grows_its_source_column_like_df_h_does,
         t_a_filesystem_without_inodes_shows_one_dash,
         t_fourteen_is_a_floor_not_a_width,
         t_every_renderer_lines_its_rows_up,
         t_df_iT_has_a_type_column,
         t_df_ih_is_human_readable,
         t_output_h_says_Size_not_1K_blocks,
         t_total_adds_a_row_that_sums,
         t_total_works_with_i_and_h,
         t_the_three_renderers_agree_about_one_mount]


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
