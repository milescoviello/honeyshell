r"""`mkswap` reported the file, not the swap area, and dropped two flags.

```
ours:        Setting up swapspace version 1, size = 4M (4194304 bytes)
util-linux:  Setting up swapspace version 1, size = 4 MiB (4190208 bytes)
```

Three things in one line. The byte count is the **usable area**: one page
of header comes off the top and the rest is whole pages, so a 4 MiB file
is 1,024 pages and 1,023 of them are swap. The suffix is util-linux's
*3-letter* form with a space, not the 1-letter form `lsblk` and `swapon`
use -- one function, two faces, and this box used the wrong face. And
`size =` is the only part that was right.

Beside it, `-L` and `-U` were accepted and discarded: `mkswap -L swap1`
printed `no label` and `-U <uuid>` printed a different uuid. The label
truncates at **fifteen** characters, measured by handing it sixteen.

Two warnings on stderr, rc still 0, permissions first:

```
mkswap: sw: insecure permissions 0644, fix with: chmod 0600 sw
mkswap: sw: warning: wiping old swap signature.
```

Neither existed. The first one is on the ordinary path -- a swapfile
made with `dd` or `fallocate` is 0644 until someone chmods it -- and the
second is what a second `mkswap` on the same file says.

## the version was settled by running both

This box claims util-linux **2.41-5** (dpkg, `mount -V`, `mkswap
--version` and `apt policy` all agree), and debian:trixie now ships
**2.41.5-0+deb13u1**. Those are different upstream versions, not just
different revisions, so the newer binary could not settle anything on
its own. `util-linux_2.41-5_amd64.deb` came off snapshot.debian.org and
both were run side by side over 1 MiB, 4 MiB, 100 MiB and 2 GiB: every
line identical, including the two warnings and the fifteen-character
truncation.

| file | printed |
|---|---|
| 1 MiB | `size = 1020 KiB (1044480 bytes)` |
| 4 MiB | `size = 4 MiB (4190208 bytes)` |
| 10 MiB | `size = 10 MiB (10481664 bytes)` |
| 100 MiB | `size = 100 MiB (104853504 bytes)` |
| 1000 MiB | `size = 1000 MiB (1048571904 bytes)` |
| 2048 MiB | `size = 2 GiB (2147479552 bytes)` |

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

# file size in bytes -> the line util-linux 2.41-5 and 2.41.5 both print
SIZES = [
    (1 << 20, "size = 1020 KiB (1044480 bytes)"),
    (4 << 20, "size = 4 MiB (4190208 bytes)"),
    (10 << 20, "size = 10 MiB (10481664 bytes)"),
    (100 << 20, "size = 100 MiB (104853504 bytes)"),
    (1000 << 20, "size = 1000 MiB (1048571904 bytes)"),
    (2048 << 20, "size = 2 GiB (2147479552 bytes)"),
]
# the same humaniser, both faces, from the same measurements
HUMAN = [(1044480, "1020K", "1020 KiB"), (4190208, "4M", "4 MiB"),
         (5238784, "5M", "5 MiB"), (1040384, "1016K", "1016 KiB"),
         (2147479552, "2G", "2 GiB")]


def brief(x, n=92):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 44),
                                                 brief(got, 44)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return out, err, s.last_rc


def t_the_bytes_are_the_swap_area_not_the_file():
    s = shell()
    for size, want in SIZES:
        run(s, "rm -f /tmp/sw; fallocate -l %d /tmp/sw; chmod 600 /tmp/sw"
            % size)      # rm clears the signature, so stderr stays empty
        out, err, rc = run(s, "mkswap /tmp/sw")
        eq("%9d bytes of file" % size, out.split("\n")[0],
           "Setting up swapspace version 1, " + want)
        eq("...rc" % (), rc, 0)
        eq("...and nothing on stderr", err, "")
        # the arithmetic, stated twice so neither can drift alone
        usable = (size // 4096 - 1) * 4096
        check("...the number is (pages - 1) * 4096",
              "(%d bytes)" % usable in out, out[:70])


def t_the_two_faces_of_one_humaniser():
    """lsblk's suffix and mkswap's, same rounding."""
    for n, short, long_ in HUMAN:
        eq("%d short" % n, fs.Shell._ul_human(n), short)
        eq("%d long" % n, fs.Shell._ul_human(n, True), long_)


def t_label_and_uuid_arrive():
    s = shell()
    run(s, "rm -f /tmp/sw; fallocate -l 4M /tmp/sw; chmod 600 /tmp/sw")
    plain = run(s, "mkswap /tmp/sw")[0]
    check("without a label it says so", "no label, UUID=" in plain, plain)
    for spelling in ("-L lbl", "--label=lbl"):
        out = run(s, "mkswap %s /tmp/sw" % spelling)[0]
        check("%s names it" % spelling,
              "LABEL=lbl, UUID=" in out, out.split("\n")[1:2])
    out = run(s, "mkswap -L 1234567890123456 /tmp/sw")[0]
    check("a sixteen-character label is cut to fifteen",
          "LABEL=123456789012345," in out, out.split("\n")[1:2])
    u = "11111111-2222-3333-4444-555555555555"
    for spelling in ("-U " + u, "--uuid=" + u):
        out = run(s, "mkswap %s /tmp/sw" % spelling)[0]
        check("%s is the uuid printed" % spelling.split()[0],
              "UUID=" + u in out, out.split("\n")[1:2])
    # and the two together
    out = run(s, "mkswap -L both -U %s /tmp/sw" % u)[0]
    eq("both at once", out.split("\n")[1], "LABEL=both, UUID=" + u)


def t_the_warnings_nobody_printed():
    s = shell()
    # dd and fallocate both leave 0644, which is the ordinary path
    run(s, "rm -f /tmp/sw; fallocate -l 4M /tmp/sw")
    out, err, rc = run(s, "mkswap /tmp/sw")
    eq("an 0644 swapfile warns", err.strip(),
       "mkswap: /tmp/sw: insecure permissions 0644, fix with: "
       "chmod 0600 /tmp/sw")
    eq("...and still succeeds", rc, 0)
    check("...and still prints its two lines",
          len(out.rstrip("\n").split("\n")) == 2, out)
    # second time over the same file
    run(s, "chmod 600 /tmp/sw")
    out, err, rc = run(s, "mkswap /tmp/sw")
    eq("a second mkswap says it is wiping the old signature", err.strip(),
       "mkswap: /tmp/sw: warning: wiping old swap signature.")
    eq("...rc 0", rc, 0)
    # both at once, permissions first
    run(s, "chmod 644 /tmp/sw")
    err = run(s, "mkswap /tmp/sw")[1].strip().split("\n")
    eq("both warnings, permissions first", len(err), 2)
    check("...in that order",
          "insecure permissions" in err[0] and "wiping old" in err[1], err)


def t_the_signature_dies_with_the_bytes():
    """The warning is only right if the state behind it is.

    `swap_formatted` was a set of paths that nothing ever discarded from,
    so once the wipe warning existed it fired on files that had just been
    created. Measured against util-linux 2.41-5: a second `mkswap` warns,
    and rm-then-recreate and truncate-then-refill both warn about
    nothing, because the signature lives in the first page.
    """
    s = shell()
    run(s, "fallocate -l 4M /tmp/sw; chmod 600 /tmp/sw")
    eq("the first mkswap is quiet", run(s, "mkswap /tmp/sw")[1], "")
    check("the second warns",
          "wiping old swap signature" in run(s, "mkswap /tmp/sw")[1], "")
    run(s, "rm -f /tmp/sw; fallocate -l 4M /tmp/sw; chmod 600 /tmp/sw")
    eq("a recreated file is a new file", run(s, "mkswap /tmp/sw")[1], "")
    run(s, "truncate -s 0 /tmp/sw; fallocate -l 4M /tmp/sw; "
        "chmod 600 /tmp/sw")
    eq("...and so is a truncated one", run(s, "mkswap /tmp/sw")[1], "")
    # the directory form, which pops its victims down a different branch
    run(s, "mkdir -p /tmp/d; fallocate -l 4M /tmp/d/sw; chmod 600 /tmp/d/sw")
    run(s, "mkswap /tmp/d/sw")
    run(s, "rm -rf /tmp/d; mkdir -p /tmp/d; fallocate -l 4M /tmp/d/sw; "
        "chmod 600 /tmp/d/sw")
    eq("rm -rf takes the signature with the directory",
       run(s, "mkswap /tmp/d/sw")[1], "")


def t_the_refusals_still_refuse():
    s = shell()
    run(s, "rm -f /tmp/tiny; fallocate -l 4096 /tmp/tiny")
    out, err, rc = run(s, "mkswap /tmp/tiny")
    eq("a file under 40 KiB is refused", err.strip(),
       "mkswap: error: swap area needs to be at least 40 KiB")
    eq("...rc 1", rc, 1)
    eq("...and prints nothing", out, "")
    out, err, rc = run(s, "mkswap /nosuch")
    eq("a missing file is refused", err.strip(),
       "mkswap: cannot open /nosuch: No such file or directory")
    eq("...rc 1", rc, 1)
    out, err, rc = run(s, "mkswap")
    eq("no argument is bad usage", rc, 1)
    check("...with the hint", "Try 'mkswap --help'" in err, err)


def t_the_other_callers_kept_the_short_suffix():
    """One primitive, and the readers that must not change."""
    s = shell()
    run(s, "rm -f /tmp/sw; fallocate -l 4M /tmp/sw; chmod 600 /tmp/sw; "
        "mkswap /tmp/sw")
    out = run(s, "swapon --show")[0] + run(s, "lsblk")[0]
    check("swapon and lsblk still use the 1-letter form",
          " MiB" not in out and " GiB" not in out, out[:120])


TESTS = [t_the_bytes_are_the_swap_area_not_the_file,
         t_the_signature_dies_with_the_bytes,
         t_the_two_faces_of_one_humaniser,
         t_label_and_uuid_arrive,
         t_the_warnings_nobody_printed,
         t_the_refusals_still_refuse,
         t_the_other_callers_kept_the_short_suffix]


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
