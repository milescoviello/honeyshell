#!/usr/bin/env python3
"""Five of tar's flags were parsed and then ignored.

`tar` is how a kit arrives and how loot leaves, and the flags that shape
what goes into an archive did nothing:

    tar cf out.tar --exclude=b/sub b     archived b/sub anyway
    tar cf out.tar -X /tmp/ex.txt b      archived /tmp/ex.txt as a MEMBER,
                                         and announced it with
                                         "Removing leading `/' from
                                         member names"
    tar cf out.tar --exclude-from=F b    ignored outright
    tar cf out.tar --one-file-system b   byte-identical to without it
    tar cvf out.tar b                    printed nothing at all

`--exclude` was parsed into a list that only the EXTRACT path consulted,
so the one direction anyone excludes in -- keeping something out of an
archive they are about to carry off -- was the direction it did not
work. `-X` was not parsed at all, so its argument became an operand.

And a sixth, found while fixing them: with `-C`, a directory's metadata
was looked up relative to the shell's cwd rather than the -C directory,
so

    cd /root; tar cf x.tar -C /opt m

archived a 0700 directory as **drwxr-xr-x**. Preserving mode is what tar
is for.

## measured

GNU tar 1.35 in debian:trixie, with a tmpfs mounted inside the tree so
there was a real boundary to cross:

```
tar cvf /tmp/a.tar b          members on STDOUT, directories with their
                              trailing slash:  b/  b/f1  b/sub/  b/sub/f2
tar cvf - b                   the listing moves to STDERR, because the
                              archive is on stdout
tar xvf /tmp/a.tar            the same names on STDOUT, b/ and b/sub/
                              WITH the slash
--exclude='b/sub'             b/ b/f1            (the directory entry is
                              gone too, not just its contents)
--exclude='f1'                b/ b/sub/ b/sub/f2 (unanchored: the pattern
                              matches any trailing part of the name)
-X FILE                       identical to --exclude-from=FILE
--one-file-system             base/ base/f1 base/mnt/ base/sub/
                              base/sub/f2 -- the mount point DIRECTORY is
                              archived, with the mounted filesystem's own
                              mode (drwxrwxrwt for a tmpfs), and nothing
                              under it
--one-file-system -v          adds, on stderr:
                              tar: base/mnt/: file is on a different
                              filesystem; not dumped
```

Nothing on stderr for the skip without `-v`, which is why the flag could
be ignored for so long without anything saying so.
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


def brief(x, n=96):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-54s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 44),
                                                 brief(got, 44)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    s.run("mkdir -p /opt/b/sub")
    s.run("echo top > /opt/b/f1")
    s.run("echo sub > /opt/b/sub/f2")
    s.run("printf 'b/sub\\n' > /tmp/ex.txt")
    s.run("mkdir -p /opt/m/sub")
    s.run("echo x > /opt/m/f")
    s.run("chmod 700 /opt/m")
    s.run("chmod 600 /opt/m/f")
    s._err[:] = []
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return out, err, s.last_rc


def members(s, archive):
    return [l for l in run(s, "tar tf %s" % archive)[0].split("\n") if l]


def t_exclude_applies_to_create():
    s = shell()
    for i, flag in enumerate(("--exclude=b/sub", "--exclude-from=/tmp/ex.txt",
                              "-X /tmp/ex.txt")):
        arc = "/tmp/ex%d.tar" % i
        out, err, rc = run(s, "tar cf %s %s -C /opt b" % (arc, flag))
        eq("%-28s exits 0" % flag, rc, 0)
        eq("%-28s says nothing" % flag, (out, err), ("", ""))
        eq("%-28s keeps b/sub out entirely" % flag, members(s, arc),
           ["b/", "b/f1"])


def t_a_pattern_is_not_anchored():
    s = shell()
    run(s, "tar cf /tmp/u.tar --exclude=f1 -C /opt b")
    eq("--exclude=f1 matches b/f1", members(s, "/tmp/u.tar"),
       ["b/", "b/sub/", "b/sub/f2"])
    run(s, "tar cf /tmp/u2.tar --exclude=sub -C /opt b")
    eq("--exclude=sub takes the directory and its contents",
       members(s, "/tmp/u2.tar"), ["b/", "b/f1"])
    # and a pattern that matches nothing changes nothing
    run(s, "tar cf /tmp/u3.tar --exclude=nomatch -C /opt b")
    eq("a pattern that matches nothing excludes nothing",
       members(s, "/tmp/u3.tar"), ["b/", "b/f1", "b/sub/", "b/sub/f2"])


def t_dash_X_consumes_its_argument():
    s = shell()
    out, err, rc = run(s, "tar cf /tmp/xa.tar -X /tmp/ex.txt -C /opt b")
    check("no 'Removing leading /' warning", "Removing leading" not in err,
          err)
    check("the exclude file is not a member",
          not any("ex.txt" in m for m in members(s, "/tmp/xa.tar")),
          members(s, "/tmp/xa.tar"))
    # the clustered form hands its argument to the right letter
    out, err, rc = run(s, "tar -cXf /tmp/ex.txt /tmp/xb.tar -C /opt b")
    eq("-cXf takes ex.txt for X and the archive for f", rc, 0)
    eq("...and excludes what the file says", members(s, "/tmp/xb.tar"),
       ["b/", "b/f1"])


def t_one_file_system_stops_at_the_mount():
    s = shell()
    plain = "/tmp/w-plain.tar"
    pruned = "/tmp/w-xdev.tar"
    run(s, "tar cf %s -C / boot" % plain)
    out, err, rc = run(s, "tar cf %s --one-file-system -C / boot" % pruned)
    eq("it exits 0", rc, 0)
    eq("...and says nothing without -v", (out, err), ("", ""))
    p_all, p_xdev = members(s, plain), members(s, pruned)
    check("/boot/efi is another filesystem",
          run(s, "stat -c '%d' /boot")[0].strip()
          != run(s, "stat -c '%d' /boot/efi")[0].strip(),
          (run(s, "stat -c '%d' /boot")[0], run(s, "stat -c '%d' /boot/efi")[0]))
    eq("the mount point directory is archived", "boot/efi/" in p_xdev, True)
    eq("...and nothing under it",
       [m for m in p_xdev if m.startswith("boot/efi/")], ["boot/efi/"])
    check("...where without the flag there is plenty",
          len([m for m in p_all if m.startswith("boot/efi/")]) > 5,
          [m for m in p_all if m.startswith("boot/efi/")][:4])
    check("the two archives differ", p_all != p_xdev,
          (len(p_all), len(p_xdev)))
    # a directory on the root filesystem whose name merely contains "efi"
    # is not touched
    check("boot/grub/x86_64-efi/ survives", "boot/grub/x86_64-efi/" in p_xdev,
          [m for m in p_xdev if "grub" in m][:4])
    # and the warning appears under -v, naming the member
    out, err, rc = run(s, "tar cvf /tmp/w-v.tar --one-file-system -C / boot")
    eq("-v names the skipped mount on stderr", err.strip(),
       "tar: boot/efi/: file is on a different filesystem; not dumped")
    check("...while the listing is on stdout", out.startswith("boot/\n"),
          out[:40])


def t_create_with_v_lists_its_members():
    s = shell()
    out, err, rc = run(s, "tar cvf /tmp/v1.tar -C /opt b")
    eq("the listing is on stdout, with the directory slashes",
       [l for l in out.split("\n") if l], ["b/", "b/f1", "b/sub/", "b/sub/f2"])
    eq("...and nothing on stderr", err, "")
    out, err, rc = run(s, "tar cf /tmp/v2.tar -C /opt b")
    eq("without -v there is no listing", out, "")
    # when the archive IS stdout the listing moves to stderr
    out, err, rc = run(s, "tar cvf - -C /opt b > /tmp/stdout.tar")
    eq("the listing moves to stderr", [l for l in err.split("\n") if l],
       ["b/", "b/f1", "b/sub/", "b/sub/f2"])
    eq("...and the archive is the stdout bytes",
       members(s, "/tmp/stdout.tar"),
       ["b/", "b/f1", "b/sub/", "b/sub/f2"])


def t_extract_with_v_prints_the_stored_names():
    s = shell()
    run(s, "tar cf /tmp/e.tar -C /opt b")
    run(s, "mkdir -p /tmp/out")
    out, err, rc = run(s, "tar xvf /tmp/e.tar -C /tmp/out")
    eq("a directory member keeps its slash",
       [l for l in out.split("\n") if l], ["b/", "b/f1", "b/sub/", "b/sub/f2"])
    eq("...and it is the same spelling tv prints",
       [l.split()[-1] for l in run(s, "tar tvf /tmp/e.tar")[0].split("\n")
        if l], ["b/", "b/f1", "b/sub/", "b/sub/f2"])
    eq("the files really landed",
       sorted(run(s, "find /tmp/out -type f")[0].split()),
       ["/tmp/out/b/f1", "/tmp/out/b/sub/f2"])


def t_dash_C_does_not_lose_the_metadata():
    s = shell()
    eq("the source directory is 0700",
       run(s, "stat -c '%a' /opt/m")[0].strip(), "700")
    run(s, "tar cf /tmp/m.tar -C /opt m")
    rows = [l.split() for l in run(s, "tar tvf /tmp/m.tar")[0].split("\n") if l]
    got = dict((r[-1], r[0]) for r in rows)
    eq("the archived directory keeps its mode", got.get("m/"), "drwx------")
    eq("...and the file keeps its own", got.get("m/f"), "-rw-------")
    eq("...and an untouched subdirectory is still 0755", got.get("m/sub/"),
       "drwxr-xr-x")
    # extracting it back gives the same modes
    run(s, "mkdir -p /tmp/back && tar xf /tmp/m.tar -C /tmp/back")
    eq("extraction restores the directory mode",
       run(s, "stat -c '%a' /tmp/back/m")[0].strip(), "700")
    eq("...and the file mode",
       run(s, "stat -c '%a' /tmp/back/m/f")[0].strip(), "600")


TESTS = [t_exclude_applies_to_create,
         t_a_pattern_is_not_anchored,
         t_dash_X_consumes_its_argument,
         t_one_file_system_stops_at_the_mount,
         t_create_with_v_lists_its_members,
         t_extract_with_v_prints_the_stored_names,
         t_dash_C_does_not_lose_the_metadata]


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
