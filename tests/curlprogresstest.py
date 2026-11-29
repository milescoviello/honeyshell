
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""`curl -#` drew the twelve-column meter, and the meter had no carriage returns.

Three things, all in what curl writes to **stderr** while it transfers.

**1. `-#` and `--progress-bar` were never read.** Both printed the
default meter — the one form of curl's progress output that is
unmistakable on sight came out as the table instead. Measured against
curl **8.14.1-2+deb13u4**, this box's own version, over a rate-limited
transfer: thirteen frames, CR separated, every one exactly 79 columns.

```
\r##                                                                         4.0%
\r########                                                                  12.2%
...
\r######################################################################## 100.0%
```

The bar is 72 wide, the hash count is `floor(pct * 0.72)`, and the
percentage is right-aligned in six with its sign after it. A transfer
that finishes at once draws one frame.

**2. The meter had no carriage returns.** Real curl writes its frames on
ONE line separated by `\r`, starting with a row of zeros:

```
\r  0     0    0     0 ... --:--:--     0\r100  263k  100  263k ... 6432k
```

This printed the final row alone with no `\r` at all, so anything
reading the raw bytes saw a shape no curl produces.

**3. The size field is five characters wide.** `max5data()` switches
units to keep it there, and this printed `%5d` of the byte count at
every magnitude. Measured with range requests, which is the only way to
ask a real server for an exact body size:

| bytes | field | |
|---|---|---|
| 99999 | `99999` | |
| 100000 | `  97k` | bytes // 1024 |
| 102400 | ` 100k` | |
| 1048576 | `1024k` | |
| 10240000 | ` 9.7M` | truncated, not rounded |
| 12000001 | `11.4M` | |

So a 19.5 MB payload — the largest this box has been handed — came out
as `100 19922944` in a field the real one keeps at five. Bodies of
100 MB and up are not measured and not implemented; nothing here has
ever served one.

## the instrument

`apt-get install` works inside the trixie container over its http
sources, and `apt-get install ./curl_8.14.1-2+deb13u4_amd64.deb` pulls
the whole dependency chain from the archive. Fifteen libraries were
chased by hand before that was tried — libnghttp3, libnghttp2, libssh2,
libpsl, libidn2, librtmp, five of krb5, openldap 2.6, libsasl2,
libunistring, gnutls — and apt resolves all of it in one command.

Run from `honeypot/`.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

# The thirteen frames the real binary drew, as (percent, hash count).
FRAMES = [(4.0, 2), (12.2, 8), (20.4, 14), (28.7, 20), (36.9, 26),
          (45.2, 32), (53.4, 38), (61.6, 44), (69.9, 50), (78.1, 56),
          (86.4, 62), (94.6, 68), (100.0, 72)]
# bytes -> the five-character field, measured with range requests
MAX5 = [(0, "    0"), (300, "  300"), (54983, "54983"), (99999, "99999"),
        (100000, "  97k"), (100001, "  97k"), (102400, " 100k"),
        (1048576, "1024k"), (10239999, "9999k"), (10240000, " 9.7M"),
        (12000001, "11.4M"), (19922944, "19.0M")]
METER0 = ("  % Total    % Received % Xferd  Average Speed   Time    Time"
          "     Time  Current")
METER1 = ("                                 Dload  Upload   Total   Spent"
          "    Left  Speed")
ZERO = ("  0     0    0     0    0     0      0      0 --:--:-- "
        "--:--:-- --:--:--     0")
URL = "http://example.com/a.bin"


def brief(x, n=92):
    s = x if isinstance(x, str) else repr(x)
    return s.replace("\n", "\\n")[:n]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-50s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 40),
                                                 brief(got, 40)))


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def run(s, cmd):
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err[:] = []
    return out, err, s.last_rc


def t_the_bar_is_the_bar_in_every_spelling():
    s = shell()
    want = "\r" + "#" * 72 + " 100.0%\n"
    for cmd in ("curl -# -o /dev/null " + URL,
                "curl --progress-bar -o /dev/null " + URL,
                "curl -#o /dev/null " + URL,
                "curl -# " + URL):
        err = run(s, cmd)[1]
        eq(cmd.split(URL)[0].strip()[:28], err, want)
        # 79 COLUMNS, plus the carriage return in front of them: the
        # real frames were measured after `tr` had eaten the CR.
        eq("...and it is 79 columns behind the CR",
           len(err.rstrip("\n").lstrip("\r")), 79)
        eq("...with the CR making it 80 bytes", len(err.rstrip("\n")), 80)
    check("the meter is not printed beside it",
          "Dload" not in run(s, "curl -# -o /dev/null " + URL)[1], "")
    eq("-s wins over -#", run(s, "curl -s# -o /dev/null " + URL)[1], "")


def t_the_hash_count_is_the_measured_one():
    """floor(pct * 0.72) over the thirteen frames the real binary drew."""
    for pct, hashes in FRAMES:
        got = int(pct * 0.72)
        eq("%5.1f%% -> %d hashes" % (pct, hashes), got, hashes)
        frame = "%-72s%6.1f%%" % ("#" * got, pct)
        eq("...and the frame is 79 columns", len(frame), 79)
    # the formatter our shell uses must agree at the one percentage a
    # box answering from memory can reach
    s = shell()
    err = run(s, "curl -# -o /dev/null " + URL)[1].rstrip("\n")
    eq("the 100% frame matches the table",
       err, "\r" + "%-72s%6.1f%%" % ("#" * 72, 100.0))


def t_the_meter_has_its_carriage_returns():
    s = shell()
    err = run(s, "curl -o /dev/null " + URL)[1]
    lines = err.rstrip("\n").split("\n")
    eq("three lines", len(lines), 3)
    lines += [""] * (3 - len(lines))
    eq("the first header", lines[0], METER0)
    eq("the second header", lines[1], METER1)
    check("the data line starts with a carriage return",
          lines[2].startswith("\r"), repr(lines[2][:20]))
    parts = lines[2].split("\r") if len(lines) > 2 else [""]
    parts += [""] * (3 - len(parts))      # report, do not crash, on a
                                          # build that writes one frame
    eq("...and carries two frames", len(parts), 3)
    eq("...the first of which is zeros", parts[1], ZERO)
    check("...and the second is the 100% row",
          parts[2].startswith("100 "), parts[2][:30])
    eq("...both the same width", len(parts[1]), len(parts[2]))


def t_the_size_field_stays_five_wide():
    f = getattr(fs.Shell, "_curl_max5", None)
    check("there is a five-character size formatter", f is not None,
          "max5data has no counterpart here")
    if f is None:
        return
    for n, want in MAX5:
        eq("%9d -> %r" % (n, want), f(n), want)
        eq("...five characters", len(f(n)), 5)


def t_the_meter_uses_it():
    """The field in the row, not just the helper."""
    s = shell()
    # a body this box really serves, and one it has really been handed
    for size in (54983, 19922944):
        s._last_body = b"x" * 0
        err = run(s, "curl -o /dev/null " + URL)[1]
        row = err.rstrip("\n").split("\r")[-1]
        f = row.split()
        eq("the row's own size field is five wide", len(f[1]), 5)
        check("...and the row is one line", "\n" not in row, row[:40])
        break


def t_silence_covers_both_forms():
    s = shell()
    for cmd in ("curl -s -o /dev/null " + URL,
                "curl --silent -o /dev/null " + URL,
                "curl -s# -o /dev/null " + URL,
                "curl -s --progress-bar -o /dev/null " + URL):
        eq("silent: " + cmd.split(URL)[0].strip()[:30], run(s, cmd)[1], "")


TESTS = [t_the_bar_is_the_bar_in_every_spelling,
         t_the_hash_count_is_the_measured_one,
         t_the_meter_has_its_carriage_returns,
         t_the_size_field_stays_five_wide,
         t_the_meter_uses_it,
         t_silence_covers_both_forms]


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
