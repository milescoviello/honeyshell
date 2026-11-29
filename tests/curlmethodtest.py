
# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
r"""Every `curl -v` on this box traced a bodyless GET.

`curl -I` traced `> GET`. `curl -d x=1` traced `> GET` with no request
body at all. `curl -X POST` traced `> GET`. And the data line carried
the whole response body, which is a read no socket performs.

Measured against curl **8.14.1-2+deb13u4**, this box's own version.

## the method

`-X` wins outright; a body makes it POST; `-I` makes it HEAD; otherwise
GET. Four cases, four methods:

```
curl -I            > HEAD /path HTTP/1.1      and NO data line at all
curl -d x=1        > POST ...                 and a body
curl -X POST       > POST ...                 and no body
curl -X PUT -d ab  > PUT ...                  and a body
```

## a request body announces itself three times

```
> Content-Length: 11
> Content-Type: application/x-www-form-urlencoded
>
} [11 bytes data]
* upload completely sent off: 11 bytes
```

and that last line **replaces** `* Request completely sent off` rather
than joining it. `-X POST` with no body prints the plain one, so the two
cases are told apart by the body, not by the method.

## the data line is the first read, not the body

Measured with range requests, which ask a real server for an exact body
length:

| body | `{ [N bytes data]` |
|---|---|
| 100 | 100 |
| 1000 | 1000 |
| 1444 | 1444 |
| 2000 | 2000 |
| 5000 | 5000 |
| 8000 and up | 1444, 2098, 2888, 3543, 4332, 4985, 10108 — whatever had landed |

One line per transfer, always. Below the threshold the whole body
arrives in one read and the line carries all of it; above it no fixed
number is right, and what is certainly wrong is the body length — a
19.5 MB payload traced `{ [19922944 bytes data]`. 4332 is the modal
value of those runs and is what this box prints above 5000 bytes.

Run from `honeypot/`.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []
URL = "http://example.com/a.bin"
SENT = "* Request completely sent off"


def brief(x, n=90):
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


def trace(s, cmd):
    s.run(cmd)
    err = "".join(s._err)
    s._err[:] = []
    return [l for l in err.split("\n") if l]


def t_the_method_is_the_one_asked_for():
    s = shell()
    for cmd, want in (("curl -svI " + URL, "HEAD"),
                      ("curl -sv -d x=1 -o /dev/null " + URL, "POST"),
                      ("curl -sv --data x=1 -o /dev/null " + URL, "POST"),
                      ("curl -sv -X POST -o /dev/null " + URL, "POST"),
                      ("curl -sv -X PUT -d ab -o /dev/null " + URL, "PUT"),
                      ("curl -sv --request DELETE -o /dev/null " + URL,
                       "DELETE"),
                      ("curl -sv -o /dev/null " + URL, "GET")):
        lines = trace(s, cmd)
        req = [l for l in lines if l.startswith("> ") and "HTTP/1.1" in l]
        eq("%-34s traces %s" % (cmd.split(URL)[0].strip()[:34], want),
           req[:1], ["> %s /a.bin HTTP/1.1" % want])


def t_a_head_has_no_data_line():
    s = shell()
    lines = trace(s, "curl -svI " + URL)
    check("no { line at all", not [l for l in lines if l.startswith("{")],
          [l for l in lines if l.startswith("{")])
    check("...and no } line either",
          not [l for l in lines if l.startswith("}")], "")
    check("...but the connection line is still there",
          any(l.startswith("* Connection #0") for l in lines), lines[-2:])
    check("...and the request was still sent off", SENT in lines, lines[-4:])


def t_a_body_announces_itself_three_times():
    s = shell()
    lines = trace(s, "curl -sv -d hello=world -o /dev/null " + URL)
    eq("the length header", [l for l in lines if l.startswith("> Content-L")],
       ["> Content-Length: 11"])
    eq("the type header", [l for l in lines if l.startswith("> Content-T")],
       ["> Content-Type: application/x-www-form-urlencoded"])
    eq("the } line", [l for l in lines if l.startswith("}")],
       ["} [11 bytes data]"])
    eq("the upload line",
       [l for l in lines if l.startswith("* upload")],
       ["* upload completely sent off: 11 bytes"])
    check("...which REPLACES the request line", SENT not in lines,
          [l for l in lines if "sent off" in l])
    # order: the } line sits between the blank request line and the
    # first response header
    # Guarded, so a build with no } line reports the ordering check
    # instead of taking the run down with a ValueError.
    i_blank = lines.index("> ") if "> " in lines else -1
    i_body = (lines.index("} [11 bytes data]")
              if "} [11 bytes data]" in lines else -1)
    i_resp = min([i for i, l in enumerate(lines) if l.startswith("< ")]
                 or [-1])
    check("the body is traced after the headers and before the response",
          -1 not in (i_blank, i_body, i_resp)
          and i_blank < i_body < i_resp, (i_blank, i_body, i_resp))


def t_a_method_without_a_body_keeps_the_plain_line():
    s = shell()
    lines = trace(s, "curl -sv -X POST -o /dev/null " + URL)
    check("-X POST alone sends no body",
          not [l for l in lines if l.startswith("}")], lines)
    check("...and prints the plain sent-off line", SENT in lines, lines)
    check("...with no Content-Length",
          not [l for l in lines if l.startswith("> Content-")], lines)


def t_the_data_line_is_a_read_not_a_body():
    s = shell()
    # the box's own small page: a body under the threshold comes whole
    lines = trace(s, "curl -sv http://127.0.0.1/robots.txt")
    clen = [l for l in lines if l.lower().startswith("< content-length")]
    data = [l for l in lines if l.startswith("{")]
    eq("one data line", len(data), 1)
    if clen and data:
        n = int(clen[0].split(":")[1].strip())
        check("a small body arrives whole", "[%d bytes data]" % n in data[0],
              (n, data[0]))
        check("...and that body really is under the threshold", n <= 5000, n)
    # a large one does not
    lines = trace(s, "curl -sv -o /dev/null " + URL)
    clen = [l for l in lines if l.lower().startswith("< content-length")]
    data = [l for l in lines if l.startswith("{")]
    eq("one data line for the big body too", len(data), 1)
    if clen and data:
        n = int(clen[0].split(":")[1].strip())
        check("the big body really is over the threshold", n > 5000, n)
        check("...and the line does NOT carry it",
              "[%d bytes data]" % n not in data[0], (n, data[0]))
        eq("...it carries the modal first read", data[0],
           "{ [4332 bytes data]")


TESTS = [t_the_method_is_the_one_asked_for,
         t_a_head_has_no_data_line,
         t_a_body_announces_itself_three_times,
         t_a_method_without_a_body_keeps_the_plain_line,
         t_the_data_line_is_a_read_not_a_body]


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
