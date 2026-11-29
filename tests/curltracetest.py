r"""curl could not describe a transfer, and wget on the same box could.

```
$ curl -o x http://198.51.100.77:8080/b/a ; echo "[stderr was empty]"
[stderr was empty]
$ wget -t 1 http://198.51.100.77:8080/b/a
--2026-10-05 03:53:46--  http://198.51.100.77:8080/b/a
Connecting to 198.51.100.77:8080... connected.
HTTP request sent, awaiting response... 200 OK
Length: 22480 (21K) [application/octet-stream]
```

Two downloaders, one box, one operation. wget narrates it; curl said
nothing at all -- no progress meter, no `-v` trace, and `-i` dropped the
headers it was asked for and printed only the body.

The meter was not missing, it was in the wrong branch: it printed on the
body-to-stdout path and not on the `-o`/`-O` path, which is the one every
loader uses. The `-I` branch even carried the placeholder

    if not ("s" in short or "--silent" in a):
        pass

where the meter belonged.

## what was measured

Against curl 8.14.1 in a debian:trixie container -- the exact version
this box reports -- serving a local file over HTTP/1.1.

`-v`, to stderr, for a **hostname**:

    * Host testhost.example:80 was resolved.
    * IPv6: (none)
    * IPv4: 127.0.0.1
    *   Trying 127.0.0.1:80...
    * Connected to testhost.example (127.0.0.1) port 80
    * using HTTP/1.x
    > GET /b/a HTTP/1.1
    > Host: testhost.example
    > User-Agent: curl/8.14.1
    > Accept: */*
    >
    * Request completely sent off
    < HTTP/1.1 200 OK
    < <each response header>
    <
    { [N bytes data]
    * Connection #0 to host testhost.example left intact

For an **IP literal** the first three lines are absent -- there is no
lookup to narrate -- exactly as wget prints no Resolving line for one.
`Host:` carries the port only when it is not the scheme's default. The
`Trying` line has three spaces after the asterisk.

The progress meter, to stderr, on every non-silent transfer including
`-I` and `-o`:

      % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current
                                     Dload  Upload   Total   Spent    Left  Speed
    100 28650  100 28650    0     0  14325      0 --:--:-- --:--:-- --:--:-- 14325

`-s` suppresses the meter and does not suppress `-v`.

## the check that matters most

curl's trace and wget's preamble have to name the same address for the
same host. They are two commands reading one box's resolver, and a
loader that falls back from one to the other -- `curl -fsSL ... || wget
-q ...`, the commonest line in the business -- sees both.

Run from `honeypot/`, or on the guest.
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

URL_P = "http://198.51.100.77:8080/b/a"       # literal, non-default port
URL_H = "http://cdn.example.net/b/a"           # hostname, default port
METER0 = ("  % Total    % Received % Xferd  Average Speed   Time    Time"
          "     Time  Current")
METER1 = ("                                 Dload  Upload   Total   Spent"
          "    Left  Speed")


def shell():
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    return s


def brief(x, n=90):
    """Detail strings here can be a whole ELF: cap them or a single
    failure buries the other fourteen."""
    s = x if isinstance(x, str) else repr(x)
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[:n] + "..."


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, brief(detail)))


def eq(name, got, want):
    check(name, got == want, "want %s got %s" % (brief(want, 50),
                                                 brief(got, 50)))


def run(s, cmd):
    """(stdout, stderr) kept apart -- the whole subject here is which
    stream a line belongs to."""
    out = s.run(cmd) or ""
    err = "".join(s._err)
    s._err.clear()
    return out, err


# -- the -v trace ---------------------------------------------------------

def t_v_narrates_the_transfer():
    s = shell()
    out, err = run(s, "curl -sS -o /dev/null -v %s" % URL_P)
    lines = [l for l in err.split("\n") if l]
    check("the trace goes to stderr", len(lines) > 6, "%d lines" % len(lines))
    if len(lines) <= 6:
        return
    eq("nothing lands on stdout", out, "")
    eq("the Trying line, three spaces and all", lines[0],
       "*   Trying 198.51.100.77:8080...")
    eq("the Connected line names host, address and port", lines[1],
       "* Connected to 198.51.100.77 (198.51.100.77) port 8080")
    check("the request method and path", "> GET /b/a HTTP/1.1" in lines,
          lines[2:5])
    check("the Host header carries the non-default port",
          "> Host: 198.51.100.77:8080" in lines, lines[3:6])
    check("the user agent is this box's curl",
          any(l.startswith("> User-Agent: curl/8.14.1") for l in lines),
          [l for l in lines if "User-Agent" in l])
    check("the request block ends with a bare '>'", "> " in lines, lines[4:8])
    check("the response status is echoed back",
          any(l.startswith("< HTTP/1.1 ") for l in lines),
          [l for l in lines if l.startswith("<")][:3])
    check("the body is accounted for",
          any(re.match(r"^\{ \[\d+ bytes data\]$", l) for l in lines),
          lines[-3:])
    check("and the connection is left intact",
          lines[-1].startswith("* Connection #0 to host "), lines[-1])


def t_a_literal_has_no_lookup_to_narrate():
    s = shell()
    _, err = run(s, "curl -sS -o /dev/null -v %s" % URL_P)
    check("no resolution lines for an IP literal",
          "was resolved" not in err and "IPv4:" not in err,
          err.split("\n")[0])


def t_a_hostname_is_resolved_out_loud():
    s = shell()
    _, err = run(s, "curl -sS -o /dev/null -v %s" % URL_H)
    lines = [l for l in err.split("\n") if l]
    check("there is a trace", len(lines) > 6, "%d lines" % len(lines))
    if len(lines) <= 6:
        return
    eq("the host was resolved", lines[0],
       "* Host cdn.example.net:80 was resolved.")
    eq("no IPv6", lines[1], "* IPv6: (none)")
    check("an IPv4 address", lines[2].startswith("* IPv4: "), lines[2])
    check("the Host header omits the default port",
          "> Host: cdn.example.net" in lines,
          [l for l in lines if "Host:" in l])


def t_curl_and_wget_resolve_the_same_host_the_same_way():
    """Two commands, one resolver. `curl ... || wget ...` sees both."""
    s = shell()
    _, cerr = run(s, "curl -sS -o /dev/null -v %s" % URL_H)
    _, werr = run(s, "wget -t 1 -O /dev/null %s" % URL_H)
    cm = re.search(r"^\* IPv4: (\S+)$", cerr, re.M)
    wm = re.search(r"Resolving cdn\.example\.net \(cdn\.example\.net\)\.\.\. "
                   r"(\S+)", werr)
    check("curl named an address", cm is not None, cerr.split("\n")[:3])
    check("wget named an address", wm is not None, werr.split("\n")[:3])
    if cm and wm:
        eq("and it is the same address", cm.group(1), wm.group(1))


# -- the progress meter ---------------------------------------------------

def t_the_meter_prints_whenever_a_transfer_is_not_silent():
    s = shell()
    for cmd in ("curl -o /tmp/c1 %s" % URL_P,
                "curl -O %s" % URL_P,
                "curl -I %s" % URL_P,
                "curl %s" % URL_P):
        _, err = run(s, cmd)
        head = err.split("\n")[0] if err else ""
        eq("meter header: %s" % cmd.split()[1], head, METER0)
        check("...and its second line: %s" % cmd.split()[1],
              METER1 in err, err.split("\n")[1:2])
    run(s, "rm -f /tmp/c1 a")


def t_silent_means_silent_but_v_still_speaks():
    s = shell()
    _, err = run(s, "curl -s -o /tmp/c2 %s" % URL_P)
    eq("-s drops the meter", err, "")
    _, err = run(s, "curl -s -o /tmp/c2 -v %s" % URL_P)
    check("-s does not drop the trace", "* Connected to " in err,
          err[:60])
    check("...and the meter stays dropped", "% Total" not in err, err[:60])
    run(s, "rm -f /tmp/c2")


# -- -i ------------------------------------------------------------------

def t_i_includes_the_headers_it_was_asked_for():
    s = shell()
    out, _ = run(s, "curl -sS -i %s" % URL_P)
    lines = out.split("\n")
    check("the status line comes first",
          lines and lines[0].startswith("HTTP/1.1 "), lines[:1])
    check("headers follow", any(l.startswith("Content-Length: ")
                                for l in lines[:12]), lines[:8])
    # CRLF: curl -i writes the header bytes through verbatim, so the
    # separator is "\r" and not "". Measured with `cat -A` in the
    # container -- every header line ends ^M$ and so does the blank one.
    check("a CRLF blank line separates them from the body",
          any(l.strip() == "" for l in lines[:12]), lines[:12])
    check("...and the headers carry their CRLF",
          lines[0].endswith("\r"), lines[0])
    plain, _ = run(s, "curl -sS %s" % URL_P)
    check("and the body is the same body the bare form prints",
          plain and plain.strip() and plain.strip() in out, plain[:60])


def t_heading_a_local_service_does_not_crash_the_shell():
    """`curl -I http://127.0.0.1:9100/metrics` raised TypeError.

    _serve_local names its answer -- "sidecar", "sidecar-302",
    "sidecar-404" -- and _last_status is read as an HTTP status code
    everywhere else, so _http_headers did "%d" % 'sidecar'. One command
    against a port this box advertises in `ss -tlnp`.
    """
    s = shell()
    # The front page is WordPress's to render; the public emulator ships
    # the files but not the site module, and there nginx's 404 answers.
    front = ("HTTP/1.1 200 OK" if getattr(fs, "wordpress", None) is not None
             else "HTTP/1.1 404 Not Found")
    for url, want in (("http://127.0.0.1:9100/metrics", "HTTP/1.1 200 OK"),
                      ("http://127.0.0.1:9100/nope", "HTTP/1.1 404 Not Found"),
                      ("http://127.0.0.1:80/", front)):
        out, _ = run(s, "curl -sI %s" % url)
        eq("curl -I %s" % url.split("//")[1], out.split("\r\n")[0], want)
    out, _ = run(s, "curl -s -i http://127.0.0.1:9100/nope")
    eq("and -i agrees with it", out.split("\r\n")[0],
       "HTTP/1.1 404 Not Found")


def t_wget_narrates_on_stderr_like_the_real_one():
    """`wget -O - URL | sh` is a loader idiom; the narration must not be
    in the pipe. Measured against GNU Wget 1.25.0 in debian:trixie: with
    2>/dev/null it prints nothing, with 1>/dev/null it prints the lot.

    The refusal path here has always used stderr -- the two halves of one
    command disagreed about where its own narration belongs.
    """
    s = shell()
    out, err = run(s, "wget -t 1 -O /dev/null %s" % URL_H)
    eq("nothing on stdout", out, "")
    check("the preamble is on stderr", err.startswith("--"), err[:40])
    for want in ("Resolving ", "Connecting to ", "HTTP request sent",
                 "Length: ", "Saving to: "):
        check("stderr carries %r" % want, want in err, err[:60])
    out, err = run(s, "wget -t 1 -qO - %s" % URL_H)
    eq("-q silences the narration", err, "")
    check("...and the body still reaches stdout", len(out) > 0, out[:40])
    out, err = run(s, "wget -t 1 -O - %s" % URL_H)
    check("-O - narrates too", "Connecting to " in err, err[:60])
    check("...with the body on stdout, not the narration",
          "Connecting to " not in out, out[:60])


TESTS = [t_v_narrates_the_transfer,
         t_heading_a_local_service_does_not_crash_the_shell,
         t_wget_narrates_on_stderr_like_the_real_one,
         t_a_literal_has_no_lookup_to_narrate,
         t_a_hostname_is_resolved_out_loud,
         t_curl_and_wget_resolve_the_same_host_the_same_way,
         t_the_meter_prints_whenever_a_transfer_is_not_silent,
         t_silent_means_silent_but_v_still_speaks,
         t_i_includes_the_headers_it_was_asked_for]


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
