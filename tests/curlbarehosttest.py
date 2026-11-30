#!/usr/bin/env python3
"""A URL without `http://` is a URL, and a name that is this box is this box.

`curl localhost` -- with no scheme, which is how most people type it --
was "curl: try 'curl --help' for more information" with exit 2: cmd_curl
took only a token with `://` or a dot as its URL. `curl
127.0.0.1/robots.txt` had the dot, but the local-server check wanted
`http://` in front, so the request went out through the capture path and
the box's own web server was never asked. wget had the same blind spot.
127.0.1.1 (what /etc/hosts gives the hostname), ip6-localhost and 0.0.0.0
were not this box either.

A bare name that is not this box now fails as it does on Debian 13: there
is nothing for it in /etc/hosts and resolv.conf has no search domain, so
curl says "Could not resolve host" and exits 6, and nothing is fetched.

The local answers are checked against the docroot's own robots.txt, which
nginx serves off the disk with or without the site module. Every message
and status below is Debian 13's curl 8.14.1 (debian:trixie), measured
2026-11-30 with stdout on a terminal, so without the progress meter.

Usage:  python3 -W ignore curlbarehosttest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="curlbare-")
os.environ.update(HONEY_LOG_DIR=TMP, HONEY_DOWNLOAD_DIR=TMP + "/dl")
os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []
FETCHED = []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-48s %s" % (name, detail))


def shell():
    return fs.Shell(fs.VFS(), user="root", peer="203.0.113.77",
                    log=lambda **k: None, download=FETCHED.append,
                    store=lambda *a, **k: None)


def run(s, cmd):
    """(stdout, stderr, status) of one command line."""
    s._err = []
    out = s.run(cmd) or ""
    err = "".join(e if e.endswith("\n") else e + "\n" for e in s._err)
    return out, err, s.last_rc


def main():
    s = shell()
    robots = run(s, "cat /var/www/html/robots.txt")[0]
    check("the docroot has a robots.txt to compare with",
          robots.startswith("User-agent:"), repr(robots[:40]))

    # ---- every way of naming this box reaches its own nginx
    for url in ("127.0.0.1/robots.txt", "localhost/robots.txt",
                "localhost:80/robots.txt", "%s/robots.txt" % fs.HOST,
                "127.0.1.1/robots.txt", "http://127.0.1.1/robots.txt",
                "ip6-localhost/robots.txt", "0.0.0.0/robots.txt"):
        del FETCHED[:]
        out, err, rc = run(s, "curl -s %s" % url)
        check("curl -s %s is the docroot's file" % url,
              (out, err, rc, FETCHED) == (robots, "", 0, []),
              "%r %r rc=%d fetched=%r" % (out[:40], err, rc, FETCHED))
    del FETCHED[:]
    out, err, rc = run(s, "wget -qO- localhost/robots.txt")
    check("wget without a scheme too", (out, rc, FETCHED) == (robots, 0, []),
          "%r rc=%d fetched=%r" % (out[:40], rc, FETCHED))
    out, err, rc = run(s, "curl --keepalive-time 60 -s localhost/robots.txt")
    check("an option's value is not taken for the URL",
          (out, rc) == (robots, 0), "%r rc=%d" % (out[:40], rc))
    del FETCHED[:]
    out, err, rc = run(s, "curl -s localhost")
    check("bare `curl localhost` gets a page, status 0, nothing fetched",
          bool(out) and rc == 0 and FETCHED == [],
          "%r rc=%d fetched=%r" % (out[:40], rc, FETCHED))
    out, err, rc = run(s, "curl -s localhost:9100/metrics")
    check("...and a port this box listens on answers",
          out.startswith("# HELP node_"), repr(out[:40]))

    # ---- what is not this box, and what nothing listens on
    for cmd, want in (
            ("curl foo",
             ("", "curl: (6) Could not resolve host: foo\n", 6)),
            ("curl -s foo", ("", "", 6)),
            ("curl -sS foo",
             ("", "curl: (6) Could not resolve host: foo\n", 6)),
            ("curl web01-nope:8080/x",
             ("", "curl: (6) Could not resolve host: web01-nope\n", 6)),
            ("curl localhost:1234",
             ("", "curl: (7) Failed to connect to localhost port 1234 after "
                  "0 ms: Could not connect to server\n", 7)),
            ("curl -s localhost:1234", ("", "", 7)),
            ("curl",
             ("", "curl: try 'curl --help' or 'curl --manual' for more "
                  "information\n", 2))):
        del FETCHED[:]
        got = run(s, cmd)
        check("`%s` as Debian's curl" % cmd,
              got == want and FETCHED == [],
              "got %r fetched=%r" % (got, FETCHED))

    print("   curlbarehost: %d checks, %d differ" % (len(PASS) + len(FAIL),
                                                   len(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
