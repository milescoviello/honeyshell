r"""Two answers no real Debian box gives, both read by one operator.

## the metadata service answered with a binary

203.0.113.88 and 203.0.113.89 (2026-10-22, 10-23) probed the cloud
metadata service the way every credential-hunting kit does:

```
TOK=$(curl -s -m 3 -X PUT "http://169.254.169.254/latest/api/token" ...)
R=$(curl -s -m 3 -H "X-aws-ec2-metadata-token: $TOK" \
      http://169.254.169.254/latest/meta-data/iam/security-credentials/)
echo "ROLE=$R"
```

and got `ROLE=\x7fELF...`. A metadata address took the unreachable-URL
fallback like any other dead host, and that fallback invents a body -- an
ELF for an extensionless path, an HTML page titled with the address for
`/`. Only a cloud guest can reach 169.254.169.254 (or Alibaba's
100.100.100.200). This box is not one, so the SYN leaves by the default
route, nothing answers, and the client waits out its own timeout:

| client | real answer |
|---|---|
| `curl -s -m 3 URL` | nothing on either stream, exit 28 after 3 s |
| `curl -m 3 URL` | `curl: (28) Connection timed out after 3001 milliseconds` |
| `wget -T 3 URL` | `Connecting to 169.254.169.254:80... failed: Connection timed out.`, exit 4 |
| `urlopen(URL)` | `urllib.error.URLError: <urlopen error timed out>` |

The wait is real and capped at 10 s, the same trade the sleep builtin
makes: an instant failure is timeable, an unbounded one is a thread
anyone can pin.

## python had no urllib

203.0.113.87's `forti_api_scan.py` (2026-10-25) died on line 1:

```
ModuleNotFoundError: No module named 'urllib'
```

and the next command was a by-hand `import urllib.request` to confirm it.
urllib is stdlib; no python3 on any Debian lacks it. pysim now has it --
`parse` is the real module (string work, touches nothing) and `urlopen`
goes through the shell's own fetch, so a stage pulled with python is
captured the way curl's is and the two agree on every answer.

That also needed dotted imports to mean what they say: `import a.b as x`
bound x to a, and `from a.b import y` looked y up on a.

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
META = "http://169.254.169.254/latest/meta-data/"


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


def run(cmd):
    """(stdout, stderr, rc) from a fresh exec-mode shell."""
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = s.run(cmd)
    err = "".join(s._err)
    s._err[:] = []
    return out or "", err, s.last_rc


def t_the_probe_that_was_read():
    out, err, rc = run(
        'TOK=$(curl -s -m 3 -X PUT "http://169.254.169.254/latest/api/token"'
        ' -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null); '
        'R=$(curl -s -m 3 -H "X-aws-ec2-metadata-token: $TOK" '
        'http://169.254.169.254/latest/meta-data/iam/security-credentials/ '
        '2>/dev/null); echo "ROLE=$R"')
    eq("the role is empty, as off-cloud", out, "ROLE=\n")
    check("...and no ELF anywhere", "\x7fELF" not in out + err, out)


def t_curl_times_out():
    for url in (META, "http://169.254.169.254/",
                "http://100.100.100.200/latest/meta-data/instance-id",
                "169.254.169.254/latest/"):
        eq("curl -s %s" % url[:34], run("curl -s -m 0.2 " + url), ("", "", 28))
    out, err, rc = run("curl -m 0.2 " + META)
    eq("unsilenced curl says why", (out, err, rc),
       ("", "curl: (28) Connection timed out after 201 milliseconds\n", 28))
    eq("-sS shows the error -s hides", run("curl -sS -m 0.2 " + META)[1],
       "curl: (28) Connection timed out after 201 milliseconds\n")
    eq("--max-time is -m", run("curl --max-time 0.2 " + META)[1],
       "curl: (28) Connection timed out after 201 milliseconds\n")
    eq("-o writes nothing", run("curl -s -m 0.2 -o /tmp/r " + META
                                + "; ls /tmp/r")[1],
       "ls: cannot access '/tmp/r': No such file or directory\n")


def t_wget_times_out():
    eq("wget -q", run("wget -q -T 0.2 " + META), ("", "", 4))
    eq("wget -qO-", run("wget -qO- -T 0.2 " + META), ("", "", 4))
    out, err, rc = run("wget -T 0.2 " + META)
    check("wget names the address and the reason",
          "Connecting to 169.254.169.254:80... failed: Connection timed out."
          in err and rc == 4, err)


def t_the_wait_is_real():
    import time
    t0 = time.time()
    run("curl -s -m 0.5 " + META)
    spent = time.time() - t0
    check("curl -m 0.5 takes about half a second", 0.45 <= spent < 3,
          "%.2fs" % spent)


def t_other_hosts_are_untouched():
    out, err, rc = run("curl -s http://example.com/")
    check("an ordinary fetch still answers", rc == 0 and out, (out, err, rc))


def t_python_has_urllib():
    eq("import urllib.request",
       run("python3 -c \"import urllib.request; print('urllib ok')\""),
       ("urllib ok\n", "", 0))
    eq("urllib.parse is the real one",
       run("python3 -c \"import urllib.parse as p; "
           "print(p.quote('a b/c'), p.urlencode({'k': 'v w'}))\""),
       ("a%20b/c k=v+w\n", "", 0))
    shown = run("python3 -c \"from urllib.request import urlopen; "
                "print(urlopen)\"")[0]
    check("from-import reaches the submodule, and it prints as urlopen",
          shown.startswith("<function urlopen at 0x"), shown)
    eq("a submodule that is not there",
       run("python3 -c \"import urllib.nope\"")[1].splitlines()[-1],
       "ModuleNotFoundError: No module named 'urllib.nope'")
    eq("import os.path still works",
       run("python3 -c \"import os.path; print(os.path.join('a', 'b'))\""),
       ("a/b\n", "", 0))


def t_python_agrees_with_curl():
    out, err, rc = run("python3 -c \"import urllib.request as r; "
                       "r.urlopen('%s', timeout=0.2)\"" % META)
    eq("urlopen of the metadata service times out",
       (err.splitlines()[-1:], rc),
       (["urllib.error.URLError: <urlopen error timed out>"], 1))
    for handler in ("urllib.error.URLError", "OSError", "Exception"):
        prog = ("import urllib.request, urllib.error\ntry:\n"
                "    urllib.request.urlopen('%s', timeout=0.2)\n"
                "except %s as e:\n    print('caught', e)\n" % (META, handler))
        eq("except %s catches it" % handler,
           run("python3 -c \"%s\"" % prog)[0],
           "caught <urlopen error timed out>\n")
    out, err, rc = run("python3 -c \"import urllib.request; "
                       "print(urllib.request.urlopen('http://example.com/')"
                       ".status)\"")
    eq("an ordinary urlopen answers 200", (out, rc), ("200\n", 0))


TESTS = [t_the_probe_that_was_read,
         t_curl_times_out,
         t_wget_times_out,
         t_the_wait_is_real,
         t_other_hosts_are_untouched,
         t_python_has_urllib,
         t_python_agrees_with_curl]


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
