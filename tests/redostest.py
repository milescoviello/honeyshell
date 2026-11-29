#!/usr/bin/env python3
"""An attacker's regex cannot freeze the honeypot.

awk, sed, grep, [[ =~ ]], find -regex and pysim's `re` all hand the
attacker's pattern to Python's C `re`, which backtracks. Against
`^(a+)+c$` a 40-byte line never comes back, and the match holds the GIL, so
every other session in honeypot-ssh stops too -- the process stays alive and
systemd never restarts it. regexguard refuses those shapes at compile time.

Each case runs in a child process with a hard timeout: a regression here is
a C-level hang that holds the GIL, so a thread with a timeout in this
process would freeze along with it.

Holds:
  - each tool answers a (a+)+c-style pattern on a 200-char line in < 1 s,
    with its own bad-regex error;
  - ordinary recon patterns still match byte-exactly;
  - the detector flags the catastrophic shapes and passes the common ones.

Usage:  python3 -W ignore redostest.py        (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import json
import os
import subprocess
import sys

import regexguard

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


EVIL = "a" * 200 + "b"
CASES = [
    # (label, shell command, expected stderr substring, expected rc)
    ("awk", "echo %s | awk '/^(a+)+c$/'" % EVIL,
     "regular expression compile failed", 2),
    ("awk -F", "echo %s | awk -F '(a+)+c' '{print NF}'" % EVIL,
     "regular expression compile failed", 2),
    ("awk match()", "echo %s | awk '{print match($0, \"(a|aa)+c\")}'" % EVIL,
     "regular expression compile failed", 2),
    ("sed -E", "echo %s | sed -E 's/^(a+)+c$/x/'" % EVIL,
     "Invalid preceding regular expression", 1),
    ("sed BRE", "echo %s | sed 's/^\\(a*\\)*c$/x/'" % EVIL,
     "Invalid preceding regular expression", 1),
    ("grep -E", "echo %s | grep -E '^(a+)+c$'" % EVIL,
     "Invalid preceding regular expression", 2),
    ("grep BRE", "echo %s | grep '^\\(a*\\)*c$'" % EVIL,
     "Invalid preceding regular expression", 2),
    ("[[ =~ ]]", "[[ %s =~ ^(a+)+c$ ]]; echo rc=$?" % EVIL, "", 0),
    ("pysim", "python3 -c 'import re; print(re.match(r\"^(a+)+c$\", \"%s\"))'"
     % EVIL, "re.PatternError: multiple repeat", 1),
    ("pysim compile", "python3 -c 'import re; re.compile(\"(a|aa)+c\")'",
     "re.PatternError: multiple repeat", 1),
]
SAFE = [
    # (label, command, exact stdout)
    ("grep ^root:", "printf 'root:x:0:0\\nbin:x:1:1\\n' | grep '^root:'",
     "root:x:0:0\n"),
    ("grep -E alternation", "printf 'GET /a\\nPUT /b\\nPOST /c\\n' | "
     "grep -E '^(GET|POST) '", "GET /a\nPOST /c\n"),
    ("grep -E ipv4", "echo 'from 10.1.2.3 port 22' | "
     "grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}'", "10.1.2.3\n"),
    ("sed -E group", "echo 'foofoobar baz' | sed -E 's/(foo|bar)+/X/'",
     "X baz\n"),
    ("sed BRE backref", "echo 'key=value' | sed 's/\\(.*\\)=\\(.*\\)/\\2=\\1/'",
     "value=key\n"),
    ("awk regex print", "printf 'GET /x 200\\nPOST /y 500\\n' | "
     "awk '/^(GET|POST) /{print $2}'", "/x\n/y\n"),
    ("awk -F regex", "echo 'a1b22c' | awk -F '[0-9]+' '{print $3}'", "c\n"),
    ("[[ =~ ]] rematch", "[[ 'v5.15.0' =~ ^v([0-9]+)\\.([0-9]+) ]] && "
     "echo ${BASH_REMATCH[2]}", "15\n"),
    ("pysim group", "python3 -c 'import re; print(re.search(r\"v(\\d+)\\.(\\d+)\", "
     "\"v5.15\").group(2))'", "15\n"),
    ("pysim sub", "python3 -c 'import re; print(re.sub(r\"(\\w|-)+\", \"W\", "
     "\"ab-cd ef\"))'", "W W\n"),
]

CHILD = r"""
import json, sys, time
sys.path.insert(0, %r)
import fakeshell
sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23", peer_port=40888)
out = []
for label, cmd in json.loads(sys.argv[1]):
    errs = []
    sh.err = lambda m, _e=errs: _e.append(str(m))
    t0 = time.time()
    try:
        res = sh.run(cmd)
    except Exception as exc:
        res = ("<raised %%s: %%s>" %% (type(exc).__name__, exc), 1)
    dt = time.time() - t0
    o = res[0] if isinstance(res, tuple) else res
    out.append([label, o or "", "\n".join(errs), getattr(sh, "last_rc", None), dt])
print(json.dumps(out))
""" % os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cases(pairs, timeout):
    try:
        p = subprocess.run([sys.executable, "-W", "ignore", "-c", CHILD,
                            json.dumps(pairs)], capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:                                          # noqa: BLE001
        FAILS.append("FAIL child output unreadable:\n%s\n%s"
                     % (p.stdout[-500:], p.stderr[-1500:]))
        CHECKS.append(False)
        return []


# The whole evil batch must finish; a hang is the bug.
res = run_cases([[c[0], c[1]] for c in CASES], timeout=120)
check("every catastrophic pattern returned (no frozen process)",
      res is not None, True)
for row, case in zip(res or [], CASES):
    label, o, e, rc, dt = row
    _l, _cmd, want_err, want_rc = case
    check("%s answers in under a second" % label, dt < 1.0, True)
    if label == "[[ =~ ]]":
        check("%s: refused pattern is a non-match" % label, o, "rc=1\n")
        continue
    check("%s says it will not take the regex" % label,
          want_err in (e + o), True)
    check("%s exit status" % label, rc, want_rc)

res = run_cases([[c[0], c[1]] for c in SAFE], timeout=120)
check("the ordinary patterns all ran", res is not None and len(res), len(SAFE))
for row, case in zip(res or [], SAFE):
    label, o, e, rc, dt = row
    check("%s still matches byte-exactly" % label, o, case[2])

# ----------------------------------------------------- the detector itself
BAD = [r"^(a+)+c$", r"(a*)*", r"(a|aa)+", r"(a+)*b$", r"(\w+\s?)+$",
       r"((ab)*c)*", r"(a|ab)*c", r"(x+x+)+y", r"(.|x)+", r"(\d+)+$",
       r"(?:a+)+", r"(a+){2,}", r"(.*a){1,100}"]
GOOD = [r"(foo|bar)+", r"(ab)+", r"\d+", r"[a-z]+@[a-z]+\.com", r"a{2}",
        r"^root:", r"(GET|POST) /", r"([0-9]{1,3}\.){3}[0-9]{1,3}",
        r"ssh-(rsa|ed25519) ", r"^(\S+) (\S+)$", r"x(a|b)*y",
        r"[^:]+:[^:]*:", r"(\.\./)+", r"(a{3})+", r"(abc|abd)+",
        r"(\w|-)+", r"^(root|admin|ubuntu)$", r"(?i)passw(or)?d"]
for p in BAD:
    check("flags %s" % p, bool(regexguard.catastrophic(p)), True)
for p in GOOD:
    check("passes %s" % p, regexguard.catastrophic(p), None)
check("a pattern re cannot parse is left to re",
      regexguard.catastrophic("(unclosed"), None)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   redos: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
