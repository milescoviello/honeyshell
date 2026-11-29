#!/usr/bin/env python3
"""The version flag that was never addressed to us.

    $ python3 -m pip --version
    Python 3.13.5

That is this box, answering for pip with its own version banner and rc 0.
A stager that runs `python3 -m pip install requests` and checks `$?` reads
that as "pip ran and the install is fine". The guest, a real trixie:

    $ python3 -m pip --version
    /usr/bin/python3: No module named pip
    $ echo $?
    1

Two separate mistakes met here.

**The flag was read as python's.** An interpreter stops reading its own
options at `-c`, `-m`, or the first word that is not an option, and hands
everything after to the program it was told to run. The generic
`--version` handler matched on `"--version" in args` with no idea where
in argv it sat, so `python3 -m pip --version`, `python3 -c prog
--version` and `python3 script.py --version` all printed Python's
version -- where the guest passes the flag straight through and prints
`['-c', '--version']`.

**`-m` was not implemented at all.** It fell past every branch of
cmd_python3 and returned "" with rc 0, so even with the banner suppressed
the answer would have been silence where the guest names the module it
could not find.

## where the module list comes from

NOT from the guest. The guest has 342 importable top-level modules; this
persona has 300. The difference is python3-requests, python3-yaml,
python3-paramiko, python3-cryptography and twenty-odd more packages that are
installed on the guest and absent from this box's dpkg table. Copying the
guest's list would have made `python3 -m requests` succeed on a box where
`dpkg -l | grep requests` prints nothing -- the same trap sweep 295 found
with binary sizes, one layer up.

The list below was measured in a debian:trixie container carrying exactly
the five python packages this persona claims -- python3-minimal, python3,
python3.13-minimal, python3.13, python3-apt -- and nothing else.

## still not modelled

`python3 -m <module this box really has>` returns "" with rc 0. For
`urllib.request` that is right; for `base64 --version` the guest exits 2
with a usage line, and for `http.server` it would bind a port and block.
Running a module is the same question as running any other python program
here, and the answer is still that nothing reaches exec().

Usage:  python3 tests/pymoduletest.py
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

TMP = tempfile.mkdtemp(prefix="pymodule-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                        # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def run(cmd):
    """(stdout, stderr, rc) -- never raises."""
    try:
        s = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
        s.exec_mode = True
        out = s.run(cmd)
        err = "".join(s._err)
        s._err.clear()
        return (out or ""), err, s.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


# ---------------------------------------------------------------------------
# measured on the guest (real trixie, python3 3.13.5), 2026-10-04
# ---------------------------------------------------------------------------
# This box has pip now: get-pip.py put 26.1.2 under /usr/local with the
# ML stack (F62), so -m pip is pip -- measured in a trixie container with
# get-pip.py 26.1.2. Before that it said there was no pip, as the guest
# (which has no pip) does.
BANNER = ("pip 26.1.2 from /usr/local/lib/python3.13/dist-packages/pip "
          "(python 3.13)\n")


def _help(r):
    return (r[0].startswith("\nUsage:   \n  pip <command> [options]\n"),
            r[1], r[2])


check("python3 -m pip is pip: its help, rc 0",
      _help(run("python3 -m pip")), (True, "", 0),
      "it printed python's own version banner with rc 0, which a stager "
      "reads as a successful pip; then it said there was no pip")
check("...with --version after it, which is pip's flag and not ours",
      run("python3 -m pip --version"), (BANNER, "", 0))
check("...and with a whole install line after it, PEP 668 refuses",
      (run("python3 -m pip install requests")[1].split("\n")[0],
       run("python3 -m pip install requests")[2]),
      ("error: externally-managed-environment", 1))
check("...and with python's own options before the -m",
      run("python3 -u -m pip --version"), (BANNER, "", 0),
      "a[0] was tested on its own, so one leading switch hid the -m "
      "entirely -- and -u is the first thing a stager adds")
check("...with several bare switches before it",
      _help(run("python3 -B -E -s -m pip")), (True, "", 0))
check("...and with a switch that takes its own value",
      _help(run("python3 -X utf8 -m pip")), (True, "", 0),
      "-X and -W consume the next word; counting it as the selector "
      "would have made `python3 -X utf8 -m pip` run a file called utf8")
check("...including -W",
      _help(run("python3 -W ignore -m pip")), (True, "", 0))

check("no ensurepip either",
      run("python3 -m ensurepip"),
      ("", "/usr/bin/python3: No module named ensurepip\n", 1))
check("setuptools is pip's, a package with no __main__",
      run("python3 -m setuptools"),
      ("", "/usr/bin/python3: No module named setuptools.__main__; "
           "'setuptools' is a package and cannot be directly executed\n", 1))
check("nor a python2-era name",
      run("python3 -m SimpleHTTPServer"),
      ("", "/usr/bin/python3: No module named SimpleHTTPServer\n", 1))
check("the name is matched case-sensitively, as import is",
      run("python3 -m Pip"),
      ("", "/usr/bin/python3: No module named Pip\n", 1))

# a dotted name whose ROOT is missing is reported by runpy, differently
check("a dotted name with a missing root quotes the whole spec",
      run("python3 -m nosuchpkg.main"),
      ("", "/usr/bin/python3: Error while finding module specification "
           "for 'nosuchpkg.main' (ModuleNotFoundError: No module named "
           "'nosuchpkg')\n", 1),
      "runpy's wording, not the import's -- measured on the guest")
check("...and a missing submodule of one that is there says so plainly",
      run("python3 -m pip.main"),
      ("", "/usr/bin/python3: No module named pip.main\n", 1))
check("...for any missing root",
      run("python3 -m foo.bar"),
      ("", "/usr/bin/python3: Error while finding module specification "
           "for 'foo.bar' (ModuleNotFoundError: No module named 'foo')\n", 1))

check("-m with nothing after it is a usage error, rc 2",
      run("python3 -m"),
      ("", "Argument expected for the -m option\n"
           "usage: python3 [option] ... [-c cmd | -m mod | file | -] "
           "[arg] ...\n"
           "Try `python -h' for more information.\n", 2),
      "the guest says `python -h` in that last line, not python3")

# ---------------------------------------------------------------------------
# the flag belongs to the program, not to the interpreter
# ---------------------------------------------------------------------------
check("--version after -c reaches the program's argv",
      run('python3 -c "import sys;print(sys.argv)" --version'),
      ("['-c', '--version']\n", "", 0),
      "it printed Python 3.13.5 and never ran the program")
check("--version after a script operand reaches the script",
      run('printf "import sys\\nprint(sys.argv)\\n" > /tmp/t.py; '
          'python3 /tmp/t.py --version'),
      ("['/tmp/t.py', '--version']\n", "", 0))

# ...and python's own version flag still works
check("python3 --version is still python's",
      run("python3 --version"), ("Python 3.13.5\n", "", 0))
check("python3 -V is still python's",
      run("python3 -V"), ("Python 3.13.5\n", "", 0))
check("a version flag BEFORE the selector is still python's",
      run("python3 --version -m pip"), ("Python 3.13.5\n", "", 0),
      "python exits on it and never reaches pip -- measured on the guest")

# the same scan fixed -c, which had the same a[0] test
check("-c after a leading switch still runs the program",
      run('python3 -u -c "print(42)"'), ("42\n", "", 0),
      "`python3 -u -c ...` printed nothing at all, and -u is in most "
      "stagers that pipe their output somewhere")
check("-c on its own still runs the program",
      run('python3 -c "print(6*7)"'), ("42\n", "", 0))
check("a program on stdin still runs",
      run("echo 'print(99)' | python3"), ("99\n", "", 0))
check("...with a leading switch too",
      run("echo 'print(99)' | python3 -u"), ("99\n", "", 0))

# ---------------------------------------------------------------------------
# the module set is the persona's, not the guest's
# ---------------------------------------------------------------------------
_mods = getattr(fs.Shell, "_PY_MODULES", None)
check("the shell knows which modules this box has",
      isinstance(_mods, (set, frozenset)), True,
      "-m was unimplemented, so there was nothing to know it with")
_mods = _mods or frozenset()
check("there are 300 of them, as measured in the container",
      len(_mods), 300,
      "python3-minimal + python3 + python3.13-minimal + python3.13 + "
      "python3-apt, and nothing else")
check("the stdlib is in it",
      sorted({"os", "sys", "json", "base64", "http", "urllib", "socket",
              "subprocess", "venv", "this", "platform"} - _mods), [])
check("python3-apt's modules are in it, because dpkg lists that package",
      sorted({"apt", "apt_inst", "apt_pkg", "aptsources"} - _mods), [])
check("but the guest's extra packages are NOT, because dpkg does not "
      "list them",
      sorted({"requests", "yaml", "paramiko", "cryptography", "jinja2",
              "urllib3", "certifi", "nacl", "jwt"} & _mods), [],
      "copying the guest's importable list would have made "
      "`python3 -m requests` work on a box with no python3-requests")
check("and neither pip nor ensurepip nor setuptools is in it",
      sorted({"pip", "ensurepip", "setuptools", "pkg_resources"} & _mods), [])

# ---------------------------------------------------------------------------
# the two readers of the same question, which is what made this a defect
# ---------------------------------------------------------------------------
check("pip3 as a command is the same pip",
      run("pip3 install requests")[1].split("\n")[0],
      "error: externally-managed-environment")
check("command -v pip3 agrees",
      run("command -v pip3"), ("/usr/local/bin/pip3\n", "", 0))
check("...and so does the -m route now",
      run("python3 -m pip install requests")[2], 1,
      "it answered 0 with a version banner, so `pip3 install x || "
      "python3 -m pip install x` -- the standard fallback -- succeeded on "
      "a box with no pip at all")

# a module the box really has must not claim to be missing
_o, _e, _rc = run("python3 -m urllib.request")
check("a module this box has does not report itself missing",
      ("No module named" in _e, _rc), (False, 0))

for f in FAILS:
    print(" ", f)
print("   pymodule: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
