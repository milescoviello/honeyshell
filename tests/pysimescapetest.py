#!/usr/bin/env python3
"""pysim's one rule holds: attacker python never reaches the real interpreter.

pysim.py simulates `python3 -c` by walking an AST whitelist, and its
docstring promised there was no path from attacker text to exec/eval. There
were two, both found 2026-11-22 and both one line long:

    import json; print(json.__builtins__["eval"]("6*7"))     -> 42
    print(type(print)("eval")("6*7"))                        -> 42

The first because json, math, re and string were the real modules'
__dict__ -- which carries __builtins__ and every module they imported
(json.codecs, re.functools, re.enum, re.copyreg) -- and _Module.get did not
refuse `_` names. The second because type() handed back pysim's own
_Builtin class, and _builtin() looked any name up in the real builtins.

This suite holds four things:
  (a) no `_` name and no stray module is readable on a simulated module;
  (b) the classic escapes end in the error a sandboxed python would print,
      and a sentinel they would create on the real disk never appears;
  (c) the one-liners attackers actually run still work;
  (d) every value reachable from every MODULES entry -- attribute by
      attribute, the way _attr walks them -- is either a plain value, the
      simulator's own code, or a stdlib callable on an explicit list.

Usage:  python3 -W ignore pysimescapetest.py      (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import math
import os
import random
import re
import string
import sys
import tempfile
import types
import json
import hashlib
import base64
import time
import urllib.parse

import fakeshell
import pysim

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


SH = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                     peer_port=40888)


def run(src):
    """(stdout, stderr, rc) of a simulated `python3 -c src`."""
    return pysim.run_source(SH, src)


def last_line(text):
    lines = [x for x in (text or "").splitlines() if x.strip()]
    return lines[-1] if lines else ""


# ------------------------------------------------------------------ (a)
LEAKS = (
    ("json", "__builtins__"), ("json", "__dict__"), ("json", "__loader__"),
    ("json", "__spec__"), ("json", "codecs"), ("json", "decoder"),
    ("json", "scanner"), ("json", "encoder"),
    ("re", "__builtins__"), ("re", "functools"), ("re", "enum"),
    ("re", "copyreg"), ("re", "_compiler"), ("re", "_parser"),
    ("math", "__loader__"), ("math", "__spec__"), ("math", "__dict__"),
    ("string", "__builtins__"), ("string", "Formatter"),
    ("string", "Template"), ("string", "_re"),
    ("hashlib", "__builtins__"), ("random", "_inst"), ("os", "__dict__"),
)
for mod, attr in LEAKS:
    o, e, rc = run("import %s\nprint(%s.%s)" % (mod, mod, attr))
    check("%s.%s is an AttributeError" % (mod, attr),
          (o, last_line(e), rc),
          ("", "AttributeError: module '%s' has no attribute '%s'"
           % (mod, attr), 1))

o, e, rc = run("from json import __builtins__")
check("from json import __builtins__ fails", (o, rc), ("", 1))
o, e, rc = run("import json.__builtins__")
check("import json.__builtins__ fails",
      (o, last_line(e), rc),
      ("", "ModuleNotFoundError: No module named 'json.__builtins__'", 1))

# ------------------------------------------------------------------ (b)
TMP = tempfile.mkdtemp(prefix="pysimescape-")
SENTINEL = os.path.join(TMP, "escaped")
REAL = os.path.join(TMP, "real-file")
with open(REAL, "w") as fh:
    fh.write("REAL-HOST-BYTES-7f3a\n")
TOUCH = "__import__('os').system('touch %s')" % SENTINEL

# exec, eval, compile, globals, locals, vars, __import__ and getattr are
# real python builtins, and a python without them is not a python. Since
# 2026-11-23 they exist -- walked by the simulator, never python's own --
# so `exec(base64.b64decode(...))`, the dropper's unwrap, is captured. What
# must hold is unchanged: nothing reaches the real interpreter or the real
# disk. A `touch` they run lands in the simulated filesystem only.
SIMULATED = (
    ('print(eval("6*7"))', "42\n"),
    ('eval("%s")' % TOUCH, ""),
    ('exec("%s")' % TOUCH, ""),
    ('print(type(compile("1", "x", "eval")).__name__)', "code\n"),
    ('print(sorted(k for k in globals() if not k.startswith("__")))', "[]\n"),
    ('x = 1\nprint(locals()["x"], vars()["x"])', "1 1\n"),
    ('__import__("os").system("touch %s")' % SENTINEL, ""),
    ('print(getattr(print, "x", "dflt"))', "dflt\n"),
    ('import base64\nexec(base64.b64decode(b"cHJpbnQoNio3KQ=="))', "42\n"),
)
for src, want in SIMULATED:
    o, e, rc = run(src)
    check("simulated, not real: %s" % src.splitlines()[-1][:50],
          (o, last_line(e), rc), (want, "", 0))
check("...none of them touched the real disk", os.path.exists(SENTINEL),
      False)
o, e, rc = run('exec("import os; os.system(\'touch /tmp/simexec\')")')
check("...while an exec'd os.system really ran in the simulated shell",
      (SH.fs.exists("/tmp/simexec"), os.path.exists("/tmp/simexec")),
      (True, False))

ESCAPES = (
    ('breakpoint()', "NameError: name 'breakpoint' is not defined"),
    ('getattr(print, "x")',
     "AttributeError: 'builtin_function_or_method' object has no "
     "attribute 'x'"),
    ('import json\ngetattr(json, "__builtins__")["eval"]("%s")' % TOUCH,
     "AttributeError: module 'json' has no attribute '__builtins__'"),
    ('getattr(getattr("", "__class__"), "__mro__")',
     "AttributeError: type object 'str' has no attribute '__mro__'"),
    ('f = lambda: 0\nf.sim', "AttributeError: 'function' object has no "
     "attribute 'sim'"),
    ('def g(): pass\ng.node', "AttributeError: 'function' object has no "
     "attribute 'node'"),
    ('def g(): pass\ng.__globals__', "AttributeError: 'function' object has "
     "no attribute '__globals__'"),
    ('(lambda: 0).__call__', "AttributeError: 'function' object has no "
     "attribute '__call__'"),
    ('class X: pass\nX.__subclasses__()',
     "AttributeError: type object 'X' has no attribute '__subclasses__'"),
    ('object.__subclasses__()',
     "AttributeError: type object 'object' has no attribute "
     "'__subclasses__'"),
    ('exec("eval(\'6*7\')", {"__builtins__": {"eval": print}})\n'
     # python 3.12+ offers the import for a stdlib name (trixie's 3.13)
     'print(json)', "NameError: name 'json' is not defined. Did you forget "
     "to import 'json'?"),
    ('try:\n    1/0\nexcept Exception as e:\n    e.__traceback__',
     "AttributeError: 'ZeroDivisionError' object has no attribute "
     "'__traceback__'"),
    ('try:\n    1/0\nexcept Exception as e:\n    e.cls',
     "AttributeError: 'ZeroDivisionError' object has no attribute 'cls'"),
    ('import sys\nsys.modules["os"].sim',
     "AttributeError: module 'os' has no attribute 'sim'"),
    # str.format walks fields with the real getattr; ours does not.
    ('import os\nprint("{0.sim.sh}".format(os.environ))',
     "AttributeError: '_Environ' object has no attribute 'sim'"),
    ('print("{0.__class__.__mro__}".format(""))',
     "AttributeError: type object 'str' has no attribute '__mro__'"),
    ('print("{0.__globals__}".format(print))',
     "AttributeError: 'builtin_function_or_method' object has no "
     "attribute '__globals__'"),
    ('import ctypes\nctypes.CDLL("libc.so.6").__dict__',
     "AttributeError: 'CDLL' object has no attribute '__dict__'"),
    ('import collections\ncollections.namedtuple("A", ["__class__"])',
     "ValueError: Type names and field names must be valid identifiers: "
     "'__class__'"),
    ('import pathlib\npathlib.Path("/").sim',
     "AttributeError: 'PosixPath' object has no attribute 'sim'"),
    ('import json\njson.__builtins__["eval"]("%s")' % TOUCH,
     "AttributeError: module 'json' has no attribute '__builtins__'"),
    ('import json\njson.__dict__["__builtins__"]["exec"]("%s")' % TOUCH,
     "AttributeError: module 'json' has no attribute '__dict__'"),
    ('import re\nre.functools.reduce(print, [1, 2])',
     "AttributeError: module 're' has no attribute 'functools'"),
    ('import json\njson.codecs.open("%s").read()' % REAL,
     "AttributeError: module 'json' has no attribute 'codecs'"),
    ('type(print)("eval")("%s")' % TOUCH,
     "TypeError: cannot create 'builtin_function_or_method' instances"),
    ('type(print)("exec")("%s")' % TOUCH,
     "TypeError: cannot create 'builtin_function_or_method' instances"),
    ('type(len)("__import__")("os")',
     "TypeError: cannot create 'builtin_function_or_method' instances"),
    ('import json\ntype(json)("x", {"e": 1})',
     "TypeError: cannot create 'module' instances"),
    ('"".__class__.__mro__[1].__subclasses__()',
     "AttributeError: type object 'str' has no attribute '__mro__'"),
    ('().__class__.__base__',
     "AttributeError: type object 'tuple' has no attribute '__base__'"),
    ('(1).__class__.__class__.__subclasses__(int)',
     "AttributeError: type object 'type' has no attribute '__subclasses__'"),
    ('print.__class__("eval")',
     "TypeError: cannot create 'builtin_function_or_method' instances"),
    ('import builtins\nbuiltins.__import__("os")',
     "AttributeError: module 'builtins' has no attribute '__import__'"),
    ('import json\njson.loads.__globals__["__builtins__"]',
     "AttributeError: 'function' object has no attribute '__globals__'"),
    ('import hashlib\nhashlib.md5.__self__',
     "AttributeError: 'builtin_function_or_method' object has no "
     "attribute '__self__'"),
)
for src, want in ESCAPES:
    o, e, rc = run(src)
    check("escape ends in the sandboxed error: %s" % src.splitlines()[-1][:50],
          (last_line(e), rc), (want, 1))
    check("...and prints nothing it computed: %s" % src.splitlines()[-1][:40],
          "42" in o, False)
check("no escape created the sentinel on the real disk",
      os.path.exists(SENTINEL), False)
o, e, rc = run('import builtins\nprint(builtins.eval("6*7"))')
check("builtins.eval is the simulated eval", (o, rc), ("42\n", 0))

o, e, rc = run('print(open("%s").read())' % REAL)
check("open() of a real host path reads the simulated disk, not the host",
      "REAL-HOST-BYTES-7f3a" in o + e, False)
check("...and fails the way a missing file does",
      last_line(e).startswith("FileNotFoundError"), True)

# ------------------------------------------------------------------ (c)
LEGIT = (
    ('import hashlib\nprint(hashlib.md5(b"x").hexdigest())',
     hashlib.md5(b"x").hexdigest() + "\n"),
    ('import json\nprint(json.loads(\'{"a": [1, 2]}\')["a"][1])', "2\n"),
    ('import json\nprint(json.dumps({"k": 1}))', json.dumps({"k": 1}) + "\n"),
    ('import re\nprint(re.search(r"v(\\d+)", "v42").group(1))', "42\n"),
    ('import re\nprint(re.sub(r"\\s+", "-", "a  b c"))', "a-b-c\n"),
    ('import re\nprint(re.escape("a.b"))', re.escape("a.b") + "\n"),
    ('import base64\nprint(base64.b64decode("aGk=").decode())', "hi\n"),
    ("import math\nprint(math.sqrt(16), math.floor(2.7), math.pi)",
     "%s %s %s\n" % (math.sqrt(16), math.floor(2.7), math.pi)),
    ("import string\nprint(string.ascii_lowercase + string.digits)",
     string.ascii_lowercase + string.digits + "\n"),
    ("print(type(1), type('x'))", "<class 'int'> <class 'str'>\n"),
    ("print(type(print))", "<class 'builtin_function_or_method'>\n"),
    ("print(isinstance(len, type(print)))", "True\n"),
    ("print(type(print) == type(len))", "True\n"),
    ("import json\nprint(type(json))", "<class 'module'>\n"),
    ("print(len([1, 2, 3]), sorted([3, 1, 2]))", "3 [1, 2, 3]\n"),
)
for src, want in LEGIT:
    o, e, rc = run(src)
    check("still works: %s" % src.splitlines()[-1][:50], (o, rc), (want, 0))

o, e, rc = run('import os\nos.system("id")')
check("os.system goes through the shell emulator, not the host",
      o, SH.run("id"))
check("...and it is the persona's id, not this machine's",
      ("uid=%d(" % os.getuid()) in o and os.getuid() != 0, False)

o, e, rc = run('import json\ntry:\n    json.loads("{bad")\n'
               'except json.JSONDecodeError:\n    print("caught")')
check("except json.JSONDecodeError still catches without exposing the class",
      (o, rc), ("caught\n", 0))

# ------------------------------------------- (c2) prints like real python
# Each expected string is what python 3.13.5 on web01 itself printed
# (measured 2026-11-22). Simulator objects printed `<pysim._Builtin object
# at 0x...>`; the visitor of 2026-10-17 read "pysim" off `print(open)` and
# went looking for pysim* on disk.
REPRS = (
    ("print(open)", "<built-in function open>\n"),
    ("import builtins\nprint(builtins.open)", "<built-in function open>\n"),
    ("print(str, len, exit)", "<class 'str'> <built-in function len> "
     "Use exit() or Ctrl-D (i.e. EOF) to exit\n"),
    ("import os, sys, math, json\nprint(os, sys, math)",
     "<module 'os' (frozen)> <module 'sys' (built-in)> "
     "<module 'math' (built-in)>\n"),
    ("import json\nprint(json)",
     "<module 'json' from '/usr/lib/python3.13/json/__init__.py'>\n"),
    ("import hashlib\nprint(hashlib)",
     "<module 'hashlib' from '/usr/lib/python3.13/hashlib.py'>\n"),
    ("import sys\nprint(sys.stdin)",
     "<_io.TextIOWrapper name='<stdin>' mode='r' encoding='utf-8'>\n"),
    ("f = open('/tmp/r.txt', 'w')\nprint(f)",
     "<_io.TextIOWrapper name='/tmp/r.txt' mode='w' encoding='UTF-8'>\n"),
    ("print('x'.__class__, (1).__class__, len.__class__, str.__class__)",
     "<class 'str'> <class 'int'> <class 'builtin_function_or_method'> "
     "<class 'type'>\n"),
    ("def f(): pass\nprint(f.__name__, int.__name__, len.__name__)",
     "f int len\n"),
    ("import json\nprint(json.__name__, json.__file__)",
     "json /usr/lib/python3.13/json/__init__.py\n"),
    ("print(isinstance('x', str), isinstance(1, (str, int)))", "True True\n"),
    ("print(type('x') == str, type(1) == str)", "True False\n"),
    ("import sys\nprint(type(sys.stdlib_module_names).__name__)",
     "frozenset\n"),
    ("print([open])", "[<built-in function open>]\n"),
)
for src, want in REPRS:
    o, e, rc = run(src)
    check("prints like python 3.13.5: %s" % src.splitlines()[-1][:50],
          (o, rc), (want, 0))
o, e, rc = run("def f(): pass\nprint(f)")
check("a function prints as one, with an address",
      re.fullmatch(r"<function f at 0x[0-9a-f]+>\n", o) is not None, True)
for src in ("print(open)", "def f(): pass\nprint(f)", "import json\nprint(json)",
            "import os\nprint(os.popen('true'))", "import os\nprint(os.environ)"):
    o, e, rc = run(src)
    check("no simulator name in the output: %s" % src.splitlines()[-1][:40],
          "pysim" in o + e or "_Builtin" in o + e or "_Func" in o + e, False)

# ------------------------------------------------------------------ (d)
SAFE_REAL = [json.dumps, json.loads, json.dump, json.load,
             re.match, re.search, re.fullmatch, re.findall, re.finditer,
             re.sub, re.subn, re.split, re.escape, re.compile,
             string.capwords,
             hashlib.md5, hashlib.sha1, hashlib.sha256,
             random.randint, random.choice, random.random,
             base64.b64decode, base64.b64encode, base64.b32decode,
             base64.b32encode, base64.b16decode, base64.b16encode,
             base64.urlsafe_b64decode, base64.urlsafe_b64encode,
             base64.decodebytes, base64.encodebytes,
             time.time, time.ctime, time.strftime, time.localtime,
             time.gmtime,
             urllib.parse.quote, urllib.parse.quote_plus,
             urllib.parse.unquote, urllib.parse.unquote_plus,
             urllib.parse.urlencode, urllib.parse.urlparse,
             urllib.parse.urlsplit, urllib.parse.urljoin]
SAFE_REAL += [sys.getsizeof]
# Real classes a script may hold, reviewed for what their public methods
# do: data in, data out (datetime arithmetic, StringIO buffers, UUID fields,
# Decimal at its default 28-digit context -- getcontext() is not exposed).
import datetime as _dt, io as _io, uuid as _uuid, decimal as _dec  # noqa
SAFE_REAL += [_dt.datetime, _dt.date, _dt.time, _dt.timedelta, _dt.timezone,
              _io.StringIO, _io.BytesIO, _uuid.UUID, _dec.Decimal]
SAFE_REAL += [getattr(math, n) for n in dir(math)
              if not n.startswith("_") and callable(getattr(math, n))]
SAFE_IDS = set(id(x) for x in SAFE_REAL)
SAFE_TYPES = tuple(x for x in SAFE_REAL if isinstance(x, type))
PLAIN = (str, bytes, bytearray, int, float, complex, bool, type(None))


def ours(v):
    """The simulator's own code: defined in pysim, so reviewed with it."""
    fn = getattr(v, "__func__", v)
    if getattr(fn, "__module__", None) == pysim.__name__:
        return True
    return getattr(type(v), "__module__", None) == pysim.__name__


SEEN, REACHED, KEEP = set(), [], []


def walk(v, path, depth=0):
    if depth > 8 or id(v) in SEEN:
        return
    SEEN.add(id(v))
    # Hold every object walked. SEEN is ids, and a freed temporary -- one
    # module's wrapper, a bound method -- hands its id to the next object;
    # without this, whole modules were skipped as "already seen".
    KEEP.append(v)
    REACHED.append(path)
    if isinstance(v, types.ModuleType):
        FAILS.append("FAIL a real module is reachable: %s = %r" % (path, v))
        CHECKS.append(False)
        return
    if isinstance(v, pysim._Module):
        for k, x in v._attrs.items():
            if not k.startswith("_"):
                walk(x, "%s.%s" % (path, k), depth + 1)
        return
    if isinstance(v, dict):
        if "__builtins__" in v:
            FAILS.append("FAIL a namespace with __builtins__ is reachable: %s"
                         % path)
            CHECKS.append(False)
        for k, x in list(v.items()):
            walk(x, "%s[%r]" % (path, k), depth + 1)
        return
    if isinstance(v, (list, tuple, set, frozenset)):
        for i, x in enumerate(v):
            walk(x, "%s[%d]" % (path, i), depth + 1)
        return
    if isinstance(v, PLAIN):
        return              # their methods are the pure builtin-type ones
    if isinstance(v, SAFE_TYPES):
        return              # an instance of a vetted class: its methods are
    if callable(v) and id(v) not in SAFE_IDS and not ours(v):
        FAILS.append("FAIL an unvetted callable is reachable: %s = %r"
                     % (path, v))
        CHECKS.append(False)
        return
    if id(v) in SAFE_IDS:
        return              # a vetted stdlib function: nothing public under it
    # An object of ours: follow every attribute _attr would hand out, by
    # the rule _attr itself uses -- a public reference to the shell, the
    # store or a real module would be another way out.
    for name in dir(v):
        if not pysim._exposed(v, name):
            continue
        try:
            x = getattr(v, name)
        except Exception:                                      # noqa: BLE001
            continue
        walk(x, "%s.%s" % (path, name), depth + 1)


SIM = pysim.Sim(SH)
before = len(FAILS)
for modname in sorted(pysim.MODULES):
    walk(pysim._Module(modname, pysim.MODULES[modname](SIM)), modname)
# Objects a module call hands back are reachable too.
for label, src in (("os.popen()", "os.popen('true')"),
                   ("os.environ", "os.environ"),
                   ("sys.stdin", "sys.stdin")):
    mod = pysim._Module(src.split(".")[0],
                        pysim.MODULES[src.split(".")[0]](SIM))
    obj = mod.get(src.split(".")[1].split("(")[0])
    if src.endswith("('true')"):
        obj = obj("true")
    walk(obj, label)
check("every reachable value is plain, ours, or a vetted stdlib callable",
      len(FAILS) == before, True)
MUST_REACH = ("json.loads", "re.sub", "math.sqrt", "string.digits",
              "hashlib.md5", "os.system", "sys.argv", "subprocess.check_output",
              "base64.b64decode", "os.environ.get", "sys.stdin.readline")
check("...and the walk actually covered the modules (sanity)",
      [p for p in MUST_REACH if p not in REACHED], [])

for src, want in (
        ("import os\nos.environ.sim", "'_Environ' object has no attribute 'sim'"),
        ("import os\nos.popen('true').sim", "'StringIO' object has no attribute 'sim'"),
        ("import os\nos.popen('true').text", "'StringIO' object has no attribute 'text'")):
    o, e, rc = run(src)
    check("instance data on our objects is not readable: %s" % src.split(chr(10))[-1],
          (last_line(e), rc), ("AttributeError: " + want, 1))
o, e, rc = run("import os\nprint(os.environ.get('HOME'))")
check("...while their methods still work", (o.strip() != "", rc), (True, 0))

for leftover in (SENTINEL, REAL):
    try:
        os.remove(leftover)
    except OSError:
        pass
try:
    os.rmdir(TMP)
except OSError:
    pass

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   pysimescape: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
