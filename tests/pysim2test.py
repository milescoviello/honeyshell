#!/usr/bin/env python3
"""python3 -c behaves like python 3.13: exceptions, exit status, the language.
Found by the 2026-11-22 overnight Qwen pass and measured on trixie's
python 3.13.5 (hp-test):
  F1   __name__ undefined                  now "__main__"; __file__ absolute
  F9/F163 raise SystemExit(4) / sys.exit("bye")   rc 4 / "bye" on stderr, rc 1
  F162/F229 raise ValueError("boom")       was "Exception: raised"; now the
                                           class and text, caught by name,
                                           bound as an exception object
  F3/F63/F230 getattr hasattr divmod pow format iter next callable ...
  F6/F165 lambda, dict/set comprehensions, walrus, classes, generators,
          *args/**kw/defaults -- all walked, none "unsupported"
  F173 IndentationError named as such; F171 recursion traceback folded as
       python folds it; exec(base64.b64decode(...)) runs in the simulator
exec/eval/compile/getattr are the simulator's own (pysimescapetest).

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore pysim2test.py      (expect N/N)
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
import fakeshell                                               # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


GOLDEN = [
    ("python3 -c 'print(__name__)'; echo rc=$?",
     '__main__\nrc=0\n',
     '', 0),
    ('printf \'print("in", __name__, __file__)\\n\' > g.py; python3 g.py; echo rc=$?',
     'in __main__ /tmp/g/g.py\nrc=0\n',
     '', 0),
    ('python3 -c \'raise ValueError("boom")\'; echo rc=$?',
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 1, in <module>\n    raise ValueError("boom")\nValueError: boom', 0),
    ("python3 -c 'raise SystemExit(4)'; echo rc=$?",
     'rc=4\n',
     '', 0),
    ('python3 -c \'import sys; sys.exit("bye")\'; echo rc=$?',
     'rc=1\n',
     'bye', 0),
    ("python3 -c 'import sys; sys.exit(None)'; echo rc=$?",
     'rc=0\n',
     '', 0),
    ("python3 -c 'import sys; sys.exit(300)'; echo rc=$?",
     'rc=44\n',
     '', 0),
    ("python3 -c 'exit(3)'; echo rc=$?",
     'rc=3\n',
     '', 0),
    ('python3 -c $\'try:\\n    raise KeyError("k")\\nexcept KeyError as e:\\n    print(type(e).__name__, repr(e), str(e), e.args)\'',
     "KeyError KeyError('k') 'k' ('k',)\n",
     '', 0),
    ('python3 -c $\'try:\\n    int("x")\\nexcept ValueError as e:\\n    print("caught", e)\'',
     "caught invalid literal for int() with base 10: 'x'\n",
     '', 0),
    ('python3 -c $\'try:\\n    open("/nope/x")\\nexcept OSError as e:\\n    print(e.errno, e.strerror, isinstance(e, FileNotFoundError))\'',
     '2 No such file or directory True\n',
     '', 0),
    ('python3 -c $\'class E(Exception): pass\\ntry:\\n    raise E("mine")\\nexcept E as e:\\n    print("got", e, type(e).__name__)\'',
     'got mine E\n',
     '', 0),
    ('python3 -c $\'try:\\n    import sys; sys.exit(5)\\nexcept SystemExit as e:\\n    print("code", e.code)\'',
     'code 5\n',
     '', 0),
    ('python3 -c $\'try:\\n    1/0\\nexcept Exception:\\n    print("zde")\\nfinally:\\n    print("fin")\'',
     'zde\nfin\n',
     '', 0),
    ('python3 -c \'print(getattr(len, "__name__"), hasattr("", "upper"), divmod(7, 2), pow(2, 10), format(3.14159, ".2f"))\'',
     'len True (3, 1) 1024 3.14\n',
     '', 0),
    ('python3 -c \'print(sorted(["b", "aa", "c"], key=lambda s: len(s)))\'',
     "['b', 'c', 'aa']\n",
     '', 0),
    ('python3 -c \'print({k: v for k, v in [(1, 2)]}, {x for x in "aab"} == {"a", "b"}, [x*y for x in (1, 2) for y in (10, 100)])\'',
     '{1: 2} True [10, 100, 20, 200]\n',
     '', 0),
    ('python3 -c \'import sys; print(type(sys.path).__name__, type(sys.modules).__name__ in ("dict", "_SysModules") and True)\'',
     'list True\n',
     '', 0),
    ("python3 -c $'class A:\\n    def __init__(self, x):\\n        self.x = x\\n    def get(self):\\n        return self.x * 2\\nprint(A(21).get())'",
     '42\n',
     '', 0),
    ('python3 -c $\'class B:\\n    n = 3\\n    @staticmethod\\n    def s(): return "st"\\n    @property\\n    def p(self): return self.n + 1\\nprint(B.n, B.s(), B().p)\'',
     '3 st 4\n',
     '', 0),
    ('python3 -c \'if (n := 5) > 3: print("walrus", n)\'',
     'walrus 5\n',
     '', 0),
    ('python3 -c \'import base64; exec(base64.b64decode("cHJpbnQoJ3VubG9ja2VkJyk="))\'',
     'unlocked\n',
     '', 0),
    ('python3 -c \'print(eval("2+3"))\'',
     '5\n',
     '', 0),
    ("python3 -c $'def f(a, b=2, *c, d=4, **e): return (a, b, c, d, e)\\nprint(f(1, 3, 5, d=6, z=7))'",
     "(1, 3, (5,), 6, {'z': 7})\n",
     '', 0),
    ("python3 -c $'def f(a): return a\\nf()'; echo rc=$?",
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 2, in <module>\n    f()\n    ~^^\nTypeError: f() missing 1 required positional argument: \'a\'', 0),
    ("python3 -c $'def gen():\\n    yield 1\\n    yield 2\\nprint(list(gen()), sum(x for x in range(5)))'",
     '[1, 2] 10\n',
     '', 0),
    ('python3 -c \'print(len("x" * 2000000), len(str(2 ** 5000)))\'',
     '2000000 1506\n',
     '', 0),
    ("python3 -c $'n = 0\\nfor i in range(200000):\\n    n += 1\\nprint(n)'",
     '200000\n',
     '', 0),
    ('python3 -c \'assert 1 == 2, "nope"\'; echo rc=$?',
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 1, in <module>\n    assert 1 == 2, "nope"\n           ^^^^^^\nAssertionError: nope', 0),
    ("python3 -c $'x = 1\\n  y = 2'; echo rc=$?",
     'rc=1\n',
     '  File "<string>", line 2\n    y = 2\nIndentationError: unexpected indent', 0),
    ("python3 -c 'print(next(iter([7])), list(map(lambda x: x + 1, [1, 2])))'",
     '7 [2, 3]\n',
     '', 0),
    ("python3 -c 'a, *b = [1, 2, 3]; print(a, b)'",
     '1 [2, 3]\n',
     '', 0),
    ('python3 -c \'print(callable(len), isinstance(ValueError("x"), Exception), issubclass(KeyError, LookupError))\'',
     'True True True\n',
     '', 0),
    ("python3 -c 'print(dir()[:3])'",
     "['__annotations__', '__builtins__', '__doc__']\n",
     '', 0),
    ('python3 -c \'import os; print(os.path.join("/", "etc"), os.path.join("a", "/b"), os.path.dirname("/a/b/"), os.path.basename("/a/b/"))\'',
     '/etc /b /a/b \n',
     '', 0),
]


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.run("mkdir -p /tmp/g; cd /tmp/g")
    sh._err[:] = []
    sh.exec_mode = True
    got = sh.run(case)
    got_err = "\n".join(str(e).rstrip("\n") for e in sh._err)
    check("stdout:  %s" % case[:60], got, out)
    check("stderr:  %s" % case[:60], got_err, err)
    check("status:  %s" % case[:60], sh.last_rc or 0, rc)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   pysim2: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
