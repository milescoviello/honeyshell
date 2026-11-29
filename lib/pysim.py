#!/usr/bin/env python3
"""A simulator for the python3 an attacker types, not an interpreter for it.

`python3 -c` did nothing at all here: `print(6*7)` printed nothing, a file
write created nothing, and only --version answered. On a box whose whole
story is a training node that is instantly wrong, and it is worse than
wrong -- `python3 -c` is a standard stager idiom, so every one-liner an
attacker ran was a capture we did not take.

The old code refused on purpose, and the instinct was right: attacker code
must never reach exec() or eval(). This keeps that rule absolutely -- the
source is parsed with ast.parse, which builds a tree and runs nothing, and
then a whitelist of node types is walked by hand. There is no code path
here that hands attacker text to the interpreter. That claim was false until
2026-11-22: json, math, re and string were the real modules' __dict__, and a
real module dict carries __builtins__, so `json.__builtins__["eval"]` was
Python's own eval and _call() ran it. Modules are now explicit name
allowlists, no name starting with `_` is ever looked up on one, and only the
names in BUILTIN_NAMES reach a real builtin (pysimescapetest.py holds all
three, and walks every reachable value for a callable nobody vetted).

What that buys, beyond not being obviously fake: os.system() and
subprocess calls are routed back through the shell, so a stager that
fetches its second stage through python is captured exactly as one that
used curl. That is the whole reason to do this rather than print a
plausible error.

Anything outside the subset raises the exception real python raises --
NameError, AttributeError, ModuleNotFoundError -- formatted as a real
traceback, so an unsupported construct looks like a mistake in their code
rather than a gap in ours.
"""

import ast
import builtins as _bi
import time as _time

import re
import regexguard
import pyreprdata

MAX_NODES = 20000
# The budget is wall time, as for the shell's loops: a step count made a
# 100k-iteration print loop die after ~20 s with "RecursionError" (F170) and
# `while True: i += 1` stop in 90 ms (F8). Past PY_SECONDS the program ends
# the way a process the box killed ends: no traceback, status 137, and the
# shell prints the job line. MAX_STEPS is only a backstop.
PY_SECONDS = 20.0
MAX_STEPS = 50000000
MAX_LOOP = 10000000
MAX_OUTPUT = 1 << 20
# One allocation the size of a real box's routine work, not of our output
# cap: 'x' * 2_000_000 is nothing to a 1 TiB training node (F235/F236).
MAX_ALLOC = 64 << 20
# ...and past MAX_ALLOC, up to what the box could hand a process, it is
# simulated (_BigSeq) rather than refused: `bytearray(2 << 30)` takes half
# a second on a node with 1 TiB, and our MemoryError beside `free` saying
# 1008 GiB available was the lie an outside review caught (2026-11-27).
# Past this the kernel's overcommit check refuses it, and so do we.
BOX_ALLOC_MAX = 1000 << 30
# Simulated call depth. Real python stops at 1000 frames; each simulated
# frame costs this interpreter several of its own, so the cap is lower and
# the traceback reports what python's would.
MAX_DEPTH = 90


class PyError(Exception):
    """A python-level exception the simulated program raised."""

    def __init__(self, kind, msg, lineno=1, mro=None, inst=None):
        Exception.__init__(self, msg)
        self.kind = kind
        self.msg = msg
        self.lineno = lineno
        self.node = None
        self.inst = inst
        self.mro = mro or _exc_mro(kind.rsplit(".", 1)[-1])
        self.tb = []                   # (function, line), innermost last


class _Killed(Exception):
    """The time budget ran out: the process is killed, as by the OOM killer."""


#: Exception classes real python has as builtins, by name.
_EXC_NAMES = frozenset(
    n for n in dir(_bi) if isinstance(getattr(_bi, n), type)
    and issubclass(getattr(_bi, n), BaseException))


def _exc_mro(name, extra=()):
    """The class names an exception is caught by, itself first."""
    cls = getattr(_bi, name, None) if name in _EXC_NAMES else None
    if cls is not None:
        return tuple(c.__name__ for c in cls.__mro__ if c is not object)
    out = [name] + list(extra) + list(_PARENTS.get(name, ()))
    for base in ("Exception", "BaseException"):
        if base not in out:
            out.append(base)
    return tuple(out)


def _kind_of(exc):
    """The name a traceback prints for a real exception: qualified unless it
    is a builtin (json.decoder.JSONDecodeError, not JSONDecodeError)."""
    cls = type(exc)
    mod = getattr(cls, "__module__", "builtins")
    if mod in ("builtins", "exceptions"):
        return cls.__name__
    return "%s.%s" % (mod, cls.__qualname__)


def _from_real(exc, line):
    """A PyError for an exception a real (vetted) function raised."""
    cls = type(exc)
    mro = tuple(c.__name__ for c in cls.__mro__ if c is not object)
    args = getattr(exc, "args", ())
    return PyError(_kind_of(exc), str(exc), line, mro=mro,
                   inst=_ExcInst(_ExcClass(cls.__name__, mro[1:],
                                           None if cls.__module__ in (
                                               "builtins",) else
                                           cls.__module__), args,
                                 text=str(exc)))


class _Exit(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        Exception.__init__(self)
        self.value = value


# What python 3.13.5 on web01 itself prints for these objects -- measured on
# the guest's own interpreter, 2026-11-22. Every simulator object printed as
# `<pysim._Builtin object at 0x...>`, and the visitor of 2026-10-17 ran
# `print(open)`, read the word pysim off it and searched the disk for pysim*.
_MODULE_REPRS = {
    "os": "<module 'os' (frozen)>", "sys": "<module 'sys' (built-in)>",
    "posixpath": "<module 'posixpath' (frozen)>",
    "math": "<module 'math' (built-in)>", "time": "<module 'time' (built-in)>",
    "builtins": "<module 'builtins' (built-in)>",
    "sys.stdout": "<_io.TextIOWrapper name='<stdout>' mode='w' "
                  "encoding='utf-8'>",
    "sys.stderr": "<_io.TextIOWrapper name='<stderr>' mode='w' "
                  "encoding='utf-8'>",
}
_PACKAGES = frozenset(("json", "re", "urllib"))
#: Underscore names a module table may hand out: our own callables only.
_UNDERSCORE_OK = frozenset((("os", "_exit"), ("torch", "__version__"),
                            ("torch.version", "__version__")))
#: Top-level packages that live in /usr/local's dist-packages.
_SITE_TOPS = frozenset(("torch",))
_NO_FILE = frozenset(("sys", "math", "time", "builtins", "sys.stdout",
                      "sys.stderr"))


def _module_file(name):
    """The __file__ the guest's stdlib module has, e.g. urllib.request ->
    /usr/lib/python3.13/urllib/request.py."""
    if name.split(".")[0] in _SITE_TOPS:
        # pip's, under /usr/local (fakeshell.mlenv): torch is a package,
        # and so is each of the submodules it hands out here.
        if name in ("torch.version", "torch.cuda.nccl"):
            return "/usr/local/lib/python3.13/dist-packages/%s.py" % (
                name.replace(".", "/"))
        return "/usr/local/lib/python3.13/dist-packages/%s/__init__.py" % (
            name.replace(".", "/"))
    if name in _PACKAGES:
        return "/usr/lib/python3.13/%s/__init__.py" % name
    return "/usr/lib/python3.13/%s.py" % name.replace(".", "/")


_REAL_MODS = {}


def _real_module(name):
    """The host's own stdlib module of this name -- read for how its
    functions present themselves and what dir() lists, never called.
    Only names this simulator itself provides, and never torch."""
    top = name.split(".")[0]
    if (top not in MODULES and name != "posixpath") or top == "torch":
        return None
    if name not in _REAL_MODS:
        try:
            import importlib
            _REAL_MODS[name] = importlib.import_module(
                "posixpath" if name == "os.path" else name)
        except Exception:                                  # noqa: BLE001
            _REAL_MODS[name] = None
    return _REAL_MODS[name]


class _InstAttr(object):
    """A class attribute that reads differently on an instance."""

    def __init__(self, get, default):
        self._g, self._d = get, default

    def __get__(self, obj, cls=None):
        return self._d if obj is None else self._g(obj)


class _ModFunc(object):
    """A module function as the real one shows itself. Ours are lambdas
    and closures, so `print(os.getcwd)` printed "<function
    _os_mod.<locals>.<lambda> at 0x...>" -- the simulator's own names --
    where python says "<built-in function getcwd>" (replay v8)."""

    def __init__(self, fn, mod, name):
        self._fn, self._mod, self._name = fn, mod, name

    def __call__(self, *a, **k):
        return self._fn(*a, **k)

    def _real(self):
        return getattr(_real_module(self._mod), self._name, None)

    def _measured(self):
        """The guest's own repr of this attribute (refdiff 61), with an
        address where python prints one, or None."""
        import re
        r = pyreprdata.ATTRS.get(self._mod, {}).get(self._name)
        if r is None:
            return None
        addr = " at 0x%x" % (0x7f0000000000 + (id(self) & 0xffffffffff))
        if re.match(r"^<function [^ >]+>$", r):
            return r[:-1] + addr + ">"
        return re.sub(r"(\w[\w.]*) object>", r"\1 object%s>" % addr, r)

    def __repr__(self):
        import types
        got = self._measured()
        if got is not None:
            return got
        real = self._real()
        if isinstance(real, (types.BuiltinFunctionType,
                             types.BuiltinMethodType)):
            return "<built-in function %s>" % real.__name__
        if isinstance(real, types.FunctionType):
            return "<function %s at 0x%x>" % (real.__qualname__, id(self))
        if isinstance(real, type):
            return "<class '%s.%s'>" % (real.__module__, real.__qualname__)
        return "<built-in function %s>" % self._name

    def _kind(self):
        """The type python reports for the real function."""
        import types
        r = pyreprdata.ATTRS.get(self._mod, {}).get(self._name, "")
        for head, kind in (("<function ", "function"),
                           ("<bound method ", "method"),
                           ("<built-in ", "builtin_function_or_method"),
                           ("<class ", "type")):
            if r.startswith(head):
                return kind
        real = self._real()
        if isinstance(real, types.FunctionType):
            return "function"
        if isinstance(real, type):
            return "type"
        return "builtin_function_or_method"

    def attr(self, k, lineno=1):
        """Attribute access from a script: the four a function answers,
        else python's own complaint about the function's type."""
        if k in ("__name__", "__qualname__"):
            return getattr(self._real(), k, self._name)
        if k == "__module__":
            return getattr(self._real(), k, self._mod)
        if k == "__doc__":
            return getattr(self._real(), k, None)
        raise PyError("AttributeError", "'%s' object has no attribute '%s'"
                      % (self._kind(), k), lineno)

    def __getattr__(self, k):
        if k in ("__name__", "__qualname__"):
            return getattr(self._real(), k, self._name)
        if k == "__doc__":
            return getattr(self._real(), k, None)
        return getattr(self._fn, k)

    __module__ = _InstAttr(
        lambda o: getattr(o._real(), "__module__", o._mod), __name__)


class _Module(object):
    """A stand-in for an imported module: attribute lookup, nothing else."""

    def __init__(self, name, attrs):
        self.__name__ = name
        self._attrs = attrs
        self._wrapped = {}

    def __repr__(self):
        # The guest's own, where batch 61 printed it: atexit, errno, grp,
        # pwd, zlib are built-in, io and stat frozen, collections, logging,
        # pathlib and importlib packages.
        return pyreprdata.MODULES.get(self.__name__) or \
            _MODULE_REPRS.get(self.__name__) or "<module '%s' from '%s'>" \
            % (self.__name__, _module_file(self.__name__))

    def get(self, attr, lineno=1):
        # Nothing starting with `_`, whatever the table holds. A real
        # module's namespace has __builtins__, __loader__, __spec__ and
        # every module it imported itself (json.codecs, re.functools,
        # re.enum, re.copyreg); `json.__builtins__["eval"]` reached the real
        # eval through here. Real python would answer some of these; a
        # missing dunder reads as a stripped-down build, not as a sandbox.
        if (not attr.startswith("_") or (self.__name__, attr) in
                _UNDERSCORE_OK) and attr in self._attrs:
            v = self._attrs[attr]
            import types
            import functools
            if isinstance(v, (types.FunctionType, functools.partial,
                              types.MethodType, types.BuiltinFunctionType,
                              types.BuiltinMethodType)):
                w = self._wrapped.get(attr)
                if w is None or w._fn is not v:
                    w = self._wrapped[attr] = _ModFunc(v, self.__name__, attr)
                return w
            return v
        # The two dunders scripts read, as plain strings: nothing reachable.
        if attr == "__name__" and not self.__name__.startswith("sys.std"):
            return self.__name__
        if attr == "__file__" and self.__name__ not in _NO_FILE:
            return _module_file(self.__name__)
        raise PyError("AttributeError",
                      "module '%s' has no attribute '%s'"
                      % (self.__name__, attr), lineno)


class Sim(object):
    """Walks a parsed tree. Never calls exec, eval or compile."""

    def __init__(self, shell, argv=None, stdin=""):
        self.sh = shell
        self.out = []
        self.err = []
        self.steps = 0
        self.stdin = stdin
        # One object, so read/readline/readlines/iteration and input() all
        # advance the same position.
        self.stdin_obj = _StdIn(stdin)
        self.scope = {}
        self.argv = argv or ["-c"]
        self.exit_code = 0
        self._modules = {}
        # Files opened without `with`. CPython flushes them when the object
        # is collected or the interpreter exits, so `open(p,"w").write(x)`
        # -- one of the commonest one-liner idioms there is -- really does
        # leave a file behind. Ours dropped it: nothing called close().
        self._open_files = []
        self.depth = 0
        self.deadline = _time.monotonic() + PY_SECONDS
        self._cur_exc = []             # exceptions being handled
        self._yields = []              # collectors for running generators
        self.source = ""
        self.classes = {}
        self.filename = "<string>"
        self._stdout_mod = self._stderr_mod = None
        fs = getattr(shell, "fs", None)
        self.pid = getattr(fs, "next_pid", 4242) if fs is not None else 4242

    # -- plumbing ---------------------------------------------------------
    def write(self, text):
        cur = sum(len(x) for x in self.out)
        if cur + len(text) > MAX_OUTPUT:
            text = text[:max(0, MAX_OUTPUT - cur)]
        if text:
            self.out.append(text)

    def _tick(self, node):
        self.steps += 1
        if not self.steps & 1023 and _time.monotonic() > self.deadline:
            raise _Killed()
        if self.steps > MAX_STEPS:
            raise _Killed()

    # -- expressions ------------------------------------------------------
    def ev(self, n):
        try:
            return self._ev(n)
        except PyError as exc:
            # Keep the innermost failing expression, not its enclosing call.
            if exc.node is None and hasattr(n, "col_offset"):
                exc.node = n
                exc.lineno = n.lineno
            raise

    def _ev(self, n):
        self._tick(n)
        t = type(n)
        if t is ast.Constant:
            return n.value
        if t is ast.Name:
            if n.id in self.scope:
                return self.scope[n.id]
            if n.id in BUILTIN_NAMES:
                return _Builtin(n.id)
            if n.id in _EXC_NAMES:
                return _ExcClass(n.id)
            if n.id in _CONSTS:
                return _CONSTS[n.id]
            raise PyError("NameError",
                          "name '%s' is not defined" % n.id, n.lineno)
        if t is ast.BinOp:
            return self._binop(n)
        if t is ast.UnaryOp:
            v = self.ev(n.operand)
            o = type(n.op)
            if o is ast.USub:
                return -v
            if o is ast.UAdd:
                return +v
            if o is ast.Not:
                return not v
            if o is ast.Invert:
                return ~v
            raise PyError("SyntaxError", "unsupported unary op", n.lineno)
        if t is ast.BoolOp:
            if type(n.op) is ast.And:
                v = True
                for x in n.values:
                    v = self.ev(x)
                    if not v:
                        return v
                return v
            v = False
            for x in n.values:
                v = self.ev(x)
                if v:
                    return v
            return v
        if t is ast.Compare:
            left = self.ev(n.comparators[0]) if False else self.ev(n.left)
            for op, comp in zip(n.ops, n.comparators):
                right = self.ev(comp)
                if not self._cmp(op, left, right, n.lineno):
                    return False
                left = right
            return True
        if t is ast.IfExp:
            return self.ev(n.body) if self.ev(n.test) else self.ev(n.orelse)
        if t is ast.JoinedStr:
            parts = []
            for v in n.values:
                if type(v) is ast.Constant:
                    parts.append(str(v.value))
                elif type(v) is ast.FormattedValue:
                    val = self.ev(v.value)
                    # !r, !s and !a were dropped, so f"{x!r}" printed x
                    # unquoted -- and f"{x=}", which python compiles to
                    # "x=" plus {x!r}, lost its quotes the same way (F174).
                    conv = v.conversion
                    if conv == 114:
                        val = repr(val)
                    elif conv == 97:
                        val = ascii(val)
                    elif conv == 115:
                        val = str(val)
                    if v.format_spec is not None:
                        # The spec is itself an f-string: {x:>{w}} nests.
                        spec = self.ev(v.format_spec)
                        try:
                            parts.append(format(val, spec))
                        except (ValueError, TypeError) as exc:
                            if isinstance(val, _Instance):
                                parts.append(str(val))
                            else:
                                raise PyError(type(exc).__name__, str(exc),
                                              getattr(n, "lineno", 1))
                    else:
                        parts.append(_disp(val) if conv == -1 else val)
            return "".join(parts)
        if t is ast.List:
            return [self.ev(x) for x in n.elts]
        if t is ast.Tuple:
            return tuple(self.ev(x) for x in n.elts)
        if t is ast.Set:
            return set(self.ev(x) for x in n.elts)
        if t is ast.Dict:
            return dict((self.ev(k), self.ev(v))
                        for k, v in zip(n.keys, n.values))
        if t is ast.Subscript:
            base = self.ev(n.value)
            key = self._slice_key(n.slice)
            if isinstance(base, (_Instance, _Class)):
                return self._dunder(base, "__getitem__", [key], n.lineno)
            try:
                return base[key]
            except PyError:
                raise
            except Exception as exc:
                raise _from_real(exc, n.lineno)
        if t is ast.Attribute:
            return self._attr(n)
        if t is ast.Call:
            return self._call(n)
        if t is ast.ListComp:
            return list(self._comp(n, n.elt))
        if t is ast.GeneratorExp:
            return iter(list(self._comp(n, n.elt)))
        if t is ast.SetComp:
            return set(self._comp(n, n.elt))
        if t is ast.DictComp:
            return dict(self._comp(n, (n.key, n.value)))
        if t is ast.Lambda:
            return _Func(n, self, [self.ev(d) for d in n.args.defaults],
                         [self.ev(d) if d is not None else _REQUIRED
                          for d in n.args.kw_defaults], name="<lambda>")
        if t is ast.NamedExpr:
            v = self.ev(n.value)
            self._bind(n.target, v)
            return v
        if t in (ast.Yield, ast.YieldFrom):
            if not self._yields:
                raise PyError("SyntaxError", "'yield' outside function",
                              n.lineno)
            v = self.ev(n.value) if n.value is not None else None
            if t is ast.YieldFrom:
                for x in v:
                    self._yields[-1].append(x)
            else:
                self._yields[-1].append(v)
            return None
        if t is ast.Starred:
            return self.ev(n.value)
        raise PyError("SyntaxError",
                      "unsupported expression", getattr(n, "lineno", 1))

    def _cmp(self, op, a, b, lineno):
        o = type(op)
        try:
            if o is ast.Eq:
                return a == b
            if o is ast.NotEq:
                return a != b
            if o is ast.Lt:
                return a < b
            if o is ast.LtE:
                return a <= b
            if o is ast.Gt:
                return a > b
            if o is ast.GtE:
                return a >= b
            if o is ast.In:
                return a in b
            if o is ast.NotIn:
                return a not in b
            if o is ast.Is:
                return a is b
            if o is ast.IsNot:
                return a is not b
        except Exception as exc:
            raise PyError(type(exc).__name__, str(exc), lineno)
        raise PyError("SyntaxError", "unsupported comparison", lineno)

    def _binop(self, n):
        a, b = self.ev(n.left), self.ev(n.right)
        o = type(n.op)
        try:
            if o is ast.Add:
                return a + b
            if o is ast.Sub:
                return a - b
            if o is ast.Mult:
                # A one-liner that builds a gigabyte string is a memory
                # bomb aimed at us, not at the box being imitated.
                for x, k in ((a, b), (b, a)):
                    if isinstance(x, (str, bytes, bytearray, list, tuple)) \
                            and isinstance(k, int) and \
                            not isinstance(k, bool) and \
                            len(x) * max(k, 0) > MAX_ALLOC:
                        return _big_or_fail(
                            type(x).__name__, x, k, n.lineno)
                return a * b
            if o is ast.Div:
                return a / b
            if o is ast.FloorDiv:
                return a // b
            if o is ast.Mod:
                return a % b
            if o is ast.Pow:
                _pow_guard(a, b, n.lineno)
                return a ** b
            if o is ast.BitOr:
                return a | b
            if o is ast.BitAnd:
                return a & b
            if o is ast.BitXor:
                return a ^ b
            if o is ast.LShift:
                if isinstance(a, int) and isinstance(b, int) and a and \
                        b > (MAX_ALLOC * 8):
                    raise PyError("MemoryError", "", n.lineno)
                return a << b
            if o is ast.RShift:
                return a >> b
        except PyError:
            raise
        except Exception as exc:
            raise _from_real(exc, n.lineno)
        raise PyError("SyntaxError", "unsupported operator", n.lineno)

    def _comp(self, n, elt):
        """Every `for ... if ...` clause in order, the way python nests them.
        Only the first clause was read, so [x*y for x in a for y in b]
        ignored b."""
        saved = self.scope
        # The first iterable is evaluated where the comprehension stands;
        # everything else runs in a scope of its own, so iterating
        # globals() while binding the loop variable is fine, as in python.
        first = self.ev(n.generators[0].iter)
        self.scope = dict(saved)
        out = []
        try:
            self._comp_level(n, n.generators, 0, elt, out, first)
        finally:
            # The loop variables stay inside, but a walrus binds outside.
            walrus = dict((k, self.scope[k]) for k in self._walrus_names(n)
                          if k in self.scope)
            self.scope = saved
            self.scope.update(walrus)
        return out

    @staticmethod
    def _walrus_names(n):
        return [x.target.id for x in ast.walk(n)
                if isinstance(x, ast.NamedExpr)
                and isinstance(x.target, ast.Name)]

    def _comp_level(self, n, gens, i, elt, out, first=None):
        gen = gens[i]
        src = first if i == 0 else self.ev(gen.iter)
        try:
            src = iter(src)
        except TypeError:
            raise PyError("TypeError", "'%s' object is not iterable"
                          % self._tname(src), n.lineno)
        for item in src:
            if len(out) > MAX_LOOP:
                raise PyError("MemoryError", "", n.lineno)
            self._tick(n)
            self._bind(gen.target, item)
            if not all(self.ev(c) for c in gen.ifs):
                continue
            if i + 1 < len(gens):
                self._comp_level(n, gens, i + 1, elt, out)
            elif isinstance(elt, tuple):
                out.append((self.ev(elt[0]), self.ev(elt[1])))
            else:
                out.append(self.ev(elt))

    # -- statements -------------------------------------------------------
    def _bind(self, target, value):
        t = type(target)
        if t is ast.Name:
            self.scope[target.id] = value
            return
        if t in (ast.Tuple, ast.List):
            try:
                vals = list(value)
            except TypeError:
                raise PyError("TypeError", "cannot unpack non-iterable %s "
                              "object" % type(value).__name__,
                              getattr(target, "lineno", 1))
            star = [i for i, e in enumerate(target.elts)
                    if type(e) is ast.Starred]
            n_t = len(target.elts)
            if star:
                k = star[0]
                after = n_t - k - 1
                if len(vals) < n_t - 1:
                    raise PyError("ValueError", "not enough values to unpack "
                                  "(expected at least %d, got %d)"
                                  % (n_t - 1, len(vals)),
                                  getattr(target, "lineno", 1))
                for tgt, val in zip(target.elts[:k], vals[:k]):
                    self._bind(tgt, val)
                self._bind(target.elts[k].value,
                           vals[k:len(vals) - after] if after else vals[k:])
                for tgt, val in zip(target.elts[k + 1:],
                                    vals[len(vals) - after:] if after else []):
                    self._bind(tgt, val)
                return
            if len(vals) != n_t:
                raise PyError("ValueError", (
                    "not enough values to unpack (expected %d, got %d)"
                    if len(vals) < n_t else
                    "too many values to unpack (expected %d, got %d)")
                    % (n_t, len(vals)), getattr(target, "lineno", 1))
            for tgt, val in zip(target.elts, vals):
                self._bind(tgt, val)
            return
        if t is ast.Subscript:
            base = self.ev(target.value)
            key = self._slice_key(target.slice)
            try:
                base[key] = value
            except PyError:
                raise
            except Exception as exc:
                raise _from_real(exc, getattr(target, "lineno", 1))
            return
        if t is ast.Starred:
            self._bind(target.value, list(value))
            return
        if t is ast.Attribute:
            base = self.ev(target.value)
            if isinstance(base, (_Instance, _Class)):
                base.attrs[target.attr] = value
                return
            if isinstance(base, _ExcInst):
                base.attrs[target.attr] = value
                return
            raise PyError("AttributeError", "'%s' object attribute '%s' is "
                          "read-only" % (self._tname(base), target.attr),
                          getattr(target, "lineno", 1))
        raise PyError("SyntaxError", "cannot assign",
                      getattr(target, "lineno", 1))

    def run_body(self, body):
        for st in body:
            self.exec_stmt(st)

    def exec_stmt(self, n):
        self._tick(n)
        t = type(n)
        if t is ast.Expr:
            self.ev(n.value)
            return
        if t is ast.Assign:
            v = self.ev(n.value)
            for tgt in n.targets:
                self._bind(tgt, v)
            return
        if t is ast.AugAssign:
            cur = self.ev(n.target) if type(n.target) is not ast.Name else \
                self.scope.get(n.target.id)
            if cur is None and type(n.target) is ast.Name \
                    and n.target.id not in self.scope:
                raise PyError("NameError",
                              "name '%s' is not defined" % n.target.id,
                              n.lineno)
            fake = ast.BinOp(left=ast.Constant(value=cur), op=n.op,
                             right=n.value)
            fake.lineno = n.lineno
            self._bind(n.target, self._binop(fake))
            return
        if t is ast.AnnAssign:
            if n.value is not None:
                self._bind(n.target, self.ev(n.value))
            return
        if t is ast.If:
            if self.ev(n.test):
                self.run_body(n.body)
            else:
                self.run_body(n.orelse)
            return
        if t is ast.For:
            it = self.ev(n.iter)
            try:
                it = iter(it)
            except TypeError:
                raise PyError("TypeError", "'%s' object is not iterable"
                              % self._tname(it), n.lineno)
            for item in it:
                self._tick(n)
                self._bind(n.target, item)
                try:
                    self.run_body(n.body)
                except _Break:
                    break
                except _Continue:
                    continue
            else:
                self.run_body(n.orelse)
            return
        if t is ast.While:
            while self.ev(n.test):
                self._tick(n)
                try:
                    self.run_body(n.body)
                except _Break:
                    break
                except _Continue:
                    continue
            else:
                self.run_body(n.orelse)
            return
        if t is ast.Break:
            raise _Break()
        if t is ast.Continue:
            raise _Continue()
        if t is ast.Pass:
            return
        if t is ast.Import or t is ast.ImportFrom:
            # The failing statement is what 3.13 underlines when it shares
            # its line: `import crypt; print(...)` gets ^^^^^^^^^^^^ under
            # the import (refdiff v8). Ours printed the line bare.
            try:
                if t is ast.Import:
                    for al in n.names:
                        # `import a.b` binds a, `import a.b as x` binds a.b
                        # itself. Both used to bind a, so `import
                        # urllib.request as r` made r the package and
                        # `r.urlopen` an AttributeError.
                        leaf = self._import_path(al.name, n.lineno)
                        self.scope[al.asname or al.name.split(".")[0]] = (
                            leaf if al.asname
                            else self._import(al.name, n.lineno))
                else:
                    mod = self._import_path(n.module or "", n.lineno)
                    for al in n.names:
                        self.scope[al.asname or al.name] = mod.get(
                            al.name, n.lineno)
            except PyError as e:
                if e.node is None:
                    e.node = n
                raise
            return
        if t is ast.Try:
            try:
                self.run_body(n.body)
            except (PyError, _Exit) as exc:
                if isinstance(exc, _Exit):
                    # SystemExit is an exception like any other: a bare
                    # except, BaseException or SystemExit catch it.
                    err = PyError("SystemExit", "" if exc.code is None
                                  else str(exc.code), n.lineno,
                                  inst=_ExcInst(_ExcClass("SystemExit"),
                                                () if exc.code is None
                                                else (exc.code,)))
                else:
                    err = exc
                for h in n.handlers:
                    if self._handler_matches(h, err):
                        if h.name:
                            self.scope[h.name] = self._exc_obj(err)
                        self._cur_exc.append(err)
                        try:
                            self.run_body(h.body)
                        finally:
                            self._cur_exc.pop()
                            if h.name:
                                self.scope.pop(h.name, None)
                        break
                else:
                    raise
            else:
                self.run_body(n.orelse)
            finally:
                self.run_body(n.finalbody)
            return
        if t is ast.Raise:
            # The exception the script names, with its message. Every raise
            # used to be "Exception: raised", so `raise ValueError("boom")`
            # printed neither the class nor the text and no named except
            # clause could catch it (F162).
            if n.exc is None:
                if self._cur_exc:
                    raise self._cur_exc[-1]
                raise PyError("RuntimeError", "No active exception to "
                              "reraise", n.lineno)
            v = self.ev(n.exc)
            if isinstance(v, (_ExcClass, _Class)):
                v = self._invoke(v, [], {}, n.lineno)
            if isinstance(v, _Instance) and v.cls.exc_parents is not None:
                inst = v
                kind = v.cls.name
                mro = (v.cls.name,) + v.cls.exc_parents
                msg = v.exc_text()
            elif isinstance(v, _ExcInst):
                inst, kind, mro, msg = v, v.cls.qualname(), v.cls.mro_names(), \
                    str(v)
            else:
                raise PyError("TypeError", "exceptions must derive from "
                              "BaseException", n.lineno)
            if kind == "SystemExit":
                raise _Exit(v.args[0] if getattr(v, "args", ()) else None)
            raise PyError(kind, msg, n.lineno, mro=mro, inst=inst)
        if t is ast.FunctionDef:
            fn = _Func(n, self, [self.ev(d) for d in n.args.defaults],
                       [self.ev(d) if d is not None else _REQUIRED
                        for d in n.args.kw_defaults])
            for dec in reversed(n.decorator_list):
                fn = self._invoke(self.ev(dec), [fn], {}, n.lineno)
            self.scope[n.name] = fn
            return
        if t is ast.ClassDef:
            self.scope[n.name] = self._make_class(n)
            return
        if t is ast.Assert:
            if not self.ev(n.test):
                msg = self.ev(n.msg) if n.msg is not None else None
                err = PyError("AssertionError",
                              "" if msg is None else str(msg), n.lineno,
                              inst=_ExcInst(_ExcClass("AssertionError"),
                                            () if msg is None else (msg,)))
                err.node = n.test
                raise err
            return
        if t is ast.Return:
            raise _Return(self.ev(n.value) if n.value else None)
        if t is ast.With:
            vals = []
            for item in n.items:
                v = self.ev(item.context_expr)
                vals.append(v)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, v)
            try:
                self.run_body(n.body)
            finally:
                for v in vals:
                    if isinstance(v, _FileObj):
                        v.close()
            return
        if t is ast.Delete:
            for tgt in n.targets:
                if type(tgt) is ast.Name:
                    if tgt.id not in self.scope:
                        raise PyError("NameError", "name '%s' is not defined"
                                      % tgt.id, n.lineno)
                    self.scope.pop(tgt.id, None)
                elif type(tgt) is ast.Subscript:
                    base = self.ev(tgt.value)
                    try:
                        del base[self._slice_key(tgt.slice)]
                    except PyError:
                        raise
                    except Exception as exc:
                        raise _from_real(exc, n.lineno)
                elif type(tgt) is ast.Attribute:
                    base = self.ev(tgt.value)
                    if isinstance(base, (_Instance, _Class)):
                        base.attrs.pop(tgt.attr, None)
            return
        if t is ast.Global or t is ast.Nonlocal:
            return
        raise PyError("SyntaxError", "unsupported statement",
                      getattr(n, "lineno", 1))

    def _handler_matches(self, h, exc):
        if h.type is None:
            return True
        # A handler names a class by its last part however it is spelled --
        # `URLError`, `error.URLError`, `urllib.error.URLError` -- and a
        # class is caught by its parents too.
        types = h.type.elts if type(h.type) is ast.Tuple else [h.type]
        names = [x.id if type(x) is ast.Name else x.attr for x in types
                 if type(x) in (ast.Name, ast.Attribute)]
        # Aliases python keeps for old names: socket.timeout is TimeoutError,
        # socket.error / IOError / EnvironmentError are OSError.
        names = [_EXC_ALIASES.get(x, x) for x in names]
        kind = exc.kind.rsplit(".", 1)[-1]
        mro = tuple(exc.mro) + _PARENTS.get(kind, ())
        if kind == "SystemExit" or kind == "KeyboardInterrupt":
            # BaseException-only: `except Exception` does not catch these.
            return any(k in names for k in mro)
        return any(k in names for k in (kind,) + mro) \
            or "Exception" in names or "BaseException" in names


    def _slice_key(self, sl):
        if type(sl) is ast.Slice:
            return slice(self.ev(sl.lower) if sl.lower else None,
                         self.ev(sl.upper) if sl.upper else None,
                         self.ev(sl.step) if sl.step else None)
        if type(sl) is ast.Tuple and any(type(x) is ast.Slice
                                         for x in sl.elts):
            return tuple(self._slice_key(x) for x in sl.elts)
        return self.ev(sl)

    @staticmethod
    def _tname(v):
        if isinstance(v, _Instance):
            return v.cls.name
        if isinstance(v, _ExcInst):
            return v.cls.name
        st = _sim_type(v)
        if isinstance(st, _SimType):
            return st.name.rsplit(".", 1)[-1]
        return type(v).__name__

    def _exc_obj(self, err):
        """What `except E as e` binds: the exception object, not its text."""
        if err.inst is not None:
            return err.inst
        name = err.kind.rsplit(".", 1)[-1]
        mod = err.kind.rsplit(".", 1)[0] if "." in err.kind else None
        args = ()
        m = _ERRNO_RE.match(err.msg or "")
        if m and ("OSError" in err.mro or name in _OSERRORS):
            args = (int(m.group(1)), m.group(2)) + (
                (m.group(3),) if m.group(3) is not None else ())
        err.inst = _ExcInst(_ExcClass(name, err.mro[1:], mod), args,
                            text=err.msg)
        return err.inst

    def _make_class(self, n):
        bases = [self.ev(b) for b in n.bases]
        exc_parents = None
        for b in bases:
            if isinstance(b, _ExcClass):
                exc_parents = b.mro_names()
            elif isinstance(b, _Class) and b.exc_parents is not None:
                exc_parents = (b.name,) + b.exc_parents
        saved = self.scope
        self.scope = dict(saved)
        before = set(self.scope)
        try:
            self.run_body(n.body)
            attrs = dict((k, v) for k, v in self.scope.items()
                         if k not in before or saved.get(k) is not v)
        finally:
            self.scope = saved
        cls = _Class(n.name, [b for b in bases if isinstance(b, _Class)],
                     attrs, exc_parents)
        for dec in reversed(n.decorator_list):
            cls = self._invoke(self.ev(dec), [cls], {}, n.lineno)
        return cls

    def _dunder(self, inst, name, args, line):
        fn = inst.lookup(name)
        if fn is None:
            raise PyError("TypeError", "'%s' object is not subscriptable"
                          % inst.cls.name if name == "__getitem__" else
                          "'%s' object has no attribute '%s'"
                          % (inst.cls.name, name), line)
        return self._invoke(fn, [inst] + list(args), {}, line)

    def _bind_args(self, fn, args, kw, line):
        a = fn.node.args
        params = [p.arg for p in a.posonlyargs + a.args]
        kwonly = [p.arg for p in a.kwonlyargs]
        fname = fn.name
        bound = {}
        if len(args) > len(params) and a.vararg is None:
            raise PyError("TypeError", "%s() takes %d positional argument%s "
                          "but %d %s given" % (
                              fname, len(params),
                              "" if len(params) == 1 else "s", len(args),
                              "was" if len(args) == 1 else "were"), line)
        for p, v in zip(params, args):
            bound[p] = v
        if a.vararg is not None:
            bound[a.vararg.arg] = tuple(args[len(params):])
        extra = {}
        for k, v in kw.items():
            if k in params or k in kwonly:
                if k in bound:
                    raise PyError("TypeError", "%s() got multiple values for "
                                  "argument '%s'" % (fname, k), line)
                bound[k] = v
            elif a.kwarg is not None:
                extra[k] = v
            else:
                raise PyError("TypeError", "%s() got an unexpected keyword "
                              "argument '%s'" % (fname, k), line)
        nd = len(fn.defaults)
        missing = []
        for i, p in enumerate(params):
            if p not in bound:
                j = i - (len(params) - nd)
                if j >= 0:
                    bound[p] = fn.defaults[j]
                else:
                    missing.append(p)
        if missing:
            raise PyError("TypeError", "%s() missing %d required positional "
                          "argument%s: %s" % (
                              fname, len(missing),
                              "" if len(missing) == 1 else "s",
                              " and ".join(", ".join(repr(m) for m in
                                                     missing[:-1]).split(", ")
                                           + [repr(missing[-1])])
                              if len(missing) > 1 else repr(missing[0])),
                          line)
        for p, d in zip(kwonly, fn.kw_defaults):
            if p not in bound:
                if d is _REQUIRED:
                    raise PyError("TypeError", "%s() missing 1 required "
                                  "keyword-only argument: '%s'" % (fname, p),
                                  line)
                bound[p] = d
        if a.kwarg is not None:
            bound[a.kwarg.arg] = extra
        return bound

    def _invoke(self, fn, args, kw, line):
        """Call any callable the script can reach, with values."""
        if isinstance(fn, _Func):
            bound = self._bind_args(fn, args, kw, line)
            if self.depth >= MAX_DEPTH:
                raise PyError("RecursionError",
                              "maximum recursion depth exceeded", line)
            saved = self.scope
            self.scope = dict(saved)
            self.scope.update(bound)
            self.depth += 1
            if fn.is_gen:
                # Generators run eagerly: the body runs to completion and the
                # caller iterates what it yielded. An endless generator ends
                # on the time budget, like an endless loop.
                self._yields.append([])
            try:
                if isinstance(fn.node, ast.Lambda):
                    return self.ev(fn.node.body)
                try:
                    self.run_body(fn.node.body)
                    result = None
                except _Return as r:
                    result = r.value
                if fn.is_gen:
                    return iter(self._yields[-1])
                return result
            except PyError as e:
                # This frame's own line and expression, then hand the
                # caller the call site: its ev() fills in the Call node.
                e.tb.insert(0, (fn.name, e.lineno, e.node, None))
                e.lineno = line
                e.node = None
                raise
            finally:
                if fn.is_gen:
                    self._yields.pop()
                self.depth -= 1
                self.scope = saved
        if isinstance(fn, _Bound):
            return self._invoke(fn.func, [fn.obj] + list(args), kw, line)
        if isinstance(fn, _Class):
            inst = _Instance(fn)
            inst.sim = self
            init = fn.lookup("__init__")
            if init is not None:
                self._invoke(init, [inst] + list(args), kw, line)
            elif args and fn.exc_parents is None:
                raise PyError("TypeError", "%s() takes no arguments"
                              % fn.name, line)
            else:
                inst.args = tuple(args)
            return inst
        if isinstance(fn, _ExcClass):
            return _ExcInst(fn, args)
        if isinstance(fn, _Builtin):
            return self._builtin(fn.name, list(args), kw, line)
        if isinstance(fn, tuple) and fn and fn[0] in ("__meth__", "__file__"):
            _, base, attr = fn
            try:
                return getattr(base, attr)(*args, **kw)
            except (PyError, _Exit, _Break, _Continue, _Return, _Killed):
                raise
            except Exception as exc:
                raise _from_real(exc, line)
        if callable(fn):
            try:
                return fn(*args, **kw)
            except (PyError, _Exit, _Break, _Continue, _Return, _Killed):
                raise
            except Exception as exc:
                raise _from_real(exc, line)
        raise PyError("TypeError", "'%s' object is not callable"
                      % self._tname(fn), line)

    # -- calls, attributes, modules ---------------------------------------
    def _attr(self, n):
        base = self.ev(n.value)
        return self._getattr(base, n.attr, n.lineno)

    def _getattr(self, base, attr, lineno):
        """base.attr as the script sees it. getattr()/hasattr() come here
        too, so the builtins obey the same refusals as the dot."""
        n = _AttrNode(attr, lineno)
        # Script-defined classes and their instances hold only script
        # values, so their own names -- `self._buf` included -- are open.
        if isinstance(base, _Instance):
            if attr == "__class__":
                return base.cls
            if attr == "__dict__":
                return dict(base.attrs)
            if attr in base.attrs:
                return base.attrs[attr]
            v = base.cls.lookup(attr)
            if isinstance(v, _Wrapped):
                if v.kind == "staticmethod":
                    return v.fn
                if v.kind == "classmethod":
                    return _Bound(v.fn, base.cls)
                return self._invoke(v.fn, [base], {}, lineno)
            if isinstance(v, _Func):
                return _Bound(v, base)
            if v is not None:
                return v
            if attr == "args" and base.cls.exc_parents is not None:
                return base.args
            raise PyError("AttributeError", "'%s' object has no attribute "
                          "'%s'" % (base.cls.name, attr), lineno)
        if isinstance(base, _Super):
            for b in base.inst.cls.bases:
                v = b.lookup(attr)
                if isinstance(v, _Func):
                    return _Bound(v, base.inst)
                if v is not None:
                    return v
            if attr == "__init__":
                # object.__init__ / Exception.__init__: an exception keeps
                # its args, anything else ignores them.
                inst = base.inst
                return lambda *a, **k: setattr(inst, "args", tuple(a))
            raise PyError("AttributeError", "'super' object has no attribute "
                          "'%s'" % attr, lineno)
        if isinstance(base, _Class):
            v = base.lookup(attr)
            if isinstance(v, _Wrapped):
                return v.fn if v.kind != "classmethod" else _Bound(v.fn, base)
            if v is not None:
                return v
            if attr == "__name__":
                return base.name
            raise PyError("AttributeError", "type object '%s' has no "
                          "attribute '%s'" % (base.name, attr), lineno)
        if isinstance(base, _ExcInst):
            if attr == "__class__":
                return base.cls
            return base.get(attr, lineno)
        if isinstance(base, _CLib) and not attr.startswith("_"):
            return _CFunc(attr)
        if isinstance(base, _Builtin) and attr not in ("__name__",
                                                       "__class__"):
            # bytes.fromhex, dict.fromkeys, str.maketrans, int.from_bytes:
            # the class's own public methods. They were an AttributeError
            # that named this simulator's class (F164).
            rc = base.real_class()
            if rc is not None and not attr.startswith("_") and \
                    hasattr(rc, attr):
                return getattr(rc, attr)
            if rc is not None:
                raise PyError("AttributeError", "type object '%s' has no "
                              "attribute '%s'" % (base.name, attr), lineno)
            raise PyError("AttributeError", "'builtin_function_or_method' "
                          "object has no attribute '%s'" % attr, lineno)
        if isinstance(base, _ExcClass):
            if attr == "__name__":
                return base.name
            if attr == "__qualname__":
                return base.name
            if attr in base.attrs:
                return base.attrs[attr]
            raise PyError("AttributeError", "type object '%s' has no "
                          "attribute '%s'" % (base.name, attr), lineno)
        # `x.__class__` is what type(x) already answers, and `__name__` is a
        # string -- the two dunders fingerprint probes and ordinary scripts
        # read. Every other `_` name stays refused (pysimescapetest).
        if n.attr == "__class__" and not isinstance(base, _Module):
            st = _sim_type(base)
            return st if st is not None else type(base)
        if n.attr == "__name__" and not isinstance(base, _Module):
            if isinstance(base, type):
                return base.__name__
            if isinstance(base, _Builtin):
                return base.name
            if isinstance(base, _Func):
                return base.node.name
            if isinstance(base, _SimType):
                return base.name.rsplit(".", 1)[-1]
        if isinstance(base, _Module):
            return base.get(n.attr, n.lineno)
        if isinstance(base, (_ModFunc, _SigEnum, _VersionInfo)):
            return base.attr(n.attr, n.lineno)
        if isinstance(base, _FileObj):
            if n.attr in _FileObj.METHODS:
                return ("__file__", base, n.attr)
            if n.attr in ("name", "mode", "closed", "encoding", "errors",
                          "newlines", "buffer", "line_buffering"):
                return base.attr(n.attr)
            raise PyError("AttributeError",
                          "'%s' object has no attribute '%s'"
                          % (base.tname(), n.attr), n.lineno)
        if isinstance(base, str) and n.attr in ("format", "format_map"):
            # str.format walks `{0.attr}` and `{0[k]}` with the real getattr,
            # dunders included: "{0.sim.sh}".format(os.environ) printed the
            # simulator's own objects. Fields go through our rules instead.
            fmt = _SafeFormatter(self)
            if n.attr == "format":
                return lambda *a, **k: fmt.vformat(base, a, k)
            return lambda m: fmt.vformat(base, (), m)
        if type(base) in (str, bytes, list, dict, tuple, set, int):
            meth = getattr(type(base), n.attr, None)
            if meth is None or n.attr.startswith("_"):
                raise PyError("AttributeError",
                              "'%s' object has no attribute '%s'"
                              % (type(base).__name__, n.attr), n.lineno)
            return ("__meth__", base, n.attr)
        # An object a whitelisted module handed back -- a hashlib HASH, a
        # re.Match -- keeps its own methods. Without this
        # `hashlib.md5(b"x").hexdigest()` raised AttributeError on a call
        # that is the whole point of importing hashlib.
        meth = getattr(base, n.attr, None)
        if meth is not None and _exposed(base, n.attr):
            return meth
        if isinstance(base, type):
            # Real python's wording for a class: `str.x` is "type object
            # 'str' has no attribute 'x'".
            raise PyError("AttributeError",
                          "type object '%s' has no attribute '%s'"
                          % (base.__name__, n.attr), n.lineno)
        st = _sim_type(base)
        # Python names the class alone: '_Environ', not 'os._Environ'.
        raise PyError("AttributeError",
                      "'%s' object has no attribute '%s'"
                      % (st.name.rsplit(".", 1)[-1] if isinstance(
                          st, _SimType) else type(base).__name__,
                         n.attr), n.lineno)

    def _sys_modules_dict(self):
        """sys.modules as python has it: a plain dict, name -> module."""
        if getattr(self, "_sysmods", None) is None:
            self._sysmods = {}
            for k in _SysModules._BOOT:
                self._sysmods[k] = (self._import(k, 1) if k in MODULES
                                    and k != "sys" else _Module(k, {}))
            for k, m in self._modules.items():
                self._sysmods[k] = m
        return self._sysmods

    def _import(self, name, lineno):
        top = name.split(".")[0]
        if top in self._modules:
            return self._modules[top]
        if top not in MODULES:
            raise PyError("ModuleNotFoundError",
                          "No module named '%s'" % top, lineno)
        mod = _Module(top, MODULES[top](self))
        self._modules[top] = mod
        if getattr(self, "_sysmods", None) is not None:
            self._sysmods[top] = mod
        return mod

    def _import_path(self, name, lineno):
        """The module a dotted name means, not just its top package.
        `from urllib.request import urlopen` looked urlopen up on urllib
        itself. A part that is not a submodule is the error real python
        gives for it."""
        mod = self._import(name, lineno)
        for part in name.split(".")[1:]:
            sub = mod._attrs.get(part)
            if not isinstance(sub, _Module):
                raise PyError("ModuleNotFoundError",
                              "No module named '%s'" % name, lineno)
            mod = sub
        return mod

    def _call(self, n):
        fn = self.ev(n.func)
        args = []
        for a in n.args:
            if type(a) is ast.Starred:
                args.extend(self.ev(a.value))
            else:
                args.append(self.ev(a))
        kw = {}
        for k in n.keywords:
            if k.arg is None:
                # f(**opts) spreads a mapping; it was silently dropped.
                v = self.ev(k.value)
                try:
                    kw.update(dict(v))
                except Exception:                          # noqa: BLE001
                    raise PyError("TypeError", "argument after ** must be a "
                                  "mapping, not %s" % self._tname(v),
                                  n.lineno)
            else:
                kw[k.arg] = self.ev(k.value)
        return self._invoke(fn, args, kw, n.lineno)

    def _ticking(self, it):
        """An iterator real C code may drain, ticking our budget per item.
        sum(), list(), "".join() run their loop in C: over an endless or
        enormous iterator that loop would hold the GIL and freeze every
        session in the process, so they only ever see this."""
        for x in it:
            self._tick(None)
            yield x

    _FINITE = (list, tuple, str, bytes, bytearray, dict, set, frozenset)

    def _safe_args(self, args, line):
        out = []
        for a in args:
            if isinstance(a, range) and len(a) > MAX_LOOP:
                raise PyError("MemoryError", "", line)
            if isinstance(a, self._FINITE) or not hasattr(a, "__iter__") \
                    or isinstance(a, (_Module, _FileObj, _StdIn, _Builtin,
                                      _Func, _ExcClass, _Class)):
                out.append(a)
            else:
                out.append(self._ticking(a))
        return out

    def _sim_eval(self, src, g, mode, line):
        """exec() and eval(), walked by this simulator -- never python's.
        `exec(base64.b64decode(...))` is how half the droppers we see
        unwrap their real payload; it did nothing at all."""
        if isinstance(src, _Code):
            tree, fname = src.tree, src.filename
            if mode == "eval" and src.mode != "eval":
                mode = "exec"
        else:
            if isinstance(src, (bytes, bytearray)):
                src = bytes(src).decode("utf-8", "replace")
            if not isinstance(src, str):
                raise PyError("TypeError", "%s() arg 1 must be a string, bytes"
                              " or code object" % mode, line)
            try:
                tree = ast.parse(src.lstrip(" \t") if mode == "eval" else src,
                                 mode=mode)
            except SyntaxError as exc:
                raise PyError("SyntaxError", exc.msg, exc.lineno or 1)
            if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
                raise PyError("MemoryError", "", line)
            _prescan(tree)
        saved = None
        if isinstance(g, dict):
            saved, self.scope = self.scope, g
        try:
            if mode == "eval":
                return self.ev(tree.body)
            self.run_body(tree.body)
            return None
        finally:
            if saved is not None:
                self.scope = saved

    def _builtin(self, name, args, kw, line):
        if name == "print":
            sep = kw.get("sep", " ")
            end = kw.get("end", "\n")
            sep = " " if sep is None else sep
            end = "\n" if end is None else end
            text = sep.join(_disp(a) for a in args) + end
            dest = kw.get("file")
            if dest is None or dest is self._stdout_mod:
                self.write(text)
            elif dest is self._stderr_mod:
                self.err.append(text)
            elif isinstance(dest, (_FileObj, _Module)) or hasattr(dest,
                                                                  "write"):
                w = dest.get("write") if isinstance(dest, _Module) \
                    else dest.write
                w(text)
            return None
        if name == "open":
            # open() with no file was "No such file or directory: ''" --
            # and is an IsADirectoryError since '' resolves to the cwd --
            # where python refuses the call itself (F174, hp-test 3.13).
            if len(args) > 8:
                raise PyError("TypeError", "open() takes at most 8 arguments "
                              "(%d given)" % len(args), line)
            if not args and "file" not in kw:
                raise PyError("TypeError", "open() missing required argument "
                              "'file' (pos 1)", line)
            path = args[0] if args else kw["file"]
            if isinstance(path, (bytes, bytearray)):
                path = bytes(path).decode("utf-8", "surrogateescape")
            if isinstance(path, bool) or not isinstance(path, (str, int)):
                raise PyError("TypeError", "expected str, bytes or "
                              "os.PathLike object, not %s"
                              % self._tname(path), line)
            if path == "":
                raise _oserr("FileNotFoundError", 2,
                             "No such file or directory", "")
            mode = args[1] if len(args) > 1 else kw.get("mode", "r")
            fobj = _FileObj(self, str(path), str(mode))
            self._open_files.append(fobj)
            return fobj
        if name in ("exit", "quit"):
            raise _Exit(args[0] if args else None)
        if name == "input":
            if args:
                self.write(str(args[0]))
            # This returned stdin.split("\n")[0] every time, so two calls
            # read the same line twice. It shares a position with sys.stdin
            # now, drops the newline, and raises at EOF as the real one does.
            text = self.stdin_obj.readline()
            if text == "":
                raise PyError("EOFError", "EOF when reading a line", line)
            return text[:-1] if text.endswith("\n") else text
        if name in ("exec", "eval"):
            src = args[0] if args else kw.get("source")
            g = args[1] if len(args) > 1 else kw.get("globals")
            return self._sim_eval(src, g, name, line)
        if name == "compile":
            src = args[0] if args else kw.get("source", "")
            fname = args[1] if len(args) > 1 else kw.get("filename", "<string>")
            mode = args[2] if len(args) > 2 else kw.get("mode", "exec")
            if isinstance(src, (bytes, bytearray)):
                src = bytes(src).decode("utf-8", "replace")
            if mode not in ("exec", "eval", "single"):
                raise PyError("ValueError", "compile() mode must be 'exec', "
                              "'eval' or 'single'", line)
            try:
                tree = ast.parse(str(src), mode="exec" if mode == "single"
                                 else mode)
            except SyntaxError as exc:
                raise PyError("SyntaxError", exc.msg, exc.lineno or 1)
            _prescan(tree)
            return _Code(tree, "exec" if mode == "single" else mode,
                         str(fname))
        if name in ("getattr", "hasattr"):
            if len(args) < 2 or not isinstance(args[1], str):
                raise PyError("TypeError", "attribute name must be string",
                              line)
            try:
                v = self._getattr(args[0], args[1], line)
            except PyError as exc:
                if exc.kind != "AttributeError":
                    raise
                if name == "hasattr":
                    return False
                if len(args) > 2:
                    return args[2]
                raise
            return True if name == "hasattr" else v
        if name in ("setattr", "delattr"):
            obj, attr = args[0], str(args[1])
            if isinstance(obj, (_Instance, _Class, _ExcInst)):
                if name == "setattr":
                    obj.attrs[attr] = args[2]
                else:
                    obj.attrs.pop(attr, None)
                return None
            raise PyError("AttributeError", "'%s' object attribute '%s' is "
                          "read-only" % (self._tname(obj), attr), line)
        if name in ("vars", "locals", "globals"):
            if name == "vars" and args:
                if isinstance(args[0], (_Instance, _Class)):
                    return dict(args[0].attrs)
                raise PyError("TypeError", "vars() argument must have "
                              "__dict__ attribute", line)
            return self.scope if name == "globals" else dict(self.scope)
        if name == "dir":
            if not args:
                return sorted(self.scope)
            return _dir_of(args[0])
        if name == "callable":
            v = args[0] if args else None
            return isinstance(v, (_Func, _Builtin, _Bound, _Class,
                                  _ExcClass)) or (
                callable(v) and not isinstance(v, (_SimType, _Instance)))
        if name == "__import__":
            mod = self._import(str(args[0]), line)
            return mod
        if name == "super":
            inst = self.scope.get("self")
            if inst is None and args:
                inst = args[1] if len(args) > 1 else None
            if not isinstance(inst, _Instance):
                raise PyError("RuntimeError", "super(): no arguments", line)
            return _Super(inst)
        if name in ("staticmethod", "classmethod", "property"):
            return _Wrapped(name, args[0] if args else None)
        if name == "next":
            it = args[0] if args else None
            try:
                return next(it)
            except StopIteration:
                if len(args) > 1:
                    return args[1]
                raise PyError("StopIteration", "", line)
            except TypeError:
                raise PyError("TypeError", "'%s' object is not an iterator"
                              % self._tname(it), line)
        if name == "pow":
            if len(args) >= 2:
                _pow_guard(args[0], args[1], line) if len(args) == 2 else None
        if name in ("isinstance", "issubclass") and len(args) == 2:
            want = args[1] if isinstance(args[1], tuple) else (args[1],)
            obj = args[0]
            if any(isinstance(w, (_ExcClass, _Class)) or w is _OBJECT
                   for w in want):
                names = set(w.name for w in want
                            if isinstance(w, (_ExcClass, _Class)))
                if name == "isinstance":
                    have = obj.cls.mro_names() if isinstance(
                        obj, (_ExcInst, _Instance)) else ()
                else:
                    have = obj.mro_names() if isinstance(
                        obj, (_ExcClass, _Class)) else ()
                return bool(names & set(have)) or any(w is _OBJECT
                                                      for w in want)
        # Only the vetted names reach a real builtin. `type(print)` was
        # _Builtin itself, so `type(print)("eval")("6*7")` minted a builtin
        # named eval and this lookup handed back the real one.
        if name not in BUILTIN_NAMES or name in _SIM_ONLY:
            raise PyError("NameError", "name '%s' is not defined" % name, line)
        if name == "type" and len(args) == 1 and not kw:
            if isinstance(args[0], _BigSeq):
                return _BIG_TYPES[args[0].kind]
            st = _sim_type(args[0])
            if st is not None:
                return st
        if name == "isinstance" and len(args) == 2 and \
                isinstance(args[0], _BigSeq):
            want = args[1] if isinstance(args[1], tuple) else (args[1],)
            real = _BIG_TYPES[args[0].kind]
            return any((w.real_class() if isinstance(w, _Builtin) else w)
                       in (real, object) for w in want)
        if name in ("bytes", "bytearray") and len(args) == 1 and not kw \
                and isinstance(args[0], int) \
                and not isinstance(args[0], bool) and args[0] > MAX_ALLOC:
            # bytearray(n) is n zeros; at 2 GiB that is the box's to give.
            return _big_or_fail(name, b"\0" if name == "bytes"
                                else bytearray(b"\0"), args[0], line)
        if (name == "isinstance" and len(args) == 2
                and isinstance(args[1], _SimType)):
            return _sim_type(args[0]) == args[1]
        if name == "isinstance" and len(args) == 2:
            # `isinstance(x, str)`: the name is a stand-in, the check wants
            # the real class -- a TypeError here broke ordinary scripts.
            want = args[1] if isinstance(args[1], tuple) else (args[1],)
            want = tuple(w.real_class() if isinstance(w, _Builtin)
                         and w.real_class() is not None else w for w in want)
            if any(isinstance(w, _SimType) for w in want):
                st = _sim_type(args[0])
                return any(st == w for w in want
                           if isinstance(w, _SimType)) or isinstance(
                    args[0], tuple(w for w in want if isinstance(w, type)))
            args = [args[0], want]
        if name in ("list", "tuple", "set", "frozenset", "sorted", "sum",
                    "min", "max", "any", "all", "dict", "bytes",
                    "bytearray", "enumerate", "zip", "map", "filter",
                    "reversed"):
            args = self._safe_args(args, line)
            if "key" in kw:
                pass
        fn = getattr(_bi, name, None)
        if fn is None:
            raise PyError("NameError", "name '%s' is not defined" % name, line)
        try:
            r = fn(*args, **kw)
        except (PyError, _Exit, _Killed):
            raise
        except Exception as exc:
            raise _from_real(exc, line)
        return r

    # -- the bridge back to the shell -------------------------------------
    def shell_run(self, cmd):
        """(stdout, stderr, rc) of one shell command; its stderr is taken
        out of the shell's own stream rather than printed."""
        sh = self.sh
        mark = len(sh._err)
        try:
            res = sh.run(cmd)
        except Exception:                                      # noqa: BLE001
            return "", "", 1
        err = "".join(str(x) for x in sh._err[mark:])
        del sh._err[mark:]
        out = (res[0] if isinstance(res, tuple) else res) or ""
        return out, err, getattr(sh, "last_rc", 0)

    def shell_out(self, cmd):
        """Run `cmd` through the emulator and hand back (out, rc).

        This is why the simulator exists rather than a plausible error
        string: a stager that reaches its second stage through
        os.system() or subprocess is captured exactly like one that used
        curl, because it goes through the same shell.
        """
        try:
            res = self.sh.run(cmd)
        except Exception:                                      # noqa: BLE001
            return "", 1
        out = (res[0] if isinstance(res, tuple) else res) or ""
        return out, getattr(self.sh, "last_rc", 0)


def _disp(v):
    if isinstance(v, bytes):
        return repr(v)
    if v is True:
        return "True"
    if v is False:
        return "False"
    if v is None:
        return "None"
    return str(v)


class _Func(object):
    """A function or lambda the script defined.

    Callable from real code -- sorted(key=...), map(), defaultdict(list) and
    functools hand it back to us -- and the call is walked by the simulator
    like any other."""

    def __init__(self, node, sim=None, defaults=(), kw_defaults=(),
                 name=None):
        self.node = node
        self.sim = sim
        self.defaults = list(defaults)
        self.kw_defaults = list(kw_defaults)
        self.name = name or getattr(node, "name", "<lambda>")
        self.is_gen = any(isinstance(x, (ast.Yield, ast.YieldFrom))
                          for x in ast.walk(node)
                          if not isinstance(x, ast.Lambda) or x is node)

    def __repr__(self):
        return "<function %s at 0x%x>" % (self.name, id(self))

    def __call__(self, *args, **kw):
        return self.sim._invoke(self, list(args), kw,
                                getattr(self.node, "lineno", 1))


class _ExcClass(object):
    """An exception class, by name: a builtin one or one the script defined.

    Never the real class -- its __subclasses__ and friends lead out -- but
    it raises, catches, prints and compares like one."""

    def __init__(self, name, parents=None, module=None, attrs=None):
        self.name = name
        self.module = module
        self.parents = tuple(parents) if parents is not None \
            else _exc_mro(name)[1:]
        self.attrs = attrs or {}

    def qualname(self):
        return "%s.%s" % (self.module, self.name) if self.module else self.name

    def mro_names(self):
        return (self.name,) + self.parents

    def __repr__(self):
        return "<class '%s'>" % self.qualname()

    __str__ = __repr__

    def __eq__(self, other):
        return isinstance(other, _ExcClass) and other.name == self.name

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(("_ExcClass", self.name))

    def __call__(self, *args, **kw):
        return _ExcInst(self, args)


_OSERRORS = frozenset((
    "OSError", "IOError", "EnvironmentError", "FileNotFoundError",
    "PermissionError", "FileExistsError", "IsADirectoryError",
    "NotADirectoryError", "ConnectionError", "ConnectionRefusedError",
    "ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError",
    "TimeoutError", "BlockingIOError", "ChildProcessError",
    "InterruptedError", "ProcessLookupError"))


class _ExcInst(object):
    """A raised or caught exception object: str(), args, errno ..."""

    def __init__(self, cls, args, text=None):
        self.cls = cls
        self.args = tuple(args)
        self.text = text
        self.attrs = {}

    def __str__(self):
        if self.text is not None:
            return self.text
        a = self.args
        if (self.cls.name in _OSERRORS or "OSError" in self.cls.parents) \
                and len(a) >= 2 and isinstance(a[0], int):
            t = "[Errno %d] %s" % (a[0], a[1])
            return t + (": %r" % (a[2],) if len(a) > 2 else "")
        if not a:
            return ""
        if len(a) == 1:
            return repr(a[0]) if self.cls.name == "KeyError" else str(a[0])
        return str(a)

    def __repr__(self):
        if self.text is not None and not self.args:
            return "%s(%r)" % (self.cls.name, self.text)
        return "%s(%s)" % (self.cls.name, ", ".join(repr(x)
                                                    for x in self.args))

    def get(self, attr, lineno=1):
        if attr in self.attrs:
            return self.attrs[attr]
        if attr == "args":
            return self.args if self.args or self.text is None \
                else (self.text,)
        a = self.args
        if attr in ("errno", "strerror", "filename") and (
                self.cls.name in _OSERRORS or "OSError" in self.cls.parents):
            i = ("errno", "strerror", "filename").index(attr)
            return a[i] if len(a) > i and len(a) >= 2 else None
        if attr == "code" and self.cls.name == "SystemExit":
            return a[0] if a else None
        if attr in ("returncode", "cmd", "output", "stdout", "stderr") \
                and attr in self.attrs:
            return self.attrs[attr]
        if attr in self.cls.attrs:
            return self.cls.attrs[attr]
        raise PyError("AttributeError", "'%s' object has no attribute '%s'"
                      % (self.cls.name, attr), lineno)


_REQUIRED = object()
_EXC_ALIASES = {"timeout": "TimeoutError", "error": "OSError",
                "IOError": "OSError", "EnvironmentError": "OSError"}
_ERRNO_RE = __import__("re").compile(r"\[Errno (\d+)\] (.*?)(?:: '(.*)')?$")
_CONSTS = {"NotImplemented": NotImplemented, "Ellipsis": Ellipsis,
           "__debug__": True}   # "object" is added once _OBJECT exists


def _pow_guard(a, b, line):
    """Refuse only a power whose result could not fit in memory. 2**5000
    is instant in python; it was a MemoryError here."""
    if isinstance(a, int) and isinstance(b, int) and b > 0 and abs(a) > 1:
        if b * abs(a).bit_length() > MAX_ALLOC * 8:
            raise PyError("MemoryError", "", line)


class _Class(object):
    """A class the script defined: methods, class attributes, bases."""

    def __init__(self, name, bases, attrs, exc_parents=None):
        self.name = name
        self.bases = bases
        self.attrs = attrs
        self.exc_parents = exc_parents

    def lookup(self, name):
        if name in self.attrs:
            return self.attrs[name]
        for b in self.bases:
            v = b.lookup(name)
            if v is not None:
                return v
        return None

    def mro_names(self):
        out = [self.name]
        for b in self.bases:
            out.extend(b.mro_names())
        return tuple(out) + (self.exc_parents or ())

    def __repr__(self):
        if self.name == "object" and not self.bases and not self.attrs:
            return "<class 'object'>"
        return "<class '__main__.%s'>" % self.name

    def __call__(self, *a, **k):
        raise PyError("TypeError", "cannot call %s here" % self.name)


class _Instance(object):
    """An instance of a script-defined class."""

    def __init__(self, cls):
        self.cls = cls
        self.attrs = {}
        self.args = ()

    def lookup(self, name):
        return self.cls.lookup(name)

    def exc_text(self):
        a = self.attrs.get("args", self.args)
        if not a:
            return ""
        return str(a[0]) if len(a) == 1 else str(tuple(a))

    def _own(self, name):
        fn = self.cls.lookup(name)
        sim = getattr(self, "sim", None)
        if isinstance(fn, _Func) and sim is not None:
            return str(sim._invoke(fn, [self], {}, 1))
        return None

    def __str__(self):
        own = self._own("__str__")
        if own is not None:
            return own
        if self.cls.exc_parents is not None:
            return self.exc_text()
        return self.__repr__()

    def __repr__(self):
        own = self._own("__repr__")
        if own is not None:
            return own
        if self.cls.exc_parents is not None:
            return "%s(%s)" % (self.cls.name, ", ".join(repr(x) for x in
                                                        self.args))
        return "<__main__.%s object at 0x%x>" % (self.cls.name, id(self))


_OBJECT = _Class("object", [], {})
_CONSTS["object"] = _OBJECT


class _Bound(object):
    """A method looked up on an instance."""

    def __init__(self, func, obj):
        self.func = func
        self.obj = obj

    def __repr__(self):
        return "<bound method %s.%s of %r>" % (
            getattr(self.obj, "cls", self.obj).name
            if hasattr(self.obj, "cls") else "?", self.func.name, self.obj)

    def __call__(self, *args, **kw):
        return self.func.sim._invoke(self, list(args), kw, 1)


class _Wrapped(object):
    """staticmethod / classmethod / property around a script function."""

    def __init__(self, kind, fn):
        self.kind = kind
        self.fn = fn

    def __repr__(self):
        return "<%s(%r)>" % (self.kind, self.fn)


class _Super(object):
    """super() inside a method: attribute lookup starts at the bases."""

    def __init__(self, inst):
        self.inst = inst

    def __repr__(self):
        return "<super: <class '%s'>, <%s object>>" % (self.inst.cls.name,
                                                       self.inst.cls.name)


#: Statement and expression types the walker does not run. Found before
#: anything runs: a valid program that reached one half-way through used to
#: execute up to it -- partial output, files already written -- and then
#: fail, which no python does (F231).
_UNSUPPORTED = tuple(t for t in (
    getattr(ast, n, None) for n in (
        "AsyncFunctionDef", "AsyncFor", "AsyncWith", "Await", "Match",
        "TryStar", "TypeAlias")) if t is not None)


def _prescan(tree):
    for node in ast.walk(tree):
        if isinstance(node, _UNSUPPORTED):
            raise PyError("SyntaxError", "invalid syntax",
                          getattr(node, "lineno", 1))


def _dir_of(v):
    """dir(x): names only, never the objects behind them."""
    if isinstance(v, _Module):
        return sorted([k for k in v._attrs if not k.startswith("_")]
                      + ["__doc__", "__file__", "__loader__", "__name__",
                         "__package__", "__spec__"])
    if isinstance(v, _Instance):
        names = set(v.attrs)
        c = [v.cls]
        while c:
            k = c.pop()
            names.update(k.attrs)
            c.extend(k.bases)
        return sorted(names)
    if isinstance(v, _Class):
        return sorted(v.attrs)
    if isinstance(v, (_ExcInst, _ExcClass)):
        return dir(BaseException)
    if isinstance(v, _Builtin) and v.real_class() is not None:
        return dir(v.real_class())
    st = _sim_type(v)
    if st is None:
        return dir(type(v))
    return ["__call__", "__class__", "__doc__", "__name__", "__repr__"]


import string as _string


class _SafeFormatter(_string.Formatter):
    """str.format with attribute and index lookups done by the simulator."""

    def __init__(self, sim):
        _string.Formatter.__init__(self)
        self.sim = sim

    def get_field(self, field_name, args, kwargs):
        import _string as _cs
        first, rest = _cs.formatter_field_name_split(field_name)
        obj = self.get_value(first, args, kwargs)
        for is_attr, i in rest:
            if is_attr:
                obj = self.sim._getattr(obj, i, 1)
            else:
                try:
                    obj = obj[i]
                except PyError:
                    raise
                except Exception as exc:
                    raise _from_real(exc, 1)
        return obj, first

    def format_field(self, value, spec):
        if isinstance(value, (_Instance, _ExcInst, _Func, _Builtin, _Module,
                              _Class, _ExcClass)) and not spec:
            return str(value)
        return format(value, spec)


class _AttrNode(object):
    """The two fields of an ast.Attribute the attribute code reads."""
    __slots__ = ("attr", "lineno")

    def __init__(self, attr, lineno):
        self.attr = attr
        self.lineno = lineno


class _Code(object):
    """What compile() returns: a parsed tree, run later by exec/eval."""

    def __init__(self, tree, mode, filename):
        self.tree = tree
        self.mode = mode
        self.filename = filename

    def __repr__(self):
        return '<code object <module> at 0x%x, file "%s", line 1>' % (
            id(self), self.filename)


#: repr() of each BUILTIN_NAMES entry on the guest's python 3.13.5.
_BUILTIN_REPRS = dict(
    [(n, "<built-in function %s>" % n) for n in (
        "print", "len", "open", "chr", "ord", "abs", "min", "max", "sum",
        "sorted", "hex", "oct", "bin", "repr", "isinstance", "input",
        "round", "any", "all")]
    + [(n, "<class '%s'>" % n) for n in (
        "str", "int", "float", "bool", "list", "dict", "tuple", "set",
        "range", "reversed", "enumerate", "zip", "type", "bytes", "map",
        "filter", "bytearray", "frozenset", "complex", "slice")]
    + [("exit", "Use exit() or Ctrl-D (i.e. EOF) to exit"),
       ("quit", "Use quit() or Ctrl-D (i.e. EOF) to exit")])


import threading as _threading
#: The simulator running in this thread. Real code -- map(str, xs),
#: sorted(key=len) -- calls our builtin stand-ins directly, and they route
#: the call back to the session's own simulator.
_CURRENT = _threading.local()


class _Builtin(object):
    def __init__(self, name):
        self.name = name

    def __call__(self, *args, **kw):
        sim = getattr(_CURRENT, "sim", None)
        if sim is None:
            raise PyError("TypeError", "'%s' is not callable here" % self.name)
        sim._tick(None)
        return sim._builtin(self.name, list(args), kw, 1)

    def __repr__(self):
        return _BUILTIN_REPRS.get(self.name,
                                  "<built-in function %s>" % self.name)

    def real_class(self):
        """The builtin class this name is (str, int, ...), else None."""
        if _BUILTIN_REPRS.get(self.name, "").startswith("<class"):
            import builtins as _b
            return getattr(_b, self.name, None)
        return None

    # `type(x) == str` compares a real class with this stand-in; equal when
    # it names that class, as the real comparison is.
    def __eq__(self, other):
        if isinstance(other, _Builtin):
            return other.name == self.name
        rc = self.real_class()
        return rc is not None and other is rc

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(("_Builtin", self.name))


def _exposed(base, attr):
    """Whether simulated code may read `base.attr` on an ordinary object.

    Never a `_` name. And on one of the simulator's own objects, only a
    method its class defines -- never instance data. _EnvMap, _Sock and
    _StringHandle each keep `self.sim`, so `os.environ.sim.sh` was the whole
    shell: its logger, its filesystem and every cmd_* method, one attribute
    away from any one-liner. pysimescapetest.py walks with this same rule.
    """
    if attr.startswith("_"):
        return False
    if getattr(type(base), "__module__", None) == __name__:
        # A class of ours may name plain data fields it hands out (stat
        # results, uname, dir entries); those hold only ints and strings.
        if attr in getattr(type(base), "PUBLIC", ()):
            return True
        return callable(getattr(type(base), attr, None))
    return True


class _SimType(object):
    """What type() says about one of the simulator's own objects.

    Handing back the real class gave the game away twice: it printed as
    <class 'pysim._Builtin'>, and calling it built simulator internals from
    attacker values -- _Builtin("eval") was the second way to the real eval.
    This prints as the class real python reports and cannot be instantiated,
    which is also what the real ones say when you try.
    """

    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return "<class '%s'>" % self.name

    __str__ = __repr__

    def __eq__(self, other):
        return isinstance(other, _SimType) and other.name == self.name

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(("_SimType", self.name))

    def __call__(self, *a, **k):
        raise PyError("TypeError", "cannot create '%s' instances" % self.name)


_BIG_TYPES = {"bytes": bytes, "bytearray": bytearray, "str": str,
              "list": list, "tuple": tuple}
_BIG_OVERHEAD = {"bytes": 33, "bytearray": 57, "str": 41, "list": 56,
                 "tuple": 40}


def _big_or_fail(kind, unit, count, line=1):
    """A sequence of `count` repeats of `unit`: real when it fits our
    budget, a _BigSeq when only the box's memory could hold it, and the
    MemoryError python gives when even that could not."""
    width = 8 if kind in ("list", "tuple") else 1
    n = len(unit) * max(count, 0)
    if n * width <= MAX_ALLOC:
        return unit * count
    if n * width > BOX_ALLOC_MAX:
        raise PyError("MemoryError", "", line)
    return _BigSeq(kind, unit, count)


class _BigSeq(object):
    """bytes, bytearray, str, list or tuple too big to build in this
    process and well within the box's: the repeated unit and how many
    times, with item writes kept aside. len(), indexing, slices, count(),
    iteration and sys.getsizeof answer as the real object would; the bytes
    are never made."""

    def __init__(self, kind, unit, count):
        self.kind = kind
        self.unit = unit
        self.reps = count
        self.n = len(unit) * count
        self.edits = {}

    def __len__(self):
        return self.n

    def __sizeof__(self):
        return _BIG_OVERHEAD[self.kind] + self.n * (
            8 if self.kind in ("list", "tuple") else 1)

    def __bool__(self):
        return self.n > 0

    def _norm(self, i):
        if i < 0:
            i += self.n
        if not 0 <= i < self.n:
            raise IndexError("%s index out of range" % self.kind)
        return i

    def _item(self, i):
        if i in self.edits:
            return self.edits[i]
        return self.unit[i % len(self.unit)]

    def _make(self, vals):
        t = _BIG_TYPES[self.kind]
        if self.kind == "str":
            return "".join(vals)
        if self.kind in ("bytes", "bytearray"):
            return t(vals)
        return t(vals)

    def __getitem__(self, k):
        if not isinstance(k, slice):
            if not isinstance(k, int):
                raise TypeError("%s indices must be integers or slices, not "
                                "%s" % (self.kind, type(k).__name__))
            return self._item(self._norm(k))
        start, stop, step = k.indices(self.n)
        idx = range(start, stop, step)
        cnt = len(idx)
        ul = len(self.unit)
        if cnt * abs(step) <= MAX_ALLOC and cnt:
            lo, hi = min(idx[0], idx[-1]), max(idx[0], idx[-1]) + 1
            off = lo % ul
            reps = -(-(off + hi - lo) // ul)
            run = (self.unit * reps)[off:off + hi - lo]
            if self.kind == "bytearray":
                run = bytearray(run)
            elif self.kind in ("list", "tuple"):
                run = list(run)
            if self.edits and self.kind in ("bytearray", "list"):
                for i, v in self.edits.items():
                    if lo <= i < hi:
                        run[i - lo] = v
            out = run[::step] if step > 0 else run[::-1][::-step]
            if self.kind == "tuple":
                return tuple(out)
            return out
        if not cnt:
            return self._make([])
        if step == 1 and not self.edits and cnt % ul == 0:
            off = start % ul
            return _BigSeq(self.kind, self.unit[off:] + self.unit[:off],
                           cnt // ul)
        raise MemoryError()

    def __setitem__(self, k, v):
        if self.kind not in ("bytearray", "list"):
            raise TypeError("'%s' object does not support item assignment"
                            % self.kind)
        if isinstance(k, slice):
            start, stop, step = k.indices(self.n)
            idx = range(start, stop, step)
            vals = list(v)
            if len(vals) != len(idx) or len(idx) > 1 << 20:
                raise ValueError("can only assign a sequence of the same "
                                 "size to a huge %s" % self.kind)
            for i, x in zip(idx, vals):
                self.__setitem__(i, x)
            return
        if self.kind == "bytearray" and not (isinstance(v, int)
                                             and 0 <= v < 256):
            raise ValueError("byte must be in range(0, 256)")
        self.edits[self._norm(k)] = v

    def __iter__(self):
        for i in range(self.n):
            yield self._item(i)

    def __contains__(self, x):
        if x in self.edits.values():
            return True
        if self.kind in ("bytes", "bytearray", "str") and not isinstance(
                x, int):
            return x in self.unit * (2 + len(x) // max(1, len(self.unit)))
        return x in self.unit

    def count(self, x):
        return self.unit.count(x) * self.reps

    def __eq__(self, o):
        if isinstance(o, _BigSeq):
            return (o.kind == self.kind and o.n == self.n
                    and o.unit == self.unit and o.edits == self.edits)
        return False

    def __ne__(self, o):
        return not self.__eq__(o)

    def __hash__(self):
        if self.kind in ("bytearray", "list"):
            raise TypeError("unhashable type: '%s'" % self.kind)
        return hash((self.kind, self.unit, self.reps))

    def __mul__(self, k):
        if not isinstance(k, int):
            return NotImplemented
        return _big_or_fail(self.kind, self.unit, self.reps * k) \
            if not self.edits else _raise_mem()

    __rmul__ = __mul__

    def __add__(self, o):
        raise MemoryError()

    def decode(self, encoding="utf-8", errors="strict"):
        return _BigSeq("str", self.unit.decode(encoding, errors), self.reps)

    def encode(self, encoding="utf-8", errors="strict"):
        return _BigSeq("bytes", self.unit.encode(encoding, errors),
                       self.reps)

    def hex(self):
        return _BigSeq("str", bytes(self.unit).hex(), self.reps)

    def __str__(self):
        if self.kind == "str":
            # Printed whole by python; our output cap stops it first.
            return self[:min(self.n, MAX_OUTPUT + 1)]
        return self.__repr__()

    def __repr__(self):
        head = self[:min(self.n, MAX_OUTPUT // 4)]
        r = repr(head)
        if self.kind == "bytearray":
            return r[:-2]
        return r[:-1]


def _raise_mem():
    raise MemoryError()


_SIM_TYPE_NAMES = (
    (_Builtin, "builtin_function_or_method"), (_Func, "function"),
    (_Module, "module"),
)


def _sim_type(v):
    """A _SimType for a simulator object, None for an ordinary value."""
    if isinstance(v, _SimType):
        return _SimType("type")
    if isinstance(v, (_ExcInst, _Instance)):
        return v.cls
    if isinstance(v, (_ExcClass, _Class)):
        return type
    if isinstance(v, _Code):
        return _SimType("code")
    if isinstance(v, _Bound):
        return _SimType("method")
    if isinstance(v, _Super):
        return _SimType("super")
    if isinstance(v, _Builtin) and _BUILTIN_REPRS.get(v.name, "").startswith(
            "<class"):
        return type                         # type(str) is <class 'type'>
    if isinstance(v, _ModFunc):
        return _SimType(v._kind())
    for cls, name in _SIM_TYPE_NAMES:
        if isinstance(v, cls):
            return _SimType(name)
    mod = getattr(type(v), "__module__", "")
    if mod == __name__ and not isinstance(v, BaseException):
        return _SimType({"_FileObj": "_io.TextIOWrapper",
                         "_StdIn": "_io.TextIOWrapper",
                         "_StringHandle": "_io.StringIO",
                         "_EnvMap": "os._Environ",
                         "_Sock": "socket.socket",
                         "_Path": "pathlib.PosixPath",
                         "_PathType": "type",
                         "_CLib": "ctypes.CDLL",
                         "_CFunc": "ctypes._FuncPtr",
                         "_Thread": "threading.Thread",
                         "_Lock": "_thread.lock",
                         "_Resp": "http.client.HTTPResponse",
                         "_Headers": "http.client.HTTPMessage",
                         "_Request": "urllib.request.Request",
                         "_Completed": "subprocess.CompletedProcess",
                         "_Popen": "subprocess.Popen",
                         "_StatResult": "os.stat_result",
                         "_Uname": "posix.uname_result",
                         "_DirEntry": "posix.DirEntry",
                         "_Logger": "logging.RootLogger",
                         "_PwEnt": "pwd.struct_passwd",
                         "_GzWriter": "gzip.GzipFile",
                         "_Super": "super"}.get(type(v).__name__,
                                                "object"))
    return None


def fs_norm(sh, path):
    """An absolute VFS path for `path`, honouring the shell's cwd."""
    try:
        return sh.fs.norm(str(path), sh.cwd)
    except Exception:                                          # noqa: BLE001
        return str(path)


class _FileObj(object):
    """open() against the VFS, not the host filesystem.

    It had read/write/close/readlines only: no .name, .mode, .closed or
    readline, read(n) returned everything, and iteration failed (F15). And
    opening for write never checked the target: a missing parent directory
    "succeeded" and a /proc file was overwritten (F239)."""

    METHODS = ("read", "write", "close", "readlines", "readline",
               "writelines", "flush", "seek", "tell", "fileno", "isatty",
               "readable", "writable", "seekable", "truncate", "__enter__",
               "__exit__")

    def tname(self):
        if not self.binary:
            return "_io.TextIOWrapper"
        return ("_io.BufferedRandom" if "+" in self.mode else
                "_io.BufferedReader" if "r" in self.mode else
                "_io.BufferedWriter")

    def __repr__(self):
        if not self.binary:
            # Measured on web01's own python: open()'s default encoding
            # under C.UTF-8 prints as 'UTF-8'.
            return ("<_io.TextIOWrapper name=%r mode=%r encoding='UTF-8'>"
                    % (self.path, self.mode))
        return "<%s name=%r>" % (self.tname(), self.path)

    def __init__(self, sim, path, mode):
        self.sim = sim
        self.path = path
        self.mode = mode
        self.buf = []
        self.closed = False
        self.binary = "b" in mode
        self.pos = 0
        sh = sim.sh
        ap = fs_norm(sh, path)
        if not mode or any(c not in "rwaxbt+U" for c in mode) or \
                sum(mode.count(c) for c in "rwax") != 1:
            raise PyError("ValueError", "invalid mode: %r" % mode, 1)
        if sh.fs.isdir(ap):
            raise _oserr("IsADirectoryError", 21, "Is a directory", path)
        writing = any(c in mode for c in "wax+")
        exists = sh.fs.exists(ap)
        if "r" in mode and not exists:
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         path)
        if "x" in mode and exists:
            raise _oserr("FileExistsError", 17, "File exists", path)
        if writing:
            parent = ap.rsplit("/", 1)[0] or "/"
            if not sh.fs.isdir(parent):
                raise _oserr("FileNotFoundError", 2,
                             "No such file or directory", path)
            if ap.startswith(("/proc/", "/sys/")) and not ap.startswith(
                    ("/proc/sys/", "/sys/kernel/mm/", "/proc/self/oom")):
                raise _oserr("PermissionError", 13, "Permission denied", path)
        if "r" in mode or "a" in mode or "+" in mode:
            data = sh.fs.read(ap) if exists else b""
            data = data or b""
            self.data = data if self.binary else data.decode("utf-8",
                                                             "replace")
        else:
            self.data = b"" if self.binary else ""
        if "w" in mode:
            self.data = b"" if self.binary else ""
            # The file exists (empty) from open() on, as with a real open.
            try:
                sh.fs.write(ap, b"", mode=0o644)
            except Exception:                                  # noqa: BLE001
                pass
        if "a" in mode:
            self.pos = len(self.data)

    def attr(self, name):
        if name == "name":
            return self.path
        if name == "mode":
            return self.mode
        if name == "closed":
            return self.closed
        if name == "encoding":
            return "UTF-8"
        if name == "errors":
            return "strict"
        return None

    def _check(self):
        if self.closed:
            raise PyError("ValueError", "I/O operation on closed file.", 1)

    def read(self, n=-1):
        self._check()
        if "r" not in self.mode and "+" not in self.mode:
            raise PyError("io.UnsupportedOperation", "not readable", 1)
        if n is None or n < 0:
            out = self.data[self.pos:]
        else:
            out = self.data[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def readline(self, n=-1):
        self._check()
        nl = "\n" if not self.binary else b"\n"
        i = self.data.find(nl, self.pos)
        end = len(self.data) if i < 0 else i + 1
        if n is not None and n >= 0:
            end = min(end, self.pos + n)
        out = self.data[self.pos:end]
        self.pos = end
        return out

    def readlines(self, hint=-1):
        out = []
        while True:
            line = self.readline()
            if not line:
                return out
            out.append(line)

    def __iter__(self):
        while True:
            line = self.readline()
            if not line:
                return
            yield line

    def write(self, s):
        self._check()
        if not any(c in self.mode for c in "wax+"):
            raise PyError("io.UnsupportedOperation", "not writable", 1)
        if self.binary and isinstance(s, str):
            raise PyError("TypeError", "a bytes-like object is required, not "
                          "'str'", 1)
        if not self.binary and not isinstance(s, str):
            raise PyError("TypeError", "write() argument must be str, not %s"
                          % type(s).__name__, 1)
        self.buf.append(s)
        self._written = getattr(self, "_written", 0) + len(s)
        # CPython closes `open(p, "w").write(x)` the moment the expression
        # ends (refcount), so the bytes are on disk for the next statement.
        # Write through while the file is small enough that doing so per
        # write costs nothing; a big file is written once, at close.
        if self._written <= (1 << 20):
            self._sync()
        return len(s)

    def _sync(self):
        try:
            sh = self.sim.sh
            path = fs_norm(sh, self.path)
            body = b"".join(x if isinstance(x, bytes) else x.encode(
                "utf-8", "replace") for x in self.buf)
            if "a" in self.mode:
                if not hasattr(self, "_base"):
                    self._base = sh.fs.read(path) or b""
                body = self._base + body
            sh.fs.write(path, body, mode=0o644)
        except Exception:                                      # noqa: BLE001
            pass

    def writelines(self, lines):
        for x in lines:
            self.write(x)

    def flush(self):
        return None

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else (
            self.pos + off if whence == 1 else len(self.data) + off)
        return self.pos

    def tell(self):
        return self.pos

    def fileno(self):
        return 3

    def isatty(self):
        return False

    def readable(self):
        return "r" in self.mode or "+" in self.mode

    def writable(self):
        return any(c in self.mode for c in "wax+")

    def seekable(self):
        return True

    def truncate(self, size=None):
        return size or 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.buf and any(c in self.mode for c in "wax+") and \
                getattr(self, "_written", 0) <= (1 << 20):
            return
        if self.buf and any(c in self.mode for c in "wax+"):
            body = b"".join(x if isinstance(x, bytes) else x.encode(
                "utf-8", "replace") for x in self.buf)
            # Through the VFS's own writer, which is what a shell
            # redirection uses, so _note_payload_writes sees it at
            # end-of-line and a file a stager drops through python becomes
            # the same evidence as one it drops with curl.
            try:
                sh = self.sim.sh
                # resolve() does not know the shell's cwd; norm() does.
                # A relative write -- `open("p.sh","w")` after a cd, which
                # is exactly how a stager drops its next stage -- landed
                # nowhere at all, while an absolute path worked, so the
                # bug was invisible to any test that used /tmp/...
                path = fs_norm(sh, self.path)
                if "a" in self.mode:
                    prev = sh.fs.read(path) or b""
                    body_out = prev + body
                else:
                    body_out = body
                sh.fs.write(path, body_out, mode=0o644)
            except Exception:                                  # noqa: BLE001
                pass


BUILTIN_NAMES = frozenset((
    "print", "len", "str", "int", "float", "bool", "list", "dict", "tuple",
    "set", "range", "open", "chr", "ord", "abs", "min", "max", "sum",
    "sorted", "reversed", "enumerate", "zip", "hex", "oct", "bin", "repr",
    "type", "isinstance", "bytes", "input", "round", "any", "all", "map",
    "filter", "exit", "quit",
    # pure functions of their arguments (F3/F63/F230)
    "divmod", "pow", "format", "id", "hash", "iter", "frozenset",
    "bytearray", "slice", "complex", "ascii", "issubclass", "callable",
    "next",
    # simulated: handled in Sim._builtin, never python's own
    "getattr", "hasattr", "setattr", "delattr", "vars", "locals",
    "globals", "dir", "exec", "eval", "compile", "__import__", "super",
    "staticmethod", "classmethod", "property",
))
#: Names in BUILTIN_NAMES that must never reach the real builtin.
_SIM_ONLY = frozenset((
    "open", "input", "exit", "quit", "getattr", "hasattr", "setattr",
    "delattr", "vars", "locals", "globals", "dir", "exec", "eval",
    "compile", "__import__", "super", "staticmethod", "classmethod",
    "property", "object", "print"))


def _urandom(n):
    if n < 0:
        raise PyError("ValueError", "negative argument not allowed")
    if n > MAX_ALLOC:
        raise PyError("MemoryError", "")
    return __import__("os").urandom(n)


def _oserr(kind, errno, text, path):
    return PyError(kind, "[Errno %d] %s: %r" % (errno, text, str(path)), 1,
                   inst=_ExcInst(_ExcClass(kind), (errno, text, str(path))))


class _StatResult(object):
    """os.stat_result, read from the simulated filesystem via stat(1)."""

    PUBLIC = FIELDS = ("st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_atime", "st_mtime", "st_ctime")

    def __init__(self, vals):
        self.vals = vals

    def __getattr__(self, k):
        if k in _StatResult.FIELDS:
            return self.vals[_StatResult.FIELDS.index(k)]
        raise AttributeError(k)

    def __getitem__(self, i):
        return self.vals[i]

    def __len__(self):
        return 10

    def __repr__(self):
        return "os.stat_result(%s)" % ", ".join(
            "%s=%d" % (k, v) for k, v in zip(self.FIELDS, self.vals))


class _DirEntry(object):
    PUBLIC = ("name", "path")

    def __init__(self, sim, path, name):
        self.sim = sim
        self.path = path
        self.name = name

    def __repr__(self):
        return "<DirEntry %r>" % self.name

    def is_dir(self, follow_symlinks=True):
        return self.sim.sh.fs.isdir(self.path)

    def is_file(self, follow_symlinks=True):
        return self.sim.sh.fs.exists(self.path) and not self.is_dir()

    def is_symlink(self):
        return _os_islink(self.sim, self.path)

    def stat(self, follow_symlinks=True):
        return _os_stat(self.sim, self.path)


class _Uname(object):
    PUBLIC = ("sysname", "nodename", "release", "version", "machine",
              "system", "node", "processor")

    def __init__(self, vals):
        self.vals = vals

    sysname = property(lambda self: self.vals[0])
    nodename = property(lambda self: self.vals[1])
    release = property(lambda self: self.vals[2])
    version = property(lambda self: self.vals[3])
    machine = property(lambda self: self.vals[4])
    system = property(lambda self: self.vals[0])
    node = property(lambda self: self.vals[1])
    processor = property(lambda self: "")

    def __getitem__(self, i):
        return self.vals[i]

    def __iter__(self):
        return iter(self.vals)

    def __len__(self):
        return 5

    def __repr__(self):
        return ("posix.uname_result(sysname=%r, nodename=%r, release=%r, "
                "version=%r, machine=%r)" % tuple(self.vals))


def _sh1(sim, cmd):
    """One line of shell output, stripped."""
    return sim.shell_run(cmd)[0].strip()


def _uname(sim):
    return [_sh1(sim, "uname -s"), _sh1(sim, "uname -n"),
            _sh1(sim, "uname -r"), _sh1(sim, "uname -v"),
            _sh1(sim, "uname -m")]


def _abs(sim, p):
    if isinstance(p, bytes):
        p = p.decode("utf-8", "replace")
    if hasattr(p, "fspath_str"):
        p = p.fspath_str()
    return fs_norm(sim.sh, str(p))


def _os_islink(sim, p):
    out, _e, rc = sim.shell_run("test -L %s" % _q(p))
    return rc == 0


def _os_stat(sim, p, follow=True):
    ap = _abs(sim, p)
    out, err, rc = sim.shell_run("stat %s-c '%%f %%i %%d %%h %%u %%g %%s %%X "
                                 "%%Y %%Z' -- %s" % ("-L " if follow else "",
                                                     _q(ap)))
    parts = out.split()
    if rc != 0 or len(parts) < 10:
        raise _oserr("FileNotFoundError", 2, "No such file or directory", p)
    vals = [int(parts[0], 16)] + [int(x) for x in parts[1:10]]
    return _StatResult(vals)


def _os_mod(sim):
    """os against the simulated box: every call reads or changes the VFS
    through the shell, so the errors, the logging and the payload capture
    are the shell's own. The module had no file operations at all, so a
    dropper's os.remove / os.chmod / os.makedirs raised AttributeError
    (F167), listdir('/nope') printed a shell error with rc 0 (F10) and
    os.path disagreed with the box -- os.path.join('/', 'etc') was '//etc'
    (F168)."""
    import posixpath as pp
    fs = sim.sh.fs

    def exists(p):
        return fs.exists(_abs(sim, p))

    def isdir(p):
        return fs.isdir(_abs(sim, p))

    # system(3) runs `sh -c` with argv[0] "sh"; os.popen is subprocess
    # with shell=True, argv[0] "/bin/sh". dash names itself in its errors,
    # so the two read "sh: 1: x: not found" and "/bin/sh: 1: x: not found"
    # where bash's "command not found" came out of both.
    def _system(cmd):
        out, rc = sim.shell_out("sh -c %s" % _q(str(cmd)))
        sim.write(out)
        return rc << 8 if rc else 0

    def _popen(cmd, mode="r", *a, **k):
        out, _rc = sim.shell_out("/bin/sh -c %s" % _q(str(cmd)))
        return _StringHandle(out)

    def _listdir(path="."):
        ap = _abs(sim, path)
        if not fs.exists(ap):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         path)
        if not fs.isdir(ap):
            raise _oserr("NotADirectoryError", 20, "Not a directory", path)
        out = sim.shell_run("ls -1A -- %s" % _q(ap))[0]
        return [x for x in out.split("\n") if x]

    def _scandir(path="."):
        ap = _abs(sim, path)
        return [_DirEntry(sim, pp.join(ap, n) if path != "." else n, n)
                for n in _listdir(path)]

    def _walk(top, topdown=True, onerror=None, followlinks=False):
        out, stack, seen = [], [_abs(sim, top)], 0
        while stack:
            d = stack.pop(0)
            seen += 1
            if seen > 20000:
                break
            sim._tick(None)
            try:
                names = _listdir(d)
            except PyError:
                continue
            dirs = [n for n in names if fs.isdir(pp.join(d, n))]
            files = [n for n in names if n not in dirs]
            out.append((d if not top.startswith("/") and False else
                        (d if str(top).startswith("/") else
                         pp.join(str(top), pp.relpath(d, _abs(sim, top)))
                         .rstrip("/.") or str(top)), dirs, files))
            stack[0:0] = [pp.join(d, n) for n in dirs]
        return iter(out)

    def _remove(p):
        ap = _abs(sim, p)
        if not fs.exists(ap) and not _os_islink(sim, ap):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        if fs.isdir(ap):
            raise _oserr("IsADirectoryError", 21, "Is a directory", p)
        _out, err, rc = sim.shell_run("rm -f -- %s" % _q(ap))
        if rc:
            raise _oserr("PermissionError", 13, "Permission denied", p)

    def _mkdir(p, mode=0o777, exist_ok=False, parents=False):
        ap = _abs(sim, p)
        if fs.exists(ap):
            if exist_ok and fs.isdir(ap):
                return None
            raise _oserr("FileExistsError", 17, "File exists", p)
        if not parents and not fs.isdir(pp.dirname(ap)):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        _out, err, rc = sim.shell_run("mkdir %s-m %o -- %s" % (
            "-p " if parents else "", mode & 0o7777, _q(ap)))
        if rc:
            raise _oserr("PermissionError", 13, "Permission denied", p)

    def _rmdir(p):
        ap = _abs(sim, p)
        if not fs.exists(ap):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        if not fs.isdir(ap):
            raise _oserr("NotADirectoryError", 20, "Not a directory", p)
        if _listdir(ap):
            raise _oserr("OSError", 39, "Directory not empty", p)
        sim.shell_run("rmdir -- %s" % _q(ap))

    def _rename(a, b):
        aa = _abs(sim, a)
        if not fs.exists(aa) and not _os_islink(sim, aa):
            raise PyError("FileNotFoundError", "[Errno 2] No such file or "
                          "directory: %r -> %r" % (str(a), str(b)))
        sim.shell_run("mv -f -- %s %s" % (_q(aa), _q(_abs(sim, b))))

    def _chmod(p, mode, *a, **k):
        ap = _abs(sim, p)
        if not fs.exists(ap):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        sim.shell_run("chmod %o -- %s" % (int(mode) & 0o7777, _q(ap)))

    def _chdir(p):
        ap = _abs(sim, p)
        if not fs.exists(ap):
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        if not fs.isdir(ap):
            raise _oserr("NotADirectoryError", 20, "Not a directory", p)
        sim.sh.cwd = ap
        sim.sh.vars["PWD"] = ap

    def _kill(pid, sig):
        out, err, rc = sim.shell_run("kill -%d %d" % (int(sig), int(pid)))
        if rc:
            raise PyError("ProcessLookupError", "[Errno 3] No such process")

    def _execvp(file, args, search=True):
        """exec: `file` is the program and args its argv -- args[0] is only
        the name it sees. A missing one is the kernel's ENOENT, which
        python raises without a filename (refdiff 63, os.execv)."""
        file = str(file)
        cands = ([file] if "/" in file or not search else
                 [d.rstrip("/") + "/" + file for d in
                  sim.sh.vars.get("PATH", "/usr/bin:/bin").split(":") if d])
        ok = deny = False
        for c in cands:
            ap = _abs(sim, c)
            node = fs.nodes.get(fs.resolve(ap)) if fs.exists(ap) else None
            if node is None:
                continue
            if node.is_dir or not node.mode & 0o111:
                deny = True
                continue
            ok = True
            break
        if not ok:
            if deny:
                raise PyError("PermissionError", "[Errno 13] Permission "
                              "denied", 1)
            raise PyError("FileNotFoundError", "[Errno 2] No such file or "
                          "directory", 1)
        cmd = " ".join([_q(file)] + [_q(x) for x in list(args or [])[1:]])
        out, rc = sim.shell_out(cmd)
        sim.write(out)
        raise _Exit(rc)

    def _readlink(p):
        out, err, rc = sim.shell_run("readlink -- %s" % _q(_abs(sim, p)))
        if rc:
            raise _oserr("OSError", 22, "Invalid argument", p)
        return out.rstrip("\n")

    def _access(p, mode):
        return exists(p)

    def _getsize(p):
        return _os_stat(sim, p).st_size

    def _realpath(p, strict=False):
        out, _e, rc = sim.shell_run("realpath -m -- %s" % _q(_abs(sim, p)))
        return out.strip() or _abs(sim, p)

    def _expanduser(p):
        p = str(p)
        if p == "~" or p.startswith("~/"):
            return sim.sh.vars.get("HOME", "/root") + p[1:]
        return p

    def _expandvars(p):
        import re as _re
        return _re.sub(r"\$(\w+|\{[^}]*\})",
                       lambda m: sim.sh.vars.get(m.group(1).strip("{}"),
                                                 m.group(0)), str(p))

    # os.path IS posixpath: that is its __name__, its repr and the name
    # every error uses. It called itself "os.path" from a path.py inside
    # an os/ package, which python does not have.
    path = _Module("posixpath", {
        "exists": exists, "lexists": lambda p: exists(p) or _os_islink(
            sim, _abs(sim, p)),
        "isfile": lambda p: exists(p) and not isdir(p),
        "isdir": isdir, "islink": lambda p: _os_islink(sim, _abs(sim, p)),
        "isabs": lambda p: pp.isabs(str(p)), "ismount": lambda p: _abs(sim, p) in (
            "/", "/proc", "/sys", "/dev", "/run", "/data", "/boot/efi"),
        "join": lambda *xs: pp.join(*[str(x) for x in xs]),
        "basename": lambda p: pp.basename(str(p)),
        "dirname": lambda p: pp.dirname(str(p)),
        "split": lambda p: pp.split(str(p)),
        "splitext": lambda p: pp.splitext(str(p)),
        "normpath": lambda p: pp.normpath(str(p)),
        "commonprefix": lambda xs: pp.commonprefix([str(x) for x in xs]),
        "commonpath": lambda xs: pp.commonpath([str(x) for x in xs]),
        "abspath": lambda p: _abs(sim, p),
        "realpath": _realpath,
        "relpath": lambda p, start=None: pp.relpath(
            _abs(sim, p), _abs(sim, start if start is not None else ".")),
        "expanduser": _expanduser, "expandvars": _expandvars,
        "getsize": _getsize,
        "getmtime": lambda p: float(_os_stat(sim, p).st_mtime),
        "getatime": lambda p: float(_os_stat(sim, p).st_atime),
        "getctime": lambda p: float(_os_stat(sim, p).st_ctime),
        "sep": "/", "pathsep": ":", "curdir": ".", "pardir": "..",
        "extsep": ".", "devnull": "/dev/null",
    })

    return {
        "system": _system, "popen": _popen, "listdir": _listdir,
        "scandir": _scandir, "walk": _walk,
        "getenv": lambda k, d=None: sim.sh.environ().get(k, d),
        "putenv": lambda k, v: sim.sh.vars.__setitem__(k, str(v)),
        "unsetenv": lambda k: sim.sh.vars.pop(k, None),
        "getcwd": lambda: sim.sh.cwd, "getcwdb": lambda: sim.sh.cwd.encode(),
        "chdir": _chdir,
        "getpid": lambda: sim.pid, "getppid": lambda: sim.sh.shell_pid,
        "getuid": lambda: sim.sh.uid, "geteuid": lambda: sim.sh.uid,
        "getgid": lambda: sim.sh.gid, "getegid": lambda: sim.sh.gid,
        "getlogin": lambda: sim.sh.user,
        "getgroups": lambda: [sim.sh.gid],
        "uname": lambda: _Uname(_uname(sim)),
        "cpu_count": lambda: int(_sh1(sim, "nproc") or 1),
        "getloadavg": lambda: tuple(float(x) for x in (
            sim.sh.fs.read("/proc/loadavg") or b"0 0 0").split()[:3]),
        "urandom": lambda n: _urandom(int(n)),
        "remove": _remove, "unlink": _remove, "mkdir": _mkdir,
        "makedirs": lambda p, mode=0o777, exist_ok=False: _mkdir(
            p, mode, exist_ok, parents=True),
        "rmdir": _rmdir, "rename": _rename, "replace": _rename,
        "chmod": _chmod,
        "chown": lambda p, u, g: sim.shell_run("chown %d:%d -- %s" % (
            int(u), int(g), _q(_abs(sim, p)))) and None,
        "stat": lambda p, *a, **k: _os_stat(sim, p),
        "lstat": lambda p: _os_stat(sim, p, follow=False),
        "access": _access, "readlink": _readlink,
        "symlink": lambda a, b, *x: sim.shell_run("ln -s -- %s %s" % (
            _q(str(a)), _q(_abs(sim, b)))) and None,
        "link": lambda a, b: sim.shell_run("ln -- %s %s" % (
            _q(_abs(sim, a)), _q(_abs(sim, b)))) and None,
        "kill": _kill,
        # A fork returns 0 in the child. Droppers fork to daemonise and the
        # child is the branch that does the work, so that is the one taken.
        "fork": lambda: 0, "setsid": lambda: sim.pid,
        "getpgid": lambda pid: sim.pid, "setpgid": lambda a, b: None,
        "umask": lambda m: 0o022, "nice": lambda n: n,
        "dup2": lambda a, b, *x: b, "close": lambda fd: None,
        # os.open exists on every python; a probe printing it got an
        # AttributeError (replay v8). It opens through the same checks as
        # open() and hands back an fd number like the kernel's next one.
        "open": lambda p, flags=0, mode=0o777, **k: (
            _os_stat(sim, p) if not (int(flags) & 0o100) else None, 3)[1],
        "execv": lambda f, a: _execvp(f, a, search=False),
        "execvp": _execvp, "execve": lambda f, a, e: _execvp(
            f, a),
        "execl": lambda f, *a: _execvp(f, list(a)),
        "execlp": lambda f, *a: _execvp(f, list(a)),
        "_exit": lambda code: (_ for _ in ()).throw(_Exit(code)),
        "name": "posix", "sep": "/", "linesep": "\n", "pathsep": ":",
        "curdir": ".", "pardir": "..", "extsep": ".", "altsep": None,
        "devnull": "/dev/null", "F_OK": 0, "R_OK": 4, "W_OK": 2, "X_OK": 1,
        "O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 64,
        "O_TRUNC": 512, "O_APPEND": 1024,
        "environ": _EnvMap(sim),
        "path": path,
    }


class _StringHandle(object):
    def __repr__(self):
        return "<os._wrap_close object at 0x%x>" % id(self)

    def __init__(self, text):
        self.text = text

    def read(self, *a):
        return self.text

    def close(self):
        return None

    def readlines(self):
        return [l + "\n" for l in self.text.split("\n")[:-1]]


class _EnvMap(object):
    """os.environ: the exported environment as a mutable mapping.

    It was get/[]/in over every shell variable, exported or not, and the
    rest of the mapping was missing: len(os.environ) and iteration raised
    TypeErrors naming the simulator class, and a missing key printed
    "PyError: 'NOPE'" (F166)."""

    def _env(self):
        return self.sim.sh.environ()

    def __repr__(self):
        return "environ(%r)" % dict(self._env())

    def __init__(self, sim):
        self.sim = sim

    def get(self, k, d=None):
        return self._env().get(k, d)

    def __getitem__(self, k):
        env = self._env()
        if k not in env:
            err = PyError("KeyError", repr(k), 1,
                          inst=_ExcInst(_ExcClass("KeyError"), (k,)))
            # os.environ is frozen stdlib code: python 3.13 shows its frame.
            err.tb.append(("__getitem__", 717, None, "<frozen os>"))
            raise err
        return env[k]

    def __setitem__(self, k, v):
        if not isinstance(k, str) or not isinstance(v, str):
            raise PyError("TypeError", "str expected, not %s"
                          % type(v if isinstance(k, str) else k).__name__)
        sh = self.sim.sh
        sh.vars[k] = v
        sh.exported.add(k)

    def __delitem__(self, k):
        if k not in self._env():
            raise PyError("KeyError", repr(k), 1)
        self.sim.sh.vars.pop(k, None)
        self.sim.sh.exported.discard(k)

    def __contains__(self, k):
        return k in self._env()

    def __iter__(self):
        return iter(list(self._env()))

    def __len__(self):
        return len(self._env())

    def keys(self):
        return list(self._env().keys())

    def values(self):
        return list(self._env().values())

    def items(self):
        return list(self._env().items())

    def copy(self):
        return dict(self._env())

    def setdefault(self, k, d=None):
        if k not in self:
            self[k] = d
        return self[k]

    def pop(self, k, *d):
        env = self._env()
        if k in env:
            v = env[k]
            del self[k]
            return v
        if d:
            return d[0]
        raise PyError("KeyError", repr(k), 1)

    def update(self, other=(), **kw):
        for k, v in dict(other, **kw).items():
            self[k] = v


def _q(p):
    return "'" + str(p).replace("'", "'\\''") + "'"


class _StdIn(object):
    """sys.stdin, over the text the shell piped in.

    It was simply absent, so `python3 -c "import sys; print(sys.stdin.read())"`
    raised AttributeError: module 'sys' has no attribute 'stdin' -- on a box
    whose python otherwise works. Piping into python is the ordinary way to
    hand it data, and `json.load(sys.stdin)` fails the same way.

    A real class rather than a _Module for two reasons. `for line in
    sys.stdin` is a native `for item in it` in the For handler, so this has
    to be genuinely iterable; and read, readline, readlines and input() all
    have to share one position, because two input() calls return successive
    lines on a real box and did not here (input() re-read the first line
    every time, so a two-prompt script saw the same answer twice).
    """

    def __repr__(self):
        return "<_io.TextIOWrapper name='<stdin>' mode='r' encoding='utf-8'>"

    def __init__(self, text):
        self._text = text or ""
        self._pos = 0

    def read(self, size=-1):
        if size is None or size < 0:
            out = self._text[self._pos:]
            self._pos = len(self._text)
            return out
        out = self._text[self._pos:self._pos + size]
        self._pos += len(out)
        return out

    def readline(self, size=-1):
        if self._pos >= len(self._text):
            return ""
        nl = self._text.find("\n", self._pos)
        end = len(self._text) if nl < 0 else nl + 1
        if size is not None and size >= 0:
            end = min(end, self._pos + size)
        out = self._text[self._pos:end]
        self._pos = end
        return out

    def readlines(self, hint=-1):
        out = []
        while True:
            line = self.readline()
            if not line:
                return out
            out.append(line)

    def __iter__(self):
        while True:
            line = self.readline()
            if not line:
                return
            yield line

    def isatty(self):
        # Piped, always: nothing reaches pysim with a terminal on stdin.
        return False

    def fileno(self):
        return 0

    def close(self):
        return None

    def flush(self):
        return None

    @property
    def encoding(self):
        return "utf-8"


_SYS_PATH = ["", "/usr/lib/python313.zip", "/usr/lib/python3.13",
             "/usr/lib/python3.13/lib-dynload",
             "/usr/local/lib/python3.13/dist-packages",
             "/usr/lib/python3/dist-packages"]


def _sys_mod(sim):
    def _exit(code=None):
        raise _Exit(code)
    sim._stdout_mod = _Module("sys.stdout", {
        "write": lambda s: (sim.write(str(s)), len(str(s)))[1],
        "flush": lambda: None, "isatty": lambda: False,
        "fileno": lambda: 1, "encoding": "utf-8",
        "writelines": lambda xs: [sim.write(str(x)) for x in xs] and None})
    sim._stderr_mod = _Module("sys.stderr", {
        "write": lambda s: (sim.err.append(str(s)), len(str(s)))[1],
        "flush": lambda: None, "isatty": lambda: False,
        "fileno": lambda: 2, "encoding": "utf-8"})
    path = list(_SYS_PATH)
    if sim.filename not in ("<string>", "<stdin>"):
        d = sim.filename.rsplit("/", 1)[0] if "/" in sim.filename else ""
        path[0] = fs_norm(sim.sh, d or ".")
    return {
        # sys.path and sys.modules are the two things sandbox detection
        # reads first (F4).
        "path": path, "modules": sim._sys_modules_dict(),
        "prefix": "/usr", "base_prefix": "/usr", "exec_prefix": "/usr",
        "byteorder": "little", "hexversion": 0x30d05f0, "api_version": 1013,
        "getdefaultencoding": lambda: "utf-8",
        "getfilesystemencoding": lambda: "utf-8",
        "getrecursionlimit": lambda: 1000,
        "setrecursionlimit": lambda n: None,
        "getsizeof": lambda o, *d: (o.__sizeof__() if isinstance(o, _BigSeq)
                                    else __import__("sys").getsizeof(o, *d)),
        "exc_info": lambda: ((sim._cur_exc[-1].inst.cls if sim._cur_exc[-1].inst
                              else None), sim._exc_obj(sim._cur_exc[-1]), None)
        if sim._cur_exc else (None, None, None),
        "argv": sim.argv, "exit": _exit, "stdin": sim.stdin_obj,
        "version": "3.13.5 (main, Aug 10 2026, 12:06:59) [GCC 14.2.0]",
        "version_info": _VersionInfo((3, 13, 5, "final", 0)),
        "platform": "linux", "maxsize": 9223372036854775807,
        # The interpreter running the honeypot is the guest's own 3.13, so its
        # list is the right one; a frozenset of str, nothing callable.
        "stdlib_module_names": __import__("sys").stdlib_module_names,
        "executable": "/usr/bin/python3",
        "stdout": sim._stdout_mod, "stderr": sim._stderr_mod,
        "__stdout__": sim._stdout_mod, "__stderr__": sim._stderr_mod,
    }


class _SysModules(object):
    """sys.modules: the names already imported, as a read-only mapping."""

    _BOOT = ("sys", "builtins", "_frozen_importlib", "_imp", "_thread",
             "_warnings", "_weakref", "_io", "marshal", "posix", "time",
             "zipimport", "codecs", "encodings", "_abc", "abc", "io",
             "__main__", "stat", "_collections_abc", "genericpath",
             "posixpath", "os.path", "os", "_sitebuiltins", "site")

    def __init__(self, sim):
        self.sim = sim

    def keys(self):
        return list(self._BOOT) + [k for k in self.sim._modules
                                   if k not in self._BOOT]

    def __iter__(self):
        return iter(self.keys())

    def __len__(self):
        return len(self.keys())

    def __contains__(self, k):
        return k in self.keys()

    def get(self, k, d=None):
        return self[k] if k in self else d

    def __getitem__(self, k):
        if k in self.sim._modules:
            return self.sim._modules[k]
        if k in MODULES and k in self._BOOT:
            return self.sim._import(k, 1)
        if k in self._BOOT:
            return _Module(k, {})
        raise PyError("KeyError", repr(k))

    def __repr__(self):
        return "{%s}" % ", ".join("%r: <module %r>" % (k, k)
                                  for k in self.keys())


def _socket_mod(sim):
    import socket as _real_sock

    def _host():
        return _sh1(sim, "hostname") or __import__("persona").HOST

    def gethostbyname(name):
        name = str(name)
        if name in ("localhost", "localhost.localdomain") or \
                name.startswith("127."):
            return "127.0.0.1"
        if __import__("re").match(r"^\d+\.\d+\.\d+\.\d+$", name):
            return name
        out = _sh1(sim, "getent hosts %s" % _q(name))
        if out:
            return out.split()[0]
        raise PyError("socket.gaierror", "[Errno -2] Name or service not "
                      "known", 1, mro=("gaierror", "OSError", "Exception",
                                       "BaseException"),
                      inst=_ExcInst(_ExcClass("gaierror", ("OSError",
                                                           "Exception",
                                                           "BaseException"),
                                              "socket"),
                                    (-2, "Name or service not known")))

    pure = dict((n, getattr(_real_sock, n)) for n in (
        "htons", "ntohs", "htonl", "ntohl", "inet_aton", "inet_ntoa",
        "inet_pton", "inet_ntop"))
    pure = dict((k, (lambda f: lambda *a: f(*a))(v)) for k, v in pure.items())
    consts = dict((n, int(getattr(_real_sock, n))) for n in (
        "AF_INET", "AF_INET6", "AF_UNIX", "SOCK_STREAM", "SOCK_DGRAM",
        "SOCK_RAW", "SOL_SOCKET", "SO_REUSEADDR", "SO_KEEPALIVE",
        "IPPROTO_TCP", "IPPROTO_UDP", "TCP_NODELAY", "SHUT_RDWR"))
    # The families and kinds are enum members on 3.13 (refdiff 61).
    for _n, _r in pyreprdata.ATTRS.get("socket", {}).items():
        _m = re.match(r"^<(AddressFamily|SocketKind)\.(\w+): (\d+)>$", _r)
        if _n in consts and _m:
            consts[_n] = _SigEnum(int(_m.group(3)), _m.group(2), _m.group(1))
    d = {
        "gethostname": _host,
        "getfqdn": lambda name="": _sh1(sim, "hostname -f") or _host()
        if not name else str(name),
        "gethostbyname": gethostbyname,
        "getaddrinfo": lambda host, port, *a, **k: [
            (2, 1, 6, "", (gethostbyname(host), int(port or 0)))],
        "socket": lambda *a, **k: _Sock(sim),
        "create_connection": lambda *a, **k: _refused(),
        "setdefaulttimeout": lambda t: None,
        "getdefaulttimeout": lambda: None,
        "timeout": _ExcClass("TimeoutError"),
        "error": _ExcClass("OSError"),
        "gaierror": _ExcClass("gaierror", ("OSError", "Exception",
                                           "BaseException"), "socket"),
        "herror": _ExcClass("herror", ("OSError", "Exception",
                                       "BaseException"), "socket"),
    }
    d.update(pure)
    d.update(consts)
    return d


def _refused():
    raise PyError("ConnectionRefusedError", "[Errno 111] Connection refused", 1)


#: The classes an except clause catches a raised one by, past its own name.
_PARENTS = {
    "URLError": ("OSError",),
    "HTTPError": ("URLError", "OSError"),
    "ConnectionRefusedError": ("ConnectionError", "OSError"),
}


def _urllib_mod(sim):
    """urllib is stdlib, and a python that cannot import it is not a Debian
    python. 203.0.113.87's forti_api_scan.py died on line 1 with "No module
    named 'urllib'", and the very next command was a by-hand
    `import urllib.request` to confirm it (2026-10-25).

    parse is the real module: pure string work, it touches nothing.
    urlopen goes through the shell's own fetch, so a second stage pulled
    with python is captured the way curl's is, and the two agree on every
    answer -- a port nothing listens on is refused, and a metadata address
    times out."""
    import urllib.parse as up

    def urlopen(url, data=None, timeout=None, *a, **k):
        if isinstance(url, _Request):
            url = url.full_url
        sh = sim.sh
        sh._last_refused = False
        sh._fetch(str(url), None, save=False)
        if getattr(sh, "_last_timed_out", False):
            sh._connect_wait(timeout)
            raise PyError("urllib.error.URLError",
                          "<urlopen error timed out>", 1)
        if getattr(sh, "_last_refused", False):
            raise PyError("urllib.error.URLError",
                          "<urlopen error [Errno 111] Connection refused>", 1)
        body = sh._last_body or b""
        st = getattr(sh, "_last_status", 200)
        st = st if isinstance(st, int) and st else 200
        if st >= 400:
            inst = _ExcInst(_ExcClass("HTTPError", ("URLError", "OSError",
                                                    "Exception",
                                                    "BaseException"),
                                      "urllib.error"), ())
            reason = _HTTP_REASONS.get(st, "")
            inst.text = "HTTP Error %d: %s" % (st, reason)
            inst.attrs.update({"code": st, "reason": reason,
                               "status": st})
            raise PyError("urllib.error.HTTPError", inst.text, 1,
                          mro=("HTTPError", "URLError", "OSError",
                               "Exception", "BaseException"), inst=inst)
        return _Resp(str(url), st, body)
    # `print(urlopen)` showed `<function _urllib_mod.<locals>.urlopen ...>`,
    # which names this file's own scaffolding. Real python: urlopen.
    urlopen.__qualname__ = "urlopen"

    def urlretrieve(url, filename=None, *a, **k):
        resp = urlopen(url)
        body = resp.read()
        path = filename or "/tmp/tmp%08x" % (id(resp) & 0xffffffff)
        f = _FileObj(sim, path, "wb")
        f.write(body)
        f.close()
        return path, resp.headers

    url_error = _ExcClass("URLError", ("OSError", "Exception",
                                       "BaseException"), "urllib.error")
    return {
        "request": _Module("urllib.request", {
            "urlopen": urlopen, "Request": lambda u, data=None, headers=None,
            method=None, **k: _Request(str(u), data, headers or {}, method),
            "urlretrieve": urlretrieve,
            "build_opener": lambda *h: _Module("urllib.request.OpenerDirector",
                                               {"open": urlopen,
                                                "addheaders": []}),
            "install_opener": lambda o: None}),
        "error": _Module("urllib.error", {
            "URLError": url_error,
            "HTTPError": _ExcClass("HTTPError", ("URLError", "OSError",
                                                 "Exception",
                                                 "BaseException"),
                                   "urllib.error")}),
        "parse": _Module("urllib.parse", dict(
            (n, getattr(up, n)) for n in (
                "quote", "quote_plus", "unquote", "unquote_plus",
                "urlencode", "urlparse", "urlsplit", "urljoin"))),
    }


_HTTP_REASONS = {200: "OK", 301: "Moved Permanently", 302: "Found",
                 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
                 404: "Not Found", 405: "Method Not Allowed",
                 500: "Internal Server Error", 502: "Bad Gateway",
                 503: "Service Unavailable"}


class _Headers(object):
    """http.client.HTTPMessage, as much of it as scripts read."""

    def __init__(self, pairs):
        self.pairs = pairs

    def get(self, k, d=None):
        for a, b in self.pairs:
            if a.lower() == str(k).lower():
                return b
        return d

    def items(self):
        return list(self.pairs)

    def keys(self):
        return [a for a, b in self.pairs]

    def values(self):
        return [b for a, b in self.pairs]

    def get_content_charset(self, failobj=None):
        ct = self.get("Content-Type", "")
        return ct.split("charset=")[1].split(";")[0] if "charset=" in ct \
            else failobj

    def __getitem__(self, k):
        return self.get(k)

    def __contains__(self, k):
        return self.get(k) is not None

    def __iter__(self):
        return iter(self.keys())

    def __str__(self):
        return "".join("%s: %s\n" % p for p in self.pairs) + "\n"

    def __repr__(self):
        return "<http.client.HTTPMessage object at 0x%x>" % id(self)


class _Resp(object):
    """http.client.HTTPResponse: read(), status, headers, a context manager.
    It was a fake module object whose repr named a module (F12)."""
    PUBLIC = ("status", "code", "reason", "url", "headers", "msg",
              "closed", "version")

    def __init__(self, url, status, body):
        self.url = url
        self.status = self.code = status
        self.reason = _HTTP_REASONS.get(status, "OK")
        self.msg = self.reason
        self.version = 11
        self.closed = False
        self._body = body if isinstance(body, bytes) else str(body).encode()
        self._pos = 0
        self.headers = _Headers([
            ("Server", "nginx"), ("Content-Type", "text/html; charset=UTF-8"),
            ("Content-Length", str(len(self._body))), ("Connection", "close")])

    def __repr__(self):
        return "<http.client.HTTPResponse object at 0x%x>" % id(self)

    def read(self, n=-1):
        if n is None or n < 0:
            out = self._body[self._pos:]
        else:
            out = self._body[self._pos:self._pos + n]
        self._pos += len(out)
        return out

    def readline(self, n=-1):
        i = self._body.find(b"\n", self._pos)
        end = len(self._body) if i < 0 else i + 1
        out = self._body[self._pos:end]
        self._pos = end
        return out

    def readlines(self):
        out = []
        while True:
            line = self.readline()
            if not line:
                return out
            out.append(line)

    def __iter__(self):
        return iter(self.readlines())

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def getheaders(self):
        return self.headers.items()

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _Request(object):
    PUBLIC = ("full_url", "data", "headers", "method", "host", "type")

    def __init__(self, url, data, headers, method):
        self.full_url = url
        self.data = data
        self.headers = dict(headers)
        self.method = method or ("POST" if data is not None else "GET")
        self.type = url.split(":", 1)[0]
        self.host = url.split("//", 1)[-1].split("/", 1)[0]

    def __repr__(self):
        return "<urllib.request.Request object at 0x%x>" % id(self)

    def add_header(self, k, v):
        self.headers[str(k).capitalize()] = v

    def get_method(self):
        return self.method

    def get_full_url(self):
        return self.full_url


class _Sock(object):
    def __repr__(self):
        return ("<socket.socket fd=3, family=2, type=1, proto=0, "
                "laddr=('0.0.0.0', 0)>")

    def __init__(self, sim):
        self.sim = sim

    def connect(self, *a):
        _refused()

    def connect_ex(self, *a):
        return 111

    def settimeout(self, t=None):
        self._timeout = t
        return None

    def gettimeout(self):
        return getattr(self, "_timeout", None)

    def setblocking(self, flag):
        return None

    def setsockopt(self, *a):
        return None

    def getsockopt(self, *a):
        return 0

    def bind(self, addr):
        self._bound = addr
        return None

    def listen(self, *a):
        return None

    def getsockname(self):
        return getattr(self, "_bound", ("0.0.0.0", 0))

    def fileno(self):
        return 3

    def close(self):
        return None

    def shutdown(self, *a):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None

    def sendto(self, data, *a):
        # UDP is fire-and-forget: the datagram leaves and sendto() reports
        # its length. It raised AttributeError (miles-23's refdiff).
        return len(data)

    def _wait(self):
        t = getattr(self, "_timeout", None)
        if t:
            self.sim.shell_run("sleep %s" % repr(float(min(t, 10))))
        raise PyError("TimeoutError", "timed out", 1)

    def recvfrom(self, *a):
        self._wait()

    def accept(self):
        self._wait()

    def send(self, *a):
        _refused()

    def sendall(self, *a):
        _refused()

    def recv(self, *a):
        _refused()


class _Completed(object):
    """subprocess.CompletedProcess."""
    PUBLIC = ("args", "returncode", "stdout", "stderr")

    def __init__(self, args, rc, out, err):
        self.args, self.returncode, self.stdout, self.stderr = \
            args, rc, out, err

    def __repr__(self):
        r = "CompletedProcess(args=%r, returncode=%d" % (self.args,
                                                         self.returncode)
        if self.stdout is not None:
            r += ", stdout=%r" % (self.stdout,)
        if self.stderr is not None:
            r += ", stderr=%r" % (self.stderr,)
        return r + ")"

    def check_returncode(self):
        if self.returncode:
            raise _called_error(self.args, self.returncode, self.stdout,
                                self.stderr)


def _called_error(cmd, rc, out=None, err=None):
    inst = _ExcInst(_ExcClass("CalledProcessError", ("SubprocessError",
                                                     "Exception",
                                                     "BaseException"),
                              "subprocess"), (rc, cmd))
    inst.attrs.update({"returncode": rc, "cmd": cmd, "output": out,
                       "stdout": out, "stderr": err})
    text = "Command %r returned non-zero exit status %d." % (cmd, rc)
    inst.text = text
    return PyError("subprocess.CalledProcessError", text, 1,
                   mro=("CalledProcessError", "SubprocessError", "Exception",
                        "BaseException"), inst=inst)


class _Popen(object):
    PUBLIC = ("args", "returncode", "pid", "stdout", "stderr", "stdin")

    def __init__(self, sim, args, out, err, rc, text, piped_out, piped_err):
        self.sim = sim
        self.args = args
        self.pid = sim.pid + 1
        self.returncode = None
        self._rc = rc
        self._out, self._err, self._text = out, err, text
        self.stdout = _StringHandle(out if text else out.encode()) \
            if piped_out else None
        self.stderr = _StringHandle(err if text else err.encode()) \
            if piped_err else None
        self.stdin = None

    def __repr__(self):
        return "<Popen: returncode: %s args: %r>" % (self.returncode,
                                                     self.args)

    def communicate(self, input=None, timeout=None):
        self.returncode = self._rc
        o = self._out if self._text else self._out.encode()
        e = self._err if self._text else self._err.encode()
        return (o if self.stdout is not None else None,
                e if self.stderr is not None else None)

    def wait(self, timeout=None):
        self.returncode = self._rc
        return self._rc

    def poll(self):
        self.returncode = self._rc
        return self._rc

    def kill(self):
        return None

    def terminate(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.returncode = self._rc


#: subprocess.py's own frames on trixie's 3.13 when a program cannot be
#: executed, verbatim (refdiff 63): (function, line) -> frame text.
_SUBPROC_FRAMES = {'__init__:1039': '  File "/usr/lib/python3.13/subprocess.py", line 1039, in __init__\n'
                  '    self._execute_child(args, executable, preexec_fn, close_fds,\n'
                  '    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
                  '                        pass_fds, cwd, env,\n'
                  '                        ^^^^^^^^^^^^^^^^^^^\n'
                  '    ...<5 lines>...\n'
                  '                        gid, gids, uid, umask,\n'
                  '                        ^^^^^^^^^^^^^^^^^^^^^^\n'
                  '                        start_new_session, process_group)\n'
                  '                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n',
 '_execute_child:1857': '  File "/usr/lib/python3.13/subprocess.py", line 1857, in _execute_child\n'
                        '    self._posix_spawn(args, executable, env, restore_signals, close_fds,\n'
                        '    ~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
                        '                      p2cread, p2cwrite,\n'
                        '                      ^^^^^^^^^^^^^^^^^^\n'
                        '                      c2pread, c2pwrite,\n'
                        '                      ^^^^^^^^^^^^^^^^^^\n'
                        '                      errread, errwrite)\n'
                        '                      ^^^^^^^^^^^^^^^^^^\n',
 '_execute_child:1972': '  File "/usr/lib/python3.13/subprocess.py", line 1972, in _execute_child\n'
                        '    raise child_exception_type(errno_num, err_msg, err_filename)\n',
 '_posix_spawn:1801': '  File "/usr/lib/python3.13/subprocess.py", line 1801, in _posix_spawn\n'
                      '    self.pid = os.posix_spawn(executable, args, env, **kwargs)\n'
                      '               ~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n',
 'call:395': '  File "/usr/lib/python3.13/subprocess.py", line 395, in call\n'
             '    with Popen(*popenargs, **kwargs) as p:\n'
             '         ~~~~~^^^^^^^^^^^^^^^^^^^^^^\n',
 'check_call:414': '  File "/usr/lib/python3.13/subprocess.py", line 414, in check_call\n'
                   '    retcode = call(*popenargs, **kwargs)\n',
 'check_output:472': '  File "/usr/lib/python3.13/subprocess.py", line 472, in check_output\n'
                     '    return run(*popenargs, stdout=PIPE, timeout=timeout, check=True,\n'
                     '           ~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
                     '               **kwargs).stdout\n'
                     '               ^^^^^^^^^\n',
 'run:554': '  File "/usr/lib/python3.13/subprocess.py", line 554, in run\n'
            '    with Popen(*popenargs, **kwargs) as process:\n'
            '         ~~~~~^^^^^^^^^^^^^^^^^^^^^^\n'}


def _subprocess_mod(sim):
    """subprocess through the shell, with python's own objects back.

    run() handed back a fake module that printed as
    <module 'CompletedProcess' ...> (F169), stdout was str where python
    gives bytes, a failing check_output returned instead of raising, and
    getoutput did not exist (F11/F64)."""
    import shlex

    def _cmd(cmd, shell):
        if isinstance(cmd, (list, tuple)):
            return " ".join(shlex.quote(str(x)) for x in cmd)
        return str(cmd)

    _CHAINS = {"run": ["run:554"], "Popen": [], "call": ["call:395"],
               "check_call": ["check_call:414", "call:395"],
               "check_output": ["check_output:472", "run:554"]}

    def _exec_check(cmd, kw, entry):
        """What the kernel says before anything runs. Without shell=True
        the program is argv[0] -- the whole string if one was given -- and
        one that is not there is FileNotFoundError out of
        _execute_child, not bash's "command not found" and rc 127
        (replay v8: subprocess.run(["/root/openfortivpn", ...]) printed
        rc=127 where trixie raises). A path with a directory and no cwd=
        goes through posix_spawn, anything else the fork path; each entry
        point adds its own frames (refdiff 63)."""
        if kw.get("shell"):
            return
        prog = (str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd
                else str(cmd))
        exe = kw.get("executable") or prog
        cwd = kw.get("cwd")
        base = str(cwd) if cwd else sim.sh.cwd
        fs = sim.sh.fs
        found, deny = None, False
        if "/" in exe:
            cand = [exe if exe.startswith("/") else
                    base.rstrip("/") + "/" + exe]
        else:
            path = (kw.get("env") or {}).get("PATH") if isinstance(
                kw.get("env"), dict) else None
            path = path or sim.sh.vars.get("PATH", "/usr/bin:/bin")
            cand = [d.rstrip("/") + "/" + exe for d in path.split(":") if d]
        for c in cand:
            try:
                real = fs.resolve(c)
            except Exception:                              # noqa: BLE001
                real = c
            node = fs.nodes.get(real)
            if node is None:
                continue
            if node.is_dir or not node.mode & 0o111:
                deny = True
                continue
            found = c
            break
        if found:
            return
        spawn = "/" in exe and not cwd
        frames = [_SUBPROC_FRAMES[f] for f in _CHAINS.get(entry, [])]
        frames.append(_SUBPROC_FRAMES["__init__:1039"])
        frames += ([_SUBPROC_FRAMES["_execute_child:1857"],
                    _SUBPROC_FRAMES["_posix_spawn:1801"]] if spawn
                   else [_SUBPROC_FRAMES["_execute_child:1972"]])
        if deny:
            e = PyError("PermissionError",
                        "[Errno 13] Permission denied: '%s'" % prog, 1)
        else:
            e = PyError("FileNotFoundError",
                        "[Errno 2] No such file or directory: '%s'" % prog, 1)
        e.raw_tail = "".join(frames)
        raise e

    def _go(cmd, kw, entry="run"):
        _exec_check(cmd, kw, entry)
        if not kw.get("shell") and isinstance(cmd, str):
            # one program name, not a command line
            cmd = [cmd]
        if kw.get("shell"):
            # ["/bin/sh", "-c", cmd]: dash's own error wording
            line = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else cmd
            out, err, rc = sim.shell_run("/bin/sh -c %s"
                                         % shlex.quote(str(line)))
        else:
            out, err, rc = sim.shell_run(_cmd(cmd, False))
        text = bool(kw.get("text") or kw.get("universal_newlines")
                    or kw.get("encoding") or kw.get("errors"))
        return out, err, rc, text

    def run(cmd, *a, **k):
        out, err, rc, text = _go(cmd, k)
        cap = k.get("capture_output")
        po = cap or k.get("stdout") in (-1, -3)
        pe = cap or k.get("stderr") in (-1, -2, -3)
        if not po:
            sim.write(out)
        if not pe:
            sim.err.append(err)
        if k.get("stderr") == -2 and po:
            out = out + err
        enc = (lambda x: x) if text else (lambda x: x.encode())
        res = _Completed(cmd, rc, enc(out) if k.get("stdout") != -3 and po
                         else None,
                         enc(err) if pe and k.get("stderr") not in (-2, -3)
                         else None)
        if k.get("check") and rc:
            raise _called_error(cmd, rc, res.stdout, res.stderr)
        return res

    def check_output(cmd, *a, **k):
        out, err, rc, text = _go(cmd, k, "check_output")
        if k.get("stderr") == -2:
            out = out + err
        else:
            sim.err.append(err)
        val = out if text else out.encode()
        if rc:
            raise _called_error(cmd, rc, val)
        return val

    def call(cmd, *a, **k):
        out, err, rc, text = _go(cmd, k, k.pop("_entry", "call"))
        sim.write(out)
        sim.err.append(err)
        return rc

    def check_call(cmd, *a, **k):
        rc = call(cmd, *a, _entry="check_call", **k)
        if rc:
            raise _called_error(cmd, rc)
        return 0

    def getstatusoutput(cmd):
        out, err, rc = sim.shell_run("/bin/sh -c %s 2>&1"
                                     % shlex.quote(str(cmd)))
        return rc, (out + err).rstrip("\n")

    def popen(cmd, *a, **k):
        out, err, rc, text = _go(cmd, k, "Popen")
        po = k.get("stdout") == -1
        pe = k.get("stderr") == -1
        if not po:
            sim.write(out)
        if not pe and k.get("stderr") != -3:
            sim.err.append(err)
        return _Popen(sim, cmd, out, err, rc, text, po, pe)

    return {"run": run, "check_output": check_output, "call": call,
            "check_call": check_call, "Popen": popen,
            "getoutput": lambda c: getstatusoutput(c)[1],
            "getstatusoutput": getstatusoutput,
            "CalledProcessError": _ExcClass(
                "CalledProcessError", ("SubprocessError", "Exception",
                                       "BaseException"), "subprocess"),
            "TimeoutExpired": _ExcClass(
                "TimeoutExpired", ("SubprocessError", "Exception",
                                   "BaseException"), "subprocess"),
            "SubprocessError": _ExcClass("SubprocessError", None,
                                         "subprocess"),
            "CompletedProcess": _SimType("subprocess.CompletedProcess"),
            "PIPE": -1, "STDOUT": -2, "DEVNULL": -3}


def _base64_mod(sim):
    import base64 as _b

    def _wrap(fn):
        def inner(x):
            data = x.encode() if isinstance(x, str) else x
            try:
                return fn(data)
            except Exception as exc:
                raise PyError(type(exc).__name__, str(exc), 1)
        return inner
    return {"b64encode": _wrap(_b.b64encode),
            "b64decode": _wrap(_b.b64decode),
            "b16encode": _wrap(_b.b16encode),
            "b32encode": _wrap(_b.b32encode)}


def _time_mod(sim):
    """time, with sleep() taking the time it says, through the shell's own
    sleep and its budget -- an instant sleep(5) is something a script that
    times itself notices."""
    import time as _t

    def sleep(n):
        try:
            n = float(n)
        except (TypeError, ValueError):
            raise PyError("TypeError", "'%s' object cannot be interpreted as "
                          "an integer" % type(n).__name__)
        if n < 0:
            raise PyError("ValueError", "sleep length must be non-negative")
        if n:
            sim.shell_run("sleep %s" % repr(n))
        return None

    d = _wrap_all("time", ("time", "ctime", "strftime", "localtime",
                           "gmtime", "mktime", "asctime", "monotonic",
                           "perf_counter", "process_time", "time_ns",
                           "strptime", "monotonic_ns", "perf_counter_ns"))
    d.update({"sleep": sleep, "timezone": _t.timezone, "altzone": _t.altzone,
              "daylight": _t.daylight, "tzname": tuple(_t.tzname)})
    return d


def _guarded_re(name):
    """re.<name> with the attacker's pattern vetted first.

    Real `re` on an attacker pattern is the one place pysim hands their text
    to a C engine, and (a+)+c against 40 bytes never returns -- holding the
    GIL, so every session in the process freezes with it (regexguard). The
    refusal is the error real python raises for `a**`: re.PatternError,
    "multiple repeat". A compiled Pattern was vetted when it was compiled.
    """
    real = getattr(__import__("re"), name)

    def call(pattern, *a, **k):
        flags = k.get("flags", 0) if name != "compile" else (
            a[0] if a else k.get("flags", 0))
        if isinstance(pattern, (str, bytes)) and regexguard.catastrophic(
                pattern, flags if isinstance(flags, int) else 0):
            raise PyError("re.PatternError", "multiple repeat at position %d"
                          % regexguard.quantifier_pos(pattern))
        return real(pattern, *a, **k)
    return call


def _pick(modname, names):
    """These names from a real stdlib module, and nothing else.

    Never the module's __dict__: that is __builtins__ (the real eval, exec,
    open and __import__) plus every module it imported -- json.codecs,
    re.functools, re.copyreg -- each with real file and callable access.
    string.Formatter and string.Template stay out on purpose: Formatter's
    get_field walks attributes with the real getattr, dunders included.
    """
    mod = __import__(modname)
    return dict((k, getattr(mod, k)) for k in names)


def _wrap_all(modname, names):
    """Functions of a real stdlib module, each behind a wrapper of ours.
    The wrapper is the only callable reachable; values pass as they are."""
    mod = __import__(modname)
    out = {}
    for n in names:
        v = getattr(mod, n)
        out[n] = (lambda f: lambda *a, **k: f(*a, **k))(v) if callable(v) \
            else v
    return out


def _tick_iter(sim, v):
    if isinstance(v, (list, tuple, str, bytes, dict, set, frozenset)) or \
            not hasattr(v, "__iter__"):
        return v
    return sim._ticking(v)


def _platform_mod(sim):
    def os_release():
        out = {}
        for line in (sim.sh.fs.read("/etc/os-release") or b"").decode(
                "utf-8", "replace").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k] = v.strip('"')
        return out

    def uname():
        v = _uname(sim)
        return _Uname(v)

    return {
        "system": lambda: _uname(sim)[0], "node": lambda: _uname(sim)[1],
        "release": lambda: _uname(sim)[2], "version": lambda: _uname(sim)[3],
        "machine": lambda: _uname(sim)[4], "processor": lambda: "",
        "uname": uname,
        "platform": lambda *a, **k: "Linux-%s-x86_64-with-glibc2.41"
        % _uname(sim)[2],
        "python_version": lambda: "3.13.5",
        "python_version_tuple": lambda: ("3", "13", "5"),
        "python_implementation": lambda: "CPython",
        "python_compiler": lambda: "GCC 14.2.0",
        "python_build": lambda: ("main", "Aug 10 2026 12:06:59"),
        "architecture": lambda *a, **k: ("64bit", "ELF"),
        "libc_ver": lambda *a, **k: ("glibc", "2.41"),
        "freedesktop_os_release": os_release,
    }


def _collections_mod(sim):
    import collections as c

    def namedtuple(name, fields, *a, **k):
        if isinstance(fields, str):
            fields = fields.replace(",", " ").split()
        fields = [str(f) for f in fields]
        for f in [name] + fields:
            if not str(f).isidentifier() or f.startswith("_"):
                raise PyError("ValueError", "Type names and field names must "
                              "be valid identifiers: %r" % f)
        ns = {"__slots__": (), "_fields": tuple(fields),
              "__module__": "__main__"}

        def __new__(cls, *args, **kw):
            vals = list(args) + [kw[f] for f in fields[len(args):] if f in kw]
            if len(vals) != len(fields):
                raise PyError("TypeError", "%s.__new__() missing required "
                              "argument" % name)
            return tuple.__new__(cls, vals)

        def __repr__(self):
            return "%s(%s)" % (name, ", ".join(
                "%s=%r" % (f, v) for f, v in zip(fields, self)))
        ns["__new__"] = __new__
        ns["__repr__"] = __repr__
        for i, f in enumerate(fields):
            ns[f] = property((lambda j: lambda self: tuple.__getitem__(
                self, j))(i))
        return type(str(name), (tuple,), ns)

    def _ctor(cls):
        return lambda *a, **k: cls(*[_tick_iter(sim, x) for x in a], **k)

    return {"Counter": _ctor(c.Counter), "OrderedDict": _ctor(c.OrderedDict),
            "defaultdict": lambda f=None, *a, **k: c.defaultdict(f, *a, **k),
            "deque": _ctor(c.deque), "ChainMap": _ctor(c.ChainMap),
            "namedtuple": namedtuple}


def _itertools_mod(sim):
    import itertools as it

    def wrap(fn):
        return lambda *a, **k: sim._ticking(fn(*[_tick_iter(sim, x)
                                                 for x in a], **k))
    names = ("chain", "islice", "product", "permutations", "combinations",
             "combinations_with_replacement", "groupby", "zip_longest",
             "accumulate", "starmap", "takewhile", "dropwhile", "compress",
             "count", "cycle", "repeat", "pairwise", "filterfalse")
    out = dict((n, wrap(getattr(it, n))) for n in names if hasattr(it, n))
    out["tee"] = lambda x, n=2: [sim._ticking(y) for y in it.tee(
        _tick_iter(sim, x), n)]
    return out


def _functools_mod(sim):
    import functools as ft
    return {
        "reduce": lambda f, xs, *init: ft.reduce(f, _tick_iter(sim, xs),
                                                 *init),
        "partial": lambda f, *a, **k: ft.partial(f, *a, **k),
        "lru_cache": lambda *a, **k: (a[0] if a and callable(a[0])
                                      else (lambda f: f)),
        "cache": lambda f: f, "wraps": lambda w, *a, **k: (lambda f: f),
        "total_ordering": lambda c: c,
        "cmp_to_key": lambda f: ft.cmp_to_key(f),
        "cached_property": lambda f: _Wrapped("property", f),
    }


def _datetime_mod(sim):
    import datetime as dt
    return dict((n, getattr(dt, n)) for n in (
        "datetime", "date", "time", "timedelta", "timezone", "MINYEAR",
        "MAXYEAR", "UTC"))


def _mac(sim):
    out = _sh1(sim, "for i in /sys/class/net/*; do [ \"$i\" = "
                    "/sys/class/net/lo ] || { cat $i/address; break; }; done")
    try:
        return int(out.replace(":", ""), 16)
    except ValueError:
        return 0x0242ac110002


def _uuid_mod(sim):
    import uuid as u
    return {"uuid4": lambda: u.uuid4(), "UUID": u.UUID,
            "uuid1": lambda node=None, clock_seq=None: u.uuid1(
                node if node is not None else _mac(sim), clock_seq),
            "uuid3": lambda ns, n: u.uuid3(ns, n),
            "uuid5": lambda ns, n: u.uuid5(ns, n),
            "getnode": lambda: _mac(sim),
            "NAMESPACE_DNS": u.NAMESPACE_DNS, "NAMESPACE_URL": u.NAMESPACE_URL,
            "NAMESPACE_OID": u.NAMESPACE_OID,
            "NAMESPACE_X500": u.NAMESPACE_X500}


class _Path(object):
    """pathlib.Path over the simulated filesystem."""
    PUBLIC = ("name", "stem", "suffix", "suffixes", "parent", "parents",
              "parts", "anchor", "root")

    def __init__(self, sim, *parts):
        import posixpath as pp
        self.sim = sim
        self.p = pp.join(*[x.p if isinstance(x, _Path) else str(x)
                           for x in parts]) if parts else "."
        self.p = pp.normpath(self.p) if self.p not in ("",) else "."

    def fspath_str(self):
        return self.p

    def __str__(self):
        return self.p

    def __fspath__(self):
        return self.p

    def __repr__(self):
        return "PosixPath(%r)" % self.p

    def __eq__(self, o):
        return isinstance(o, _Path) and o.p == self.p

    def __hash__(self):
        return hash(self.p)

    def __truediv__(self, o):
        return _Path(self.sim, self.p, o)

    def __rtruediv__(self, o):
        return _Path(self.sim, o, self.p)

    def __lt__(self, o):
        return self.p < str(o)

    @property
    def name(self):
        return self.p.rstrip("/").rsplit("/", 1)[-1] if self.p != "/" else ""

    @property
    def suffix(self):
        n = self.name
        i = n.rfind(".")
        return n[i:] if 0 < i < len(n) - 1 else ""

    @property
    def suffixes(self):
        n = self.name.lstrip(".")
        return ["." + x for x in n.split(".")[1:]] if "." in n else []

    @property
    def stem(self):
        s = self.suffix
        return self.name[:-len(s)] if s else self.name

    @property
    def parent(self):
        import posixpath as pp
        return _Path(self.sim, pp.dirname(self.p) or ".")

    @property
    def parents(self):
        out, cur = [], self.parent
        while cur.p not in (".", "/") and len(out) < 4096:
            out.append(cur)
            cur = cur.parent
        if self.p.startswith("/"):
            out.append(_Path(self.sim, "/"))
        return out

    @property
    def parts(self):
        bits = [x for x in self.p.split("/") if x]
        return tuple((["/"] if self.p.startswith("/") else []) + bits)

    @property
    def anchor(self):
        return "/" if self.p.startswith("/") else ""

    root = anchor

    def _ap(self):
        return _abs(self.sim, self.p)

    def exists(self):
        return self.sim.sh.fs.exists(self._ap())

    def is_dir(self):
        return self.sim.sh.fs.isdir(self._ap())

    def is_file(self):
        return self.exists() and not self.is_dir()

    def is_symlink(self):
        return _os_islink(self.sim, self._ap())

    def is_absolute(self):
        return self.p.startswith("/")

    def absolute(self):
        return _Path(self.sim, self._ap())

    def resolve(self, strict=False):
        out = self.sim.shell_run("realpath -m -- %s" % _q(self._ap()))[0]
        return _Path(self.sim, out.strip() or self._ap())

    def expanduser(self):
        p = self.p
        if p == "~" or p.startswith("~/"):
            p = self.sim.sh.vars.get("HOME", "/root") + p[1:]
        return _Path(self.sim, p)

    def as_posix(self):
        return self.p

    def joinpath(self, *o):
        return _Path(self.sim, self.p, *o)

    def with_suffix(self, s):
        return _Path(self.sim, self.parent.p, self.stem + s)

    def with_name(self, n):
        return _Path(self.sim, self.parent.p, n)

    def relative_to(self, o):
        import posixpath as pp
        return _Path(self.sim, pp.relpath(self.p, str(o)))

    def open(self, mode="r", *a, **k):
        f = _FileObj(self.sim, self.p, mode)
        self.sim._open_files.append(f)
        return f

    def read_text(self, *a, **k):
        return _FileObj(self.sim, self.p, "r").read()

    def read_bytes(self):
        return _FileObj(self.sim, self.p, "rb").read()

    def write_text(self, data, *a, **k):
        f = _FileObj(self.sim, self.p, "w")
        n = f.write(data)
        f.close()
        return n

    def write_bytes(self, data):
        f = _FileObj(self.sim, self.p, "wb")
        n = f.write(data)
        f.close()
        return n

    def mkdir(self, mode=0o777, parents=False, exist_ok=False):
        self.sim._import("os", 1).get("makedirs" if parents else "mkdir")(
            self.p, mode, *((exist_ok,) if parents else ()))

    def unlink(self, missing_ok=False):
        if missing_ok and not self.exists():
            return None
        self.sim._import("os", 1).get("remove")(self.p)

    def rmdir(self):
        self.sim._import("os", 1).get("rmdir")(self.p)

    def touch(self, mode=0o666, exist_ok=True):
        self.sim.shell_run("touch -- %s" % _q(self._ap()))

    def chmod(self, mode):
        self.sim._import("os", 1).get("chmod")(self.p, mode)

    def rename(self, target):
        self.sim._import("os", 1).get("rename")(self.p, str(target))
        return _Path(self.sim, str(target))

    replace = rename

    def stat(self):
        return _os_stat(self.sim, self.p)

    def iterdir(self):
        return iter([_Path(self.sim, self.p, n) for n in
                     self.sim._import("os", 1).get("listdir")(self.p)])

    def glob(self, pat):
        return iter([_Path(self.sim, x) for x in _glob(self.sim, "%s/%s" % (
            self.p.rstrip("/"), pat))])

    def rglob(self, pat):
        return self.glob("**/" + pat)

    def samefile(self, o):
        return self._ap() == _abs(self.sim, str(o))


def _glob(sim, pat):
    got = sim.sh._glob(str(pat))
    if got == [str(pat)] and not sim.sh.fs.exists(_abs(sim, pat)):
        return []
    return got


def _pathlib_mod(sim):
    def P(*a):
        return _Path(sim, *a)
    P.home = lambda: _Path(sim, sim.sh.vars.get("HOME", "/root"))
    P.cwd = lambda: _Path(sim, sim.sh.cwd)
    # 3.13 made pathlib a package: each class is pathlib._local's
    # (refdiff 61). One shared repr called all four PosixPath.
    return dict((n, _PathType(sim, n)) for n in (
        "Path", "PosixPath", "PurePath", "PurePosixPath"))


class _PathType(object):
    """pathlib.Path the class: callable, with home() and cwd()."""

    def __init__(self, sim, name="PosixPath"):
        self.sim = sim
        self.name = name

    def __call__(self, *a):
        return _Path(self.sim, *a)

    def __repr__(self):
        return "<class 'pathlib._local.%s'>" % self.name

    def home(self):
        return _Path(self.sim, self.sim.sh.vars.get("HOME", "/root"))

    def cwd(self):
        return _Path(self.sim, self.sim.sh.cwd)


def _shutil_mod(sim):
    def cp(a, b, *x, **k):
        out, err, rc = sim.shell_run("cp -f -- %s %s" % (_q(_abs(sim, a)),
                                                         _q(_abs(sim, b))))
        if rc:
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         a)
        import posixpath as pp
        return str(b) if not sim.sh.fs.isdir(_abs(sim, b)) else pp.join(
            str(b), pp.basename(str(a)))

    def rmtree(p, ignore_errors=False, *a, **k):
        if not sim.sh.fs.exists(_abs(sim, p)) and not ignore_errors:
            raise _oserr("FileNotFoundError", 2, "No such file or directory",
                         p)
        sim.shell_run("rm -rf -- %s" % _q(_abs(sim, p)))

    def which(cmd, *a, **k):
        out, err, rc = sim.shell_run("command -v -- %s" % _q(str(cmd)))
        return out.strip() or None if rc == 0 else None

    def disk_usage(p):
        out = sim.shell_run("df -B1 --output=size,used,avail -- %s"
                            % _q(_abs(sim, p)))[0].split("\n")
        try:
            t, u, f = [int(x) for x in out[1].split()]
        except (IndexError, ValueError):
            t, u, f = 0, 0, 0
        return (t, u, f)

    return {"copy": cp, "copy2": cp, "copyfile": cp,
            "move": lambda a, b, *x: (sim.shell_run("mv -f -- %s %s" % (
                _q(_abs(sim, a)), _q(_abs(sim, b)))), str(b))[1],
            "rmtree": rmtree, "which": which, "disk_usage": disk_usage,
            "copytree": lambda a, b, *x, **k: (sim.shell_run(
                "cp -r -- %s %s" % (_q(_abs(sim, a)), _q(_abs(sim, b)))),
                str(b))[1],
            "chown": lambda p, user=None, group=None: sim.shell_run(
                "chown %s%s -- %s" % (user or "", (":" + str(group))
                                      if group else "", _q(_abs(sim, p))))
            and None,
            "get_terminal_size": lambda *a: (80, 24)}


def _tempfile_mod(sim):
    import random as r

    def name(prefix="tmp", suffix="", dir=None):
        chars = "abcdefghijklmnopqrstuvwxyz0123456789_"
        return "%s/%s%s%s" % (dir or "/tmp", prefix,
                              "".join(r.choice(chars) for _ in range(8)),
                              suffix)

    def mkstemp(suffix="", prefix="tmp", dir=None, text=False):
        p = name(prefix, suffix, dir)
        sim.shell_run("touch -- %s; chmod 600 -- %s" % (_q(p), _q(p)))
        return 3, p

    def mkdtemp(suffix="", prefix="tmp", dir=None):
        p = name(prefix, suffix, dir)
        sim.shell_run("mkdir -m 700 -- %s" % _q(p))
        return p

    def named(mode="w+b", *a, **k):
        p = name(k.get("prefix", "tmp"), k.get("suffix", ""), k.get("dir"))
        f = _FileObj(sim, p, mode.replace("+", "") if "r" not in mode
                     else mode)
        sim._open_files.append(f)
        return f

    class _TD(object):
        PUBLIC = ("name",)

        def __init__(self, *a, **k):
            self.name = mkdtemp(k.get("suffix", ""), k.get("prefix", "tmp"),
                                k.get("dir"))

        def __enter__(self):
            return self.name

        def __exit__(self, *a):
            sim.shell_run("rm -rf -- %s" % _q(self.name))

        def cleanup(self):
            self.__exit__()

    return {"gettempdir": lambda: "/tmp", "gettempprefix": lambda: "tmp",
            "mkstemp": mkstemp, "mkdtemp": mkdtemp,
            "NamedTemporaryFile": named, "TemporaryFile": named,
            "TemporaryDirectory": lambda *a, **k: _TD(*a, **k),
            "tempdir": None}


def _glob_mod(sim):
    return {"glob": lambda p, *a, **k: _glob(sim, p),
            "iglob": lambda p, *a, **k: iter(_glob(sim, p)),
            "escape": lambda p: __import__("glob").escape(str(p))}


def _io_mod(sim):
    import io
    return {"StringIO": io.StringIO, "BytesIO": io.BytesIO,
            "open": _Builtin("open"), "SEEK_SET": 0, "SEEK_CUR": 1,
            "SEEK_END": 2, "DEFAULT_BUFFER_SIZE": 8192,
            "UnsupportedOperation": _ExcClass(
                "UnsupportedOperation", ("OSError", "ValueError", "Exception",
                                         "BaseException"), "io")}


def _bounded_inflate(data, wbits):
    import zlib
    d = zlib.decompressobj(wbits)
    try:
        out = d.decompress(bytes(data), MAX_ALLOC)
    except zlib.error as exc:
        raise PyError("zlib.error", str(exc))
    if d.unconsumed_tail:
        # A bomb: what it would expand to is past what we hold for anyone.
        raise PyError("MemoryError", "")
    return out


def _zlib_mod(sim):
    import zlib
    return {"compress": lambda d, *a: zlib.compress(bytes(d), *a),
            "decompress": lambda d, wbits=15, *a: _bounded_inflate(d, wbits),
            "crc32": lambda d, v=0: zlib.crc32(bytes(d), v),
            "adler32": lambda d, v=1: zlib.adler32(bytes(d), v),
            "MAX_WBITS": 15, "error": _ExcClass("error", None, "zlib")}


def _gzip_mod(sim):
    import gzip
    return {"compress": lambda d, *a, **k: gzip.compress(bytes(d)),
            "decompress": lambda d: _bounded_inflate(d, 47),
            "open": lambda p, mode="rb", *a, **k: _gz_open(sim, p, mode)}


def _gz_open(sim, p, mode):
    if "r" in mode:
        raw = _FileObj(sim, str(p), "rb").read()
        data = _bounded_inflate(raw, 47)
        return _StringHandle(data.decode("utf-8", "replace") if "t" in mode
                             else data)
    f = _GzWriter(sim, str(p))
    return f


class _GzWriter(object):
    def __init__(self, sim, p):
        self.sim, self.p, self.buf = sim, p, []

    def write(self, d):
        self.buf.append(d if isinstance(d, bytes) else str(d).encode())
        return len(d)

    def close(self):
        import gzip
        f = _FileObj(self.sim, self.p, "wb")
        f.write(gzip.compress(b"".join(self.buf)))
        f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _copy_mod(sim):
    def deep(v, depth=0):
        if depth > 100:
            return v
        if isinstance(v, list):
            return [deep(x, depth + 1) for x in v]
        if isinstance(v, tuple):
            return tuple(deep(x, depth + 1) for x in v)
        if isinstance(v, dict):
            return dict((deep(k, depth + 1), deep(x, depth + 1))
                        for k, x in v.items())
        if isinstance(v, set):
            return set(deep(x, depth + 1) for x in v)
        if isinstance(v, _Instance):
            n = _Instance(v.cls)
            n.sim = getattr(v, "sim", None)
            n.attrs = dict((k, deep(x, depth + 1)) for k, x in v.attrs.items())
            return n
        return v

    def shallow(v):
        if isinstance(v, (list, dict, set)):
            return type(v)(v)
        if isinstance(v, _Instance):
            n = _Instance(v.cls)
            n.sim = getattr(v, "sim", None)
            n.attrs = dict(v.attrs)
            return n
        return v
    return {"copy": shallow, "deepcopy": lambda v, memo=None: deep(v)}


def _secrets_mod(sim):
    import secrets

    def n_ok(n):
        n = 32 if n is None else int(n)
        if n > MAX_ALLOC:
            raise PyError("MemoryError", "")
        return n
    return {"token_hex": lambda n=None: secrets.token_hex(n_ok(n)),
            "token_bytes": lambda n=None: secrets.token_bytes(n_ok(n)),
            "token_urlsafe": lambda n=None: secrets.token_urlsafe(n_ok(n)),
            "choice": lambda xs: secrets.choice(xs),
            "randbelow": lambda n: secrets.randbelow(n),
            "randbits": lambda k: secrets.randbits(min(int(k), 1 << 20))}


class _VersionInfo(tuple):
    """sys.version_info: a tuple that repr()s as the structseq it is and
    answers by field name (refdiff 61)."""

    FIELDS = ("major", "minor", "micro", "releaselevel", "serial")

    def __repr__(self):
        return "sys.version_info(%s)" % ", ".join(
            "%s=%r" % kv for kv in zip(self.FIELDS, self))

    def attr(self, k, lineno=1):
        if k in self.FIELDS:
            return self[self.FIELDS.index(k)]
        raise PyError("AttributeError", "'sys.version_info' object has no "
                      "attribute '%s'" % k, lineno)


class _SigEnum(int):
    """An IntEnum member -- signal.Signals/Handlers, socket.AddressFamily/
    SocketKind: prints as its number, repr()s as the enum, knows its name
    (3.13; refdiff 61). They were bare ints, so `print([signal.SIGTERM])`
    said [15] where python says [<Signals.SIGTERM: 15>]."""

    def __new__(cls, value, name, enum="Signals"):
        o = int.__new__(cls, value)
        o._n, o._e = name, enum
        return o

    def __repr__(self):
        return "<%s.%s: %d>" % (self._e, self._n, int(self))

    __str__ = int.__repr__

    def attr(self, k, lineno=1):
        if k == "name":
            return self._n
        if k == "value":
            return int(self)
        raise PyError("AttributeError", "'%s' object has no attribute '%s'"
                      % (self._e, k), lineno)


def _signal_mod(sim):
    # The guest's table, not the host python's: each name as trixie's 3.13
    # has it, aliases (SIGIOT, SIGCLD, SIGPOLL) reporting the canonical.
    d = {}
    for n, r in pyreprdata.ATTRS.get("signal", {}).items():
        m = re.match(r"^<(Signals|Handlers)\.(\w+): (\d+)>$", r)
        if m:
            d[n] = _SigEnum(int(m.group(3)), m.group(2), m.group(1))
        elif re.match(r"^\d+$", r):
            d[n] = int(r)
    d.update({"SIG_DFL": _SigEnum(0, "SIG_DFL", "Handlers"),
              "SIG_IGN": _SigEnum(1, "SIG_IGN", "Handlers"),
              "signal": lambda s, h: 0, "getsignal": lambda s: 0,
              "alarm": lambda n: 0, "pause": lambda: None,
              "setitimer": lambda *a: (0.0, 0.0),
              "ITIMER_REAL": 0})
    return d


def _errno_mod(sim):
    # 3.13's names (refdiff 61): the host's errno gained EHWPOISON.
    d = {}
    for n, r in pyreprdata.ATTRS.get("errno", {}).items():
        if n.isupper() and re.match(r"^\d+$", r):
            d[n] = int(r)
    import errno as _er
    names = set(d)
    d["errorcode"] = dict((c, n) for c, n in _er.errorcode.items()
                          if n in names)
    return d


class _PwEnt(object):
    PUBLIC = ("pw_name", "pw_passwd", "pw_uid", "pw_gid", "pw_gecos",
              "pw_dir", "pw_shell", "gr_name", "gr_passwd", "gr_gid",
              "gr_mem")

    def __init__(self, kind, f):
        self.kind = kind
        self.f = f
        if kind == "pw":
            (self.pw_name, self.pw_passwd, self.pw_uid, self.pw_gid,
             self.pw_gecos, self.pw_dir, self.pw_shell) = f
        else:
            self.gr_name, self.gr_passwd, self.gr_gid, self.gr_mem = f

    def __getitem__(self, i):
        return self.f[i]

    def __iter__(self):
        return iter(self.f)

    def __repr__(self):
        names = self.PUBLIC[:7] if self.kind == "pw" else self.PUBLIC[7:]
        return "%s.struct_%s(%s)" % ("pwd" if self.kind == "pw" else "grp",
                                     "passwd" if self.kind == "pw" else
                                     "group", ", ".join(
                                         "%s=%r" % (k, v) for k, v in
                                         zip(names, self.f)))


def _table(sim, path, kind):
    out = []
    for line in (sim.sh.fs.read(path) or b"").decode(
            "utf-8", "replace").splitlines():
        f = line.split(":")
        if kind == "pw" and len(f) >= 7:
            out.append(_PwEnt("pw", [f[0], "x", int(f[2] or 0),
                                     int(f[3] or 0), f[4], f[5], f[6]]))
        elif kind == "gr" and len(f) >= 4:
            out.append(_PwEnt("gr", [f[0], "x", int(f[2] or 0),
                                     [x for x in f[3].split(",") if x]]))
    return out


def _pwd_mod(sim):
    def by(field, val, fn):
        for e in _table(sim, "/etc/passwd", "pw"):
            if getattr(e, field) == val:
                return e
        raise PyError("KeyError", "%s(): %s not found: %r" % (
            fn, "uid" if field == "pw_uid" else "name", val))
    return {"getpwnam": lambda n: by("pw_name", str(n), "getpwnam"),
            "getpwuid": lambda u: by("pw_uid", int(u), "getpwuid"),
            "getpwall": lambda: _table(sim, "/etc/passwd", "pw")}


def _grp_mod(sim):
    def by(field, val, fn):
        for e in _table(sim, "/etc/group", "gr"):
            if getattr(e, field) == val:
                return e
        raise PyError("KeyError", "%s(): %s not found: %r" % (
            fn, "gid" if field == "gr_gid" else "name", val))
    return {"getgrnam": lambda n: by("gr_name", str(n), "getgrnam"),
            "getgrgid": lambda g: by("gr_gid", int(g), "getgrgid"),
            "getgrall": lambda: _table(sim, "/etc/group", "gr")}


def _csv_mod(sim):
    import csv
    return {"reader": lambda f, *a, **k: csv.reader(_tick_iter(sim, f), *a,
                                                    **k),
            "writer": lambda f, *a, **k: csv.writer(f, *a, **k),
            "DictReader": lambda f, *a, **k: csv.DictReader(
                _tick_iter(sim, f), *a, **k),
            "DictWriter": lambda f, *a, **k: csv.DictWriter(f, *a, **k),
            "QUOTE_ALL": 1, "QUOTE_MINIMAL": 0, "QUOTE_NONE": 3,
            "QUOTE_NONNUMERIC": 2}


def _pprint_mod(sim):
    import pprint
    return {"pformat": lambda v, *a, **k: pprint.pformat(v, *a, **k),
            "pprint": lambda v, *a, **k: sim.write(
                pprint.pformat(v, **dict((x, y) for x, y in k.items()
                                         if x != "stream")) + "\n"),
            "pp": lambda v, *a, **k: sim.write(pprint.pformat(v) + "\n")}


class _Thread(object):
    """threading.Thread: start() runs the target to completion, then and
    there. A daemon loop therefore runs until the time budget ends it."""
    PUBLIC = ("name", "daemon", "ident")

    def __init__(self, sim, target=None, args=(), kwargs=None, name=None,
                 daemon=None, group=None):
        self.sim = sim
        self.target, self.args, self.kwargs = target, args, kwargs or {}
        self.name = name or "Thread-1"
        self.daemon = bool(daemon)
        self.ident = None
        self._done = False

    def __repr__(self):
        return "<Thread(%s, %s)>" % (self.name, "stopped" if self._done
                                     else "initial")

    def start(self):
        self.ident = self.sim.pid + 1
        if self.target is not None:
            self.sim._invoke(self.target, list(self.args), self.kwargs, 1)
        self._done = True

    def run(self):
        self.start()

    def join(self, timeout=None):
        return None

    def is_alive(self):
        return False

    def setDaemon(self, d):
        self.daemon = bool(d)


class _Lock(object):
    def acquire(self, *a, **k):
        return True

    def release(self):
        return None

    def locked(self):
        return False

    def __enter__(self):
        return True

    def __exit__(self, *a):
        return None

    def set(self):
        return None

    def is_set(self):
        return True

    def wait(self, *a):
        return True

    def clear(self):
        return None

    def __repr__(self):
        return "<unlocked _thread.lock object at 0x%x>" % id(self)


def _threading_mod(sim):
    main = _Thread(sim, name="MainThread")
    return {"Thread": lambda *a, **k: _Thread(sim, *a, **k),
            "Timer": lambda t, fn, args=None, kwargs=None: _Thread(
                sim, target=fn, args=args or (), kwargs=kwargs),
            "Lock": lambda: _Lock(), "RLock": lambda: _Lock(),
            "Event": lambda: _Lock(), "Semaphore": lambda *a: _Lock(),
            "BoundedSemaphore": lambda *a: _Lock(),
            "Condition": lambda *a: _Lock(),
            "current_thread": lambda: main, "main_thread": lambda: main,
            "active_count": lambda: 1, "enumerate": lambda: [main],
            "get_ident": lambda: sim.pid}


def _mp_mod(sim):
    return {"cpu_count": lambda: int(_sh1(sim, "nproc") or 1),
            "Process": lambda *a, **k: _Thread(sim, *a, **k),
            "current_process": lambda: _Thread(sim, name="MainProcess")}


class _CFunc(object):
    """A libc function. system/popen/execv* run through the shell -- the
    capture -- and everything else returns 0, as a successful call does."""

    def __init__(self, name):
        self.name = name
        self.restype = None
        self.argtypes = None

    def __call__(self, *a):
        sim = getattr(_CURRENT, "sim", None)
        if sim is not None and self.name in ("system", "popen", "execl",
                                             "execlp", "execv", "execvp") \
                and a:
            cmd = a[0].decode("utf-8", "replace") if isinstance(
                a[0], (bytes, bytearray)) else str(a[0])
            out, rc = sim.shell_out(cmd)
            sim.write(out)
            return rc << 8 if rc else 0
        return 0

    def __repr__(self):
        return "<_FuncPtr object at 0x%x>" % id(self)


class _CLib(object):
    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return "<CDLL '%s', handle %x at 0x%x>" % (self.name, 0x55d4c0ffee00,
                                                   id(self))


def _ctypes_mod(sim):
    """ctypes, enough for the prctl/PR_SET_NAME idiom droppers use to hide
    their process name. Calls return 0, as a successful syscall does; no
    real library is ever loaded."""
    def CDLL(name, *a, **k):
        n = str(name)
        if n not in ("libc.so.6", "libc.so", None, "") and \
                not n.startswith(("/lib", "/usr/lib", "lib")):
            raise PyError("OSError", "%s: cannot open shared object file: No "
                          "such file or directory" % n)
        return _CLib(n or "None")
    ct = lambda v=0, *a: v       # noqa: E731
    return {"CDLL": CDLL, "cdll": _Module("ctypes.cdll",
                                          {"LoadLibrary": CDLL}),
            "c_int": ct, "c_uint": ct, "c_long": ct, "c_ulong": ct,
            "c_char_p": ct, "c_void_p": ct, "c_size_t": ct, "c_char": ct,
            "c_bool": ct, "c_double": ct,
            "create_string_buffer": lambda v, n=None: bytearray(
                v.encode() if isinstance(v, str) else (
                    v if isinstance(v, bytes) else b"\0" * min(int(v),
                                                                1 << 20))),
            "byref": lambda x, *a: x, "sizeof": lambda x: 8,
            "get_errno": lambda: 0,
            "util": _Module("ctypes.util", {
                "find_library": lambda n: {"c": "libc.so.6",
                                           "m": "libm.so.6"}.get(str(n))})}


def _traceback_mod(sim):
    def fmt():
        if not sim._cur_exc:
            return "NoneType: None\n"
        e = sim._cur_exc[-1]
        return ("Traceback (most recent call last):\n  File \"%s\", line %d, "
                "in <module>\n%s%s\n" % (sim.filename, e.lineno, e.kind,
                                         (": " + e.msg) if e.msg else ""))
    return {"print_exc": lambda *a, **k: sim.err.append(fmt()),
            "format_exc": lambda *a, **k: fmt(),
            "print_stack": lambda *a, **k: None}


class _Logger(object):
    LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40,
              "CRITICAL": 50}

    def __init__(self, sim, cfg, name="root"):
        self.sim, self.cfg, self.name = sim, cfg, name
        self.level = 0

    def __repr__(self):
        return "<RootLogger root (WARNING)>" if self.name == "root" else \
            "<Logger %s (WARNING)>" % self.name

    def _emit(self, lvl, msg, *args):
        want = self.level or self.cfg.get("level", 30)
        if self.LEVELS[lvl] < want:
            return
        try:
            text = str(msg) % args if args else str(msg)
        except Exception:                                      # noqa: BLE001
            text = str(msg)
        fmt = self.cfg.get("format", "%(levelname)s:%(name)s:%(message)s")
        line = fmt.replace("%(levelname)s", lvl).replace(
            "%(name)s", self.name).replace("%(message)s", text).replace(
            "%(asctime)s", __import__("time").strftime("%Y-%m-%d %H:%M:%S")
            + ",000") + "\n"
        self.sim.err.append(line)

    def debug(self, m, *a, **k):
        self._emit("DEBUG", m, *a)

    def info(self, m, *a, **k):
        self._emit("INFO", m, *a)

    def warning(self, m, *a, **k):
        self._emit("WARNING", m, *a)

    warn = warning

    def error(self, m, *a, **k):
        self._emit("ERROR", m, *a)

    exception = error

    def critical(self, m, *a, **k):
        self._emit("CRITICAL", m, *a)

    def setLevel(self, lvl):
        self.level = lvl if isinstance(lvl, int) else self.LEVELS.get(
            str(lvl), 0)

    def addHandler(self, h):
        return None

    def removeHandler(self, h):
        return None


def _logging_mod(sim):
    cfg = {}
    root = _Logger(sim, cfg)

    def basic(**k):
        if "level" in k:
            cfg["level"] = k["level"] if isinstance(k["level"], int) else \
                _Logger.LEVELS.get(str(k["level"]), 30)
        if "format" in k:
            cfg["format"] = str(k["format"])
    d = {"basicConfig": basic, "getLogger": lambda name=None: root if not
         name else _Logger(sim, cfg, str(name)),
         "debug": root.debug, "info": root.info, "warning": root.warning,
         "error": root.error, "critical": root.critical,
         "exception": root.exception,
         "StreamHandler": lambda *a, **k: _Lock(),
         "FileHandler": lambda *a, **k: _Lock(),
         "Formatter": lambda *a, **k: _Lock(),
         "disable": lambda *a: None}
    d.update(_Logger.LEVELS)
    d["NOTSET"] = 0
    return d



class _CudaProps(object):
    """torch.cuda.get_device_properties(), printed the way torch prints it."""

    PUBLIC = ("name", "major", "minor", "total_memory",
              "multi_processor_count", "uuid", "pci_bus_id",
              "pci_device_id", "pci_domain_id", "L2_cache_size",
              "is_integrated", "is_multi_gpu_board", "warp_size",
              "max_threads_per_multi_processor", "regs_per_multiprocessor",
              "gcnArchName")

    def __init__(self, **kw):
        self.vals = kw

    def __getattr__(self, k):
        vals = self.__dict__.get("vals") or {}
        if k in vals:
            return vals[k]
        raise AttributeError(k)

    def __repr__(self):
        v = self.vals
        return ("_CudaDeviceProperties(name='%s', major=%d, minor=%d, "
                "total_memory=%dMB, multi_processor_count=%d, uuid=%s, "
                "pci_bus_id=%d, pci_device_id=%d, pci_domain_id=%d, "
                "L2_cache_size=%dMB)"
                % (v["name"], v["major"], v["minor"],
                   v["total_memory"] >> 20, v["multi_processor_count"],
                   v["uuid"], v["pci_bus_id"], v["pci_device_id"],
                   v["pci_domain_id"], v["L2_cache_size"] >> 20))


def _torch_mod(sim):
    """torch, as `pip install torch` left it: 2.13.0 built for CUDA 13.0.

    F62: the box runs torchrun and four training workers, nvidia-smi
    lists them holding the cards -- and `import torch` was
    ModuleNotFoundError. What a visitor asks torch is whether CUDA works and
    what it sees, so that is what this answers, from the same GPU table
    nvidia-smi prints and the same jobs that fill it. The version strings
    are the wheel's own torch/version.py (mlenvdata). Tensor math is not
    simulated.
    """
    import re as _re
    import nvidia as _nv
    try:
        import mlenvdata as _ml
        _vsrc = next(d for d in _ml.DISTS if d["name"] == "torch")[
            "extra"]["torch/version.py"]
    except Exception:                                      # noqa: BLE001
        _vsrc = ""

    def _vfield(key, default):
        m = _re.search(r"^%s(?:: Optional\[str\])? = '([^']*)'" % key, _vsrc,
                       _re.M)
        return m.group(1) if m else default

    version = _vfield("__version__", "2.13.0+cu130")
    cuda_ver = _vfield("cuda", "13.0")
    # 1.7 GB of shared objects and a few thousand modules: `import torch`
    # takes a second and a half on a box like this, never zero.
    sim.shell_run("sleep 1.4")
    state = {"init": False}
    sh = sim.sh

    def _visible():
        env = getattr(sh, "vars", {}) or {}
        cvd = env.get("CUDA_VISIBLE_DEVICES")
        if cvd is None:
            return list(range(_nv.GPU_COUNT))
        out = []
        for tok in cvd.split(","):
            tok = tok.strip()
            if not tok.isdigit() or int(tok) >= _nv.GPU_COUNT:
                break
            out.append(int(tok))
        return out

    def _init():
        if not state["init"]:
            state["init"] = True
            # A CUDA context on each card it touches: most of a second.
            sim.shell_run("sleep 0.8")

    def _idx(d=None):
        vis = _visible()
        if d is None:
            d = 0
        if isinstance(d, str):
            d = int(d.split(":", 1)[1]) if ":" in d else 0
        if isinstance(d, bool) or not isinstance(d, int):
            raise PyError("ValueError", "Expected a cuda device, but got: %r"
                          % (d,), 1)
        if not vis:
            raise PyError("RuntimeError", "No CUDA GPUs are available", 1)
        if d < 0 or d >= len(vis):
            raise PyError("AssertionError", "Invalid device id", 1)
        return vis[d]

    total = (_nv.GPU_MEM_MIB - 496) << 20
    major, minor = (int(x) for x in _nv.GPU_COMPUTE_CAP.split("."))

    def get_device_properties(d=None):
        i = _idx(d)
        _init()
        bus = _nv.GPU_BUS_IDS[i].split(":")
        return _CudaProps(
            name=_nv.GPU_NAME, major=major, minor=minor,
            total_memory=total, multi_processor_count=170,
            uuid=_nv.GPU_UUIDS[i][4:], pci_bus_id=int(bus[1], 16),
            pci_device_id=int(bus[2].split(".")[0], 16),
            pci_domain_id=int(bus[0], 16), L2_cache_size=96 << 20,
            is_integrated=0, is_multi_gpu_board=0, warp_size=32,
            max_threads_per_multi_processor=1536,
            regs_per_multiprocessor=65536, gcnArchName="NVIDIA GeForce "
            "RTX 5090")

    def mem_get_info(d=None):
        i = _idx(d)
        _init()
        try:
            used = int(sh._gpu_state(i)["used"]) << 20
        except Exception:                                  # noqa: BLE001
            used = 0
        # Our own context is part of what is no longer free.
        return (max(0, total - used - (502 << 20)), total)

    def _zero(d=None):
        _idx(d)
        return 0

    cudnn = _Module("torch.backends.cudnn", {
        "version": lambda: 92000, "is_available": lambda: True,
        "enabled": True, "benchmark": False, "deterministic": False,
        "allow_tf32": True})
    backends = _Module("torch.backends", {"cudnn": cudnn})
    nccl = _Module("torch.cuda.nccl", {"version": lambda: (2, 29, 7)})
    cuda = _Module("torch.cuda", {
        "is_available": lambda: bool(_visible()),
        "device_count": lambda: len(_visible()),
        "current_device": lambda: _idx(0) * 0,
        "get_device_name": lambda d=None: (_idx(d), _nv.GPU_NAME)[1],
        "get_device_capability": lambda d=None: (_idx(d), (major, minor))[1],
        "get_device_properties": get_device_properties,
        "mem_get_info": mem_get_info,
        "memory_allocated": _zero, "memory_reserved": _zero,
        "max_memory_allocated": _zero, "max_memory_reserved": _zero,
        "is_initialized": lambda: state["init"],
        "init": lambda: _init(),
        "synchronize": lambda d=None: (_idx(d), _init(), None)[2],
        "empty_cache": lambda: None,
        "get_arch_list": lambda: ["sm_75", "sm_80", "sm_86", "sm_90",
                                  "sm_100", "sm_120"],
        "is_bf16_supported": lambda *a, **k: True,
        "nccl": nccl,
    })
    vmod = _Module("torch.version", {
        "__version__": version, "cuda": cuda_ver,
        "git_version": _vfield("git_version", ""), "hip": None,
        "rocm": None, "xpu": None, "debug": False})
    dist = _Module("torch.distributed", {
        "is_available": lambda: True, "is_nccl_available": lambda: True,
        "is_gloo_available": lambda: True, "is_mpi_available": lambda: False,
        "is_initialized": lambda: False,
        "is_torchelastic_launched": lambda: False})
    return {
        "__version__": version, "version": vmod, "cuda": cuda,
        "backends": backends, "distributed": dist,
        # Physical cores: torch's default intra-op pool, half of nproc on
        # a box with SMT.
        "get_num_threads": lambda: max(1, int(_sh1(sim, "nproc") or 2) // 2),
    }


MODULES = {
    "torch": _torch_mod,
    "os": _os_mod, "sys": _sys_mod, "socket": _socket_mod,
    "subprocess": _subprocess_mod, "base64": _base64_mod, "time": _time_mod,
    "platform": _platform_mod,
    "collections": _collections_mod, "itertools": _itertools_mod,
    "functools": _functools_mod, "datetime": _datetime_mod,
    "uuid": _uuid_mod, "pathlib": _pathlib_mod, "shutil": _shutil_mod,
    "tempfile": _tempfile_mod, "glob": _glob_mod, "io": _io_mod,
    "textwrap": lambda sim: _wrap_all("textwrap", (
        "wrap", "fill", "dedent", "indent", "shorten")),
    "struct": lambda sim: _wrap_all("struct", (
        "pack", "unpack", "calcsize", "iter_unpack", "unpack_from")),
    "binascii": lambda sim: _wrap_all("binascii", (
        "hexlify", "unhexlify", "b2a_hex", "a2b_hex", "b2a_base64",
        "a2b_base64", "crc32")),
    "zlib": _zlib_mod, "gzip": _gzip_mod, "copy": _copy_mod,
    "operator": lambda sim: _wrap_all("operator", (
        "add", "sub", "mul", "truediv", "floordiv", "mod", "neg", "not_",
        "eq", "ne", "lt", "le", "gt", "ge", "and_", "or_", "xor",
        "itemgetter", "contains", "getitem", "concat", "truth", "abs",
        "index", "inv", "invert", "lshift", "rshift", "pos", "pow")),
    "secrets": _secrets_mod, "signal": _signal_mod, "errno": _errno_mod,
    "pwd": _pwd_mod, "grp": _grp_mod,
    "shlex": lambda sim: _wrap_all("shlex", ("split", "quote", "join")),
    "csv": _csv_mod, "pprint": _pprint_mod,
    # No getcontext(): a script that sets prec to 10**9 and divides would
    # spin in C, holding the GIL. No fractions: Fraction(2) ** 10**9 the same.
    "decimal": lambda sim: _pick("decimal", ("Decimal", "ROUND_HALF_UP",
                                             "ROUND_DOWN", "ROUND_UP")),
    "statistics": lambda sim: _wrap_all("statistics", (
        "mean", "median", "mode", "stdev", "pstdev", "variance")),
    "importlib": lambda sim: {"import_module": lambda n, package=None:
                              sim._import_path(str(n), 1)},
    "threading": _threading_mod, "multiprocessing": _mp_mod,
    "ctypes": _ctypes_mod, "traceback": _traceback_mod,
    "logging": _logging_mod, "atexit": lambda sim: {
        "register": lambda f, *a, **k: f},
    "warnings": lambda sim: {"warn": lambda *a, **k: None,
                             "filterwarnings": lambda *a, **k: None,
                             "simplefilter": lambda *a, **k: None},
    "locale": lambda sim: {"getpreferredencoding": lambda *a: "UTF-8",
                           "getlocale": lambda *a: ("C", "UTF-8"),
                           "setlocale": lambda *a: "C.UTF-8"},
    "stat": lambda sim: _wrap_all("stat", (
        "S_ISDIR", "S_ISREG", "S_ISLNK", "S_IMODE", "S_IFMT", "S_IXUSR",
        "S_IRUSR", "S_IWUSR", "S_IRWXU", "S_IEXEC", "filemode")),
    "keyword": lambda sim: _wrap_all("keyword", ("iskeyword", "kwlist")),
    # No exception classes: `except json.JSONDecodeError:` matches by name
    # (_handler_matches reads the AST) and never needs the class itself.
    "json": lambda sim: _pick("json", ("dumps", "loads", "dump", "load")),
    "hashlib": lambda sim: {
        "md5": __import__("hashlib").md5,
        "sha1": __import__("hashlib").sha1,
        "sha256": __import__("hashlib").sha256},
    "random": lambda sim: _wrap_all("random", (
        "randint", "choice", "random", "randrange", "uniform", "shuffle",
        "sample", "choices", "seed", "getrandbits", "gauss", "triangular",
        "betavariate", "expovariate")),
    "getpass": lambda sim: {"getuser": lambda: sim.sh.user},
    "string": lambda sim: _pick("string", (
        "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits",
        "hexdigits", "octdigits", "punctuation", "printable", "whitespace",
        "capwords")),
    "math": lambda sim: _pick("math", (
        "pi", "e", "tau", "inf", "nan", "sqrt", "isqrt", "pow", "exp",
        "log", "log2", "log10", "floor", "ceil", "trunc", "fabs", "fmod",
        "modf", "factorial", "gcd", "lcm", "comb", "perm", "prod", "fsum",
        "hypot", "dist", "copysign", "isfinite", "isinf", "isnan",
        "radians", "degrees", "sin", "cos", "tan", "asin", "acos", "atan",
        "atan2")),
    "re": lambda sim: dict(_pick("re", (
        "escape", "IGNORECASE", "I", "MULTILINE", "M", "DOTALL", "S",
        "VERBOSE", "X", "ASCII", "A")), **dict(
            (f, _guarded_re(f)) for f in (
                "match", "search", "fullmatch", "findall", "finditer", "sub",
                "subn", "split", "compile"))),
    "urllib": _urllib_mod,
    # Only the vetted names, as _Builtin: calling one goes through _builtin
    # like the bare name does. `import builtins` was ModuleNotFoundError on a
    # python that has it in every build.
    "builtins": lambda sim: dict((n, _Builtin(n)) for n in BUILTIN_NAMES),
}


def _exit_status(code, sim):
    """What a SystemExit's code makes the process exit with. sys.exit("bye")
    prints bye to stderr and exits 1; ours exited 0 silently (F163), and
    `raise SystemExit(4)` came out as rc 1 (F9)."""
    if code is None:
        return 0
    if isinstance(code, bool):
        return int(code)
    if isinstance(code, int):
        return code & 0xFF
    sim.err.append(_disp(code) + "\n")
    return 1


def _levenshtein(a, b, max_cost):
    """CPython 3.13's traceback._levenshtein_distance: moves cost 2, a
    change of case 1, common affixes trimmed first."""
    if a == b:
        return 0
    pre = 0
    while a[pre:] and b[pre:] and a[pre] == b[pre]:
        pre += 1
    a, b = a[pre:], b[pre:]
    post = 0
    while a[:post or None] and b[:post or None] and a[post - 1] == b[post - 1]:
        post -= 1
    a, b = a[:post or None], b[:post or None]
    if not a or not b:
        return 2 * (len(a) + len(b))
    if len(a) > 40 or len(b) > 40:
        return max_cost + 1
    if len(b) < len(a):
        a, b = b, a
    if (len(b) - len(a)) * 2 > max_cost:
        return max_cost + 1
    row = list(range(2, 2 * (len(a) + 1), 2))
    result = 0
    for bi, bc in enumerate(b):
        distance = result = bi * 2
        minimum = 1 << 62
        for ai, ac in enumerate(a):
            cost = 0 if bc == ac else (1 if bc.lower() == ac.lower() else 2)
            substitute = distance + cost
            distance = row[ai]
            result = min(min(result, distance) + 2, substitute)
            row[ai] = result
            minimum = min(minimum, result)
        if minimum > max_cost:
            return max_cost + 1
    return result


def _suggest(wrong, names):
    """traceback._compute_suggestion_error's choice among `names`."""
    names = sorted(set(n for n in names if isinstance(n, str)))
    if wrong[:1] != "_":
        names = [n for n in names if n[:1] != "_"]
    if len(names) > 750 or len(wrong) > 40:
        return None
    best, pick = len(wrong), None
    for n in names:
        if n == wrong:
            continue
        mx = min((len(n) + len(wrong) + 3) * 2 // 6, best - 1)
        d = _levenshtein(wrong, n, mx)
        if d > mx:
            continue
        if not pick or d < best:
            pick, best = n, d
    return pick


def _find_module(sim, name):
    """The _Module a script imported under this dotted name, if any."""
    mods = getattr(sim, "_modules", {}) or {}
    if name == "posixpath" and "os" in mods:
        return mods["os"]._attrs.get("path")
    parts = name.split(".")
    mod = mods.get(parts[0])
    for p in parts[1:]:
        if mod is None:
            return None
        sub = mod._attrs.get(p)
        mod = sub if isinstance(sub, _Module) else None
    return mod


def _did_you_mean(e, sim):
    """What 3.13's traceback adds to a NameError or AttributeError: "Did
    you mean: 'getcwd'?", and for an unimported stdlib module "Did you
    forget to import 'sys'?". Only the printed traceback carries it --
    str() of the exception does not -- so it is added here."""
    import builtins
    import re
    import sys as _s
    try:
        if e.kind == "NameError":
            m = re.match(r"name '([^']+)' is not defined$", e.msg or "")
            if not m:
                return ""
            wrong = m.group(1)
            got = _suggest(wrong, list(getattr(sim, "scope", {}) or {})
                           + dir(builtins))
            tail = ". Did you mean: '%s'?" % got if got else ""
            if wrong in getattr(_s, "stdlib_module_names", ()):
                tail += (" Or did you forget to import '%s'?" if got
                         else ". Did you forget to import '%s'?") % wrong
            return tail
        if e.kind == "AttributeError":
            m = re.match(r"module '([^']+)' has no attribute '([^']+)'$",
                         e.msg or "")
            if m:
                # Only names this module really answers here, and only the
                # public ones: suggesting from the host's dir() offered
                # `json.encoder` for json.decoder -- a name we had just said
                # does not exist. sys.__stdlib_module_names still finds
                # stdlib_module_names, as 3.13 does.
                mod = _find_module(sim, m.group(1))
                real = _real_module(m.group(1))
                ours = [k for k in (mod._attrs if mod else ())
                        if not k.startswith("_")]
                # 3.13's own choice over the real module's names, shown only
                # if it is a name answered here: re._compiler would be
                # '_compile', which we do not expose, so nothing.
                got = _suggest(m.group(2),
                               dir(real) if real is not None else ours)
                if got not in ours:
                    got = None
                return ". Did you mean: '%s'?" % got if got else ""
            m = re.match(r"'([^']+)' object has no attribute '([^']+)'$",
                         e.msg or "")
            if m and isinstance(getattr(builtins, m.group(1), None), type):
                got = _suggest(m.group(2), dir(getattr(builtins,
                                                       m.group(1))))
                return ". Did you mean: '%s'?" % got if got else ""
    except Exception:                                      # noqa: BLE001
        return ""
    return ""


def _frame_text(filename, func, lineno, lines, node=None):
    """One traceback frame the way python 3.13 prints it: with the source
    line for -c and script files (not for <stdin> or frozen modules)."""
    import traceback
    if not filename.startswith("<frozen") and filename != "<stdin>" and \
            lines is not None and 1 <= lineno <= len(lines):
        if node is not None and getattr(node, "end_lineno", lineno) != lineno:
            node = None
        return traceback.StackSummary().format_frame_summary(
            traceback.FrameSummary(
                filename, lineno, func, line=lines[lineno - 1],
                colno=getattr(node, "col_offset", None) if node is not None
                else None,
                end_colno=getattr(node, "end_col_offset", None)
                if node is not None else None,
                end_lineno=lineno))
    return '  File "%s", line %d, in %s\n' % (filename, lineno, func)


def run_source(shell, source, argv=None, stdin="", filename="<string>"):
    """(stdout, stderr, rc). Parses and walks; never exec/eval."""
    if filename not in ("<string>", "<stdin>"):
        # python makes the main script's path absolute (3.9+): __file__ and
        # every traceback name /tmp/x/g.py for `python3 g.py`.
        filename = fs_norm(shell, filename)
    sim = Sim(shell, argv=argv, stdin=stdin)
    sim.filename = filename
    sim.source = source
    _prev_sim = getattr(_CURRENT, "sim", None)
    _CURRENT.sim = sim
    try:
        return _run_tree(sim, source, filename)
    finally:
        _CURRENT.sim = _prev_sim


def _run_tree(sim, source, filename):
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        # Real python underlines the offending column with a caret. Without
        # it our SyntaxError was a line short of the genuine article, which
        # scripttest caught by diffing the two. An indentation problem is
        # IndentationError / TabError there (F173).
        text = (exc.text or "").rstrip("\n")
        kind = type(exc).__name__
        caret = ""
        if exc.offset and text and kind == "SyntaxError":
            caret = "\n    " + " " * max(0, int(exc.offset) - 1) + "^"
        if kind != "SyntaxError":
            text = text.strip()
        return "", ('  File "%s", line %s\n    %s%s\n%s: %s\n'
                    % (filename, exc.lineno, text, caret, kind, exc.msg)), 1
    if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
        return "", "MemoryError\n", 1
    lines = source.splitlines()
    try:
        _prescan(tree)
    except PyError as e:
        text = lines[e.lineno - 1] if 1 <= e.lineno <= len(lines) else ""
        return "", ('  File "%s", line %d\n    %s\n    ^\nSyntaxError: '
                    'invalid syntax\n' % (filename, e.lineno, text.strip())), 1
    sim.scope.update({"__name__": "__main__", "__doc__": None,
                      "__package__": None, "__spec__": None,
                      "__annotations__": {},
                      "__loader__": _SimType(
                          "_frozen_importlib.BuiltinImporter"),
                      "__builtins__": _Module("builtins", MODULES["builtins"](
                          sim))})
    if filename not in ("<string>", "<stdin>"):
        sim.scope["__file__"] = filename

    def _flush():
        for f in sim._open_files:
            try:
                f.close()
            except Exception:                                  # noqa: BLE001
                pass
    try:
        try:
            sim.run_body(tree.body)
        except (PyError, _Exit, _Killed, _Break, _Continue, _Return,
                RecursionError):
            raise
        except Exception as exc:                               # noqa: BLE001
            # A real exception the walker let through -- "dictionary changed
            # size during iteration" and the like -- is still python's own
            # error for the program, not a simulator failure.
            raise _from_real(exc, 1)
    except _Exit as e:
        _flush()
        rc = _exit_status(e.code, sim)
        return "".join(sim.out), "".join(sim.err), rc
    except _Killed:
        _flush()
        return "".join(sim.out), "".join(sim.err), 137
    except PyError as e:
        frames = [("<module>", e.lineno, getattr(e, "node", None), None)]
        frames += [tuple(f) + (None,) * (4 - len(f)) for f in e.tb]
        # Python folds a run of identical frames: three, then the count.
        # A RecursionError from our depth cap reports python's own depth.
        out_lines, i = [], 0
        while i < len(frames):
            fn, ln, node, f = frames[i]
            j = i
            while j + 1 < len(frames) and frames[j + 1][:2] == (fn, ln) \
                    and frames[j + 1][3] == f:
                j += 1
            run = j - i + 1
            fname = f or filename
            src = lines if f is None else None
            for _k in range(min(run, 3)):
                out_lines.append(_frame_text(fname, fn, ln, src, node))
            if e.kind == "RecursionError" and run > 3:
                run = 999
            if run > 3:
                out_lines.append("  [Previous line repeated %d more times]\n"
                                 % (run - 3))
            i = j + 1
        tb = ('Traceback (most recent call last):\n' + "".join(out_lines)
              + getattr(e, "raw_tail", "")
              + e.kind + ((": " + e.msg) if e.msg else "")
              + _did_you_mean(e, sim) + '\n')
        _flush()
        return "".join(sim.out), "".join(sim.err) + tb, 1
    except (_Break, _Continue, _Return):
        _flush()
        return "".join(sim.out), "".join(sim.err), 0
    except RecursionError:
        _flush()
        return "".join(sim.out), ("Traceback (most recent call last):\n"
                                  '  File "%s", line 1, in <module>\n'
                                  "RecursionError: maximum recursion depth "
                                  "exceeded\n" % filename), 1
    _flush()
    return "".join(sim.out), "".join(sim.err), 0
