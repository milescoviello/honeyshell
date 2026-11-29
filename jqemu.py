"""jq 1.7.1, the part of it people type.

The box has jq (the admin's `apt install -y git tmux jq`, gitinstdata) and
the one thing anyone does with it is pipe JSON through a filter: `curl -s
ipinfo.io | jq -r .ip`, `jq '.[] | .name' file`, `jq keys`. So this is a
small interpreter for that language: paths (.a, .a.b, .["k"], .[0],
.[1:3], .[]), pipes and commas, array and object construction, string
interpolation, arithmetic and comparison, //, and/or/not, if-then-else,
`as $x`, `select`, `map`, and the builtins scripts reach for. Output is
jq's: two-space indent, keys in input order, -r, -c, -S, --tab, -j, -e,
-n, -s, --arg/--argjson. Error texts are jq 1.7.1's (VM 940, refdiff 101).

Nothing here touches the shell; Shell.cmd_jq hands it text and gets text
and a status back.
"""

import json
import math
import re


class JqError(Exception):
    """A runtime error: `jq: error (at <file>:N): <msg>`, status 5."""


class JqCompileError(Exception):
    """A compile error: `jq: error: <msg>` + `jq: 1 compile error`, status 3."""


_TOK = re.compile(r"""
    (?P<ws>\s+|\#[^\n]*)
  | (?P<num>(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)
  | (?P<str>")
  | (?P<fmt>@[A-Za-z0-9_]+)
  | (?P<var>\$(?:__loc__|[A-Za-z_][A-Za-z0-9_]*))
  | (?P<field>\.[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>\.\.|\?//|//=|\|=|\+=|-=|\*=|/=|%=|==|!=|<=|>=|//|[.\[\]{}(),|:;?<>+\-*/%=])
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)
""", re.X)

_KEYWORDS = {"if", "then", "elif", "else", "end", "as", "and", "or", "not_kw",
             "reduce", "foreach", "try", "catch", "def", "label", "import",
             "include", "__loc__"}


def _lex(src):
    toks, i = [], 0
    while i < len(src):
        m = _TOK.match(src, i)
        if not m:
            raise JqCompileError("syntax error, unexpected INVALID_CHARACTER "
                                 "(Unix shell quoting issues?) at <top-level>"
                                 ", line 1:\n%s" % src)
        kind = m.lastgroup
        if kind == "ws":
            i = m.end()
            continue
        if kind == "str":
            parts, j, buf = [], i + 1, []
            while True:
                if j >= len(src):
                    raise JqCompileError("syntax error, unexpected end of "
                                         "file, expecting QQSTRING_TEXT or "
                                         "QQSTRING_INTERP_START or "
                                         "QQSTRING_END (Unix shell quoting "
                                         "issues?) at <top-level>, line 1:\n"
                                         "%s" % src)
                c = src[j]
                if c == '"':
                    j += 1
                    break
                if c == "\\" and j + 1 < len(src):
                    n = src[j + 1]
                    if n == "(":
                        if buf:
                            parts.append("".join(buf))
                            buf = []
                        depth, k = 1, j + 2
                        while k < len(src) and depth:
                            if src[k] == "(":
                                depth += 1
                            elif src[k] == ")":
                                depth -= 1
                            k += 1
                        parts.append(("interp", src[j + 2:k - 1]))
                        j = k
                        continue
                    esc = {"n": "\n", "t": "\t", "r": "\r", "b": "\b",
                           "f": "\f", "/": "/", "\\": "\\", '"': '"'}
                    if n == "u" and j + 5 < len(src) + 1:
                        buf.append(chr(int(src[j + 2:j + 6], 16)))
                        j += 6
                        continue
                    buf.append(esc.get(n, n))
                    j += 2
                    continue
                buf.append(c)
                j += 1
            if buf or not parts:
                parts.append("".join(buf))
            toks.append(("str", parts))
            i = j
            continue
        toks.append((kind, m.group(kind)))
        i = m.end()
    toks.append(("eof", None))
    return toks


class _P(object):
    """Recursive descent over jq's precedence: pipe < comma < // <
    or < and < comparison < additive < multiplicative < postfix."""

    def __init__(self, src):
        self.src = src
        self.t = _lex(src)
        self.i = 0

    def peek(self, k=0):
        return self.t[self.i + k]

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, kind, val=None):
        tok = self.peek()
        if tok[0] == kind and (val is None or tok[1] == val):
            self.i += 1
            return tok
        return None

    def expect(self, kind, val=None):
        tok = self.accept(kind, val)
        if tok is None:
            got = self.peek()
            raise JqCompileError(
                "syntax error, unexpected %s (Unix shell quoting issues?) at "
                "<top-level>, line 1:\n%s " % (
                    "end of file" if got[0] == "eof" else
                    "INVALID_CHARACTER" if got[0] == "op" else
                    ("IDENT" if got[0] == "ident" else got[0].upper()),
                    self.src))
        return tok

    def parse(self):
        e = self.pipe()
        if self.peek()[0] != "eof":
            self.expect("eof")
        return e

    def pipe(self):
        if self.peek() == ("ident", "def"):
            raise JqCompileError("def is not supported here")
        left = self.comma()
        if self.accept("ident", "as"):
            var = self.expect("var")[1]
            self.expect("op", "|")
            body = self.pipe()
            return ("as", left, var, body)
        if self.accept("op", "|"):
            return ("pipe", left, self.pipe())
        return left

    def comma(self):
        left = self.alt()
        while self.accept("op", ","):
            left = ("comma", left, self.alt())
        return left

    def alt(self):
        left = self.orx()
        if self.accept("op", "//"):
            return ("alt", left, self.alt())
        for op in ("|=", "+=", "-=", "*=", "/=", "//=", "="):
            if self.accept("op", op):
                return ("assign", op, left, self.alt())
        return left

    def orx(self):
        left = self.andx()
        while self.accept("ident", "or"):
            left = ("or", left, self.andx())
        return left

    def andx(self):
        left = self.cmp()
        while self.accept("ident", "and"):
            left = ("and", left, self.cmp())
        return left

    def cmp(self):
        left = self.add()
        tok = self.peek()
        if tok[0] == "op" and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
            self.take()
            return ("bin", tok[1], left, self.add())
        return left

    def add(self):
        left = self.mul()
        while self.peek()[0] == "op" and self.peek()[1] in ("+", "-"):
            op = self.take()[1]
            left = ("bin", op, left, self.mul())
        return left

    def mul(self):
        left = self.post()
        while self.peek()[0] == "op" and self.peek()[1] in ("*", "/", "%"):
            op = self.take()[1]
            left = ("bin", op, left, self.post())
        return left

    def post(self):
        if self.peek() == ("op", "-"):
            self.take()
            return ("neg", self.post())
        e = self.term()
        while True:
            tok = self.peek()
            if tok[0] == "field":
                self.take()
                e = ("index", e, ("lit", tok[1][1:]), False)
            elif tok == ("op", ".") and self.peek(1)[0] == "str":
                self.take()
                e = ("index", e, self.string(), False)
            elif tok == ("op", "[") or (tok == ("op", ".")
                                        and self.peek(1) == ("op", "[")):
                if tok == ("op", "."):
                    self.take()
                e = self.bracket(e)
            elif tok == ("op", "?"):
                self.take()
                e = ("try", e, None)
            else:
                return e

    def bracket(self, base):
        self.expect("op", "[")
        if self.accept("op", "]"):
            return ("iter", base)
        if self.accept("op", ":"):
            hi = self.pipe()
            self.expect("op", "]")
            return ("slice", base, None, hi)
        idx = self.pipe()
        if self.accept("op", ":"):
            hi = None if self.peek() == ("op", "]") else self.pipe()
            self.expect("op", "]")
            return ("slice", base, idx, hi)
        self.expect("op", "]")
        return ("index", base, idx, False)

    def string(self):
        parts = self.take()[1]
        out = []
        for p in parts:
            if isinstance(p, tuple):
                out.append(("interp", _P(p[1]).parse()))
            else:
                out.append(p)
        if len(out) == 1 and not isinstance(out[0], tuple):
            return ("lit", out[0])
        return ("strfmt", out, None)

    def term(self):
        tok = self.peek()
        if tok[0] == "num":
            self.take()
            v = float(tok[1])
            return ("lit", int(v) if v.is_integer() and "." not in tok[1]
                    and "e" not in tok[1].lower() else v)
        if tok[0] == "str":
            return self.string()
        if tok[0] == "fmt":
            self.take()
            if self.peek()[0] == "str":
                s = self.string()
                parts = s[1] if s[0] == "strfmt" else [s[1]]
                return ("strfmt", parts, tok[1])
            return ("format", tok[1])
        if tok[0] == "field":
            self.take()
            return ("index", ("dot",), ("lit", tok[1][1:]), False)
        if tok[0] == "var":
            self.take()
            return ("var", tok[1])
        if tok == ("op", ".."):
            self.take()
            return ("recurse",)
        if tok == ("op", "."):
            self.take()
            nxt = self.peek()
            if nxt[0] == "str":
                return ("index", ("dot",), self.string(), False)
            if nxt == ("op", "["):
                return self.bracket(("dot",))
            return ("dot",)
        if tok == ("op", "("):
            self.take()
            e = self.pipe()
            self.expect("op", ")")
            return e
        if tok == ("op", "["):
            self.take()
            if self.accept("op", "]"):
                return ("array", None)
            e = self.pipe()
            self.expect("op", "]")
            return ("array", e)
        if tok == ("op", "{"):
            return self.obj()
        if tok[0] == "ident":
            if tok[1] == "if":
                return self.ifx()
            if tok[1] == "try":
                self.take()
                body = self.post()
                handler = None
                if self.accept("ident", "catch"):
                    handler = self.post()
                return ("try", body, handler)
            if tok[1] == "reduce":
                self.take()
                src = self.post()
                self.expect("ident", "as")
                var = self.expect("var")[1]
                self.expect("op", "(")
                init = self.pipe()
                self.expect("op", ";")
                upd = self.pipe()
                self.expect("op", ")")
                return ("reduce", src, var, init, upd)
            self.take()
            args = []
            if self.accept("op", "("):
                args.append(self.pipe())
                while self.accept("op", ";"):
                    args.append(self.pipe())
                self.expect("op", ")")
            return ("call", tok[1], args)
        self.expect("ident")

    def ifx(self):
        self.expect("ident", "if")
        cond = self.pipe()
        self.expect("ident", "then")
        then = self.pipe()
        if self.accept("ident", "elif"):
            self.i -= 1
            self.t[self.i] = ("ident", "if")
            other = self.ifx()
            return ("if", cond, then, other)
        other = None
        if self.accept("ident", "else"):
            other = self.pipe()
        self.expect("ident", "end")
        return ("if", cond, then, other)

    def obj(self):
        self.expect("op", "{")
        items = []
        if self.accept("op", "}"):
            return ("object", items)
        while True:
            tok = self.peek()
            if tok[0] in ("ident", "field"):
                self.take()
                key = ("lit", tok[1] if tok[0] == "ident" else tok[1][1:])
            elif tok[0] == "var":
                self.take()
                key = ("lit", tok[1][1:])
                if not self.accept("op", ":"):
                    items.append((key, ("var", tok[1])))
                    if self.accept("op", ","):
                        continue
                    self.expect("op", "}")
                    return ("object", items)
                items.append((key, self.objval()))
                if self.accept("op", ","):
                    continue
                self.expect("op", "}")
                return ("object", items)
            elif tok[0] == "str":
                key = self.string()
            elif tok == ("op", "("):
                self.take()
                key = self.pipe()
                self.expect("op", ")")
            else:
                self.expect("ident")
            if self.accept("op", ":"):
                items.append((key, self.objval()))
            else:
                items.append((key, ("index", ("dot",), key, False)))
            if self.accept("op", ","):
                continue
            self.expect("op", "}")
            return ("object", items)

    def objval(self):
        left = self.alt()
        while self.peek() == ("op", "|"):
            self.take()
            left = ("pipe", left, self.alt())
        return left


def _type(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    return "object"


def _short(v):
    s = dumps(v, compact=True)
    return s if len(s) <= 11 else s[:10] + "..."


def _truthy(v):
    return v is not None and v is not False


_ORDER = {"null": 0, "boolean": 1, "number": 3, "string": 4, "array": 5,
          "object": 6}


def _key(v):
    t = _type(v)
    if t == "boolean":
        return (1 if v is False else 2, 0)
    if t == "object":
        return (6, sorted((k, _key(x)) for k, x in v.items()))
    if t == "array":
        return (5, [_key(x) for x in v])
    return (_ORDER[t], v if v is not None else 0)


def _num(v):
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e17:
        return int(v)
    return v


class _Ctx(object):
    def __init__(self, env, vars_):
        self.env = env
        self.vars = vars_


def run(node, v, ctx):
    """Every output of `node` applied to `v`, as a list."""
    k = node[0]
    if k == "dot":
        return [v]
    if k == "lit":
        return [node[1]]
    if k == "var":
        name = node[1][1:]
        if name == "ENV":
            return [dict(ctx.env)]
        if name not in ctx.vars:
            raise JqCompileError("$%s is not defined at <top-level>, line 1:"
                                 % name)
        return [ctx.vars[name]]
    if k == "pipe":
        out = []
        for x in run(node[1], v, ctx):
            out.extend(run(node[2], x, ctx))
        return out
    if k == "comma":
        return run(node[1], v, ctx) + run(node[2], v, ctx)
    if k == "as":
        out = []
        for x in run(node[1], v, ctx):
            sub = _Ctx(ctx.env, dict(ctx.vars, **{node[2][1:]: x}))
            out.extend(run(node[3], v, sub))
        return out
    if k == "index":
        out = []
        for base in run(node[1], v, ctx):
            for key in run(node[2], v, ctx):
                out.append(_index(base, key))
        return out
    if k == "slice":
        out = []
        for base in run(node[1], v, ctx):
            lo = run(node[2], v, ctx)[0] if node[2] else None
            hi = run(node[3], v, ctx)[0] if node[3] else None
            if base is None:
                out.append(None)
            elif isinstance(base, (list, str)):
                out.append(base[None if lo is None else int(lo):
                                None if hi is None else int(hi)])
            else:
                raise JqError("Cannot index %s with object" % _type(base))
        return out
    if k == "iter":
        out = []
        for base in run(node[1], v, ctx):
            if isinstance(base, list):
                out.extend(base)
            elif isinstance(base, dict):
                out.extend(base.values())
            else:
                raise JqError("Cannot iterate over %s%s" % (
                    _type(base), "" if base is None else
                    " (%s)" % _short(base)))
        return out
    if k == "recurse":
        out = []

        def walk(x):
            out.append(x)
            if isinstance(x, list):
                for y in x:
                    walk(y)
            elif isinstance(x, dict):
                for y in x.values():
                    walk(y)
        walk(v)
        return out
    if k == "array":
        return [run(node[1], v, ctx) if node[1] else []]
    if k == "object":
        acc = [{}]
        for kn, vn in node[1]:
            nxt = []
            for o in acc:
                for key in run(kn, v, ctx):
                    if not isinstance(key, str):
                        raise JqError("Object keys must be strings")
                    for val in run(vn, v, ctx):
                        d = dict(o)
                        d[key] = val
                        nxt.append(d)
            acc = nxt
        return acc
    if k == "strfmt":
        res = [""]
        for p in node[1]:
            if isinstance(p, tuple):
                vals = run(p[1], v, ctx)
                res = [r + (_fmt(node[2], x) if node[2] else
                            (x if isinstance(x, str) else dumps(x, True)))
                       for r in res for x in vals]
            else:
                res = [r + p for r in res]
        return res
    if k == "format":
        return [_fmt(node[1], v)]
    if k == "neg":
        out = []
        for x in run(node[1], v, ctx):
            if not isinstance(x, (int, float)) or isinstance(x, bool):
                raise JqError("%s (%s) cannot be negated" % (_type(x),
                                                            _short(x)))
            out.append(-x)
        return out
    if k == "alt":
        try:
            left = [x for x in run(node[1], v, ctx) if _truthy(x)]
        except JqError:
            left = []
        return left if left else run(node[2], v, ctx)
    if k in ("and", "or"):
        out = []
        for a in run(node[1], v, ctx):
            if k == "and" and not _truthy(a):
                out.append(False)
                continue
            if k == "or" and _truthy(a):
                out.append(True)
                continue
            out.extend(_truthy(b) for b in run(node[2], v, ctx))
        return out
    if k == "bin":
        out = []
        for b in run(node[3], v, ctx):
            for a in run(node[2], v, ctx):
                out.append(_binop(node[1], a, b))
        return out
    if k == "if":
        out = []
        for c in run(node[1], v, ctx):
            if _truthy(c):
                out.extend(run(node[2], v, ctx))
            elif node[3] is not None:
                out.extend(run(node[3], v, ctx))
            else:
                out.append(v)
        return out
    if k == "try":
        try:
            return run(node[1], v, ctx)
        except JqError as e:
            if node[2] is None:
                return []
            return run(node[2], str(e), ctx)
    if k == "reduce":
        accs = run(node[3], v, ctx)
        acc = accs[-1] if accs else None
        for x in run(node[1], v, ctx):
            sub = _Ctx(ctx.env, dict(ctx.vars, **{node[2][1:]: x}))
            got = run(node[4], acc, sub)
            acc = got[-1] if got else None
        return [acc]
    if k == "assign":
        op, path, rhs = node[1], node[2], node[3]
        out = []
        for r in (run(rhs, v, ctx) if op != "|=" else [None]):
            out.append(_update(v, path, ctx, op, r, rhs))
        return out
    if k == "call":
        return _call(node[1], node[2], v, ctx)
    raise JqCompileError("unsupported")


def _paths(v, node, ctx):
    """The paths a simple path expression addresses (for |= and =)."""
    k = node[0]
    if k == "dot":
        return [[]]
    if k == "index":
        out = []
        for p in _paths(v, node[1], ctx):
            for key in run(node[2], v, ctx):
                out.append(p + [key])
        return out
    if k == "iter":
        out = []
        for p in _paths(v, node[1], ctx):
            cur = _getpath(v, p)
            if isinstance(cur, list):
                out.extend(p + [i] for i in range(len(cur)))
            elif isinstance(cur, dict):
                out.extend(p + [kk] for kk in cur)
        return out
    if k == "pipe":
        out = []
        for p in _paths(v, node[1], ctx):
            sub = _getpath(v, p)
            out.extend(p + q for q in _paths(sub, node[2], ctx))
        return out
    raise JqError("Invalid path expression")


def _getpath(v, p):
    for key in p:
        if v is None:
            return None
        v = v[key] if isinstance(v, list) and isinstance(key, int) and \
            -len(v) <= key < len(v) else (v.get(key) if isinstance(v, dict)
                                          else None)
    return v


def _setpath(v, p, x):
    if not p:
        return x
    key = p[0]
    if isinstance(key, int):
        lst = list(v) if isinstance(v, list) else []
        while len(lst) <= key:
            lst.append(None)
        lst[key] = _setpath(lst[key], p[1:], x)
        return lst
    d = dict(v) if isinstance(v, dict) else {}
    d[key] = _setpath(d.get(key), p[1:], x)
    return d


def _update(v, path, ctx, op, r, rhs):
    for p in _paths(v, path, ctx):
        cur = _getpath(v, p)
        if op == "=":
            new = r
        elif op == "|=":
            got = run(rhs, cur, ctx)
            new = got[0] if got else None
        elif op == "//=":
            new = cur if _truthy(cur) else r
        else:
            new = _binop(op[0], cur, r)
        v = _setpath(v, p, new)
    return v


def _index(base, key):
    if base is None:
        return None
    if isinstance(base, dict):
        if not isinstance(key, str):
            raise JqError("Cannot index object with %s" % _type(key))
        return base.get(key)
    if isinstance(base, list):
        if isinstance(key, (int, float)) and not isinstance(key, bool):
            i = int(key)
            return base[i] if -len(base) <= i < len(base) else None
        if isinstance(key, str):
            raise JqError('Cannot index array with "%s"' % key)
        raise JqError("Cannot index array with %s" % _type(key))
    if isinstance(key, str):
        raise JqError('Cannot index %s with "%s"' % (_type(base), key))
    raise JqError("Cannot index %s with %s" % (_type(base), _type(key)))


def _binop(op, a, b):
    if op in ("==", "!=", "<", "<=", ">", ">="):
        ka, kb = _key(a), _key(b)
        return {"==": ka == kb, "!=": ka != kb, "<": ka < kb,
                "<=": ka <= kb, ">": ka > kb, ">=": ka >= kb}[op]
    ta, tb = _type(a), _type(b)
    if op == "+":
        if a is None:
            return b
        if b is None:
            return a
        if ta == tb == "number":
            return _num(a + b)
        if ta == tb and ta in ("string", "array"):
            return a + b
        if ta == tb == "object":
            d = dict(a)
            d.update(b)
            return d
    elif op == "-":
        if ta == tb == "number":
            return _num(a - b)
        if ta == tb == "array":
            return [x for x in a if all(_key(x) != _key(y) for y in b)]
    elif op == "*":
        if ta == tb == "number":
            return _num(a * b)
        if ta == "string" and tb == "number":
            return a * int(b) if b > 0 else None
        if ta == tb == "object":
            d = dict(a)
            for kk, vv in b.items():
                d[kk] = (_binop("*", d[kk], vv) if isinstance(d.get(kk), dict)
                         and isinstance(vv, dict) else vv)
            return d
    elif op == "/":
        if ta == tb == "number":
            if b == 0:
                raise JqError("%s (%s) and %s (%s) cannot be divided because "
                              "the divisor is zero" % (ta, _short(a), tb,
                                                       _short(b)))
            return _num(a / b)
        if ta == tb == "string":
            return a.split(b)
    elif op == "%":
        if ta == tb == "number":
            if int(b) == 0:
                raise JqError("%s (%s) and %s (%s) cannot be divided because "
                              "the divisor is zero" % (ta, _short(a), tb,
                                                       _short(b)))
            return int(math.fmod(int(a), int(b)))
    verb = {"+": "added", "-": "subtracted", "*": "multiplied",
            "/": "divided", "%": "divided"}[op]
    raise JqError("%s (%s) and %s (%s) cannot be %s" % (
        ta, _short(a), tb, _short(b), verb))


def _fmt(name, v):
    import base64
    import shlex
    import urllib.parse
    s = v if isinstance(v, str) else dumps(v, True)
    if name == "@text":
        return s
    if name == "@json":
        return dumps(v, True)
    if name == "@base64":
        return base64.b64encode(s.encode()).decode()
    if name == "@base64d":
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode(
            "utf-8", "replace")
    if name == "@uri":
        return urllib.parse.quote(s, safe="-_.~")
    if name == "@sh":
        if isinstance(v, list):
            return " ".join(shlex.quote(x if isinstance(x, str) else
                                        dumps(x, True)) for x in v)
        return "'" + s.replace("'", "'\\''") + "'"
    if name in ("@csv", "@tsv"):
        if not isinstance(v, list):
            raise JqError("%s (%s) cannot be %s-formatted, only an array "
                          "can be" % (_type(v), _short(v), name[1:]))
        cells = []
        for x in v:
            if isinstance(x, str):
                cells.append('"%s"' % x.replace('"', '""') if name == "@csv"
                             else x.replace("\\", "\\\\").replace(
                                 "\t", "\\t").replace("\n", "\\n"))
            elif x is None:
                cells.append("")
            else:
                cells.append(dumps(x, True))
        return ("," if name == "@csv" else "\t").join(cells)
    if name == "@html":
        return (s.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("'", "&#39;")
                .replace('"', "&quot;"))
    raise JqCompileError("%s is not a valid format" % name[1:])


def _one(args, i, v, ctx):
    got = run(args[i], v, ctx)
    return got[0] if got else None


def _call(name, args, v, ctx):
    n = len(args)
    t = _type(v)
    if name == "empty":
        return []
    if name in ("true", "false", "null") and not n:
        return [{"true": True, "false": False, "null": None}[name]]
    if name == "not":
        return [not _truthy(v)]
    if name == "length":
        if v is None:
            return [0]
        if t == "boolean":
            raise JqError("boolean (%s) has no length" % _short(v))
        if t == "number":
            return [_num(abs(v))]
        return [len(v)]
    if name in ("keys", "keys_unsorted"):
        if t == "object":
            return [sorted(v) if name == "keys" else list(v)]
        if t == "array":
            return [list(range(len(v)))]
        raise JqError("%s (%s) has no keys" % (t, _short(v)))
    if name == "values" and not n:
        return [v] if v is not None else []
    if name == "type":
        return [t]
    if name == "tostring":
        return [v if t == "string" else dumps(v, True)]
    if name == "tonumber":
        if t == "number":
            return [v]
        try:
            f = float(v)
            return [_num(f)]
        except (TypeError, ValueError):
            raise JqError("Cannot parse '%s' as JSON" % v)
    if name == "tojson":
        return [dumps(v, True)]
    if name == "fromjson":
        try:
            return [json.loads(v)]
        except ValueError:
            raise JqError("%s (while parsing '%s')" % ("Unexpected input", v))
    if name == "ascii_downcase":
        return [v.lower()]
    if name == "ascii_upcase":
        return [v.upper()]
    if name == "reverse":
        return [v[::-1] if v is not None else []]
    if name == "sort":
        return [sorted(v, key=_key)]
    if name == "unique":
        out, seen = [], set()
        for x in sorted(v, key=_key):
            kx = repr(_key(x))
            if kx not in seen:
                seen.add(kx)
                out.append(x)
        return [out]
    if name == "add":
        acc = None
        for x in (v.values() if isinstance(v, dict) else v or []):
            acc = x if acc is None else _binop("+", acc, x)
        return [acc]
    if name in ("min", "max"):
        if not v:
            return [None]
        return [(min if name == "min" else max)(v, key=_key)]
    if name == "first" and not n:
        return [v[0] if v else None]
    if name == "last" and not n:
        return [v[-1] if v else None]
    if name == "floor":
        return [int(math.floor(v))]
    if name == "ceil":
        return [int(math.ceil(v))]
    if name == "sqrt":
        return [_num(math.sqrt(v))]
    if name == "to_entries":
        return [[{"key": k, "value": x} for k, x in v.items()]]
    if name == "from_entries":
        d = {}
        for e in v:
            key = next((e[k] for k in ("key", "k", "name", "Name", "Key", "K")
                        if k in e), None)
            d[key if isinstance(key, str) else dumps(key, True)] = \
                next((e[k] for k in ("value", "v", "Value", "V") if k in e),
                     None)
        return [d]
    if name == "flatten":
        depth = _one(args, 0, v, ctx) if n else 1e9

        def fl(x, d):
            out = []
            for y in x:
                if isinstance(y, list) and d > 0:
                    out.extend(fl(y, d - 1))
                else:
                    out.append(y)
            return out
        return [fl(v, depth)]
    _sel = {"numbers": "number", "strings": "string", "booleans": "boolean",
            "nulls": "null", "arrays": "array", "objects": "object"}
    if name in _sel and not n:
        return [v] if t == _sel[name] else []
    if name == "iterables" and not n:
        return [v] if t in ("array", "object") else []
    if name == "scalars" and not n:
        return [v] if t not in ("array", "object") else []
    if name in ("paths", "leaf_paths") and not n:
        out = []

        def walk(x, p):
            items = (enumerate(x) if isinstance(x, list) else
                     x.items() if isinstance(x, dict) else ())
            for kk, y in items:
                if name == "paths" or not isinstance(y, (list, dict)):
                    out.append(p + [kk])
                walk(y, p + [kk])
        walk(v, [])
        return out
    if name == "env":
        return [dict(ctx.env)]
    if name == "input_line_number":
        return [0]
    if name == "halt":
        raise SystemExit(0)
    if name == "now":
        import time
        return [time.time()]
    if name == "builtins":
        return [["length/0", "keys/0", "map/1", "select/1"]]
    if n == 1:
        if name == "map":
            if t == "object":
                return [[y for x in v.values() for y in run(args[0], x, ctx)]]
            if t != "array":
                raise JqError("Cannot iterate over %s" % t)
            return [[y for x in v for y in run(args[0], x, ctx)]]
        if name == "map_values":
            if t == "object":
                return [{k: run(args[0], x, ctx)[0] for k, x in v.items()
                         if run(args[0], x, ctx)}]
            return [[run(args[0], x, ctx)[0] for x in v]]
        if name == "select":
            return [v for c in run(args[0], v, ctx) if _truthy(c)]
        if name == "has":
            key = _one(args, 0, v, ctx)
            if t == "object":
                return [key in v]
            if t == "array":
                return [isinstance(key, int) and 0 <= key < len(v)]
            raise JqError("Cannot check whether %s has a %s key"
                          % (t, _type(key)))
        if name == "in":
            obj = _one(args, 0, v, ctx)
            return [v in obj]
        if name == "contains":
            b = _one(args, 0, v, ctx)
            return [_contains(v, b)]
        if name == "inside":
            b = _one(args, 0, v, ctx)
            return [_contains(b, v)]
        if name in ("startswith", "endswith"):
            s = _one(args, 0, v, ctx)
            if not isinstance(v, str) or not isinstance(s, str):
                raise JqError("%s() requires string inputs" % name)
            return [v.startswith(s) if name == "startswith" else
                    v.endswith(s)]
        if name in ("ltrimstr", "rtrimstr"):
            s = _one(args, 0, v, ctx)
            if isinstance(v, str) and isinstance(s, str):
                if name == "ltrimstr" and v.startswith(s):
                    return [v[len(s):]]
                if name == "rtrimstr" and v.endswith(s) and s:
                    return [v[:-len(s)]]
            return [v]
        if name == "split":
            s = _one(args, 0, v, ctx)
            return [v.split(s) if s else list(v)]
        if name == "join":
            s = _one(args, 0, v, ctx)
            return [s.join("" if x is None else x if isinstance(x, str)
                           else dumps(x, True) for x in v)]
        if name in ("test", "match", "capture"):
            rx = _one(args, 0, v, ctx)
            m = re.search(rx, v)
            if name == "test":
                return [m is not None]
            if not m:
                return []
            if name == "capture":
                return [m.groupdict()]
            return [{"offset": m.start(), "length": m.end() - m.start(),
                     "string": m.group(0), "captures": [
                         {"offset": m.start(i + 1), "length": len(g or ""),
                          "string": g, "name": None}
                         for i, g in enumerate(m.groups())]}]
        if name in ("sort_by", "group_by", "unique_by", "min_by", "max_by"):
            keyed = [(_key([run(args[0], x, ctx)]), x) for x in v]
            keyed.sort(key=lambda p: p[0])
            if name == "sort_by":
                return [[x for _k, x in keyed]]
            if name in ("min_by", "max_by"):
                if not keyed:
                    return [None]
                return [keyed[0][1] if name == "min_by" else keyed[-1][1]]
            groups, last = [], object()
            for kk, x in keyed:
                if kk != last:
                    groups.append([])
                    last = kk
                groups[-1].append(x)
            return [groups if name == "group_by" else [g[0] for g in groups]]
        if name == "with_entries":
            ents = [{"key": k, "value": x} for k, x in v.items()]
            out = [y for e in ents for y in run(args[0], e, ctx)]
            return _call("from_entries", [], out, ctx)
        if name == "range":
            hi = _one(args, 0, v, ctx)
            return list(range(int(hi)))
        if name in ("any", "all"):
            vals = [_truthy(c) for x in v for c in run(args[0], x, ctx)]
            return [any(vals) if name == "any" else all(vals)]
        if name == "first":
            got = run(args[0], v, ctx)
            return got[:1]
        if name == "last":
            got = run(args[0], v, ctx)
            return got[-1:]
        if name == "del":
            ps = _paths(v, args[0], ctx)
            for p in sorted(ps, key=lambda q: [str(x) for x in q],
                            reverse=True):
                v = _delpath(v, p)
            return [v]
        if name == "getpath":
            return [_getpath(v, _one(args, 0, v, ctx))]
        if name == "error":
            raise JqError(str(_one(args, 0, v, ctx)))
        if name == "tostream" or name == "paths":
            pass
        if name == "ascii":
            return [chr(v)]
    if n == 2:
        if name == "range":
            lo, hi = _one(args, 0, v, ctx), _one(args, 1, v, ctx)
            return list(range(int(lo), int(hi)))
        if name == "limit":
            k = _one(args, 0, v, ctx)
            return run(args[1], v, ctx)[:max(0, int(k))]
        if name == "sub" or name == "gsub":
            rx, rep = _one(args, 0, v, ctx), args[1]

            def r(m):
                got = run(rep, m.groupdict(), ctx)
                return got[0] if got else ""
            return [re.sub(rx, r, v, count=1 if name == "sub" else 0)]
        if name == "test":
            rx, fl = _one(args, 0, v, ctx), _one(args, 1, v, ctx) or ""
            return [re.search(rx, v, re.I if "i" in fl else 0) is not None]
        if name == "setpath":
            return [_setpath(v, _one(args, 0, v, ctx), _one(args, 1, v, ctx))]
    if name == "ascii" and not n:
        return [chr(v)]
    if name == "keys" or name in ("map", "select"):
        pass
    raise JqCompileError("%s/%d is not defined at <top-level>, line 1:"
                         % (name, n))


def _delpath(v, p):
    if not p:
        return None
    if len(p) == 1:
        if isinstance(v, dict):
            d = dict(v)
            d.pop(p[0], None)
            return d
        if isinstance(v, list) and isinstance(p[0], int):
            lst = list(v)
            if -len(lst) <= p[0] < len(lst):
                del lst[p[0]]
            return lst
        return v
    sub = _getpath(v, p[:1])
    return _setpath(v, p[:1], _delpath(sub, p[1:]))


def _contains(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        return all(k in a and _contains(a[k], x) for k, x in b.items())
    if isinstance(a, list) and isinstance(b, list):
        return all(any(_contains(x, y) for x in a) for y in b)
    if isinstance(a, str) and isinstance(b, str):
        return b in a
    if _type(a) == _type(b):
        return a == b
    raise JqError("%s (%s) and %s (%s) cannot have their containment "
                  "checked" % (_type(a), _short(a), _type(b), _short(b)))


def _numtext(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        return str(x)
    if math.isnan(x):
        return "null"
    if math.isinf(x):
        return "1.7976931348623157e+308" if x > 0 else \
            "-1.7976931348623157e+308"
    if x.is_integer() and abs(x) < 1e17:
        return str(int(x))
    r = repr(x)
    if "e" in r:
        m, e = r.split("e")
        r = "%se%s%02d" % (m, "-" if e.startswith("-") else "+",
                           int(e.lstrip("+-")))
    return r


#: JQ_COLORS' defaults in 1.7.1: null false true numbers strings arrays
#: objects, then object keys.
COLORS = ("1;30", "0;39", "0;39", "0;39", "0;32", "1;39", "1;39", "34;1")


def dumps(v, compact=False, indent=2, sort=False, color=False, tab=False,
          ascii_=False):
    """jq's printer: 2-space indent (or a tab), `{}`/`[]` for empty ones,
    `"k": v` pairs, numbers as jq writes them, colours on a terminal."""
    pad = "\t" if tab else " " * indent

    def c(i, s):
        return "\x1b[%sm%s\x1b[0m" % (COLORS[i], s) if color else s

    def st(s):
        out = json.dumps(s, ensure_ascii=ascii_)
        return out.replace("\\u007f", "\x7f")

    def go(x, lvl):
        if x is None:
            return c(0, "null")
        if x is True:
            return c(2, "true")
        if x is False:
            return c(1, "false")
        if isinstance(x, (int, float)):
            return c(3, _numtext(x))
        if isinstance(x, str):
            return c(4, st(x))
        if isinstance(x, list):
            if not x:
                return c(5, "[]")
            if compact:
                body = c(5, ",").join(go(y, lvl + 1) for y in x)
                return c(5, "[") + body + c(5, "]")
            inner = (c(5, ",") + "\n").join(pad * (lvl + 1) + go(y, lvl + 1)
                                            for y in x)
            return (c(5, "[") + "\n" + inner + "\n" + pad * lvl + c(5, "]"))
        items = sorted(x.items()) if sort else list(x.items())
        if not items:
            return c(6, "{}")
        if compact:
            body = c(6, ",").join(
                (c(7, st(k)) if color else st(k)) + c(6, ":") + go(y, lvl + 1)
                for k, y in items)
            return c(6, "{") + body + c(6, "}")
        inner = (c(6, ",") + "\n").join(
            pad * (lvl + 1) + (c(7, st(k)) if color else st(k)) + c(6, ":")
            + " " + go(y, lvl + 1) for k, y in items)
        return c(6, "{") + "\n" + inner + "\n" + pad * lvl + c(6, "}")
    return go(v, 0)


def parse_inputs(text, name):
    """The JSON values in `text`, one after another, as jq reads a stream.
    A bad one raises (values read so far, the error message)."""
    dec = json.JSONDecoder()
    out, i, n = [], 0, len(text)
    while True:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            return out, None
        try:
            v, j = dec.raw_decode(text, i)
        except ValueError:
            line = text.count("\n", 0, i) + 1
            col = i - (text.rfind("\n", 0, i) + 1)
            tail = text[i:].split("\n", 1)[0]
            bad = re.match(r"[A-Za-z0-9_.+-]+", tail)
            if bad and bad.group(0) not in ("true", "false", "null"):
                # jq's scanner reports a bare word where the character that
                # ended it left it: "nope\n" is line 2, column 0.
                end = i + len(bad.group(0))
                if end < n:
                    end += 1
                line = text.count("\n", 0, end) + 1
                col = end - (text.rfind("\n", 0, end) + 1)
                msg = "Invalid numeric literal at line %d, column %d" % (
                    line, col)
            elif text.rstrip().endswith((",", "{", "[", ":")):
                msg = ("Unfinished JSON term at EOF at line %d, column %d"
                       % (text.count("\n") + 1, 0))
            else:
                msg = "Invalid numeric literal at line %d, column %d" % (
                    line, col + 1)
            return out, msg
        out.append(v)
        i = j


def compile_(src):
    return _P(src).parse()
