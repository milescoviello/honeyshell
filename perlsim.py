"""A small perl, for the one-liners attackers type.

perl is installed on the box and `perl -e` ran nothing at all: valid
programs, garbage and `exit 3` all printed nothing and exited 0 (F110) --
one command away from proving the interpreter is fake against the
`perl -v` banner the same box prints. This models the shapes that are
actually typed, measured against perl 5.40.1 on hp-test:

    print / printf / say, to STDOUT or STDERR       exit N, die LIST
    "..." with $var, $_ and \\n; '...'; q() qq()     numbers, + - * / . x
    system(...)  `...`  qx(...)  -- through the shell, never for real
    my $x = ...; open(my $f, "<", PATH) or die; <$f>
    -n -p -l -e -E -c, s/// and tr/// on $_, `print for 1..3`

and answers what it cannot parse the way perl does for the two shapes it
can recognise -- `syntax error here` (an indirect method call) and
`foo()` (an undefined subroutine) -- and otherwise silently, as before.
Nothing here executes anything: system() and backticks go to the same
emulated shell the session is talking to.
"""

import re

_ERRNO = {"No such file or directory": 2, "Permission denied": 13,
          "Is a directory": 21}
_BUILTIN = frozenset((
    "print", "printf", "say", "exit", "die", "system", "my", "our", "local",
    "open", "close", "use", "no", "require", "chomp", "chop", "length", "uc",
    "lc", "join", "split", "push", "pop", "shift", "unshift", "keys",
    "values", "sort", "reverse", "scalar", "defined", "undef", "if",
    "unless", "for", "foreach", "while", "until", "sub", "return", "last",
    "next", "warn", "sprintf", "time", "localtime", "sleep", "exec", "chdir",
    "mkdir", "unlink", "rename", "kill", "eval", "do", "package", "BEGIN",
    "END", "binmode", "select", "ref", "bless", "wantarray", "exists",
    "delete", "each", "map", "grep", "abs", "int", "hex", "oct", "chr",
    "ord", "lcfirst", "ucfirst", "index", "rindex", "substr", "sprintf",
    "STDIN", "STDOUT", "STDERR", "qw", "q", "qq", "qx", "m", "s", "tr", "y"))


class _Die(Exception):
    def __init__(self, msg, rc):
        Exception.__init__(self, msg)
        self.msg, self.rc = msg, rc


class _Exit(Exception):
    def __init__(self, rc):
        Exception.__init__(self, rc)
        self.rc = rc


class _Skip(Exception):
    """A construct this model does not have; the statement is dropped."""


class Perl:
    def __init__(self, sh, script="-e"):
        self.sh = sh
        self.script = script
        self.out, self.err = [], []
        self.vars = {"0": script, "_": ""}
        self.fh = {}
        self.errno = ""
        self.ors = ""

    # -- running ----------------------------------------------------------
    def run(self, code, lines=None, autoprint=False):
        """Run `code`; with `lines`, once per input line as -n/-p do."""
        stmts = self._split(code)
        # `use strict` refuses an undeclared global before anything runs.
        if any(re.match(r"use\s+strict\b", s) for s in stmts):
            declared = set()
            for s in stmts:
                for name in re.findall(r"\b(?:my|our|local)\s+\$(\w+)", s):
                    declared.add(name)
                m = re.match(r"\$(\w+)\s*[.+\-*]?=", s)
                if m and m.group(1) not in declared and m.group(1) not in (
                        "_", "0", "1", "a", "b"):
                    return ("", 'Global symbol "$%s" requires explicit package '
                            'name (did you forget to declare "my $%s"?)%s'
                            'Execution of %s aborted due to compilation '
                            'errors.\n' % (m.group(1), m.group(1),
                                            self._where(), self.script), 255)
        try:
            if lines is None:
                for st in stmts:
                    self._stmt(st)
            else:
                for line in lines:
                    self.vars["_"] = line
                    for st in stmts:
                        self._stmt(st)
                    if autoprint:
                        self.out.append(self.vars["_"] + self.ors)
            return "".join(self.out), "".join(self.err), 0
        except _Exit as e:
            return "".join(self.out), "".join(self.err), e.rc
        except _Die as e:
            return "".join(self.out), "".join(self.err) + e.msg, e.rc

    @staticmethod
    def _split(code):
        out, buf, depth, q, i = [], [], 0, None, 0
        while i < len(code):
            c = code[i]
            if q:
                buf.append(c)
                if c == "\\" and i + 1 < len(code):
                    buf.append(code[i + 1])
                    i += 2
                    continue
                if c == q:
                    q = None
                i += 1
                continue
            if c in "\"'`":
                q = c
            elif c in "({[":
                depth += 1
            elif c in ")}]":
                depth -= 1
            elif c == "#" and depth == 0:
                j = code.find("\n", i)
                i = len(code) if j < 0 else j
                continue
            if c == ";" and depth == 0:
                out.append("".join(buf))
                buf = []
            else:
                buf.append(c)
            i += 1
        out.append("".join(buf))
        return [s.strip() for s in out if s.strip()]

    def _where(self):
        return " at %s line 1.\n" % self.script

    # -- statements -------------------------------------------------------
    def _stmt(self, st):
        try:
            self._stmt_inner(st)
        except _Skip:
            pass

    def _stmt_inner(self, st):
        m = re.match(r"(.*?)\s+(?:for|foreach)\s+(.+)$", st, re.S)
        if m and not st.startswith(("for", "foreach")):
            for v in self._list(m.group(2)):
                self.vars["_"] = v
                self._stmt_inner(m.group(1))
            return
        m = re.match(r"(.*?)\s+(if|unless)\s+(.+)$", st, re.S)
        if m:
            t = self._truth(self._expr(m.group(3)))
            if t == (m.group(2) == "if"):
                self._stmt_inner(m.group(1))
            return
        m = re.match(r"(.+?)\s+(or|\|\|)\s+(die\b.*)$", st, re.S)
        if m:
            if not self._truth(self._expr(m.group(1))):
                self._stmt_inner(m.group(3))
            return
        if re.match(r"(use|no|require)\b", st):
            return
        m = re.match(r"(print|say)\b\s*(.*)$", st, re.S)
        if m:
            rest = m.group(2).strip()
            if rest.startswith("(") and rest.endswith(")"):
                rest = rest[1:-1]
            to = self.out
            fm = re.match(r"(STDERR|STDOUT)\b\s*(.*)$", rest, re.S)
            if fm:
                to = self.err if fm.group(1) == "STDERR" else self.out
                rest = fm.group(2)
            vals = self._list(rest) if rest else [self.vars.get("_", "")]
            text = "".join(self._str(v) for v in vals)
            to.append(text + ("\n" if m.group(1) == "say" else self.ors))
            return
        m = re.match(r"printf\b\s*(.*)$", st, re.S)
        if m:
            rest = m.group(1).strip()
            if rest.startswith("(") and rest.endswith(")"):
                rest = rest[1:-1]
            vals = self._list(rest)
            if vals:
                self.out.append(self._sprintf(vals[0], vals[1:]))
            return
        m = re.match(r"exit\b\s*\(?\s*(.*?)\s*\)?$", st, re.S)
        if m:
            rc = self._num(self._expr(m.group(1))) if m.group(1) else 0
            raise _Exit(int(rc) & 255)
        m = re.match(r"die\b\s*(.*)$", st, re.S)
        if m:
            rest = m.group(1).strip()
            if rest.startswith("(") and rest.endswith(")"):
                rest = rest[1:-1]
            msg = "".join(self._str(v) for v in self._list(rest)) \
                if rest else "Died"
            if not msg.endswith("\n"):
                msg += self._where()
            raise _Die(msg, _ERRNO.get(self.errno, 255))
        m = re.match(r"(?:my|our|local)?\s*\$(\w+)\s*([.+\-*]?)=\s*(.+)$",
                     st, re.S)
        if m:
            v = self._expr(m.group(3))
            name, op = m.group(1), m.group(2)
            if op == ".":
                v = self._str(self.vars.get(name, "")) + self._str(v)
            elif op:
                a, b = self._num(self.vars.get(name, 0)), self._num(v)
                v = a + b if op == "+" else a - b if op == "-" else a * b
            self.vars[name] = v
            return
        if re.match(r"(?:\$_\s*=~\s*)?(s|tr|y)\b", st):
            self._subst(re.sub(r"^\$_\s*=~\s*", "", st))
            return
        if re.match(r"chomp\b", st):
            self.vars["_"] = self._str(self.vars.get("_", "")).rstrip("\n")
            return
        # Two barewords is an indirect method call: `syntax error here`
        # is error->syntax(here), and there is no package "error".
        m = re.match(r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)", st)
        if m and m.group(1) not in _BUILTIN and m.group(2) not in _BUILTIN:
            raise _Die('Can\'t locate object method "%s" via package "%s" '
                       '(perhaps you forgot to load "%s"?)%s'
                       % (m.group(1), m.group(2), m.group(2), self._where()),
                       255)
        m = re.match(r"&?([A-Za-z_]\w*)\s*\(", st)
        if m and m.group(1) not in _BUILTIN:
            raise _Die("Undefined subroutine &main::%s called%s"
                       % (m.group(1), self._where()), 255)
        self._expr(st)

    # -- expressions ------------------------------------------------------
    def _list(self, text):
        text = text.strip()
        if not text:
            return []
        out = []
        for part in self._commas(text):
            v = self._expr(part)
            if isinstance(v, list):
                out.extend(v)
            else:
                out.append(v)
        return out

    @staticmethod
    def _commas(text):
        out, buf, depth, q = [], [], 0, None
        i = 0
        while i < len(text):
            c = text[i]
            if q:
                buf.append(c)
                if c == "\\" and i + 1 < len(text):
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if c == q:
                    q = None
            elif c in "\"'`":
                q = c
                buf.append(c)
            elif c in "([{":
                depth += 1
                buf.append(c)
            elif c in ")]}":
                depth -= 1
                buf.append(c)
            elif c == "," and depth == 0:
                out.append("".join(buf))
                buf = []
            else:
                buf.append(c)
            i += 1
        out.append("".join(buf))
        return [p for p in out if p.strip()]

    def _expr(self, text):
        text = text.strip()
        if not text:
            return ""
        m = re.match(r"(\S+)\s*\.\.\s*(\S+)$", text)
        if m:
            a, b = int(self._num(self._expr(m.group(1)))), \
                int(self._num(self._expr(m.group(2))))
            return [str(x) for x in range(a, b + 1)]
        val, rest = self._term(text)
        while True:
            rest = rest.lstrip()
            if not rest:
                return val
            op = rest[0]
            if rest.startswith("x ") or rest.startswith("x\t"):
                n, rest = self._term(rest[1:])
                val = self._str(val) * int(self._num(n))
                continue
            if op in ".+-*/":
                rhs, rest = self._term(rest[1:])
                if op == ".":
                    val = self._str(val) + self._str(rhs)
                else:
                    a, b = self._num(val), self._num(rhs)
                    if op == "/" and b == 0:
                        raise _Die("Illegal division by zero%s"
                                   % self._where(), 255)
                    val = (a + b if op == "+" else a - b if op == "-"
                           else a * b if op == "*" else a / b)
                    if isinstance(val, float) and val.is_integer():
                        val = int(val)
                continue
            raise _Skip()

    def _term(self, t):
        t = t.lstrip()
        if not t:
            raise _Skip()
        c = t[0]
        if c == '"':
            j = self._close(t, 0, '"')
            return self._interp(t[1:j]), t[j + 1:]
        if c == "'":
            j = self._close(t, 0, "'")
            return t[1:j].replace("\\'", "'").replace("\\\\", "\\"), t[j + 1:]
        if c == "`":
            j = self._close(t, 0, "`")
            return self._shell(self._interp(t[1:j])), t[j + 1:]
        m = re.match(r"(qq|q|qx|qw)\s*([({\[<|/!])", t)
        if m:
            o = m.group(2)
            cl = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(o, o)
            j = t.find(cl, m.end())
            if j < 0:
                raise _Skip()
            body = t[m.end():j]
            kind = m.group(1)
            if kind == "qq":
                v = self._interp(body)
            elif kind == "qx":
                v = self._shell(self._interp(body))
            elif kind == "qw":
                v = body.split()
            else:
                v = body
            return v, t[j + 1:]
        m = re.match(r"-?\d+(\.\d+)?", t)
        if m:
            s = m.group()
            return (float(s) if "." in s else int(s)), t[m.end():]
        m = re.match(r"<\s*(\$?\w+)\s*>", t)
        if m:
            fh = m.group(1).lstrip("$")
            if fh == "STDIN":
                return getattr(self, "stdin_lines", []), t[m.end():]
            return self.fh.get(self.vars.get(fh, fh), []), t[m.end():]
        m = re.match(r"\$(\w+|_|0|!)", t)
        if m:
            name = m.group(1)
            if name == "!":
                return self.errno, t[m.end():]
            return self.vars.get(name, ""), t[m.end():]
        if c == "(":
            j = self._close(t, 0, ")", "(")
            inner = self._list(t[1:j])
            return (inner if len(inner) != 1 else inner[0]), t[j + 1:]
        m = re.match(r"(system|exec)\b\s*", t)
        if m:
            args, rest = self._args(t[m.end():])
            cmd = " ".join(self._str(a) for a in args)
            out = self._shell(cmd)
            self.out.append(out)
            return 0, rest
        m = re.match(r"open\b\s*", t)
        if m:
            args, rest = self._args(t[m.end():], raw_first=True)
            return self._open(args), rest
        m = re.match(r"(length|uc|lc|ucfirst|lcfirst|join|scalar|chomp|"
                     r"sprintf|time|abs|int|reverse)\b\s*", t)
        if m:
            name = m.group(1)
            args, rest = self._args(t[m.end():])
            return self._fn(name, args), rest
        raise _Skip()

    def _args(self, t, raw_first=False):
        t = t.lstrip()
        if t.startswith("("):
            j = self._close(t, 0, ")", "(")
            inner, rest = t[1:j], t[j + 1:]
        else:
            m = re.match(r"(.*?)(\s+(?:or|and|if|unless|for)\s.*)?$", t, re.S)
            inner, rest = m.group(1), m.group(2) or ""
        parts = self._commas(inner)
        if raw_first and parts:
            first = parts[0].strip()
            return [first] + [self._expr(p) for p in parts[1:]], rest
        return [self._expr(p) for p in parts], rest

    def _open(self, args):
        if not args:
            return 0
        handle = re.sub(r"^(?:my|our)\s+", "", str(args[0])).lstrip("$")
        if len(args) >= 3:
            mode, path = self._str(args[1]).strip(), self._str(args[2])
        else:
            spec = self._str(args[1]) if len(args) > 1 else ""
            mode, path = ("<", spec[1:].strip()) if spec.startswith("<") \
                else (">", spec[1:].strip()) if spec.startswith(">") \
                else ("<", spec.strip())
        if mode != "<":
            raise _Skip()
        data = self.sh.fs.read(self._abs(path))
        if data is None:
            self.errno = "No such file or directory"
            return 0
        if self.sh.fs.isdir(self._abs(path)):
            self.errno = "Is a directory"
            return 0
        lines = data.decode("utf-8", "replace").splitlines(True)
        key = "fh%d" % len(self.fh)
        self.fh[key] = lines
        self.vars[handle] = key
        return 1

    def _abs(self, path):
        if path.startswith("/"):
            return path
        return self.sh.cwd.rstrip("/") + "/" + path

    def _fn(self, name, args):
        a0 = self._str(args[0]) if args else self._str(self.vars.get("_", ""))
        if name == "length":
            return len(a0)
        if name in ("uc", "lc", "ucfirst", "lcfirst"):
            return {"uc": a0.upper(), "lc": a0.lower(),
                    "ucfirst": a0[:1].upper() + a0[1:],
                    "lcfirst": a0[:1].lower() + a0[1:]}[name]
        if name == "join":
            flat = []
            for x in args[1:]:
                flat.extend(x if isinstance(x, list) else [x])
            return a0.join(self._str(x) for x in flat)
        if name == "scalar":
            return len(args[0]) if args and isinstance(args[0], list) else a0
        if name == "sprintf":
            return self._sprintf(args[0], args[1:]) if args else ""
        if name == "time":
            import time as _t
            return int(_t.time())
        if name in ("abs", "int"):
            n = self._num(a0)
            return abs(n) if name == "abs" else int(n)
        if name == "reverse":
            return a0[::-1]
        raise _Skip()

    def _subst(self, st):
        m = re.match(r"s([/|#!{])(.*?)\1(.*?)\1([gie]*)$", st, re.S)
        if m:
            flags = m.group(4)
            try:
                rx = re.compile(m.group(2), re.I if "i" in flags else 0)
            except re.error:
                raise _Skip()
            rep = re.sub(r"\$(\d)", r"\\\1", m.group(3))
            self.vars["_"] = rx.sub(rep, self._str(self.vars.get("_", "")),
                                    count=0 if "g" in flags else 1)
            return
        m = re.match(r"(?:tr|y)/(.*?)/(.*?)/$", st)
        if m:
            src, dst = self._ranges(m.group(1)), self._ranges(m.group(2))
            dst = (dst + dst[-1:] * len(src))[:len(src)] if dst else src
            self.vars["_"] = self._str(self.vars.get("_", "")).translate(
                {ord(a): b for a, b in zip(src, dst)})
            return
        raise _Skip()

    @staticmethod
    def _ranges(spec):
        out, i = [], 0
        while i < len(spec):
            if i + 2 < len(spec) and spec[i + 1] == "-":
                out.extend(chr(c) for c in range(ord(spec[i]),
                                                 ord(spec[i + 2]) + 1))
                i += 3
            else:
                out.append(spec[i])
                i += 1
        return "".join(out)

    # -- values -----------------------------------------------------------
    @staticmethod
    def _close(t, i, cl, op=None):
        depth, j = 0, i
        while j < len(t):
            ch = t[j]
            if ch == "\\":
                j += 2
                continue
            if op and ch == op:
                depth += 1
            elif ch == cl and j > i:
                if not op or depth <= 1:
                    return j
                depth -= 1
            j += 1
        raise _Skip()

    def _interp(self, body):
        out, i = [], 0
        esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "e": "\x1b",
               "a": "\a", "\\": "\\", '"': '"', "$": "$", "@": "@"}
        while i < len(body):
            c = body[i]
            if c == "\\" and i + 1 < len(body):
                out.append(esc.get(body[i + 1], body[i + 1]))
                i += 2
                continue
            if c == "$":
                m = re.match(r"\$(\{?)(\w+|_|0|!)\}?", body[i:])
                if m:
                    name = m.group(2)
                    out.append(self._str(self.errno if name == "!" else
                                         self.vars.get(name, "")))
                    i += m.end()
                    continue
            out.append(c)
            i += 1
        return "".join(out)

    def _shell(self, cmd):
        out = self.sh.run(str(cmd)) or ""
        del self.sh._err[:]
        return out

    @staticmethod
    def _num(v):
        if isinstance(v, (int, float)):
            return v
        m = re.match(r"\s*-?\d+(\.\d+)?", str(v))
        if not m:
            return 0
        return float(m.group()) if m.group(1) else int(m.group())

    @staticmethod
    def _truth(v):
        if isinstance(v, list):
            return bool(v)
        return v not in ("", "0", 0, None)

    def _str(self, v):
        if isinstance(v, list):
            return "".join(self._str(x) for x in v)
        if isinstance(v, float):
            return ("%.15g" % v)
        return "" if v is None else str(v)

    def _sprintf(self, fmt, vals):
        fmt = self._str(fmt)
        flat = []
        for v in vals:
            flat.extend(v if isinstance(v, list) else [v])
        conv = []
        for v, spec in zip(flat, re.findall(r"%[-+ 0#]*\d*(?:\.\d+)?([sdifxXoce])",
                                            fmt)):
            conv.append(int(self._num(v)) if spec in "dixXoc"
                        else float(self._num(v)) if spec in "fe"
                        else self._str(v))
        try:
            return fmt % tuple(conv)
        except (TypeError, ValueError):
            raise _Skip()
