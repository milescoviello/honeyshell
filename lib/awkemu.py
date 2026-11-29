"""A small but genuine awk, for the shell emulator.

Why this exists: the previous awk matched two shapes with a regex --
`/pat/ {print ...}` and `{print ...}` -- and *anything else fell through to
printing $0*. So a program it did not understand silently behaved like `cat`.
On 2026-08-20 19:35 an actor ran

    lscpu 2>/dev/null | awk -F: '/^CPU\\(s\\):/ {gsub(/ /,"",$2); print $2}'

expecting "4" and got all 562 bytes of lscpu, because `gsub` was unsupported.
That is the worst failure mode available: not an error the caller can detect,
but a confidently wrong answer. awk appears in almost every recon one-liner we
capture, so it is worth a real implementation.

Scope is deliberately "what appears in attacker one-liners": patterns and
actions, BEGIN/END, fields and field assignment, the usual operators, control
flow, arrays, and the string functions. Anything unparseable is a syntax error
on stderr with exit 2 -- what real awk does -- never a passthrough.

`system()` never executes anything; it reports failure and is logged by the
caller. `cmd | getline` runs cmd in the shell *emulator* (hooks.run_cmd),
which is the same as the caller typing it: nothing real executes.
"""

import math
import re

import regexguard

__all__ = ["run_awk", "AwkSyntaxError", "AwkSpin"]


class AwkSyntaxError(Exception):
    pass


class _Toks(list):
    """The token list, with each token's offset in the source beside it:
    gawk's syntax errors print the line and a caret under the token."""
    __slots__ = ("pos",)


class _Exit(Exception):
    def __init__(self, code=0):
        Exception.__init__(self)
        self.code = code


class _Next(Exception):
    pass


# --------------------------------------------------------------------------
# Lexer
# --------------------------------------------------------------------------
_KEYWORDS = {"BEGIN", "END", "function", "func", "if", "else", "while", "for",
             "do", "break", "continue", "next", "nextfile", "exit", "return",
             "delete", "in", "getline", "print", "printf"}

_BUILTINS = {"length", "substr", "index", "split", "sub", "gsub", "match",
             "sprintf", "sin", "cos", "atan2", "exp", "log", "sqrt", "int",
             "rand", "srand", "tolower", "toupper", "system", "close",
             "fflush", "strftime", "systime", "mktime",
             "gensub", "strtonum", "and", "or", "xor", "lshift", "rshift",
             "compl"}
#: gawk's own; mawk 1.3.4 has strftime, systime and mktime but not these, so
#: there they are names of (undefined) user functions.
_GAWK_ONLY = {"gensub", "strtonum", "and", "or", "xor", "lshift", "rshift",
              "compl"}

# Longest first so ">>" is not read as ">" ">".
_OPS = ["**=", "...", ">>=", "<<=", "&&", "||", "==", "!=", "<=", ">=", "++",
        "--", "+=", "-=", "*=", "/=", "%=", "^=", "!~", ">>", "**",
        "{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^",
        "<", ">", "=", "!", "?", ":", "~", "$", "|", "&"]

# A "/" begins a regex unless the previous token could end a value.
_VALUE_END = ("NAME", "NUMBER", "STRING", "ERE", "BUILTIN")


# Matched in place with .match(src, pos). The lexer used re.match(pat,
# src[i:]), and each slice copies the whole rest of the program: quadratic,
# 2.75 s of lexing for a 1.4 MB `awk -f` upload, inside the one honeypot
# process.
_NUMTOK = re.compile(r"(?:0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][-+]?\d+)?"
                     r"|\.\d+(?:[eE][-+]?\d+)?)")
_NAMETOK = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_HEX2 = re.compile(r"[0-9A-Fa-f]{1,2}")
_OCT3 = re.compile(r"[0-7]{1,3}")

# Budgets, as pysim has MAX_NODES/MAX_STEPS. An attacker can upload an 8 MB
# program and `awk -f` it; parsing is linear now but still ~2 us a token, so
# the token count is capped well above any real script (the largest awk in
# the capture is a few thousand tokens). And no loop -- while, do or for --
# runs forever: real awk would, until the operator hit ^C, but here it is a
# thread spinning inside the one honeypot process. Both end the way mawk
# ends when it cannot get memory.
MAX_TOKENS = 200000
MAX_LOOP = 2000000


class AwkSpin(Exception):
    """A gawk program that loops without end. gawk does not run out of
    memory counting (mawk's budget message is mawk's): it runs until it is
    killed, so the caller blocks the way a hung process blocks."""


class _AwkTooBig(Exception):
    pass


def _lex(src, warns=None, flavour="mawk", wpfx="awk: "):
    toks = _Toks()
    pos = toks.pos = []
    try:
        _lex_loop(src, toks, pos, warns, flavour, wpfx)
    except AwkSyntaxError as exc:
        if not hasattr(exc, "pos"):
            exc.pos = pos[-1] if pos else 0
        raise
    return toks


def _lex_loop(src, toks, pos, warns, flavour, wpfx):
    i, n = 0, len(src)
    start = 0
    while i < n:
        if len(pos) < len(toks):
            pos.extend([start] * (len(toks) - len(pos)))
        start = i
        if len(toks) > MAX_TOKENS:
            raise _AwkTooBig()
        c = src[i]
        if c in " \t":
            i += 1
            continue
        if c == "\\" and i + 1 < n and src[i + 1] == "\n":
            i += 2
            continue
        if c == "\n":
            # A newline is a statement terminator, but not after these.
            if toks and (toks[-1][0] in ("OP",) and toks[-1][1] in
                         ("{", ";", "&&", "||", ",", "else", "do")):
                i += 1
                continue
            if toks and toks[-1][0] == "KEYWORD" and toks[-1][1] in ("else",
                                                                    "do"):
                i += 1
                continue
            toks.append(("NEWLINE", "\n"))
            i += 1
            continue
        if c == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and src[j] != '"':
                if src[j] == "\\" and j + 1 < n:
                    esc = src[j + 1]
                    _simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\",
                               '"': '"', "/": "/", "a": "\a", "b": "\b",
                               "f": "\f", "v": "\v"}
                    if esc in _simple:
                        buf.append(_simple[esc])
                        j += 2
                        continue
                    # mawk understands \x hex escapes, and takes at most
                    # two digits: "\x414" is "A4", not codepoint 0x414.
                    if esc == "x":
                        _hex = _HEX2.match(src, j + 2)
                        if _hex:
                            buf.append(chr(int(_hex.group(), 16)))
                            j += 2 + len(_hex.group())
                            continue
                    _oct = _OCT3.match(src, j + 1)
                    if _oct:
                        buf.append(chr(int(_oct.group(), 8) & 0xFF))
                        j += 1 + len(_oct.group())
                        continue
                    # mawk keeps BOTH characters of an escape it does not
                    # know, and says nothing: "a\qb" prints a\qb.
                    #
                    # This branch previously dropped the backslash and
                    # printed a warning, because it was written against
                    # gawk. On a box whose `awk --version` says mawk, that
                    # warning was itself the tell: its text is worded in
                    # gawk's style ("awk: cmd. line:1: warning: escape
                    # sequence ...") and no mawk build emits it, so
                    # `awk 'BEGIN{print "\x41"}'` -- which prints A on
                    # mawk -- answered "x41" plus a gawk diagnostic.
                    # See the reference note in awktest.py: the differential
                    # reference has to be the guest's mawk, never this
                    # host's awk, which is gawk 5.2.1.
                    #
                    # ...and when the box's awk IS gawk -- mariadb-server
                    # depends on it, so the alternative points there on
                    # trixie (refdiff batch 35) -- gawk's rule holds: the
                    # backslash goes, with that warning.
                    if flavour == "gawk":
                        if warns is not None:
                            warns.append(
                                "%scmd. line:%d: warning: escape sequence "
                                "`\\%s' treated as plain `%s'\n"
                                % (wpfx, src.count("\n", 0, j) + 1, esc,
                                   esc))
                        buf.append(esc)
                        j += 2
                        continue
                    buf.append("\\")
                    buf.append(esc)
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            if j >= n:
                _e = AwkSyntaxError("newline in string")
                _e.pos = i
                raise _e
            toks.append(("STRING", "".join(buf)))
            i = j + 1
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUMTOK.match(src, i)
            toks.append(("NUMBER", m.group()))
            i += len(m.group())
            continue
        if c.isalpha() or c == "_":
            m = _NAMETOK.match(src, i)
            word = m.group()
            i += len(word)
            if word in _KEYWORDS:
                toks.append(("KEYWORD", word))
            elif word in _BUILTINS and not (flavour != "gawk"
                                            and word in _GAWK_ONLY):
                toks.append(("BUILTIN", word))
            else:
                toks.append(("NAME", word))
            continue
        if c == "/" and not (toks and toks[-1][0] in _VALUE_END) and \
                not (toks and toks[-1][0] == "OP" and toks[-1][1] in
                     (")", "]", "++", "--")):
            j, buf = i + 1, []
            while j < n and src[j] != "/":
                if src[j] == "\\" and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if src[j] == "\n":
                    raise AwkSyntaxError("newline in regex")
                buf.append(src[j])
                j += 1
            if j >= n:
                raise AwkSyntaxError("unterminated regex")
            toks.append(("ERE", "".join(buf)))
            i = j + 1
            continue
        for op in _OPS:
            if src.startswith(op, i):
                toks.append(("OP", op))
                i += len(op)
                break
        else:
            _e = AwkSyntaxError("unexpected character %r" % c)
            _e.pos = i
            raise _e
    if len(pos) < len(toks):
        pos.extend([start] * (len(toks) - len(pos)))
    toks.append(("EOF", ""))
    pos.append(n)


# --------------------------------------------------------------------------
# Parser -> tuple AST
# --------------------------------------------------------------------------
class _Parser:
    def __init__(self, toks):
        self.t = toks
        self.i = 0

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def at(self, kind, val=None):
        tk = self.peek()
        return tk[0] == kind and (val is None or tk[1] == val)

    def take(self, kind=None, val=None):
        tk = self.peek()
        if kind and (tk[0] != kind or (val is not None and tk[1] != val)):
            raise AwkSyntaxError("expected %s %s, got %r"
                                 % (kind, val or "", tk[1]))
        self.i += 1
        return tk

    def skip_terms(self):
        while self.at("NEWLINE") or self.at("OP", ";"):
            self.i += 1

    # -- program
    def program(self):
        items = []
        self.skip_terms()
        while not self.at("EOF"):
            items.append(self.item())
            self.skip_terms()
        return items

    def item(self):
        if self.at("KEYWORD", "BEGIN"):
            self.take()
            return ("BEGIN", self.block())
        if self.at("KEYWORD", "END"):
            self.take()
            return ("END", self.block())
        if self.at("KEYWORD", "function") or self.at("KEYWORD", "func"):
            self.take()
            name = self.take("NAME")[1]
            self.take("OP", "(")
            params = []
            while not self.at("OP", ")"):
                params.append(self.take("NAME")[1])
                if self.at("OP", ","):
                    self.take()
            self.take("OP", ")")
            self.skip_terms()
            return ("FUNC", name, params, self.block())
        if self.at("OP", "{"):
            return ("RULE", None, self.block())
        pat = self.expr()
        if self.at("OP", ","):                    # range pattern
            self.take()
            pat2 = self.expr()
            body = self.block() if self.at("OP", "{") else \
                ("BLOCK", [("PRINT", [])])
            return ("RANGE", pat, pat2, body, [False])
        body = self.block() if self.at("OP", "{") else \
            ("BLOCK", [("PRINT", [])])
        return ("RULE", pat, body)

    def block(self):
        self.take("OP", "{")
        stmts = []
        self.skip_terms()
        while not self.at("OP", "}"):
            if self.at("EOF"):
                raise AwkSyntaxError("unexpected end of program")
            stmts.append(self.statement())
            self.skip_terms()
        self.take("OP", "}")
        return ("BLOCK", stmts)

    def statement(self):
        if self.at("OP", "{"):
            return self.block()
        if self.at("KEYWORD", "if"):
            self.take()
            self.take("OP", "(")
            cond = self.expr()
            self.take("OP", ")")
            self.skip_terms()
            then = self.statement()
            save = self.i
            self.skip_terms()
            if self.at("KEYWORD", "else"):
                self.take()
                self.skip_terms()
                return ("IF", cond, then, self.statement())
            self.i = save
            return ("IF", cond, then, None)
        if self.at("KEYWORD", "while"):
            self.take()
            self.take("OP", "(")
            cond = self.expr()
            self.take("OP", ")")
            self.skip_terms()
            return ("WHILE", cond, self.statement())
        if self.at("KEYWORD", "do"):
            self.take()
            self.skip_terms()
            body = self.statement()
            self.skip_terms()
            self.take("KEYWORD", "while")
            self.take("OP", "(")
            cond = self.expr()
            self.take("OP", ")")
            return ("DO", body, cond)
        if self.at("KEYWORD", "for"):
            self.take()
            self.take("OP", "(")
            # for (k in arr)
            if self.at("NAME") and self.peek(1)[0] == "KEYWORD" \
                    and self.peek(1)[1] == "in":
                var = self.take("NAME")[1]
                self.take("KEYWORD", "in")
                arr = self.take("NAME")[1]
                self.take("OP", ")")
                self.skip_terms()
                return ("FORIN", var, arr, self.statement())
            init = None if self.at("OP", ";") else self.simple_statement()
            self.take("OP", ";")
            cond = None if self.at("OP", ";") else self.expr()
            self.take("OP", ";")
            step = None if self.at("OP", ")") else self.simple_statement()
            self.take("OP", ")")
            self.skip_terms()
            return ("FOR", init, cond, step, self.statement())
        if self.at("KEYWORD", "next") or self.at("KEYWORD", "nextfile"):
            self.take()
            return ("NEXT",)
        if self.at("KEYWORD", "break"):
            self.take()
            return ("BREAK",)
        if self.at("KEYWORD", "continue"):
            self.take()
            return ("CONTINUE",)
        if self.at("KEYWORD", "exit"):
            self.take()
            e = None if self._stmt_end() else self.expr()
            return ("EXIT", e)
        if self.at("KEYWORD", "return"):
            self.take()
            e = None if self._stmt_end() else self.expr()
            return ("RETURN", e)
        if self.at("KEYWORD", "delete"):
            self.take()
            name = self.take("NAME")[1]
            if self.at("OP", "["):
                self.take()
                idx = [self.expr()]
                while self.at("OP", ","):
                    self.take()
                    idx.append(self.expr())
                self.take("OP", "]")
                return ("DELETE", name, idx)
            return ("DELETE", name, None)
        return self.simple_statement()

    def _stmt_end(self):
        return self.at("NEWLINE") or self.at("OP", ";") or self.at("OP", "}") \
            or self.at("EOF")

    def simple_statement(self):
        if self.at("KEYWORD", "print") or self.at("KEYWORD", "printf"):
            kind = self.take()[1]
            args = []
            if not self._stmt_end() and not self.at("OP", ">") \
                    and not self.at("OP", ">>") and not self.at("OP", "|"):
                args.append(self.expr(no_gt=True))
                while self.at("OP", ","):
                    self.take()
                    self.skip_terms()
                    args.append(self.expr(no_gt=True))
            redirect = None
            if self.at("OP", ">") or self.at("OP", ">>") or self.at("OP", "|"):
                op = self.take()[1]
                redirect = (op, self.expr(no_gt=True))
            # `print (a, b)` parses as one grouping; flatten it.
            if len(args) == 1 and isinstance(args[0], tuple) \
                    and args[0][0] == "GROUP_LIST":
                args = list(args[0][1])
            return ("PRINTF" if kind == "printf" else "PRINT", args, redirect)
        return ("EXPR", self.expr())

    # -- expressions, lowest precedence first
    def expr(self, no_gt=False):
        return self.ternary(no_gt)

    def ternary(self, no_gt=False):
        cond = self.or_(no_gt)
        if self.at("OP", "?"):
            self.take()
            a = self.ternary(no_gt)
            self.take("OP", ":")
            b = self.ternary(no_gt)
            return ("COND", cond, a, b)
        # assignment is right-associative and lower than ternary in practice
        if self.at("OP", "=") and self._is_lvalue(cond):
            self.take()
            return ("ASSIGN", "=", cond, self.ternary(no_gt))
        for op in ("+=", "-=", "*=", "/=", "%=", "^="):
            if self.at("OP", op) and self._is_lvalue(cond):
                self.take()
                return ("ASSIGN", op, cond, self.ternary(no_gt))
        return cond

    @staticmethod
    def _is_lvalue(node):
        return isinstance(node, tuple) and node[0] in ("VAR", "FIELD", "INDEX")

    def or_(self, no_gt=False):
        left = self.and_(no_gt)
        while self.at("OP", "||"):
            self.take()
            self.skip_terms()
            left = ("OR", left, self.and_(no_gt))
        return left

    def and_(self, no_gt=False):
        left = self.in_(no_gt)
        while self.at("OP", "&&"):
            self.take()
            self.skip_terms()
            left = ("AND", left, self.in_(no_gt))
        return left

    def in_(self, no_gt=False):
        left = self.match_(no_gt)
        while self.at("KEYWORD", "in"):
            self.take()
            left = ("IN", left, self.take("NAME")[1])
        return left

    def match_(self, no_gt=False):
        left = self.compare(no_gt)
        while self.at("OP", "~") or self.at("OP", "!~"):
            op = self.take()[1]
            left = ("MATCH", op == "~", left, self.compare(no_gt))
        return left

    _CMP = ("<", "<=", ">", ">=", "!=", "==")

    def _getline_target(self):
        """The optional variable after getline: a name, a[i] or $expr."""
        if self.at("NAME"):
            name = self.take()[1]
            if self.at("OP", "["):
                self.take()
                idx = [self.expr()]
                while self.at("OP", ","):
                    self.take()
                    idx.append(self.expr())
                self.take("OP", "]")
                return ("INDEX", name, idx)
            return ("VAR", name)
        if self.at("OP", "$"):
            self.take()
            return ("FIELD", self.primary())
        return None

    def compare(self, no_gt=False):
        left = self.concat(no_gt)
        # `cmd | getline [var]`: the command's output, a line at a time.
        while self.at("OP", "|") and self.peek(1) == ("KEYWORD", "getline"):
            self.take()
            self.take()
            left = ("CMDGETLINE", left, self._getline_target())
        tk = self.peek()
        if tk[0] == "OP" and tk[1] in self._CMP:
            if tk[1] == ">" and no_gt:
                return left
            self.take()
            return ("CMP", tk[1], left, self.concat(no_gt))
        return left

    _CONCAT_STOP = {")", "]", "}", ";", ",", "?", ":", "=", "|",
                    "&&", "||", "~", "!~", ">", ">=", "<", "<=", "==", "!=",
                    ">>", "+=", "-=", "*=", "/=", "%=", "^="}

    def concat(self, no_gt=False):
        left = self.additive(no_gt)
        while True:
            tk = self.peek()
            if tk[0] in ("NUMBER", "STRING", "NAME", "ERE", "BUILTIN"):
                left = ("CONCAT", left, self.additive(no_gt))
                continue
            if tk[0] == "OP" and tk[1] in ("$", "(", "!", "++", "--"):
                left = ("CONCAT", left, self.additive(no_gt))
                continue
            return left

    def additive(self, no_gt=False):
        left = self.multiplicative(no_gt)
        while self.at("OP", "+") or self.at("OP", "-"):
            op = self.take()[1]
            left = ("BIN", op, left, self.multiplicative(no_gt))
        return left

    def multiplicative(self, no_gt=False):
        left = self.unary(no_gt)
        while self.at("OP", "*") or self.at("OP", "/") or self.at("OP", "%"):
            op = self.take()[1]
            left = ("BIN", op, left, self.unary(no_gt))
        return left

    def unary(self, no_gt=False):
        if self.at("OP", "!"):
            self.take()
            return ("NOT", self.unary(no_gt))
        if self.at("OP", "-"):
            self.take()
            return ("NEG", self.unary(no_gt))
        if self.at("OP", "+"):
            self.take()
            return ("POS", self.unary(no_gt))
        return self.power(no_gt)

    def power(self, no_gt=False):
        base = self.postfix(no_gt)
        if self.at("OP", "^") or self.at("OP", "**"):
            self.take()
            return ("BIN", "^", base, self.unary(no_gt))
        return base

    def postfix(self, no_gt=False):
        if self.at("OP", "++") or self.at("OP", "--"):
            op = self.take()[1]
            target = self.postfix(no_gt)
            return ("PREINC", op, target)
        node = self.primary(no_gt)
        while self.at("OP", "++") or self.at("OP", "--"):
            if not self._is_lvalue(node):
                break
            op = self.take()[1]
            node = ("POSTINC", op, node)
        return node

    def primary(self, no_gt=False):
        tk = self.peek()
        if tk[0] == "NUMBER":
            self.take()
            txt = tk[1]
            val = float(int(txt, 16)) if txt[:2].lower() == "0x" else float(txt)
            return ("NUM", val)
        if tk[0] == "STRING":
            self.take()
            return ("STR", tk[1])
        if tk[0] == "ERE":
            self.take()
            return ("REGEX", tk[1])
        if tk[0] == "OP" and tk[1] == "$":
            self.take()
            return ("FIELD", self.primary(no_gt))
        if tk[0] == "OP" and tk[1] == "(":
            self.take()
            first = self.expr()
            if self.at("OP", ","):
                items = [first]
                while self.at("OP", ","):
                    self.take()
                    items.append(self.expr())
                self.take("OP", ")")
                if self.at("KEYWORD", "in"):
                    self.take()
                    return ("IN", ("GROUP_LIST", items), self.take("NAME")[1])
                return ("GROUP_LIST", items)
            self.take("OP", ")")
            return first
        if tk[0] == "BUILTIN":
            self.take()
            args = []
            if self.at("OP", "("):
                self.take()
                while not self.at("OP", ")"):
                    args.append(self.expr())
                    if self.at("OP", ","):
                        self.take()
                self.take("OP", ")")
            return ("CALL", tk[1], args)
        if tk[0] == "NAME":
            self.take()
            if self.at("OP", "["):
                self.take()
                idx = [self.expr()]
                while self.at("OP", ","):
                    self.take()
                    idx.append(self.expr())
                self.take("OP", "]")
                return ("INDEX", tk[1], idx)
            if self.at("OP", "(") and self.peek(-1)[1] == tk[1]:
                self.take()
                args = []
                while not self.at("OP", ")"):
                    args.append(self.expr())
                    if self.at("OP", ","):
                        self.take()
                self.take("OP", ")")
                return ("USERCALL", tk[1], args)
            return ("VAR", tk[1])
        if tk[0] == "KEYWORD" and tk[1] == "getline":
            # getline, getline var, getline < file, getline var < file.
            # It was "getline is not supported" (F225).
            self.take()
            target = self._getline_target()
            src = None
            if self.at("OP", "<"):
                self.take()
                src = self.primary()
            return ("GETLINE", target, src)
        raise AwkSyntaxError("unexpected %r" % (tk[1],))


# --------------------------------------------------------------------------
# Values
# --------------------------------------------------------------------------
_NUM_RE = re.compile(r"^[ \t]*[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?"
                     r"|\.\d+(?:[eE][-+]?\d+)?|nan|inf(?:inity)?)[ \t]*$",
                     re.I)


def _to_num(v):
    if isinstance(v, float):
        return v
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if v is None:
        return 0.0
    txt = str(v)
    m = re.match(r"[ \t]*[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?)",
                 txt)
    if not m or not m.group().strip():
        return 0.0
    try:
        return float(m.group())
    except ValueError:
        return 0.0


# The interpreter currently running, so that _num_str can see CONVFMT
# without every caller having to thread it through. run_awk saves and
# restores this, so a nested run (awk inside a command substitution inside
# awk's own input pipeline) cannot leave a stale one behind.
_CUR = [None]


def _conv_fmt(name, default="%.6g"):
    it = _CUR[0]
    if it is None:
        return default
    v = it.globals.get(name)
    # Only a string is usable as a format. Reading a float back through
    # _to_str here would call _num_str, which called this -- CONVFMT=1
    # would recurse until the stack ran out.
    return v if isinstance(v, str) and "%" in v else default


def _num_str(x):
    """How awk renders a number: integers bare, otherwise CONVFMT (%.6g)."""
    # gawk prints these with a sign: "+inf", "-inf", "-nan" -- measured on
    # debian:trixie with `awk 'BEGIN{x=1e9; x^=100; print x}'`, which is
    # +inf, not inf. printf "%d" of one prints the same string, not a
    # number.
    if x != x:
        return "-nan"
    if x in (float("inf"), float("-inf")):
        return "+inf" if x > 0 else "-inf"
    if x == int(x) and abs(x) < 1e16:
        return str(int(x))
    # CONVFMT, not a hardcoded %.6g: mawk honours it for every number ->
    # string conversion including array subscripts, so
    # `CONVFMT="%.2g"; x=3.14159; print x ""` is 3.1 and
    # `CONVFMT="%.2g"; a[0.1+0.2]=1` is subscripted "0.3".
    fmt = _conv_fmt("CONVFMT")
    try:
        return fmt % x
    except (TypeError, ValueError):
        return "%.6g" % x


def _to_str(v):
    if isinstance(v, float):
        return _num_str(v)
    if v is None:
        return ""
    return str(v)


def _truthy(v):
    # A field or input string is true if it is non-empty; a number if non-zero.
    if isinstance(v, float):
        return v != 0.0
    if v is None:
        return False
    if isinstance(v, _StrNum):
        return _to_num(v) != 0.0 if _NUM_RE.match(str(v)) else str(v) != ""
    return str(v) != ""


class _StrNum(str):
    """A string that came from input, so it compares numerically when it looks
    like a number. This is what makes `$1 == 0` true for a field of "0.0"."""


def _looks_num(v):
    return isinstance(v, float) or (isinstance(v, _StrNum)
                                    and bool(_NUM_RE.match(str(v))))


def _compare(a, b):
    if _looks_num(a) and _looks_num(b):
        x, y = _to_num(a), _to_num(b)
        return -1 if x < y else (1 if x > y else 0)
    x, y = _to_str(a), _to_str(b)
    return -1 if x < y else (1 if x > y else 0)


def _ere(pattern):
    return _rx(_posix_ere(pattern), pattern)


def _rx(py, shown):
    """Compile an attacker's regex, or fail the way mawk fails.

    Catastrophic shapes are refused before compiling (regexguard: a pattern
    like (a+)+c pins the GIL in C `re` and freezes every session in the
    process). A pattern re cannot parse used to escape run_awk as an
    uncaught re.error; mawk reports both as a failed compile, naming the
    regex on the next line."""
    try:
        return regexguard.compile(py)
    except re.error as exc:
        why = "missing operand" if "multiple repeat" in str(exc) else (
            "missing ')'" if "missing )" in str(exc) else "bad regex")
        raise _AwkRuntime("line 1: regular expression compile failed (%s)\n%s"
                          % (why, shown))


_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9",
            "upper": "A-Z", "lower": "a-z", "space": r" \t\n\r\f\v",
            "blank": r" \t", "punct": re.escape("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
            "print": r"\x20-\x7e", "graph": r"\x21-\x7e",
            "cntrl": r"\x00-\x1f\x7f", "xdigit": "0-9A-Fa-f"}


def _fs_split(fs, text):
    """Split a record on the field separator, the way awk does.

    re.split() hands back capture groups as if they were fields, so any FS
    with a group in it put the separators themselves into the record. The
    shape is not hypothetical -- 203.0.113.83 ran

        uptime | awk -F'( up |,|load)' '{... print $2}'

    against this box on 2026-09-02 while fingerprinting it for a miner.
    Real awk gives "5 days"; this one gave " up ", and NF came back 11
    where a real awk says 6. Alternation without the parentheses, single
    characters, multi-character strings and bracket classes were all fine,
    which is why it survived this long.

    Splitting on the match spans keeps groups out of the result and leaves
    every other separator behaving exactly as it did. A zero-width match
    separates nothing and is skipped, so an FS that can match empty cannot
    spin here.
    """
    rx = _rx(_posix_ere(fs), fs)
    out, last = [], 0
    for m in rx.finditer(text):
        if m.end() == m.start():
            continue
        out.append(text[last:m.start()])
        last = m.end()
    out.append(text[last:])
    return out


def _rs_split(records, rs, raw=None):
    """Re-apply RS to input that was already split on newlines.

    RS is almost always set in BEGIN, which runs after the caller has
    already split the input, so this cannot be done at read time. `raw`
    is the original text when the caller has it: rejoining the records
    with newlines loses a trailing one, and that newline is visible --
    mawk on "a:b:c\n" with RS=":" makes the third record "c\n", not "c".

    mawk takes an RS longer than one character as a regex, which the
    previous code did not do at all: RS=";;" and RS="[0-9]+" both left the
    input as a single record, so `awk 'BEGIN{RS=";;"}{print $0}'` echoed
    the whole file back and NR was 1.

    Known deviation, measured and deliberately not fixed: assigning RS in a
    rule body rather than in BEGIN takes effect from the next record in
    mawk, which reads its input one record at a time. `NR==1{RS=":"}` over
    "a:b\nc:d\n" gives mawk three records (a:b, c, "d\n") and gives this
    two (a:b, c:d), because RS is read once, after BEGIN. Matching it needs
    a streaming reader instead of a pre-split list, and no program observed
    on this box has set RS outside BEGIN. awktest.py asserts the BEGIN forms
    and pins this one as a deviation so it cannot be mistaken for untested.
    """
    text = raw if raw is not None else "\n".join(records)
    if rs == "":
        # Paragraph mode: any run of blank lines separates records, and
        # leading and trailing newlines are ignored.
        return [p for p in re.split(r"\n{2,}", text.strip("\n")) if p != ""]
    parts = text.split(rs) if len(rs) == 1 else _rx(_posix_ere(rs), rs).split(text)
    # A separator at the very end does not start a new empty record.
    if parts and parts[-1] == "":
        parts.pop()
    return parts


def _posix_ere(pattern):
    out = re.sub(r"\[:([a-z]+):\]",
                 lambda m: _CLASSES.get(m.group(1), m.group(0)), pattern)
    # awk EREs have no non-greedy or lookaround; braces are literal when they
    # are not a valid interval.
    return out


# --------------------------------------------------------------------------
# Interpreter
# --------------------------------------------------------------------------
class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        Exception.__init__(self)
        self.value = value


class Interp:
    def __init__(self, program, argv_fs=None, hooks=None, assigns=None,
                 env=None):
        self.items = program
        self.out = []
        self.err = []
        self.hooks = hooks
        self.funcs = {i[1]: i for i in program if i[0] == "FUNC"}
        self.globals = {
            "FS": argv_fs if argv_fs is not None else " ",
            "OFS": " ", "ORS": "\n", "RS": "\n", "NR": 0.0, "NF": 0.0,
            "FNR": 0.0, "SUBSEP": "\x1c", "CONVFMT": "%.6g", "OFMT": "%.6g",
            "RSTART": 0.0, "RLENGTH": -1.0, "FILENAME": "",
        }
        for k, v in (assigns or {}).items():
            self.globals[k] = _StrNum(v)
        self.arrays = {}
        # ENVIRON. mawk populates it; this emulator did not, so
        # `awk 'BEGIN{print ENVIRON["HOME"]}'` -- a one-liner that appears
        # in recon scripts precisely because it needs no shell -- printed an
        # empty line on a box where every other reader of the environment
        # answered. The env is supplied by the caller and is the emulated
        # shell's, never this process's: os.environ here would hand an
        # attacker the honeypot's own variables.
        if env:
            self.arrays["ENVIRON"] = {
                str(k): _StrNum(v) for k, v in env.items()}
        self.locals = []
        self.fields = [""]
        self.exit_code = 0

    # -- field handling
    def set_record(self, line):
        self.fields = [line]
        fs = _to_str(self.globals.get("FS", " "))
        if fs == " ":
            parts = line.split()
        elif len(fs) == 1 and fs not in ".[]()*+?^$|\\{}":
            parts = line.split(fs) if line else []
        elif len(fs) == 1:
            parts = line.split(fs) if line else []
        else:
            parts = _fs_split(fs, line) if line else []
        self.fields.extend(parts)
        self.globals["NF"] = float(len(parts))

    def rebuild_record(self):
        ofs = _to_str(self.globals.get("OFS", " "))
        n = int(_to_num(self.globals.get("NF", 0)))
        vals = [_to_str(self.get_field(i)) for i in range(1, n + 1)]
        self.fields[0] = ofs.join(vals)

    def get_field(self, i):
        if i == 0:
            return _StrNum(self.fields[0])
        if 1 <= i < len(self.fields):
            return _StrNum(self.fields[i])
        return _StrNum("")

    def set_field(self, i, value):
        if i == 0:
            self.set_record(_to_str(value))
            return
        while len(self.fields) <= i:
            self.fields.append("")
        self.fields[i] = _to_str(value)
        if i > int(_to_num(self.globals.get("NF", 0))):
            self.globals["NF"] = float(i)
        self.rebuild_record()

    # -- variable scope
    def scope(self):
        return self.locals[-1] if self.locals else None

    def get_var(self, name):
        sc = self.scope()
        if sc is not None and name in sc:
            return sc[name]
        if name == "NF":
            return self.globals["NF"]
        return self.globals.get(name, _StrNum(""))

    def set_var(self, name, value):
        sc = self.scope()
        if sc is not None and name in sc:
            sc[name] = value
            return
        self.globals[name] = value
        if name == "NF":
            n = int(_to_num(value))
            while len(self.fields) - 1 < n:
                self.fields.append("")
            del self.fields[n + 1:]
            self.rebuild_record()

    def array(self, name):
        sc = self.scope()
        if sc is not None and name in sc and isinstance(sc[name], dict):
            return sc[name]
        return self.arrays.setdefault(name, {})

    # -- driver
    def run(self, records, raw=None):
        try:
            for it in self.items:
                if it[0] == "BEGIN":
                    self.exec_stmt(it[1])
            rs = _to_str(self.globals.get("RS", "\n"))
            if rs != "\n":
                records = _rs_split(records, rs, raw)
            self._rec_iter = iter(records)
            for line in self._rec_iter:
                self.globals["NR"] = _to_num(self.globals["NR"]) + 1
                self.globals["FNR"] = _to_num(self.globals["FNR"]) + 1
                self.set_record(line)
                try:
                    for it in self.items:
                        if it[0] == "RULE":
                            if it[1] is None or _truthy(self.eval(it[1])):
                                self.exec_stmt(it[2])
                        elif it[0] == "RANGE":
                            active = it[4]
                            if not active[0]:
                                if _truthy(self.eval(it[1])):
                                    active[0] = True
                                    if _truthy(self.eval(it[2])):
                                        active[0] = False
                                    self.exec_stmt(it[3])
                            else:
                                if _truthy(self.eval(it[2])):
                                    active[0] = False
                                self.exec_stmt(it[3])
                except _Next:
                    continue
        except _Exit as exc:
            self.exit_code = exc.code
            try:
                for it in self.items:
                    if it[0] == "END":
                        self.exec_stmt(it[1])
            except _Exit as exc2:
                self.exit_code = exc2.code
            return
        try:
            for it in self.items:
                if it[0] == "END":
                    self.exec_stmt(it[1])
        except _Exit as exc:
            self.exit_code = exc.code

    # -- statements
    def _loop_tick(self):
        """One more loop iteration, program-wide. for() alone had a guard
        (it exited 2 silently); while(1) and do{}while(1) spun forever."""
        self._iters = getattr(self, "_iters", 0) + 1
        if self._iters > MAX_LOOP:
            if getattr(self, "flavour", "") == "gawk":
                raise AwkSpin()
            raise _AwkRuntime("run time error: out of memory")

    def exec_stmt(self, st):
        kind = st[0]
        if kind == "BLOCK":
            for s in st[1]:
                self.exec_stmt(s)
        elif kind == "PRINT":
            args = st[1]
            if not args:
                text = _to_str(self.get_field(0))
            else:
                ofs = _to_str(self.globals.get("OFS", " "))
                text = ofs.join(self._out_str(self.eval(a)) for a in args)
            self._emit(text + _to_str(self.globals.get("ORS", "\n")),
                       st[2] if len(st) > 2 else None)
        elif kind == "PRINTF":
            args = [self.eval(a) for a in st[1]]
            if not args:
                raise AwkSyntaxError("printf: no format")
            self._emit(_awk_sprintf(_to_str(args[0]), args[1:]),
                       st[2] if len(st) > 2 else None)
        elif kind == "EXPR":
            self.eval(st[1])
        elif kind == "IF":
            if _truthy(self.eval(st[1])):
                self.exec_stmt(st[2])
            elif st[3] is not None:
                self.exec_stmt(st[3])
        elif kind == "WHILE":
            while _truthy(self.eval(st[1])):
                self._loop_tick()
                try:
                    self.exec_stmt(st[2])
                except _Break:
                    break
                except _Continue:
                    continue
        elif kind == "DO":
            while True:
                self._loop_tick()
                try:
                    self.exec_stmt(st[1])
                except _Break:
                    break
                except _Continue:
                    pass
                if not _truthy(self.eval(st[2])):
                    break
        elif kind == "FOR":
            if st[1] is not None:
                self.exec_stmt(st[1])
            while st[2] is None or _truthy(self.eval(st[2])):
                self._loop_tick()
                try:
                    self.exec_stmt(st[4])
                except _Break:
                    break
                except _Continue:
                    pass
                if st[3] is not None:
                    self.exec_stmt(st[3])
        elif kind == "FORIN":
            for key in list(self.array(st[2])):
                self.set_var(st[1], _StrNum(key))
                try:
                    self.exec_stmt(st[3])
                except _Break:
                    break
                except _Continue:
                    continue
        elif kind == "NEXT":
            raise _Next()
        elif kind == "BREAK":
            raise _Break()
        elif kind == "CONTINUE":
            raise _Continue()
        elif kind == "EXIT":
            raise _Exit(int(_to_num(self.eval(st[1]))) if st[1] else 0)
        elif kind == "RETURN":
            raise _Return(self.eval(st[1]) if st[1] else _StrNum(""))
        elif kind == "DELETE":
            arr = self.array(st[1])
            if st[2] is None:
                arr.clear()
            else:
                arr.pop(self._subscript(st[2]), None)
        else:
            raise AwkSyntaxError("unhandled statement %r" % (kind,))

    def _out_str(self, v):
        # This tested `v != int(v)` and then returned _to_str(v) whichever
        # way it went -- a branch with one outcome, and int() of an
        # infinity raises OverflowError, so `print x` after an overflowing
        # `x ^= n` killed awk from inside the print.
        #
        # print uses OFMT where concatenation uses CONVFMT, and only for a
        # number that is not integral: with OFMT="%.2f", `print 3.14159` is
        # 3.14, `print 42` is 42, and `print 3.14159 ""` is 3.14159 because
        # that one is a concatenation. Fields keep their own text -- a
        # strnum is a str subclass here, so it does not reach this branch.
        if isinstance(v, float) and v == v and v not in (
                float("inf"), float("-inf")) and v != int(v):
            fmt = _conv_fmt("OFMT")
            try:
                return fmt % v
            except (TypeError, ValueError):
                return _to_str(v)
        return _to_str(v)

    def _emit(self, text, redirect):
        if redirect is None:
            self.out.append(text)
            return
        op, target = redirect
        name = _to_str(self.eval(target))
        if op == "|":
            # Piping to a command would mean running it. Never.
            if self.hooks is not None:
                self.hooks.pipe_blocked(name, text)
            return
        if self.hooks is not None:
            # `print > f` opens f once: the first write truncates and the
            # rest append, until close(f). Every record truncated it, so
            # only the last line survived (F223).
            opened = self.__dict__.setdefault("_out_open", set())
            append = op == ">>" or name in opened
            opened.add(name)
            self.hooks.write_file(name, text, append=append)
            return
        self.out.append(text)

    def _subscript(self, idx_nodes):
        sep = _to_str(self.globals.get("SUBSEP", "\x1c"))
        return sep.join(_to_str(self.eval(i)) for i in idx_nodes)

    # -- expressions
    def eval(self, node):
        kind = node[0]
        if kind == "NUM":
            return node[1]
        if kind == "STR":
            return node[1]
        if kind == "REGEX":
            # A bare regex in a value context matches $0.
            return 1.0 if _ere(node[1]).search(_to_str(self.get_field(0))) \
                else 0.0
        if kind == "VAR":
            return self.get_var(node[1])
        if kind == "FIELD":
            return self.get_field(int(_to_num(self.eval(node[1]))))
        if kind == "INDEX":
            arr = self.array(node[1])
            key = self._subscript(node[2])
            return arr.setdefault(key, _StrNum(""))
        if kind == "GROUP_LIST":
            return self.eval(node[1][-1]) if node[1] else _StrNum("")
        if kind == "CONCAT":
            return _to_str(self.eval(node[1])) + _to_str(self.eval(node[2]))
        if kind == "BIN":
            op = node[1]
            a, b = _to_num(self.eval(node[2])), _to_num(self.eval(node[3]))
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "/":
                if b == 0:
                    raise _AwkRuntime("division by zero")
                return a / b
            if op == "%":
                if b == 0:
                    raise _AwkRuntime("division by zero in %")
                return math.fmod(a, b)
            if op == "^":
                if abs(b) > 1024:
                    return float("inf")
                try:
                    return float(a) ** float(b)
                except (OverflowError, ValueError):
                    return float("inf")
        if kind == "CMP":
            c = _compare(self.eval(node[2]), self.eval(node[3]))
            return 1.0 if {"<": c < 0, "<=": c <= 0, ">": c > 0,
                           ">=": c >= 0, "==": c == 0, "!=": c != 0}[node[1]] \
                else 0.0
        if kind == "MATCH":
            text = _to_str(self.eval(node[2]))
            pat = node[3]
            rx = _ere(pat[1]) if pat[0] == "REGEX" \
                else _ere(_to_str(self.eval(pat)))
            hit = rx.search(text) is not None
            return 1.0 if hit == node[1] else 0.0
        if kind == "AND":
            return 1.0 if (_truthy(self.eval(node[1]))
                           and _truthy(self.eval(node[2]))) else 0.0
        if kind == "OR":
            return 1.0 if (_truthy(self.eval(node[1]))
                           or _truthy(self.eval(node[2]))) else 0.0
        if kind == "NOT":
            return 0.0 if _truthy(self.eval(node[1])) else 1.0
        if kind == "NEG":
            return -_to_num(self.eval(node[1]))
        if kind == "POS":
            return _to_num(self.eval(node[1]))
        if kind == "COND":
            return self.eval(node[2]) if _truthy(self.eval(node[1])) \
                else self.eval(node[3])
        if kind == "IN":
            key = node[1]
            if key[0] == "GROUP_LIST":
                k = self._subscript(key[1])
            else:
                k = _to_str(self.eval(key))
            return 1.0 if k in self.array(node[2]) else 0.0
        if kind == "ASSIGN":
            return self._assign(node[1], node[2], node[3])
        if kind == "PREINC":
            cur = _to_num(self._lvalue_get(node[2]))
            new = cur + (1 if node[1] == "++" else -1)
            self._lvalue_set(node[2], new)
            return new
        if kind == "POSTINC":
            cur = _to_num(self._lvalue_get(node[2]))
            self._lvalue_set(node[2], cur + (1 if node[1] == "++" else -1))
            return cur
        if kind == "CALL":
            return self._builtin(node[1], node[2])
        if kind == "USERCALL":
            return self._usercall(node[1], node[2])
        if kind == "GETLINE":
            return self._getline(node[1], node[2])
        if kind == "CMDGETLINE":
            return self._cmd_getline(_to_str(self.eval(node[1])), node[2])
        raise AwkSyntaxError("unhandled expression %r" % (kind,))

    def _take_line(self, line, target, counts):
        if counts:
            self.globals["NR"] = _to_num(self.globals["NR"]) + 1
            if counts == 2:
                self.globals["FNR"] = _to_num(self.globals["FNR"]) + 1
        if target is None:
            self.set_record(line)
        else:
            self._lvalue_set(target, _StrNum(line))
        return 1.0

    def _getline(self, target, src):
        if src is None:
            it = getattr(self, "_rec_iter", None)
            if it is None:
                return 0.0
            try:
                line = next(it)
            except StopIteration:
                return 0.0
            return self._take_line(line, target, 2)
        name = _to_str(self.eval(src))
        files = self.__dict__.setdefault("_gl_files", {})
        if name not in files:
            text = None
            if name == "-" or name == "/dev/stdin":
                text = None
            elif self.hooks is not None and hasattr(self.hooks, "read_file"):
                text = self.hooks.read_file(name)
            if text is None:
                return -1.0
            files[name] = [text.split("\n")[:-1] if text.endswith("\n")
                           else text.split("\n"), 0]
        lines, i = files[name]
        if i >= len(lines):
            return 0.0
        files[name][1] = i + 1
        return self._take_line(lines[i], target, 0 if target is not None
                               else 0)

    def _cmd_getline(self, cmd, target):
        """`"cmd" | getline`: the command runs in the shell emulator -- the
        same as the caller typing it, nothing real -- and its output is read
        a line at a time; the same string reuses one stream until close()."""
        cmds = self.__dict__.setdefault("_gl_cmds", {})
        if cmd not in cmds:
            out = ""
            if self.hooks is not None and hasattr(self.hooks, "run_cmd"):
                out = self.hooks.run_cmd(cmd) or ""
            cmds[cmd] = [out.split("\n")[:-1] if out.endswith("\n")
                         else ([out] if out else []), 0]
        lines, i = cmds[cmd]
        if i >= len(lines):
            return 0.0
        cmds[cmd][1] = i + 1
        return self._take_line(lines[i], target, 1)

    def _lvalue_get(self, node):
        if node[0] == "VAR":
            return self.get_var(node[1])
        if node[0] == "FIELD":
            return self.get_field(int(_to_num(self.eval(node[1]))))
        if node[0] == "INDEX":
            return self.array(node[1]).get(self._subscript(node[2]),
                                           _StrNum(""))
        raise AwkSyntaxError("not an lvalue")

    def _lvalue_set(self, node, value):
        if node[0] == "VAR":
            self.set_var(node[1], value)
            return
        if node[0] == "FIELD":
            self.set_field(int(_to_num(self.eval(node[1]))), value)
            return
        if node[0] == "INDEX":
            self.array(node[1])[self._subscript(node[2])] = value
            return
        raise AwkSyntaxError("not an lvalue")

    def _assign(self, op, target, expr):
        """Compound assignment, one operator at a time.

        This built a dict of all six results and then indexed it, so every
        `+=` also evaluated `cur ** rhs`. `awk '{a+=$2}'` over
        /proc/self/smaps -- a running total against a column of kilobytes --
        raised OverflowError out of Python and killed the whole command,
        because 9284 ** 4488 does not fit. Summing a column is the most
        common thing anybody does with awk.
        """
        val = self.eval(expr)
        if op == "=":
            self._lvalue_set(target, val)
            return val
        cur = _to_num(self._lvalue_get(target))
        rhs = _to_num(val)
        if op == "+=":
            val = cur + rhs
        elif op == "-=":
            val = cur - rhs
        elif op == "*=":
            val = cur * rhs
        elif op == "/=":
            val = cur / rhs if rhs else float("inf")
        elif op == "%=":
            val = math.fmod(cur, rhs) if rhs else 0.0
        elif op == "^=":
            # Guarded on the magnitude of the *result*, not just the
            # exponent: 2 ** 1000 is fine and 1e9 ** 100 is not.
            try:
                val = cur ** rhs
            except (OverflowError, ValueError, ZeroDivisionError):
                # Sign survives the overflow: gawk gives -inf for
                # (-1e9)^101 and +inf for (1e9)^100, and dropping the sign
                # turned one into the other.
                neg = cur < 0 and float(rhs) == int(rhs) and int(rhs) % 2
                val = float("-inf") if neg else float("inf")
            if isinstance(val, complex):
                val = float("nan")
        else:
            raise AwkSyntaxError("unknown assignment operator " + op)
        self._lvalue_set(target, val)
        return val

    def _usercall(self, name, args):
        fn = self.funcs.get(name)
        if fn is None:
            raise _AwkRuntime("calling undefined function %s" % name)
        scope = {}
        for i, p in enumerate(fn[2]):
            if i < len(args):
                a = args[i]
                if a[0] == "VAR" and a[1] in self.arrays:
                    scope[p] = self.arrays[a[1]]
                    continue
                scope[p] = self.eval(a)
            else:
                scope[p] = _StrNum("")
        self.locals.append(scope)
        try:
            self.exec_stmt(fn[3])
            return _StrNum("")
        except _Return as r:
            return r.value
        finally:
            self.locals.pop()

    # -- built-in functions
    def _builtin(self, name, args):
        ev = lambda i: self.eval(args[i])
        if name == "length":
            if not args:
                return float(len(_to_str(self.get_field(0))))
            a = args[0]
            if a[0] == "VAR" and a[1] in self.arrays:
                return float(len(self.arrays[a[1]]))
            return float(len(_to_str(ev(0))))
        if name == "substr" and getattr(self, "flavour", "") == "gawk":
            # gawk's rule, which is not mawk's: start and length truncate
            # toward zero and a start below 1 is 1 with the length kept --
            # substr("hello", 0, 2) is "he", substr("abcdef", -2, 3) "abc",
            # substr("hello", 2.6, 1) "e" (gawk 5, measured).
            src = _to_str(ev(0))
            d_i = _to_num(ev(1))
            d_l = _to_num(ev(2)) if len(args) > 2 else float(len(src) + 1)
            if d_l != d_l or d_i != d_i:
                return ""
            d_i = max(1, int(d_i))
            d_l = int(min(d_l, len(src) + 1))
            if d_l <= 0 or d_i > len(src):
                return ""
            return src[d_i - 1:d_i - 1 + d_l]
        if name == "strftime":
            import time as _t
            fmt = _to_str(ev(0)) if args else "%a %b %e %H:%M:%S %Z %Y"
            ts = _to_num(ev(1)) if len(args) > 1 else _t.time()
            try:
                return _t.strftime(fmt, _t.gmtime(int(ts)))
            except (ValueError, OverflowError, OSError):
                return ""
        if name == "systime":
            import time as _t
            return float(int(_t.time()))
        if name == "mktime":
            import calendar as _c
            f = _to_str(ev(0)).split()
            try:
                v = [int(x) for x in f[:6]]
                if len(v) < 6:
                    return -1.0
                return float(_c.timegm((v[0], v[1], v[2], v[3], v[4], v[5],
                                        0, 0, 0)))
            except (ValueError, OverflowError):
                return -1.0
        if name == "strtonum":
            t = _to_str(ev(0)).strip()
            try:
                if t.lower().startswith("0x"):
                    return float(int(t, 16))
                if len(t) > 1 and t.startswith("0") and t.isdigit():
                    return float(int(t, 8))
            except ValueError:
                return 0.0
            return _to_num(_StrNum(t))
        if name in ("and", "or", "xor"):
            r = int(_to_num(ev(0)))
            for k in range(1, len(args)):
                b = int(_to_num(ev(k)))
                r = r & b if name == "and" else (r | b if name == "or"
                                                 else r ^ b)
            return float(r)
        if name in ("lshift", "rshift"):
            a0, b0 = int(_to_num(ev(0))), int(_to_num(ev(1)))
            return float((a0 << b0) & 0xFFFFFFFFFFFFFFFF if name == "lshift"
                         else a0 >> b0)
        if name == "compl":
            return float(~int(_to_num(ev(0))) & 0x1FFFFFFFFFFFFF)
        if name == "gensub":
            pat = args[0]
            rx = _ere(pat[1]) if pat[0] == "REGEX" else _ere(_to_str(ev(0)))
            repl = _to_str(ev(1))
            how = _to_str(ev(2))
            target = _to_str(ev(3)) if len(args) > 3 \
                else _to_str(self.get_field(0))
            glob = how[:1] in ("g", "G")
            nth = 0 if glob else max(1, int(_to_num(_StrNum(how)) or 1))

            def _rep(m):
                out, k = [], 0
                while k < len(repl):
                    ch = repl[k]
                    if ch == "\\" and k + 1 < len(repl):
                        nx = repl[k + 1]
                        if nx.isdigit():
                            out.append(m.group(int(nx)) or ""
                                       if int(nx) <= (rx.groups or 0)
                                       else "")
                            k += 2
                            continue
                        if nx == "&":
                            out.append("&")
                            k += 2
                            continue
                        out.append(nx)
                        k += 2
                        continue
                    out.append(m.group(0) if ch == "&" else ch)
                    k += 1
                return "".join(out)
            if glob:
                return rx.sub(_rep, target)
            cnt = [0]

            def _one(m):
                cnt[0] += 1
                return _rep(m) if cnt[0] == nth else m.group(0)
            return rx.sub(_one, target)
        if name == "substr":
            # mawk's exact rule, mapped out against the real thing rather than
            # assumed: the start truncates toward zero (2.6 -> 2, not 3), and a
            # start below 1 clamps to 1 while *lengthening* the result by the
            # shortfall -- substr("abcdef", -2, 3) is "abcde", five characters
            # from a request for three.
            src = _to_str(ev(0))
            start = int(_to_num(ev(1)))
            lo = max(1, start)
            if len(args) > 2:
                ln = int(_to_num(ev(2))) - min(0, start)
                if ln <= 0:
                    return ""
                return src[lo - 1:lo - 1 + ln]
            return src[lo - 1:]
        if name == "index":
            return float(_to_str(ev(0)).find(_to_str(ev(1))) + 1)
        if name == "toupper":
            return _to_str(ev(0)).upper()
        if name == "tolower":
            return _to_str(ev(0)).lower()
        if name == "sprintf":
            return _awk_sprintf(_to_str(ev(0)),
                                [self.eval(a) for a in args[1:]])
        if name == "int":
            n = _to_num(ev(0))
            return float(int(n))
        if name in ("sin", "cos", "exp", "log", "sqrt"):
            n = _to_num(ev(0))
            try:
                return float({"sin": math.sin, "cos": math.cos,
                              "exp": math.exp, "log": math.log,
                              "sqrt": math.sqrt}[name](n))
            except (ValueError, OverflowError):
                return float("nan") if name in ("log", "sqrt") else float("inf")
        if name == "atan2":
            return math.atan2(_to_num(ev(0)), _to_num(ev(1)))
        if name == "rand":
            import random as _r
            return _r.random()
        if name == "srand":
            import random as _r
            prev = getattr(self, "_seed", 0.0)
            seed = _to_num(ev(0)) if args else 0.0
            self._seed = seed
            _r.seed(seed)
            return prev
        if name == "match":
            text = _to_str(ev(0))
            pat = args[1]
            rx = _ere(pat[1]) if pat[0] == "REGEX" else _ere(_to_str(ev(1)))
            m = rx.search(text)
            if m:
                self.globals["RSTART"] = float(m.start() + 1)
                self.globals["RLENGTH"] = float(m.end() - m.start())
                return float(m.start() + 1)
            self.globals["RSTART"] = 0.0
            self.globals["RLENGTH"] = -1.0
            return 0.0
        if name == "split":
            text = _to_str(ev(0))
            arr_node = args[1]
            if arr_node[0] != "VAR":
                raise _AwkRuntime("split: second argument must be an array")
            arr = self.array(arr_node[1])
            arr.clear()
            if len(args) > 2:
                pat = args[2]
                fs = pat[1] if pat[0] == "REGEX" else _to_str(ev(2))
            else:
                fs = _to_str(self.globals.get("FS", " "))
            if fs == " ":
                parts = text.split()
            elif len(fs) == 1:
                parts = text.split(fs) if text else []
            else:
                parts = _fs_split(fs, text) if text else []
            for i, part in enumerate(parts, 1):
                arr[str(i)] = _StrNum(part)
            return float(len(parts))
        if name in ("sub", "gsub"):
            pat = args[0]
            rx = _ere(pat[1]) if pat[0] == "REGEX" else _ere(_to_str(ev(0)))
            repl = _to_str(ev(1))
            target = args[2] if len(args) > 2 else ("FIELD", ("NUM", 0.0))
            src = _to_str(self._lvalue_get(target))

            def _expand(m):
                # & is the matched text; \& is a literal ampersand.
                out, i = [], 0
                while i < len(repl):
                    if repl[i] == "\\" and i + 1 < len(repl):
                        if repl[i + 1] == "&":
                            out.append("&")
                            i += 2
                            continue
                        if repl[i + 1] == "\\":
                            out.append("\\")
                            i += 2
                            continue
                        out.append(repl[i + 1])
                        i += 2
                        continue
                    if repl[i] == "&":
                        out.append(m.group())
                        i += 1
                        continue
                    out.append(repl[i])
                    i += 1
                return "".join(out)

            count = 1 if name == "sub" else 0
            new, n = rx.subn(_expand, src, count=count)
            if n:
                self._lvalue_set(target, new)
            return float(n)
        if name == "system":
            cmd = _to_str(ev(0)) if args else ""
            # Executing this is the one thing a honeypot must never do.
            if self.hooks is not None:
                self.hooks.system_blocked(cmd)
            return 0.0
        if name == "close":
            target = _to_str(self.eval(args[0])) if args else ""
            hit = False
            for table in ("_out_open", "_gl_files", "_gl_cmds"):
                t = self.__dict__.get(table)
                if t is not None and target in t:
                    (t.discard if isinstance(t, set) else t.pop)(target)
                    hit = True
            return 0.0 if hit else -1.0
        if name == "fflush":
            return 0.0
        raise _AwkRuntime("unknown function %s" % name)


class _AwkRuntime(Exception):
    pass


def _awk_sprintf(fmt, args):
    """awk's printf. Field widths are clamped: "%9999999d" is an allocation
    directive, and this runs on input we did not write."""
    fmt = re.sub(r"%([-+ #0]*)(\d{6,})", lambda m: "%%%s%d" % (m.group(1),
                                                               99999), fmt)
    spec = re.compile(r"%([-+ #0']*)(\*|\d*)(?:\.(\*|\d+))?"
                      r"([diouxXeEfFgGaAcs%])")
    out, pos, pool = [], 0, list(args)

    def nxt():
        return pool.pop(0) if pool else _StrNum("")

    while True:
        m = spec.search(fmt, pos)
        if not m:
            out.append(_unescape(fmt[pos:]))
            break
        out.append(_unescape(fmt[pos:m.start()]))
        flags, width, prec, conv = m.groups()
        if width == "*":
            width = str(int(_to_num(nxt())))
        if prec == "*":
            prec = str(int(_to_num(nxt())))
        if conv == "%":
            out.append("%")
            pos = m.end()
            continue
        val = nxt()
        # An infinity or a NaN is not converted: gawk prints "+inf" for
        # %d, %s and %g alike. We printed 0 for %d -- a finite, wrong,
        # plausible number where the real one shouts -- and bare "inf"
        # for %g.
        _fv = _to_num(val) if conv in "diouxXeEfFgGaA" else None
        if _fv is not None and (_fv != _fv or _fv in (float("inf"),
                                                      float("-inf"))):
            txt = _num_str(_fv)
            if width:
                w = int(width)
                txt = txt.ljust(w) if "-" in flags else txt.rjust(w)
            out.append(txt)
            pos = m.end()
            continue
        try:
            if conv in "di":
                txt = "%d" % int(_to_num(val))
            elif conv in "ouxX":
                iv = int(_to_num(val))
                txt = ("%" + conv) % (iv & 0xFFFFFFFFFFFFFFFF if iv < 0 else iv)
            elif conv in "eEfFgGaA":
                p = int(prec) if prec not in (None, "") else 6
                txt = ("%." + str(p) + conv) % _to_num(val)
            elif conv == "c":
                if isinstance(val, float):
                    txt = chr(int(val) & 0xFF)
                else:
                    sv = _to_str(val)
                    txt = sv[0] if sv else ""
            else:
                txt = _to_str(val)
                if prec not in (None, ""):
                    txt = txt[:int(prec)]
        except (ValueError, OverflowError):
            txt = "0"
        if "+" in flags and conv in "diouxXeEfFgG" and not txt.startswith("-"):
            txt = "+" + txt
        if width:
            w = int(width)
            if "-" in flags:
                txt = txt.ljust(w)
            elif "0" in flags and conv != "s":
                sign = ""
                if txt[:1] in "+-":
                    sign, txt = txt[0], txt[1:]
                txt = sign + txt.rjust(w - len(sign), "0")
            else:
                txt = txt.rjust(w)
        out.append(txt)
        pos = m.end()
    return "".join(out)


def _unescape(text):
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            c = text[i + 1]
            simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"',
                      "a": "\a", "b": "\b", "f": "\f", "v": "\v", "/": "/"}
            if c in simple:
                out.append(simple[c])
                i += 2
                continue
            m = re.match(r"[0-7]{1,3}", text[i + 1:])
            if m:
                out.append(chr(int(m.group(), 8) & 0xFF))
                i += 1 + len(m.group())
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _undefined_funcs(ast):
    """Names called as functions that the program never defines."""
    defined = {i[1] for i in ast if i[0] == "FUNC"}
    found, seen, stack = [], set(), [ast]
    while stack:
        node = stack.pop()
        if not isinstance(node, (list, tuple)):
            continue
        if len(node) > 1 and node[0] == "USERCALL" \
                and isinstance(node[1], str) \
                and node[1] not in defined and node[1] not in seen:
            seen.add(node[1])
            found.append(node[1])
        stack.extend(x for x in node if isinstance(x, (list, tuple)))
    # mawk reports these in symbol-table order; measured, two undefined
    # names came back alphabetically, which is what this reproduces.
    return sorted(found)


def _gawk_where(src, off):
    """(line number, that line's text, column) of an offset, as gawk
    names a syntax error's place."""
    off = max(0, min(off, len(src)))
    ln = src.count("\n", 0, off) + 1
    bol = src.rfind("\n", 0, off) + 1
    eol = src.find("\n", off)
    if off == len(src) and src.endswith("\n") and ln > 1:
        # At the very end, gawk points past the last line it read.
        ln -= 1
        bol = src.rfind("\n", 0, len(src) - 1) + 1
        eol = len(src) - 1
    text = src[bol:eol if eol >= 0 else len(src)]
    return ln, text, off - bol


def _gawk_const_div0(ast):
    """`1/0` with both sides literal: gawk folds it while parsing and says
    "error:" (exit 1) before anything runs."""
    stack = [ast]
    while stack:
        node = stack.pop()
        if isinstance(node, tuple) and len(node) == 4 and node[0] == "BIN" \
                and node[1] in ("/", "%") and \
                isinstance(node[2], tuple) and node[2][:1] == ("NUM",) and \
                isinstance(node[3], tuple) and node[3][:1] == ("NUM",) and \
                not _to_num(node[3][1]):
            return node[1]
        if isinstance(node, (list, tuple)):
            stack.extend(x for x in node if isinstance(x, (list, tuple)))
    return None


def run_awk(prog_text, records, fs=None, hooks=None, assigns=None,
            env=None, raw=None, flavour="mawk", progname="awk",
            srcname=None):
    """(stdout, stderr, exit_code). Raises nothing; syntax errors come back as
    stderr plus exit 2, which is what awk does -- never a passthrough.

    flavour is which awk the box's /usr/bin/awk is. mawk is what this was
    written against; trixie with mariadb-server installed has gawk there
    (mariadb-server Depends: gawk, refdiff batch 35), and gawk words its
    errors differently: `awk: cmd. line:1:` and the line with a caret."""
    _warns = []
    gawk = flavour == "gawk"
    where = srcname or "cmd. line"
    _toks = None
    _p = None
    try:
        _toks = _lex(prog_text, _warns, flavour,
                     "%s: " % progname)
        _p = _Parser(_toks)
        ast = _p.program()
    except AwkSyntaxError as exc:
        if not gawk:
            return "", "awk: syntax error: %s\n" % exc, 2
        if _p is not None:
            k = min(_p.i, len(_toks) - 1)
            off, tk = _toks.pos[k], _toks[k]
            msg = ("unexpected newline or end of string"
                   if tk[0] in ("EOF", "NEWLINE") else "syntax error")
        else:
            off = getattr(exc, "pos", 0)
            txt = str(exc)
            msg = ("unterminated string" if "string" in txt else
                   "unterminated regexp" if "regex" in txt else
                   "invalid char '%s' in expression" % prog_text[off:off + 1]
                   if "character" in txt else "syntax error")
        ln, text, col = _gawk_where(prog_text, off)
        return "", ("%s%s: %s:%d: %s\n%s: %s:%d: %s^ %s\n"
                    % ("".join(_warns), progname, where, ln, text, progname,
                       where, ln, " " * col, msg)), 1
    except _AwkTooBig:
        return "", "awk: out of memory\n", 2
    except RecursionError:
        return "", "awk: program too deeply nested\n", 2
    # An undefined function is fatal before anything runs, so a program with
    # one produces no output at all: mawk prints nothing for
    # `awk 'BEGIN{print "hi"} {print foo()}'`. This used to be a runtime
    # error, which meant BEGIN had already printed by the time it fired, and
    # the message was worded "calling undefined function foo" -- gawk-ish,
    # and not what a box running mawk 1.3.4 says. mawk notices at EOF and
    # names the line its counter has reached by then, which is one past the
    # newlines it consumed: a one-line program reports line 2, and the same
    # program with a trailing newline reports line 3 (measured -- so this
    # counts newlines and must not strip a trailing one).
    _undef = _undefined_funcs(ast)
    if _undef and gawk:
        return "", ("%s%s: %s:1: fatal: function `%s' not defined\n"
                    % ("".join(_warns), progname, where, _undef[0])), 2
    if gawk:
        _dz = _gawk_const_div0(ast)
        if _dz:
            return "", ("%s%s: %s:1: error: division by zero attempted%s\n"
                        % ("".join(_warns), progname, where,
                           " in `%'" if _dz == "%" else "")), 1
    if _undef:
        line = prog_text.count("\n") + 2
        return "", "".join(
            "awk: line %d: function %s never defined\n" % (line, nm)
            for nm in _undef), 2
    interp = Interp(ast, argv_fs=fs, hooks=hooks, assigns=assigns, env=env)
    interp.flavour = flavour
    _prev, _CUR[0] = _CUR[0], interp
    try:
        interp.run(records, raw=raw)
    except AwkSpin:
        # rc None: still running, as far as anyone watching can tell.
        return "".join(interp.out), "".join(_warns), None
    except _AwkRuntime as exc:
        if gawk:
            m = str(exc)
            m = {"division by zero": "division by zero attempted",
                 "division by zero in %": "division by zero attempted in `%'"
                 }.get(m, m)
            fnr = int(_to_num(interp.globals.get("FNR", 0)))
            ctx = ("(FILENAME=%s FNR=%d) "
                   % (_to_str(interp.globals.get("FILENAME")) or "-", fnr)
                   if fnr else "")
            return ("".join(interp.out), "".join(_warns) +
                    "%s: %s:1: %sfatal: %s\n" % (progname, where, ctx, m), 2)
        return ("".join(interp.out),
                "".join(_warns) + "awk: %s\n" % exc, 2)
    except RecursionError:
        return ("".join(interp.out),
                "".join(_warns) + "awk: call nesting too deep\n", 2)
    finally:
        _CUR[0] = _prev
    return ("".join(interp.out), "".join(_warns) + "".join(interp.err),
            interp.exit_code)
