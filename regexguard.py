"""Refuse the regex shapes that backtrack forever, before they are compiled.

Every pattern an attacker types -- grep, sed, awk, [[ =~ ]], find -regex,
python3 -c "import re" -- ends up in Python's C `re`. That engine backtracks,
and a 40-byte line against `^(a+)+c$` does not come back. Worse than slow:
the match loop holds the GIL, so every other thread in honeypot-ssh stops
with it. All sessions go dark, the process is alive so systemd never restarts
it, and nothing can interrupt or time out a C-level match from Python.

So the only place to stop it is compile time. This parses the pattern with
the stdlib's own regex parser (it builds a tree and matches nothing) and
looks for the shapes behind catastrophic backtracking:

  - a variable-length quantifier inside an unbounded quantified group:
    (a+)+  (a*)*  (\\w+\\s?)+$  (a+)*b$  ((ab)*c)*
  - an alternation inside an unbounded quantified group whose branches can
    start with the same character:  (a|aa)+  (a|ab)*  (.|x)+

The real tools are not in danger from these: mawk, GNU grep and GNU sed run
them on automata and answer at once. So refusing is a small tell, chosen over
a frozen honeypot. Each caller words the refusal the way its own tool words a
bad regex.

Conservative on purpose: (foo|bar)+, (ab)+, \\d+, [a-z]+@, a{2}... all pass.
A false positive costs one attacker one error message; a false negative costs
every session on the box.
"""

try:                                    # 3.11+
    import re._parser as _parse
    import re._constants as _c
except ImportError:                     # pragma: no cover - older pythons
    import sre_parse as _parse
    import sre_constants as _c

_MAXREPEAT = _c.MAXREPEAT
_REPEATS = (_c.MAX_REPEAT, _c.MIN_REPEAT)
_POSSESSIVE = getattr(_c, "POSSESSIVE_REPEAT", None)
_ATOMIC = getattr(_c, "ATOMIC_GROUP", None)

_DIGITS = frozenset(range(48, 58))
_WORD = frozenset(list(range(48, 58)) + list(range(65, 91))
                  + list(range(97, 123)) + [95])
_SPACE = frozenset((9, 10, 11, 12, 13, 32))
_ANYCH = None                           # "could be any character"
_CATS = {
    _c.CATEGORY_DIGIT: _DIGITS, _c.CATEGORY_WORD: _WORD,
    _c.CATEGORY_SPACE: _SPACE,
}


def _firsts(items):
    """Characters the sequence `items` can start with: a frozenset of code
    points, _ANYCH for "anything", or frozenset() when it can be empty."""
    for op, av in items:
        if op is _c.LITERAL:
            return frozenset((av,))
        if op in (_c.AT,):
            continue                    # anchors match no character
        if op is _c.SUBPATTERN:
            return _firsts(av[-1])
        if op is _c.BRANCH:
            out = set()
            for alt in av[1]:
                f = _firsts(alt)
                if f is _ANYCH:
                    return _ANYCH
                out |= f
            return frozenset(out)
        if op in _REPEATS or op is _POSSESSIVE:
            lo, _hi, sub = av
            f = _firsts(sub)
            if lo == 0:
                return _ANYCH           # can be skipped: too fiddly, assume overlap
            return f
        if op is _c.IN:
            chars = set()
            for iop, iav in av:
                if iop is _c.NEGATE:
                    return _ANYCH
                if iop is _c.LITERAL:
                    chars.add(iav)
                elif iop is _c.RANGE:
                    lo, hi = iav
                    if hi - lo > 512:
                        return _ANYCH
                    chars.update(range(lo, hi + 1))
                elif iop is _c.CATEGORY and iav in _CATS:
                    chars |= _CATS[iav]
                else:
                    return _ANYCH
            return frozenset(chars)
        if op is _c.CATEGORY and av in _CATS:
            return _CATS[av]
        return _ANYCH                   # ANY, NOT_LITERAL, groupref, ...
    return frozenset()


def _overlaps(alts):
    seen = set()
    for alt in alts:
        f = _firsts(alt)
        if f is _ANYCH:
            return len(alts) > 1
        if not f:                       # an empty branch inside a loop
            return True
        if seen & f:
            return True
        seen |= f
    return False


def _any_overlap(items):
    """An overlapping alternation anywhere in `items`. The parser factors a
    shared prefix out of a branch -- (a|aa) becomes `a` then a branch of
    nothing-or-`a` -- so the branch is rarely at the top of the group."""
    for op, av in items:
        if op is _c.BRANCH:
            if _overlaps(av[1]):
                return True
            for alt in av[1]:
                if _any_overlap(alt):
                    return True
        elif op is _c.SUBPATTERN:
            if _any_overlap(av[-1]):
                return True
        elif op in _REPEATS:
            if _any_overlap(av[2]):
                return True
    return False


def _variable(op, av):
    lo, hi, _sub = av
    return lo != hi


def _scan(items, looped):
    """The first catastrophic construct in `items`, or None. `looped` is true
    inside an unbounded quantifier."""
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            if looped and _variable(op, av):
                return "nested quantifier"
            unbounded = hi == _MAXREPEAT or hi > 64
            if unbounded and _any_overlap(sub):
                return "overlapping alternation"
            hit = _scan(sub, looped or unbounded)
            if hit:
                return hit
        elif op is _POSSESSIVE or op is _ATOMIC:
            continue                    # never backtracks into itself
        elif op is _c.SUBPATTERN:
            hit = _scan(av[-1], looped)
            if hit:
                return hit
        elif op is _c.BRANCH:
            for alt in av[1]:
                hit = _scan(alt, looped)
                if hit:
                    return hit
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            hit = _scan(av[1], looped)
            if hit:
                return hit
        elif op is _c.GROUPREF_EXISTS:
            for alt in av[1:]:
                if alt:
                    hit = _scan(alt, looped)
                    if hit:
                        return hit
    return None


def catastrophic(pattern, flags=0):
    """Why `pattern` (Python syntax) would backtrack without bound, or None.
    A pattern the parser rejects is None too: compiling it will raise the
    ordinary error, which is the caller's business."""
    if isinstance(pattern, bytes):
        try:
            pattern = pattern.decode("latin-1")
        except Exception:                                      # noqa: BLE001
            return None
    if not isinstance(pattern, str):
        return None
    try:
        tree = _parse.parse(pattern, flags)
    except Exception:                                          # noqa: BLE001
        return None
    try:
        return _scan(list(tree), False)
    except RecursionError:
        return "nested quantifier"


def quantifier_pos(pattern):
    """Where real python would point for a "multiple repeat": the first
    quantifier that follows a closing parenthesis, else the last character."""
    if isinstance(pattern, bytes):
        pattern = pattern.decode("latin-1", "replace")
    for i in range(1, len(pattern)):
        if pattern[i] in "+*?{" and pattern[i - 1] == ")":
            return i
    return max(0, len(pattern) - 1)


def compile(pattern, flags=0):                  # noqa: A001 - mirrors re
    """re.compile, except a catastrophic shape raises re.error first --
    "multiple repeat", the error real python gives for `a**` -- so every
    caller's existing `except re.error` prints its own tool's bad-regex
    message instead of the process freezing."""
    import re
    if catastrophic(pattern, flags):
        raise re.error("multiple repeat", pattern, quantifier_pos(pattern))
    return re.compile(pattern, flags)


def search(pattern, string, flags=0):
    return compile(pattern, flags).search(string)


def fullmatch(pattern, string, flags=0):
    return compile(pattern, flags).fullmatch(string)
