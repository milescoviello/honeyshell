"""Attacker-chosen names, made safe to put in a log line.

A username comes straight off the wire. Rendered as-is, one containing a TAB
or a newline forged extra fields in sshdlog's TSV rows (which the intel
classifier reads) and fake rows in `last` and auth.log -- and those are
rendered for every LATER visitor, so one login could rewrite the history the
next thousand see. An attacker can even make such a name an accepted one:
`useradd` in their own session, then log in with it.

OpenSSH has the same problem and the same answer: sshd passes every log
message through strnvis(3) with VIS_CSTYLE|VIS_NL|VIS_TAB|VIS_OCTAL, so a
TAB is logged as `\\t`, a newline as `\\n`, a backslash as `\\\\`, and any other
byte outside printable ASCII as a three-digit octal escape. vis() is that,
applied once where a name enters the event log, so every renderer downstream
inherits an honest single-line value and the real sshd's own spelling.

clean() is the renderers' second line of defence: it escapes control
characters only, so it is idempotent on vis() output (which has none) and
still neutralises events captured before vis() existed.
"""

CAP = 128            # bytes of escaped text kept; sshd logs ~1 KB, we need less

_CSTYLE = {0x00: "\\0", 0x07: "\\a", 0x08: "\\b", 0x09: "\\t", 0x0a: "\\n",
           0x0b: "\\v", 0x0c: "\\f", 0x0d: "\\r", 0x5c: "\\\\"}


def vis(name, cap=CAP):
    """`name` as sshd would log it: one line, printable ASCII, capped."""
    if name is None:
        return ""
    if isinstance(name, str):
        raw = name.encode("utf-8", "surrogateescape")
    elif isinstance(name, (bytes, bytearray)):
        raw = bytes(name)
    else:
        raw = str(name).encode("utf-8", "replace")
    out = []
    size = 0
    for b in raw:
        piece = _CSTYLE.get(b) or (chr(b) if 0x20 <= b < 0x7f
                                   else "\\%03o" % b)
        if size + len(piece) > cap:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


_CONTROL = set(range(0x00, 0x20)) | {0x7f} | set(range(0x80, 0xa0)) \
    | {0x2028, 0x2029}


def clean(text, cap=CAP * 2):
    """Control characters in `text` escaped, nothing else touched.
    Idempotent on vis() output; a safety net for renderers."""
    if text is None:
        return ""
    text = str(text)
    if not any(ord(c) in _CONTROL for c in text):
        return text[:cap]
    out = []
    for c in text:
        o = ord(c)
        if o in _CONTROL:
            out.append(_CSTYLE.get(o) if o < 0x80 and o in _CSTYLE
                       else ("\\%03o" % o if o < 0x100 else "\\u%04x" % o))
        else:
            out.append(c)
    return "".join(out)[:cap]
