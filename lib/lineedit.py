"""Readline-style line editing for the interactive shell.

bash on a pty runs readline, and an attacker's fingers expect it. The ssh
loop used to handle Enter, backspace and ctrl-c and nothing else, so every
arrow key was appended to the command line as literal bytes: pressing Up
printed ^[[A and then tried to run it. That is visible within seconds of
landing on a box.

Kept apart from the ssh layer on purpose. Inline in the socket loop it could
only be exercised by connecting to it; here a suite can push keystrokes in
and read the bytes that would go out, so every key can be checked without a
socket -- including the ones that only happen when a sequence is split
across two packets.

The history is not this object's own. It is handed the shell's list, so
what Up recalls and what `history` prints cannot drift apart.
"""

ESC = "\x1b"
FINALS = "ABCDEFHPQRSabcdfhpqrs~"


class LineEditor(object):
    """One line being typed. feed() returns bytes to send and any line."""

    def __init__(self, history=None, max_len=4096):
        self.buf = ""
        self.pos = 0
        self.history = history if history is not None else []
        self.hist_idx = None
        self.saved = ""
        self.pending = ""
        self.max_len = max_len
        self.done = False          # ctrl-d on an empty line
        # (line, pos) -> (word_start, [candidates]); the session supplies
        # it, because only the shell knows its PATH and its filesystem.
        self.completer = None
        self._tabbed = False       # the previous key was an ambiguous Tab
        self.search = None         # reverse-i-search state while active

    # -- helpers ---------------------------------------------------------
    def _redraw(self, old_len, prompt):
        """Repaint in place and leave the cursor at self.pos."""
        out = "\r" + prompt + self.buf
        pad = old_len - len(self.buf)
        if pad > 0:
            out += " " * pad
        back = len(self.buf) - self.pos + (pad if pad > 0 else 0)
        if back > 0:
            out += "\b" * back
        return out

    # -- completion ------------------------------------------------------
    def _complete(self, prompt):
        """Tab, as readline's complete: a unique match is filled in (with
        "/" after a directory and a space after anything else), several
        are extended to their common prefix, and when that adds nothing
        the bell rings -- and a second Tab lists them."""
        if self.completer is None:
            return "\a"
        try:
            start, cands = self.completer(self.buf, self.pos)
        except Exception:                                    # noqa: BLE001
            return "\a"
        word = self.buf[start:self.pos]
        if not cands:
            return "\a"
        if len(cands) == 1:
            fill = cands[0] + ("" if cands[0].endswith("/") else " ")
            return self._replace_word(start, fill, prompt)
        pre = cands[0]
        for c in cands[1:]:
            while not c.startswith(pre):
                pre = pre[:-1]
        if len(pre) > len(word):
            return self._replace_word(start, pre, prompt)
        if not self._tabbed:
            self._tabbed = True
            return "\a"
        self._tabbed = False
        names = [c.rstrip("/").rsplit("/", 1)[-1] + ("/" if c.endswith("/")
                                                      else "") for c in cands]
        width = max(len(n) for n in names) + 2
        per = max(1, 80 // width)
        rows = ["".join(n.ljust(width) for n in names[k:k + per]).rstrip()
                for k in range(0, len(names), per)]
        return ("\r\n" + "\r\n".join(rows) + "\r\n" + prompt + self.buf
                + "\b" * (len(self.buf) - self.pos))

    def _replace_word(self, start, fill, prompt):
        old = len(self.buf)
        self.buf = self.buf[:start] + fill + self.buf[self.pos:]
        self.pos = start + len(fill)
        return self._redraw(old, prompt)

    # -- reverse-i-search ---------------------------------------------------
    def _search_show(self):
        st = self.search
        match = self.buf if st["q"] else ""
        label = "(failed reverse-i-search)" if st["failed"] \
            else "(reverse-i-search)"
        line = "%s`%s': %s" % (label, st["q"], match)
        at = match.find(st["q"]) if st["q"] else 0
        back = len(match) - max(at, 0)
        return "\r\x1b[K" + line + ("\b" * back if back > 0 else "")

    def _search_find(self, start):
        st = self.search
        for k in range(start - 1, -1, -1):
            if st["q"] in self.history[k]:
                st["idx"], st["failed"] = k, False
                self.buf = self.history[k]
                self.pos = self.buf.find(st["q"])
                return
        st["failed"] = True

    def _search_key(self, ch, prompt, out):
        st = self.search
        if ch == "\x12":                       # again: the next older match
            if st["q"]:
                self._search_find(st["idx"])
            out.append(self._search_show())
            return None
        if ch in ("\x07", "\x03"):              # ctrl-g / ctrl-c: give up
            self.buf, self.pos = st["orig"]
            self.search = None
            out.append("\r\x1b[K" + prompt + self.buf
                       + "\b" * (len(self.buf) - self.pos))
            return "abort"
        if ch in ("\x7f", "\b"):
            st["q"] = st["q"][:-1]
            if st["q"]:
                self._search_find(len(self.history))
            else:
                self.buf, self.pos = st["orig"]
            out.append(self._search_show())
            return None
        if ch in ("\r", "\n"):
            self.search = None
            out.append("\r\x1b[K" + prompt + self.buf)
            return "accept"
        if ch == ESC or ch < " ":
            # Escape (or any other control key) ends the search and leaves
            # the match on the line to edit.
            self.search = None
            out.append("\r\x1b[K" + prompt + self.buf
                       + "\b" * (len(self.buf) - self.pos))
            return "edit"
        st["q"] += ch
        if (not st["failed"] and st["idx"] < len(self.history)
                and st["q"] in self.buf):
            self.pos = self.buf.find(st["q"])     # the match still matches
        else:
            self._search_find(min(st["idx"] + 1, len(self.history)))
        out.append(self._search_show())
        return None

    def _hist_up(self, prompt):
        if not self.history:
            return ""
        old = len(self.buf)
        if self.hist_idx is None:
            self.saved = self.buf
            self.hist_idx = len(self.history)
        if self.hist_idx <= 0:
            return ""
        self.hist_idx -= 1
        self.buf = self.history[self.hist_idx]
        self.pos = len(self.buf)
        return self._redraw(old, prompt)

    def _hist_down(self, prompt):
        if self.hist_idx is None:
            return ""
        old = len(self.buf)
        self.hist_idx += 1
        if self.hist_idx >= len(self.history):
            self.hist_idx = None
            self.buf = self.saved
        else:
            self.buf = self.history[self.hist_idx]
        self.pos = len(self.buf)
        return self._redraw(old, prompt)

    def _word_start(self):
        j = self.pos
        while j > 0 and self.buf[j - 1].isspace():
            j -= 1
        while j > 0 and not self.buf[j - 1].isspace():
            j -= 1
        return j

    def _word_end(self):
        j = self.pos
        n = len(self.buf)
        while j < n and self.buf[j].isspace():
            j += 1
        while j < n and not self.buf[j].isspace():
            j += 1
        return j

    # -- the escape sequences -------------------------------------------
    def _escape(self, rest, prompt):
        """(bytes out, consumed, incomplete). rest starts after the ESC."""
        if not rest:
            return "", 0, True
        if rest[0] == "b":                      # alt-b, word left
            self.pos = self._word_start()
            return self._redraw(len(self.buf), prompt), 1, False
        if rest[0] == "f":                      # alt-f, word right
            self.pos = self._word_end()
            return self._redraw(len(self.buf), prompt), 1, False
        if rest[0] not in ("[", "O"):
            return "", 1, False                 # lone ESC: bash ignores it
        i = 1
        params = ""
        while i < len(rest) and rest[i] not in FINALS:
            params += rest[i]
            i += 1
        if i >= len(rest):
            return "", 0, True                  # split across packets
        final = rest[i]
        consumed = i + 1
        old = len(self.buf)
        if final == "A":
            return self._hist_up(prompt), consumed, False
        if final == "B":
            return self._hist_down(prompt), consumed, False
        if final == "C":
            if self.pos < len(self.buf):
                self.pos += 1
                return "\x1b[C", consumed, False
            return "", consumed, False
        if final == "D":
            if self.pos > 0:
                self.pos -= 1
                return "\b", consumed, False
            return "", consumed, False
        if final in ("H",) or params == "1":
            self.pos = 0
            return self._redraw(old, prompt), consumed, False
        if final in ("F",) or params == "4":
            self.pos = len(self.buf)
            return self._redraw(old, prompt), consumed, False
        if final == "~" and params == "3":      # delete
            if self.pos < len(self.buf):
                self.buf = self.buf[:self.pos] + self.buf[self.pos + 1:]
                return self._redraw(old, prompt), consumed, False
            return "", consumed, False
        if final == "~" and params in ("200", "201"):
            return "", consumed, False          # bracketed paste markers
        return "", consumed, False

    # -- the main entry point -------------------------------------------
    def feed(self, text, prompt):
        """Consume keystrokes.

        Returns (out, lines): bytes to write to the channel, and any command
        lines the user completed with Enter.
        """
        out = []
        lines = []
        text = self.pending + text
        self.pending = ""
        i = 0
        while i < len(text):
            ch = text[i]
            if self.search is not None:
                i += 1
                done = self._search_key(ch, prompt, out)
                if done == "accept":
                    out.append("\r\n")
                    lines.append(self.buf)
                    self.buf, self.pos, self.hist_idx = "", 0, None
                elif done == "edit" and ch == ESC:
                    # the escape that ended the search is consumed; an
                    # arrow sequence behind it would follow as its own key
                    pass
                continue
            if ch != "\t":
                self._tabbed = False
            if ch == ESC:
                piece, consumed, incomplete = self._escape(text[i + 1:],
                                                           prompt)
                if incomplete:
                    self.pending = text[i:]
                    return "".join(out), lines
                out.append(piece)
                i += 1 + consumed
                continue
            i += 1
            if ch in ("\r", "\n"):
                out.append("\r\n")
                lines.append(self.buf)
                self.buf = ""
                self.pos = 0
                self.hist_idx = None
                self.saved = ""
            elif ch == "\x7f" or ch == "\b":
                if self.pos:
                    old = len(self.buf)
                    self.buf = self.buf[:self.pos - 1] + self.buf[self.pos:]
                    self.pos -= 1
                    out.append(self._redraw(old, prompt))
            elif ch == "\x03":                  # ctrl-c
                out.append("^C\r\n")
                self.buf = ""
                self.pos = 0
                self.hist_idx = None
                lines.append(None)              # caller reprints the prompt
            elif ch == "\x04" and self.buf:    # ctrl-d: delete-char
                if self.pos < len(self.buf):
                    old = len(self.buf)
                    self.buf = self.buf[:self.pos] + self.buf[self.pos + 1:]
                    out.append(self._redraw(old, prompt))
            elif ch == "\x12":                  # ctrl-r: reverse-i-search
                self.search = {"q": "", "orig": (self.buf, self.pos),
                               "idx": len(self.history), "failed": False}
                out.append(self._search_show())
            elif ch == "\x04":                  # ctrl-d
                if not self.buf:
                    self.done = True
                    # Whatever followed the ^D in this chunk has not been
                    # read yet, and returning here used to drop it on the
                    # floor. That was invisible while ^D always meant an
                    # immediate logout; once a command can consume the ^D
                    # as its end of input, the commands typed after it are
                    # real input and have to survive. Same slot the
                    # incomplete-escape case uses. Note the index: the
                    # loop advances i *before* dispatching on the
                    # character, so i is already past the ^D and slicing
                    # from i + 1 would eat the first byte after it.
                    self.pending = text[i:]
                    return "".join(out), lines
            elif ch == "\x01":                  # ctrl-a
                self.pos = 0
                out.append(self._redraw(len(self.buf), prompt))
            elif ch == "\x05":                  # ctrl-e
                self.pos = len(self.buf)
                out.append(self._redraw(len(self.buf), prompt))
            elif ch == "\x02":                  # ctrl-b
                if self.pos > 0:
                    self.pos -= 1
                    out.append("\b")
            elif ch == "\x06":                  # ctrl-f
                if self.pos < len(self.buf):
                    self.pos += 1
                    out.append("\x1b[C")
            elif ch == "\x15":                  # ctrl-u
                old = len(self.buf)
                self.buf = self.buf[self.pos:]
                self.pos = 0
                out.append(self._redraw(old, prompt))
            elif ch == "\x0b":                  # ctrl-k
                old = len(self.buf)
                self.buf = self.buf[:self.pos]
                out.append(self._redraw(old, prompt))
            elif ch == "\x17":                  # ctrl-w
                old = len(self.buf)
                j = self._word_start()
                self.buf = self.buf[:j] + self.buf[self.pos:]
                self.pos = j
                out.append(self._redraw(old, prompt))
            elif ch == "\x0c":                  # ctrl-l
                out.append("\x1b[H\x1b[2J" + prompt + self.buf)
                if self.pos < len(self.buf):
                    out.append("\b" * (len(self.buf) - self.pos))
            elif ch == "\x14":                  # ctrl-t: transpose
                if self.pos >= 2:
                    old = len(self.buf)
                    a, b = self.buf[self.pos - 2], self.buf[self.pos - 1]
                    self.buf = (self.buf[:self.pos - 2] + b + a
                                + self.buf[self.pos:])
                    out.append(self._redraw(old, prompt))
            elif ch == "\t":
                out.append(self._complete(prompt))
            elif ch >= " " and len(self.buf) >= self.max_len:
                out.append("\a")               # full: say so, as readline does
            elif ch >= " ":
                old = len(self.buf)
                self.buf = self.buf[:self.pos] + ch + self.buf[self.pos:]
                self.pos += 1
                if self.pos == len(self.buf):
                    out.append(ch)              # append: no repaint needed
                else:
                    out.append(self._redraw(old, prompt))
        return "".join(out), lines
