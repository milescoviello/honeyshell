"""Full-screen terminal applications: top, htop, btop.

The shell could only ever answer with a block of text, so `top` printed one
batch frame and returned to the prompt, and htop and btop did not exist at
all. On a pty that is immediately wrong: these take over the screen, repaint
on a timer and quit on a key.

An app here is a small object with three things:

    frame(cols, rows)   the screen contents, absolutely positioned
    key(ch)             False to quit
    interval            seconds between repaints

That shape is deliberate. It keeps every number in one place -- the app reads
the same process table, meminfo and loadavg that ps, free and uptime read, so
a box cannot say one thing in `ps` and another in `htop` -- and it makes the
layout testable without a socket, since a suite can call frame() directly.

Layout was measured, not invented: a real htop was captured through a pty
at a known geometry and its frame reconstructed through a VT parser. Where
the reference machine could not answer -- htop's meter arrangement for this
many CPUs -- the algorithm is implemented from htop's own rule (pack meters
into as many columns as the width allows) and that is called out rather
than passed off as measured.

The version here used to read 3.5.1 while dpkg, `htop --version` and the
seeded htoprc all said 3.4.1, which is also what the guest runs. Three
places said one thing and this said another.
"""

import time

from fakeshell import _threads_for

CSI = "\x1b["


def clear_home():
    return CSI + "H" + CSI + "2J"


def at(row, col):
    """Absolute cursor position, 1-based, as every one of these apps uses."""
    return "%s%d;%dH" % (CSI, row, col)


def alt_screen(on):
    return CSI + ("?1049h" if on else "?1049l")


def hide_cursor(on):
    return CSI + ("?25l" if on else "?25h")


def _bar(frac, width, fill="|"):
    """htop's meter body: `width` cells, `frac` of them filled."""
    frac = 0.0 if frac < 0 else (1.0 if frac > 1 else frac)
    n = int(frac * width + 0.5)
    return fill * n + " " * (width - n)


def _human_g(kb):
    """htop's memory figures: G with one decimal, M below a gigabyte."""
    mb = kb / 1024.0
    if mb >= 1024:
        return "%.1fG" % (mb / 1024.0)
    return "%.0fM" % mb


class TuiApp(object):
    """Base: an app that owns the screen until it is told to stop."""

    interval = 1.5
    uses_alt_screen = True
    name = "tui"

    def __init__(self, shell):
        self.shell = shell
        self.started = time.time()
        self.quit = False

    # -- data, read from the same places the plain commands read ---------
    def procs(self):
        try:
            return list(self.shell._all_procs())
        except Exception:                                      # noqa: BLE001
            return []

    def meminfo(self):
        """The live /proc/meminfo, not the table the box was built from.

        This returned dict(MEMINFO_KB) -- the static seed. Once meminfo
        started being generated per read and walking, htop and btop were
        drawing the numbers the persona was defined with while `free`,
        `top` and `cat /proc/meminfo` reported the current ones. btop's
        Used is MemTotal - MemAvailable by definition, and it printed
        57.0G against a meminfo whose own answer was 54.9G.
        """
        try:
            import fakeshell
            raw = None
            try:
                raw = self.shell.fs._dynamic("/proc/meminfo")
            except Exception:                                  # noqa: BLE001
                raw = None
            if raw is None:
                raw = self.shell.fs.read("/proc/meminfo")
            if raw:
                out = {}
                for line in raw.decode("latin-1").splitlines():
                    k, _, v = line.partition(":")
                    v = v.strip().split()
                    if v:
                        try:
                            out[k] = int(v[0])
                        except ValueError:
                            pass
                if out:
                    return out
            return dict(fakeshell.MEMINFO_KB)
        except Exception:                                      # noqa: BLE001
            return {}

    def loadavg(self):
        try:
            txt = (self.shell.fs.read("/proc/loadavg") or b"").decode()
            f = txt.split()
            return (float(f[0]), float(f[1]), float(f[2]))
        except Exception:                                      # noqa: BLE001
            return (0.0, 0.0, 0.0)

    def uptime_s(self):
        try:
            txt = (self.shell.fs.read("/proc/uptime") or b"").decode()
            return float(txt.split()[0])
        except Exception:                                      # noqa: BLE001
            return 0.0

    def ncpu(self):
        try:
            import fakeshell
            return fakeshell.NCPU
        except Exception:                                      # noqa: BLE001
            return 1

    # -- behaviour --------------------------------------------------------
    def key(self, ch):
        """Return False to quit. q and F10 quit every one of these."""
        if ch in ("q", "Q", "\x03"):
            return False
        return True

    def frame(self, cols, rows):
        raise NotImplementedError


class Htop(TuiApp):
    """htop 3.4.1, the version dpkg and `htop --version` both state.

    Header is a grid of per-CPU meters, then Mem and Swp bars on the left
    with Tasks / Load average / Uptime beside them; then the process table;
    then the function-key bar. Measured from a real htop captured through a
    pty and replayed into a VT parser.

    The meter grid packs into as many columns as the width allows, which is
    htop's own rule. On this persona that is NCPU meters -- 64 -- and the
    arrangement follows the algorithm rather than an observation, which is
    called out as such. It said 192 here, from an earlier persona; a stale
    CPU count in a comment is what led tuitest to assert the averaged
    meter long after the box stopped being a machine htop would average.
    """

    interval = 1.5
    name = "htop"
    CELL = 12                     # width of one CPU meter cell

    FKEYS = (("1", "Help"), ("2", "Setup"), ("3", "Search"), ("4", "Filter"),
             ("5", "Tree"), ("6", "SortBy"), ("7", "Nice -"), ("8", "Nice +"),
             ("9", "Kill"), ("10", "Quit"))

    def __init__(self, shell):
        TuiApp.__init__(self, shell)
        self.sort_key = "CPU%"
        self.scroll = 0

    def key(self, ch):
        if ch in ("q", "Q"):
            return False
        if ch == "\x03":
            return False
        return True

    # -- pieces -----------------------------------------------------------
    def htoprc(self):
        """The operator's htop config, which decides the meter layout.

        This used to say the shipped config selects the averaged CPU meter
        "because nobody running a 192-thread box leaves the per-core meters
        on". That was true of a 192-CPU persona -- htop collapses to one
        bar above 128 -- and this box is 64. The real htop 3.4.1, run
        against this box's own export, writes column_meters_0=LeftCPUs8:
        per-core, split across both header columns.

        Left uncorrected it was worse than merely stale, because it stated
        the opposite of what the config now does and would talk the next
        reader into reverting it. Delete the file and the display still
        falls back to every core, which is what htop does below 128.
        """
        for path in ("/root/.config/htop/htoprc",
                     "%s/.config/htop/htoprc" % (self.shell.vars.get("HOME")
                                                 or "/root")):
            try:
                data = self.shell.fs.read(path)
            except Exception:                                  # noqa: BLE001
                data = None
            if data:
                return data.decode("latin-1", "replace")
        return ""

    def averaged(self):
        rc = self.htoprc()
        # htop 3.4.1 writes column_meters_0 / column_meters_1; left_meters
        # is the 2.x name and this binary never emits it. Reading only the
        # old key meant the answer came from a line that is no longer in
        # the file, and the fallback -- False -- was never reached because
        # the seeded config still carried the 2.x key.
        #
        # Any of AllCPUs, LeftCPUs*, RightCPUs* means per-core meters. A
        # bare "CPU" is the single averaged bar htop uses above 128 cores.
        for key in ("column_meters_0", "column_meters_1", "left_meters",
                    "right_meters"):
            for line in rc.splitlines():
                if line.startswith(key + "="):
                    names = line.split("=", 1)[1]
                    if "CPUs" in names:
                        return False      # AllCPUs / LeftCPUs8 / RightCPUs8
                    if "CPU" in names.split():
                        return True       # the bare averaged meter
        # No config at all. htop does not default to the average -- it
        # chooses from the CPU count, and only collapses to one bar above
        # 128, where per-core meters would leave no room for processes.
        # Returning True here was my error: it made a box with no htoprc
        # draw one Avg bar on 64 cores, which is the very thing the
        # seeded config was just fixed to stop doing.
        return self.ncpu() > 128

    def cpu_meters(self, cols):
        n = self.ncpu()
        if self.averaged():
            t = int(time.time() / self.interval)
            pcts = [self.shell_cpu_pct(i, t) for i in range(n)]
            avg = sum(pcts) / len(pcts) if pcts else 0.0
            width = 36
            txt = "%5.1f%%" % avg
            return ["  Avg[%s%s]" % (_bar(avg / 100.0, width - len(txt)), txt)]
        per = max(1, (cols - 1) // self.CELL)
        rows = (n + per - 1) // per
        # Deterministic but alive: a box that reports the same load on every
        # repaint is as wrong as one that reports none.
        t = int(time.time() / self.interval)
        out = []
        for r in range(rows):
            line = ""
            for c in range(per):
                i = r + c * rows           # htop fills column-major
                if i >= n:
                    continue
                pct = self.shell_cpu_pct(i, t)
                inner = 7
                barw = inner - 6
                txt = "%5.1f%%" % pct
                line += "%3d[%s%s]" % (i, _bar(pct / 100.0, barw), txt)
            out.append(line)
        return out

    def shell_cpu_pct(self, idx, tick):
        """Per-CPU busy percentage, from the workload the box is running."""
        busy = getattr(self.shell, "_tui_busy_cpus", None)
        if busy is None:
            busy = {}
        if idx in busy:
            return busy[idx]
        # Idle cores are not perfectly still on a real box.
        return ((idx * 7 + tick * 13) % 23) / 10.0

    def mem_lines(self, cols):
        mi = self.meminfo()
        total = mi.get("MemTotal", 1)
        free = mi.get("MemFree", 0)
        cached = mi.get("Cached", 0) + mi.get("SReclaimable", 0)
        used = total - free - cached - mi.get("Buffers", 0)
        swt = mi.get("SwapTotal", 0)
        swu = swt - mi.get("SwapFree", 0)
        width = 36
        label = "%s/%s" % (_human_g(used), _human_g(total))
        bar = _bar(float(used) / total if total else 0, width - len(label))
        mem = "  Mem[%s%s]" % (bar, label)
        if swt:
            slabel = "%s/%s" % (_human_g(swu), _human_g(swt))
            sbar = _bar(float(swu) / swt, width - len(slabel))
            swp = "  Swp[%s%s]" % (sbar, slabel)
        else:
            swp = "  Swp[%s]" % ("0K/0K".rjust(width))
        return mem, swp

    def summary(self):
        procs = self.procs()
        tasks = len(procs)
        kthr = len([p for p in procs if str(p[10]).startswith("[")])
        running = len([p for p in procs if str(p[7]).startswith("R")]) or 1
        la = self.loadavg()
        up = int(self.uptime_s())
        days, rem = divmod(up, 86400)
        hh, rem = divmod(rem, 3600)
        mm, ss = divmod(rem, 60)
        clock = "%02d:%02d:%02d" % (hh, mm, ss)
        if days:
            clock = "%d day%s, %s" % (days, "" if days == 1 else "s", clock)
        # `tasks` was passed twice, so the thread count was the process
        # count by construction and the two could never differ -- while a
        # real htop never shows them equal. Measured against htop 3.3.0 on
        # a live box, three paired samples, all three identical:
        #
        #     htop   Tasks: 377, 1656 thr, 329 kthr
        #     /proc  706 processes, 2363 threads, 371 userland, 335 kernel
        #
        #     total threads - total processes = 1657   (htop said 1656)
        #     userland threads - userland procs = 1641
        #
        # So `thr` is the count of threads that are not a process's main
        # thread, and `Tasks` is userland processes only -- 377 against 371
        # userland, not against 706 total. Ours counted every process,
        # kernel threads included, which is why Tasks and kthr sat at 488
        # and 462 with only 26 userland processes between them.
        userland = [p for p in procs if not str(p[10]).startswith("[")]
        threads = 0
        for p in procs:
            try:
                threads += _threads_for(p[1], p[10])
            except Exception:                                  # noqa: BLE001
                threads += 1
        nonmain = max(0, threads - len(procs))
        return ["Tasks: %d, %d thr, %d kthr; %d running"
                % (len(userland), nonmain, kthr, running),
                "Load average: %.2f %.2f %.2f" % la,
                "Uptime: %s" % clock]

    def hide_kernel_threads(self):
        for line in self.htoprc().splitlines():
            if line.startswith("hide_kernel_threads="):
                return line.split("=", 1)[1].strip() == "1"
        return False

    def proc_rows(self, want):
        rows = []
        hide_k = self.hide_kernel_threads()
        for user, pid, cpu, mem, vsz, rss, _tty, stat, _st, tm, cmd in \
                self.procs():
            kern = str(cmd).startswith("[")
            # The config asked for them to be hidden. Showing them anyway
            # is the config and the screen disagreeing about one setting.
            if kern and hide_k:
                continue
            pri, ni = ("RT", 0) if kern else (20, 0)
            shr = 0 if kern else max(0, int(rss) // 3)
            rows.append((float(cpu), "%7s %-10s %3s %3d %5s %5s %5s %s "
                                     "%5.1f %4.1f %9s %s"
                         % (pid, str(user)[:10], pri, ni,
                            _htop_size(vsz), _htop_size(rss),
                            _htop_size(shr), str(stat)[:1],
                            float(cpu), float(mem), tm, cmd)))
        rows.sort(key=lambda r: -r[0])
        return [r[1] for r in rows[:want]]

    #: The colours the real htop uses, taken from its own output rather
    #: than chosen. Counted over a captured frame from the guest's own
    #: htop 3.4.1, with the text each escape preceded:
    #:
    #:     \x1b[46m  x12  "CPU%<", "Help", "Setup"   header row, F-key labels
    #:     \x1b[42m  x5   "[", "Main"                the tab bar
    #:     \x1b[36m  x45  "Tasks:", counts           summary labels
    #:     \x1b[90m  x43  "73 kthr", "93G", "root"   dimmed secondary values
    #:     \x1b[32m  x7   "||||||||||"               meter bars at low load
    #:     \x1b[0;1m x50  "["                        meter brackets
    #:
    #: The frame emitted two escapes for the whole screen against the real
    #: binary's 164, so an attacker who ran `ssh web01 htop` got a
    #: colourless htop. Only this path is affected: on a terminal realtui
    #: runs the real binary.
    _HDR = "\x1b[0;30;46m"       # black on cyan, the reverse-video header
    _TAB = "\x1b[0;30;42m"       # black on green, the [Main] tab
    _LBL = "\x1b[36m"            # cyan, summary labels
    _DIM = "\x1b[90m"            # grey, secondary values
    _BAR = "\x1b[32m"            # green, meter fill
    _BRK = "\x1b[0;1m"           # bold, meter brackets
    _OFF = "\x1b[0m"

    def _colour_meter(self, text):
        """Bracket bold, fill green, the rest left alone."""
        out = []
        for ch in text:
            if ch == "[":
                out.append(self._BRK + ch + self._OFF + self._BAR)
            elif ch == "]":
                out.append(self._OFF + self._BRK + ch + self._OFF)
            else:
                out.append(ch)
        return "".join(out)

    def _colour_summary(self, text):
        """htop dims the label and leaves the number: "Tasks:" cyan, the
        counts after it grey."""
        for lab in ("Tasks:", "Load average:", "Uptime:"):
            if lab in text:
                head, _, rest = text.partition(lab)
                return head + self._LBL + lab + self._OFF + self._DIM + \
                    rest + self._OFF
        return text

    def frame(self, cols, rows):
        out = [clear_home()]
        meters = self.cpu_meters(cols)
        line = 1
        for m in meters:
            out.append(at(line, 1) + self._colour_meter(m[:cols]))
            line += 1
        mem, swp = self.mem_lines(cols)
        summ = self.summary()
        for i, left in enumerate((mem, swp, "")):
            right = summ[i] if i < len(summ) else ""
            pad = max(1, 50 - len(left))
            body = (left + " " * pad + right)[:cols]
            # Meter first, then summary. The other way round, the
            # summary's own escapes are already in the string and
            # _colour_meter wraps the "[" inside "\x1b[36m", corrupting
            # the sequence -- which showed up as htop no longer printing
            # a load average at all.
            out.append(at(line, 1) + self._colour_summary(
                self._colour_meter(body)))
            line += 1
        line += 1
        out.append(at(line, 1) + "  " + self._TAB + "[Main]" + self._OFF +
                   " [I/O]")
        line += 1
        hdr = ("    PID USER       PRI  NI  VIRT   RES   SHR S  "
               "CPU%▽MEM%   TIME+  Command")
        # The header bar runs the full width on a real htop, not just as
        # far as the text.
        out.append(at(line, 1) + self._HDR + hdr[:cols].ljust(cols) +
                   self._OFF)
        line += 1
        avail = max(0, rows - line - 1)
        for row in self.proc_rows(avail):
            out.append(at(line, 1) + row[:cols])
            line += 1
        foot = "".join(self._OFF + "F" + k + self._HDR + lbl.ljust(
            7 - len(k)) + self._OFF for k, lbl in self.FKEYS)
        out.append(at(rows, 1) + foot)
        return "".join(out)


def _htop_size(kb):
    """htop's VIRT/RES/SHR column: K until it needs M, then G."""
    try:
        kb = int(kb)
    except (TypeError, ValueError):
        return "0"
    if kb < 100000:
        return str(kb)
    mb = kb / 1024.0
    if mb < 10000:
        return "%.0fM" % mb
    return "%.1fG" % (mb / 1024.0)


class Top(TuiApp):
    """procps top, interactive.

    The frame body is produced by the shell's own `top -b` renderer, so the
    interactive screen and the batch output cannot drift apart: they are the
    same code path with a different frame around it. top does not use the
    alternate screen -- it clears and repaints in place, and leaves the last
    frame on the scrollback when it exits, which is why quitting top leaves
    a screenful behind and quitting htop does not.
    """

    interval = 3.0
    uses_alt_screen = False
    name = "top"

    def frame(self, cols, rows):
        try:
            body, _rc = self.shell.cmd_top(["-b", "-n1"], "")
        except Exception:                                      # noqa: BLE001
            body = ""
        lines = body.split("\n")[:rows]
        out = [clear_home()]
        for i, line in enumerate(lines):
            out.append(at(i + 1, 1) + line[:cols])
        return "".join(out)

    def key(self, ch):
        if ch in ("q", "Q", "\x03"):
            return False
        return True


class Btop(TuiApp):
    """btop++ 1.3.2, the version Debian 13 ships.

    Honest note: the capture used to learn btop's shape was 1.4.7 from a
    Gentoo box, because no machine in reach runs 1.3.2, and btop's panels
    moved between those releases. The box-drawing frame, the panel set and
    the key handling below follow 1.3.2's documented layout; the pixel
    placement is derived, not photographed, and that is the one part of
    this persona that is not measured.

    btop refuses to start without a terminal, which is handled in the
    command rather than here -- see cmd_btop.
    """

    interval = 2.0
    name = "btop"

    TL, TR, BL, BR, H, V = "┌", "┐", "└", "┘", "─", "│"

    def box(self, row, col, w, h, title):
        """One rounded panel with its title inset, the way btop draws."""
        out = []
        t = " " + title + " "
        top = self.TL + t + self.H * max(0, w - 2 - len(t)) + self.TR
        out.append(at(row, col) + top[:w])
        for i in range(1, h - 1):
            out.append(at(row + i, col) + self.V + " " * (w - 2) + self.V)
        out.append(at(row + h - 1, col) + self.BL + self.H * (w - 2) + self.BR)
        return "".join(out)

    def frame(self, cols, rows):
        n = self.ncpu()
        t = int(time.time() / self.interval)
        pcts = [((i * 7 + t * 13) % 23) / 10.0 for i in range(n)]
        avg = sum(pcts) / len(pcts) if pcts else 0.0
        mi = self.meminfo()
        total = mi.get("MemTotal", 1)
        free = mi.get("MemFree", 0)
        # btop's "Used" is MemTotal minus MemAvailable -- it is the one
        # figure on the box that answers "how much of this memory can I
        # not have", which is not free's Used. This subtracted Cached and
        # Buffers but forgot SReclaimable, so it matched neither: free and
        # htop said 53.0G, btop's own rule says 57.0G, and this printed
        # 65.0G, which is free's answer plus the 12G of reclaimable slab
        # it had dropped. Three numbers for one question.
        used = total - mi.get("MemAvailable", total - free)
        la = self.loadavg()

        cpu_h = max(5, rows // 3)
        mem_h = max(5, (rows - cpu_h) // 2)
        proc_h = rows - cpu_h - mem_h
        out = [clear_home()]
        out.append(self.box(1, 1, cols, cpu_h, "cpu"))
        out.append(at(2, 3) + ("CPU  %5.1f%%  %s"
                               % (avg, _bar(avg / 100.0, 40)))[:cols - 4])
        out.append(at(3, 3) + ("%d core%s / %d thread%s"
                               % (n // 2, "" if n // 2 == 1 else "s",
                                  n, "" if n == 1 else "s"))[:cols - 4])
        out.append(at(4, 3) + ("load  %.2f %.2f %.2f" % la)[:cols - 4])

        out.append(self.box(cpu_h + 1, 1, cols, mem_h, "mem"))
        out.append(at(cpu_h + 2, 3)
                   + ("Used  %s / %s  %s"
                      % (_human_g(used), _human_g(total),
                         _bar(float(used) / total if total else 0, 30)))
                   [:cols - 4])
        out.append(at(cpu_h + 3, 3)
                   + ("Free  %s" % _human_g(free))[:cols - 4])

        top_row = cpu_h + mem_h + 1
        out.append(self.box(top_row, 1, cols, proc_h, "proc"))
        hdr = "    Pid  Program              User        Cpu%   Mem"
        out.append(at(top_row + 1, 3) + hdr[:cols - 4])
        line = top_row + 2
        procs = sorted(self.procs(), key=lambda r: -float(r[2]))
        for user, pid, cpu, mem, _v, rss, _t, _s, _st, _tm, cmd in procs:
            if line >= top_row + proc_h - 1:
                break
            name = str(cmd).split()[0].rsplit("/", 1)[-1][:20]
            out.append(at(line, 3)
                       + ("%7s  %-20s %-10s %5.1f  %s"
                          % (pid, name, str(user)[:10], float(cpu),
                             _human_g(rss)))[:cols - 4])
            line += 1
        return "".join(out)

    def key(self, ch):
        if ch in ("q", "Q", "\x1b", "\x03"):
            return False
        return True
