#!/usr/bin/env python3
"""Run the real htop, btop and fastfetch, pointed at the fake machine.

A hand-written imitation of htop is obvious the moment somebody who uses
htop looks at it: ours drew a single average meter where the real one
draws a per-CPU grid. So rather than keep chasing the rendering, the real
binaries are executed against an exported copy of the emulator's /proc
and /sys (procexport.py), with libc interposed (procshim.c) so that every
question they ask is answered by the persona.

Everything the attacker types goes to the real program, so it runs with
whatever that program offers to make it harmless: htop with --readonly,
btop from a config with its own process-killing disabled. Neither can
signal anything, and the pids they are looking at do not exist on the
host anyway.

If anything here is missing -- binary, shim, export -- available() says
no and the caller falls back to the emulated version. A honeypot that
errors out on `htop` is worse than one that draws an approximate htop.
"""

import os
import select
import shutil
import signal
import socket
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

#: name -> (binary, argv tail, needs a pty, seconds before we give up)
APPS = {
    # htop's -d is tenths of a second; btop's --update is milliseconds.
    # Neither is handed one now, for the same reason.
    #
    # htop was given -d 5, half a second. Its own default is 15. htop
    # documents the range in its man page and never states the default,
    # and it writes no `delay` key to htoprc, so neither can be read back
    # -- it has to be measured. Counting output bursts from the guest's
    # own htop 3.4.1 in a real pty over eight seconds:
    #
    #     (default)   5 updates   1.60s
    #     -d 15       5 updates   1.60s     identical to the default
    #     -d 5       15 updates   0.53s
    #     -d 30       2 updates   4.00s
    #
    # The monotonic response across 5/15/30 is what makes the reading
    # trustworthy, and the default lands exactly on -d 15. So htop was
    # repainting three times faster than any real box.
    #
    # btop used to be handed --update 100. The reasoning was that a panel
    # which only twitches every two seconds is its own tell -- which is
    # backwards, because two seconds is exactly what a real box does.
    # Asked for the shipped defaults on the guest's own btop 1.3.2, with
    # an empty XDG_CONFIG_HOME so it writes its own config:
    #
    #     update_ms = 2000        shown_boxes = "cpu mem net proc"
    #     show_gpu_info = "Auto"  proc_sorting = "cpu lazy"
    #
    # So 100 ms was twenty times faster than any real box, and an
    # attacker who has run btop anywhere else knows what its graphs look
    # like. It also multiplied by twenty the bytes going through a send
    # path that was dropping 87% of every frame over 32 KB -- see
    # _send_all. The flag is gone; update_ms below is btop's own default.
    "htop": ("htop", ["--readonly"], True, 1800),
    "btop": ("btop", [], True, 1800),
    # -s is secure mode: it removes top's k (kill) and r (renice)
    # commands. htop gets --readonly for the same reason and top had
    # nothing, because top was not run at all -- it fell through to a
    # static text dump. Those two keys are the only ones in either
    # program that reach a real syscall: the pids on screen come from
    # the exported tree, but kill(2) does not, so `k 884` would have
    # signalled whatever pid 884 is on the honeypot itself.
    # No -d: procps refuses it outright in secure mode ("top: -d
    # disallowed in \"secure\" mode") and exits before drawing anything,
    # which is how this was found. top's own default is 3.0s, so the
    # delay this leaves is the one a real box has anyway -- unlike htop
    # and btop, whose defaults are slow enough to be a tell.
    "top": ("top", ["-s"], True, 1800),
    "fastfetch": ("fastfetch", [], False, 30),
}

#: Which of them take over the screen. Only these entered the alternate
#: buffer, so only these may be sent the sequence that leaves it --
#: sending it after fastfetch restored the screen to its state *before*
#: the output, which put the next shell prompt above the logo instead of
#: below it.
ALT_SCREEN = {"htop", "btop"}

#: How often the exported /proc is rewritten while an app is up. btop
#: samples at 100 ms and must see a different file each time, so the
#: fast path in procexport has to stay well under this.
REFRESH_INTERVAL = 0.1

#: How often the cheap counters are rewritten between full refreshes, so
#: an app's two startup scans cannot both land inside one window. See
#: refresher() and procexport.tick().
REFRESH_TICK = 0.005

#: How many GPU boxes btop 1.3.2 can lay out on this box. Measured against
#: a live export at 100, 120, 160, 200 and 240 columns, every count from 0
#: to 6: two boxes render everywhere, three collapses the *whole* screen to
#: 218 bytes at every width -- cpu, mem and proc vanish with them, not just
#: the GPU panels. So the limit is the box count, not the terminal width;
#: an earlier constant here recorded a 200-column threshold and was never
#: read by anything. btop's own ceiling is six (gpu0..gpu5, from the
#: binary), which this box's eight cards could never all reach anyway --
#: nvidia-smi is where all eight are visible.
GPU_PANEL_MAX_BOXES = 2

#: Rows btop 1.3.2 needs before it will draw anything, from its own
#: Term::get_min_size(): cpu 8 + proc 16 (mem and net fit beside proc),
#: plus gpu_b_height_offsets[i] + 4 for every GPU box -- 11 on these
#: cards. Below that it paints only "Terminal size too small". Measured on
#: the guest with two boxes at 140x40: "Needed for current config:
#: Width = 80 Height = 46", i.e. 24 + 2 * 11.
BTOP_BASE_ROWS = 24
BTOP_GPU_BOX_ROWS = 11

#: Where the exported tree lives. One per service, not per session: /sys
#: never changes and /proc is refreshed in place.
ROOT = os.environ.get("HONEY_FAKEROOT", "/var/lib/honeypot/fakeroot")
SHIM = os.path.join(HERE, "procshim.so")

_export_lock = threading.Lock()
_exported = [0.0]


def available(name):
    """Whether the real thing can be run for `name`."""
    spec = APPS.get(name)
    if not spec:
        return False
    if not os.path.exists(SHIM):
        return False
    return shutil.which(spec[0]) is not None


def _prepare(shell):
    """Export the tree, at most once every few seconds."""
    import procexport
    with _export_lock:
        os.makedirs(ROOT, exist_ok=True)
        procexport.export_static(shell, ROOT)
        # /proc is cheap enough to redo per invocation, and a stale
        # process table is exactly what these programs would expose.
        procexport.export(shell, ROOT)
        # Re-stated after every export, because an export rebuilds the
        # pid directories and takes this one with it. Another session
        # preparing its own tree would otherwise delete our ancestry out
        # from under a running fastfetch, and the Terminal line would
        # quietly go back to reporting $TERM.
        _ancestry(shell)
        _drop_stale_htoprc()
        _exported[0] = time.time()


def _drop_stale_htoprc():
    """Remove a saved htop layout that no longer suits this box's CPU count.

    htop writes its config on exit, and it chooses the default meters from
    the CPU count it saw: above 128 CPUs it shows a single average, because
    ncurses cannot draw that many bars. This box claimed 192 CPUs at one
    point, so htop saved `column_meters_0=CPU Memory Swap` -- the average --
    and kept drawing one Avg bar after the persona moved to 64, where a real
    machine draws a meter per core. The file outlived the fact it was
    derived from.

    Dropped rather than rewritten: htop then picks whatever a freshly
    installed htop would pick for the CPU count the box currently reports,
    which is the answer that stays right if the persona changes again.
    """
    try:
        rc = os.path.join(ROOT, ".config", "htop", "htoprc")
        if not os.path.exists(rc):
            return
        with open(rc, encoding="utf-8", errors="replace") as fh:
            body = fh.read()
        # "CPU" alone is the average meter; "AllCPUs"/"LeftCPUs" are the
        # per-core ones. Only the average is worth discarding, and only
        # when this box is small enough that htop would not have chosen it.
        avg = any(l.startswith("column_meters_0=") and "AllCPUs" not in l
                  and "CPUs" not in l for l in body.splitlines())
        try:
            import fakeshell as _fs
            small = _fs.NCPU <= 128
        except Exception:                                      # noqa: BLE001
            small = True
        if avg and small:
            os.unlink(rc)
    except OSError:
        pass


def _btop_config(cols, rows):
    """Write btop's config for this session.

    cols is accepted and unused: how many GPU boxes fit was measured
    across five widths and does not depend on width (GPU_PANEL_MAX_BOXES).
    rows does decide it -- see BTOP_BASE_ROWS and the note above `boxes`.

    The GPU panel is disabled outright. btop 1.3.2 computes its per-GPU
    graph width as

        graph_width = graph_default_width / n - n + 1 + graph_default_width % n

    which goes negative once there are enough cards for the width, and
    the negative width underflows a deque index:

        Cpu:: -> deque::_M_range_check: __n (which is 9) >= size (which is 2)

    Measured with this box's eight cards: it crashes at 120 and 160
    columns and renders perfectly at 200 and 240. A real eight-GPU
    machine running btop 1.3.2 would crash in the same narrow window --
    so this is upstream's bug, not a gap in the persona -- but a crash
    tells an attacker far more than a missing panel, so below the
    threshold the GPU panel is turned off rather than left to fault.
    """
    path = os.path.join(ROOT, ".config", "btop")
    try:
        os.makedirs(path, exist_ok=True)
        # On where it fits, off where it faults. Measured with this box's
        # eight cards: btop 1.3.2 crashes at 120 and 160 columns and
        # renders correctly at 200 and 240, so 200 is the boundary. This
        # was pinned to "Off" at every width, which meant a box
        # advertising eight RTX 5090s drew the "gpu-totals" divider with
        # nothing under it -- visible beside a real btop, which shows a
        # GPU meter with utilisation, memory, temperature and draw.
        # Below the threshold it stays off: a crash tells an attacker far
        # more than a missing panel, and nvidia-smi still answers in full.
        # There are two ways to put a GPU on screen and only one works.
        # show_gpu_info folds the cards into the *cpu* box, which is what
        # was tried before and reverted. Measured again on the guest's own
        # btop 1.3.2, that produces 63,702 bytes in ten seconds and throws
        # -- the deque underflow described above -- against 1,452,550
        # bytes with GPUs off.
        #
        # shown_boxes gives a GPU its own box, and that renders cleanly.
        # Measured on the guest, same binary, same live export:
        #
        #     gpu off            200x50 1,452,550 B   120x40 1,089,779 B
        #     show_gpu_info On   200x50    63,702 B   120x40     7,660 B  throws
        #     gpu0 box           200x50 1,441,271 B   120x40 1,285,667 B
        #     gpu0 + gpu1 boxes  200x50 1,431,703 B   120x40       218 B
        #
        # That first pass concluded one box only, from a single reading at
        # 120 columns. Re-measured properly -- every count 0..6 at 100, 120,
        # 160, 200 and 240 columns against a live export -- two render
        # cleanly at every width and three collapse at every width:
        #
        #     cols  100  120  160  200  240
        #     n=1    ok   ok   ok   ok   ok
        #     n=2    ok   ok   ok   ok   ok
        #     n=3   218  218  218  218  222   <- whole screen, not just gpu
        #
        # so the constraint is the box count and width has nothing to do
        # with it.
        #
        # What it costs, by vocabulary diff against the same render with
        # GPUs off: one label, "LAV", which btop drops to make room.
        # Everything structural survives -- cpu, mem, net, proc, Total,
        # Used, Available, Cached, Pid, Program, Threads, User. What it
        # gains is a real panel: GeForce RTX, gpu0, vram, Utilization,
        # PWR, P-state, Mhz.
        #
        # This reverses an earlier instruction not to show GPUs in btop,
        # which was given when the only known way to do it was the one
        # that crashes.
        #
        # Height is a different matter, and every row in those tables was
        # taken at 50 rows. Each GPU box adds 11 to the minimum btop will
        # draw at, so two boxes need 46 rows, and on anything shorter btop
        # paints only "Terminal size too small" and waits. That is what
        # made it look dead: a 140x40 session on 2026-10-29 got 224 bytes
        # in eight seconds, and 80x24 -- the commonest pty there is --
        # could never have drawn it at all. A real box with btop's shipped
        # config has no GPU boxes and draws at 24 rows. So: as many boxes
        # as the terminal has rows for, which at 24-34 rows is none, and
        # that is btop's own default exactly.
        gpu = "Off"
        n = max(0, min(GPU_PANEL_MAX_BOXES,
                       (int(rows) - BTOP_BASE_ROWS) // BTOP_GPU_BOX_ROWS))
        boxes = "cpu mem net proc" + "".join(" gpu%d" % i for i in range(n))
        with open(os.path.join(path, "btop.conf"), "w") as fh:
            fh.write('#? Config file for btop v. 1.3.2\n'
                     'color_theme = "Default"\n'
                     'theme_background = True\n'
                     'truecolor = True\n'
                     'update_ms = 2000\n'
                     'proc_sorting = "cpu lazy"\n'
                     'show_uptime = True\n'
                     'check_temp = True\n'
                     'show_coretemp = True\n'
                     'show_gpu_info = "%s"\n'
                     'shown_boxes = "%s"\n'
                     'log_level = "WARNING"\n' % (gpu, boxes))
    except OSError:
        pass


def _env(shell, cols, rows):
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LD_PRELOAD": SHIM,
        "FAKEROOT": ROOT,
        "FAKEUIDS": os.path.join(ROOT, ".uidmap"),
        # The session's own tty, for ttyname(3). fastfetch names the
        # terminal from it and was getting the pty this process happened
        # to be given, which disagreed with tty, $SSH_TTY, who and
        # `ps -o tty=` -- all of which say pts/0.
        "FAKETTY": (getattr(shell, "vars", None) or {}).get(
            "SSH_TTY", "/dev/pts/0"),
        # The pid fastfetch's Shell module names. It calls getppid() and
        # then reads /proc/<that>/stat for everything else, so the rest of
        # the module was already the persona's -- exe, processName, the
        # bash version -- while the pid itself was the honeypot service's,
        # out of the host's namespace. `fastfetch --format json` said
        # "pid": 1896216 on a box where `echo $$` says 4100. procshim
        # interposes getppid() on this; one value fixes both fields,
        # because the ppid comes out of the faked stat file.
        "FAKEPPID": str(getattr(shell, "shell_pid", "") or ""),
        "TERM": getattr(shell, "term", "xterm") or "xterm",
        "COLUMNS": str(cols), "LINES": str(rows),
        "HOME": "/tmp",
        # btop exits with "No UTF-8 locale detected!" without this.
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        # btop keeps its config here; a writable HOME it cannot escape.
        "XDG_CONFIG_HOME": os.path.join(ROOT, ".config"),
        # So dlopen("libnvidia-ml.so.1") finds the stub that answers for
        # this box's cards. Only our own two objects live in HERE, so
        # nothing system-wide is shadowed.
        "LD_LIBRARY_PATH": HERE,
    }
    # The session variables the shell already advertises. It says
    # XDG_SESSION_TYPE=tty -- `env` in a session prints it, and so does the
    # guest -- and the real binaries were never told, so fastfetch could not
    # work out what kind of session it was in and answered four modules
    # differently from the guest:
    #
    #                 guest                          ours
    #   Cursor        Cursor isn't supported in TTY  Couldn't find cursor
    #   Font          Font isn't supported in TTY    No fonts found
    #   Icons         Icons aren't supported in TTY  No icons could be found
    #   Theme         Theme isn't supported in TTY   No themes found
    #
    # Four modules where the box disagreed with itself: the shell claimed a
    # tty session and the program it launched went looking for a desktop.
    # XDG_CONFIG_HOME is deliberately not among these -- btop's config has
    # to stay inside the export root rather than follow the persona's.
    _vars = getattr(shell, "vars", None) or {}
    for _k in ("XDG_SESSION_TYPE", "XDG_SESSION_CLASS", "XDG_SESSION_ID",
               "XDG_RUNTIME_DIR"):
        _v = _vars.get(_k)
        if _v:
            env[_k] = str(_v)
    return env


class _NoTeardown(Exception):
    """Raised to skip the terminal restore when there is no terminal."""


def _send_all(chan, data, deadline=None):
    """Push every byte, because paramiko's send() is a partial write.

    Channel.send() returns how many bytes it *took*, and its own
    docstring says so: "Applications are responsible for checking that
    all data has been sent". This loop read up to 262,144 bytes from the
    pty and handed the result straight to send(), throwing the return
    value away.

    What that costs, measured against a paramiko server on loopback with
    the same settimeout(0.0) this function runs under:

        out_max_packet_size       32768
        send(262144) returned     32704       229,440 bytes discarded
        accepted before full      2,064,448
        then raised               TimeoutError

    _wait_for_send_window clamps every write to out_max_packet_size - 64,
    so any frame over 32 KB lost 87% of itself and the client was left
    repainting from a corrupt stream -- which is what "btop is super
    slow" actually was. btop at 200x50 clears 32 KB in a single frame
    whenever two repaints coalesce in the pty buffer.

    The same call raises socket.timeout the moment out_window_size hits
    zero, and on 3.10+ socket.timeout *is* TimeoutError. Nothing caught
    it, so it left run() and killed the session:
    "realtui btop failed: TimeoutError()" in the journal. A full window
    is not an error, it is backpressure -- the peer has not acknowledged
    yet -- so wait for it to drain rather than dropping the session.

    Returns the number of bytes actually delivered.
    """
    view = memoryview(data)
    total = len(view)
    sent = 0
    while sent < total:
        try:
            took = chan.send(view[sent:])
        except socket.timeout:
            # Window full. Give the peer a moment to acknowledge.
            if deadline is not None and time.time() > deadline:
                return sent
            time.sleep(0.005)
            continue
        except Exception:                                      # noqa: BLE001
            return sent
        if took <= 0:                       # channel closed or EOF sent
            return sent
        sent += took
    return sent


def _sync_size(fd, pid, cols, rows):
    """Tell the pty its new size and the child to go and look.

    Both halves are load-bearing. Setting the winsize alone changes what
    ioctl(TIOCGWINSZ) answers but wakes nobody; signalling alone tells the
    child to re-read a size that has not moved. And the signal has to be
    sent by hand: SIGWINCH is delivered by the line discipline to the
    foreground process group of a *controlling* terminal, and this child is
    a session leader without one -- open("/dev/tty") is ENXIO -- which is
    the same reason ^C is intercepted as a byte rather than left to the
    terminal driver.

    Returns True if both succeeded.
    """
    import fcntl
    import struct
    import termios
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ,
                    struct.pack("HHHH", int(rows), int(cols), 0, 0))
        os.kill(pid, signal.SIGWINCH)
        return True
    except (OSError, ProcessLookupError, ValueError):
        return False


def _ancestry(shell):
    """Put this process into the exported /proc as the session's shell.

    A program that wants to know what started it calls getppid(), which
    is a syscall and answers with *our* pid -- a number the exported
    /proc has never heard of. fastfetch gives up at that point and falls
    back to $TERM, which is how "Terminal: xterm-256color" appeared on a
    box where every other command says pts/0.

    Rather than interpose getppid -- tried in an earlier sweep and
    reverted, because faking the number broke the Shell line -- the pid
    we really have is described as the shell the persona really has. The
    walk then stays inside the persona for as long as anything cares to
    follow it. comm and stat are enough; PPid in status was measured and
    is not consulted.
    """
    pid = os.getpid()
    d = os.path.join(ROOT, "proc", str(pid))
    ppid = int(getattr(shell, "sshd_pid", 0) or 1)
    try:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "comm"), "w") as fh:
            fh.write("bash\n")
        with open(os.path.join(d, "cmdline"), "w") as fh:
            fh.write("-bash\x00")
        # The link fastfetch actually follows. Measured with strace on a
        # real box: it reads /proc/<ppid>/stat and cmdline, then
        # readlink("/proc/<ppid>/exe") and opens whatever that names.
        # comm and cmdline alone told it the process is called bash and
        # left it to find a bash by itself, which meant the host's.
        _exe = os.path.join(d, "exe")
        try:
            if os.path.islink(_exe) or os.path.exists(_exe):
                os.unlink(_exe)
            os.symlink("/usr/bin/bash", _exe)
        except OSError:
            pass
        # The fields ahead of ppid are pid, comm and state; everything
        # after it is padding nobody in this path reads.
        row = [str(pid), "(bash)", "S", str(ppid), str(pid), str(pid),
               "34816", str(pid), "4194304"] + ["0"] * 43
        with open(os.path.join(d, "stat"), "w") as fh:
            fh.write(" ".join(row) + "\n")
    except OSError:
        pass


def capture(shell, name, extra=(), tty=False, limit=10.0):
    """Run the real one-shot and hand its bytes back as a string.

    run() writes straight to the ssh channel, which is why it only ever
    served the one shape that reaches it: a bare `fastfetch` alone on an
    exec channel. Every other spelling fell through to the emulated
    cmd_fastfetch, whose last line is `return "", 0` -- silence with a
    zero exit. Measured on the box before this existed:

        fastfetch                       1527 bytes
        fastfetch; echo B                  2 bytes   (just "B")
        echo A; fastfetch                  2 bytes   (just "A")
        true && fastfetch                  0 bytes
        ssh -tt web01 fastfetch            0 bytes

    A recon script that chains commands with `;` -- which is most of them
    -- got nothing from a binary the box otherwise proves it has, six
    ways, right down to the dpkg entry. Going through the shell's own
    output plumbing instead of the channel is what makes redirection,
    pipes, sequences and `&&` all work at once, because the shell already
    knows how to do those and run() cannot.

    A pty when the caller has one, so the report keeps its colour, and a
    pipe when it does not, which is also what the binary would see.
    """
    if name not in APPS or not available(name):
        return None
    binary, tail, _wants_pty, _limit = APPS[name]
    args = list(tail) + [str(x) for x in (extra or ())]
    cols = int(getattr(shell, "cols", 80) or 80)
    rows = int(getattr(shell, "rows", 24) or 24)
    path = shutil.which(binary)
    if not path:
        return None
    _prepare(shell)
    if tty:
        import fcntl
        import struct
        import termios
        fd, slave = os.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
    else:
        fd, slave = os.pipe()
    try:
        pid = os.posix_spawn(
            path, [binary] + args, _env(shell, cols, rows),
            file_actions=[(os.POSIX_SPAWN_DUP2, slave, 0),
                          (os.POSIX_SPAWN_DUP2, slave, 1),
                          (os.POSIX_SPAWN_DUP2, slave, 2),
                          (os.POSIX_SPAWN_CLOSE, fd),
                          (os.POSIX_SPAWN_CLOSE, slave)],
            setsid=True)
    except Exception:                                  # noqa: BLE001
        os.close(fd)
        os.close(slave)
        return None
    os.close(slave)
    chunks = []
    deadline = time.time() + limit
    try:
        while True:
            left = deadline - time.time()
            if left <= 0:
                break
            r, _w, _x = select.select([fd], [], [], min(0.2, left))
            if not r:
                continue
            try:
                buf = os.read(fd, 65536)
            except OSError:
                # A pty raises EIO at EOF rather than returning b"".
                break
            if not buf:
                break
            chunks.append(buf)
    finally:
        os.close(fd)
        rc = 0
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            _p, status = os.waitpid(pid, 0)
            rc = os.waitstatus_to_exitcode(status)
        except Exception:                              # noqa: BLE001
            rc = 0
    if rc < 0:
        # We killed it after it had already written everything; a report
        # that arrived in full is a success however the process ended.
        rc = 0
    text = b"".join(chunks).decode("utf-8", "replace")
    if tty:
        # The pty turned every \n into \r\n on the way out. The shell
        # adds its own line discipline downstream, so handing these back
        # doubles them.
        text = text.replace("\r\n", "\n")
    return text, rc


def run(chan, shell, name, session, peer, log_event, extra=None,
        tty=True):
    """Drive the real program over `chan`. Returns frames served.

    `extra` is the attacker's own arguments, appended to the fixed ones.
    Only used for the one-shots: the emulated fastfetch answered four
    flags and rejected everything else with "Error: unknown option",
    while the real 2.40.4 accepts --format json, --structure, -c, -s,
    --logo and --pipe. Handing those to the binary is strictly more
    faithful than growing the stub flag by flag, and the JSON it produces
    was checked to carry persona values -- trixie, the QEMU host string,
    the persona kernel and 1 TB of memory -- rather than the host's.
    """
    binary, tail, wants_pty, limit = APPS[name]
    if extra:
        tail = list(tail) + list(extra)
    cols = int(getattr(shell, "cols", 80) or 80)
    rows = int(getattr(shell, "rows", 24) or 24)
    # _prepare writes the ancestry itself, under the export lock. It was
    # also called here, unlocked, which was redundant -- run() calls
    # _prepare first -- and wrote three files with open(path, "w"), so
    # two sessions starting a TUI at once could leave a running
    # fastfetch reading a truncated comm or stat. That is the same
    # zero-length window O_TRUNC opened in procexport._write, which
    # sweep 237 removed; this reintroduced it in another file.
    _prepare(shell)
    if name == "btop":
        _btop_config(cols, rows)

    import fcntl
    import struct
    import termios

    # The last byte actually forwarded to the client. The teardown needs
    # it to decide whether the program already ended its final line: a
    # one-shot that did needs no extra newline, and adding one puts the
    # next prompt a blank line lower than a real terminal shows it.
    _last_byte = [0]

    log_event(event="realtui_start", session=session, src_ip=peer[0],
              app=name, cols=cols, rows=rows)

    # posix_spawn, not pty.fork(). The unit runs under MemoryMax=256M and
    # the emulator alone sits at that ceiling, so forking the interpreter
    # doubled it and the cgroup OOM-killer took the whole service down --
    # every `fastfetch` closed the attacker's connection and restarted
    # the honeypot. posix_spawn hands straight to execve without copying
    # the parent's address space.
    path = shutil.which(binary)
    if not path:
        return 0
    # A pty converts \n to \r\n and lets the program colour its output.
    # On an exec channel there is no terminal, and a real box gives the
    # program a pipe: `ssh host 'fastfetch --format json'` comes back as
    # plain LF-terminated JSON. Running it on a pty anyway produced
    # "\r\n]" and made the JSON unparseable for the caller that asked
    # for the machine-readable form in the first place.
    # Told, not inferred. This read shell.has_pty, which defaults to
    # False on the Shell class and is only ever set by the exec path --
    # so an interactive session, which is definitionally a pty, looked
    # like it had none, and fastfetch lost the cursor save/restore that
    # keeps the next prompt from landing on top of its output. btop and
    # htop were unaffected only because wants_pty forced it back on,
    # which is exactly the kind of accident that hides a bug. The caller
    # knows which channel it is holding; it passes that in.
    _tty = bool(tty) or wants_pty
    if _tty:
        fd, slave = os.openpty()
    else:
        fd, slave = os.pipe()          # read end, write end
    if _tty:
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                struct.pack("HHHH", rows, cols, 0, 0))
    try:
        pid = os.posix_spawn(
            path, [binary] + tail, _env(shell, cols, rows),
            file_actions=[(os.POSIX_SPAWN_DUP2, slave, 0),
                          (os.POSIX_SPAWN_DUP2, slave, 1),
                          (os.POSIX_SPAWN_DUP2, slave, 2),
                          (os.POSIX_SPAWN_CLOSE, fd),
                          (os.POSIX_SPAWN_CLOSE, slave)],
            setsid=True)
    except Exception:                              # noqa: BLE001
        os.close(fd)
        os.close(slave)
        raise
    os.close(slave)

    stop = threading.Event()

    def refresher():
        """Keep the exported /proc moving, or every CPU%% reads zero.

        The failure this guards against is silent by construction: an
        exception here used to be swallowed, so the export simply stopped
        moving and every panel that is a delta between two reads -- CPU
        per process, per core, network throughput, disk IO -- rendered a
        flat zero while the emulator itself was perfectly healthy.
        """
        import procexport
        import traceback
        n = 0
        while not stop.is_set():
            try:
                procexport.refresh(shell, ROOT)
                n += 1
                if n == 1:
                    log_event(event="realtui_refresh_ok", session=session,
                              src_ip=peer[0], app=name)
            except Exception as exc:               # noqa: BLE001
                log_event(event="realtui_refresh_failed", session=session,
                          src_ip=peer[0], app=name, error=repr(exc)[:200],
                          traceback=traceback.format_exc()[-800:])
                return
            # Fast for the first stretch, then settle. htop takes two scans
            # before it draws anything and computes every CPU% from the
            # delta between them:
            #
            #     proc->percent_cpu = NAN;
            #     if (lhost->period > 0.0) { ... }        LinuxProcessTable.c
            #     this->period = cpuData[0].totalPeriod / activeCPUs;
            #
            # period is the movement of the aggregate cpu line in
            # /proc/stat. On a real box any two reads differ. Here it is a
            # file, so two scans inside one refresh window read the same
            # bytes, period is 0, and every process draws "N/A" in the
            # CPU% column on the first frame -- measured, 38 of them,
            # against a real htop on the same Debian 13 host that shows
            # numbers immediately. The frames after it were always right.
            # Those two scans are separated by one walk of /proc, so a
            # window shorter than that walk puts a refresh between them.
            stop.wait(REFRESH_INTERVAL)

    def ticker():
        """Keep /proc/stat moving on its own thread.

        It cannot share the refresher's: that thread spends its first
        15-104 ms inside a full refresh, and an app's two startup scans
        both land inside that window, read identical bytes, and get a
        period of 0. Which is the whole bug -- see procexport.tick(). A
        tick is 0.28 ms, so 5 ms of cadence costs about 6% of one core
        while a full-screen app is on screen and nothing when it is not.
        """
        import procexport
        while not stop.is_set():
            try:
                procexport.tick(shell, ROOT)
            except Exception:                      # noqa: BLE001
                pass
            stop.wait(REFRESH_TICK)

    if wants_pty:
        # The ticker first, and before the refresher, so /proc/stat is
        # already moving by the time the app has finished starting.
        threading.Thread(target=ticker, daemon=True).start()
        threading.Thread(target=refresher, daemon=True).start()

    old_timeout = chan.gettimeout()
    # Non-blocking. This used a 0.2s channel timeout and a blocking
    # recv() every iteration, so output could only be pumped about three
    # times a second -- btop, which repaints a full screen, was unusable.
    chan.settimeout(0.0)
    served = 0
    deadline = time.time() + limit
    # Resize. ssh_honeypot already tracks window-change and updates
    # shell.cols/rows, and the emulated TUI path re-reads them every frame,
    # but this path set the pty size once before the spawn and never again
    # -- so a client that resized mid-btop kept getting frames drawn to the
    # old width, where a real box reflows.
    #
    # Two things are missing and both are supplied here. The pty has to be
    # told the new size, and the child has to be told to look: SIGWINCH is
    # delivered by the line discipline to the foreground process group of a
    # *controlling* terminal, and this child is a session leader without one
    # (which is also why ^C is read as a byte above). Measured: with
    # setsid=True, open("/dev/tty") is ENXIO and no SIGWINCH ever arrives;
    # sending it ourselves gets the redraw without changing the session
    # semantics the ^C handling depends on.
    last_size = (cols, rows)
    try:
        while True:
            now_size = (int(getattr(shell, "cols", cols) or cols),
                        int(getattr(shell, "rows", rows) or rows))
            if now_size != last_size:
                last_size = now_size
                if _sync_size(fd, pid, now_size[0], now_size[1]):
                    log_event(event="realtui_resize", session=session,
                              src_ip=peer[0], app=name,
                              cols=now_size[0], rows=now_size[1])
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(fd, 262144)
                except OSError:
                    break
                if not data:
                    break
                _send_all(chan, data, deadline)
                if data:
                    _last_byte[0] = data[-1]
                served += 1
                # Drain whatever else is already buffered before going
                # back to the client; one read per pass left btop's
                # frames queueing up behind the loop.
                while True:
                    r2, _, _ = select.select([fd], [], [], 0)
                    if not r2:
                        break
                    try:
                        more = os.read(fd, 262144)
                    except OSError:
                        more = b""
                    if not more:
                        break
                    _send_all(chan, more, deadline)
                    if more:
                        _last_byte[0] = more[-1]
            # Keys go straight to the program, so its own handling is
            # what the attacker meets -- with two exceptions we have to
            # honour ourselves. The child is in its own session with no
            # controlling terminal, so the line discipline never turns
            # ^C or ^\ into a signal: pressing ctrl-c in btop did
            # nothing at all and the session was stuck until the time
            # limit. We read them as bytes and end the program.
            if chan.recv_ready():
                try:
                    keys = chan.recv(4096)
                except Exception:                  # noqa: BLE001
                    keys = b""
                if keys == b"":
                    break
                if b"\x03" in keys or b"\x1c" in keys:
                    break
                try:
                    os.write(fd, keys)
                except OSError:
                    break
            if time.time() > deadline:
                break
            # Did it exit on its own? fastfetch always does; htop and
            # btop do when the attacker presses q.
            try:
                done, _st = os.waitpid(pid, os.WNOHANG)
                if done == pid:
                    # Drain whatever it painted on the way out.
                    while True:
                        r2, _, _ = select.select([fd], [], [], 0.1)
                        if not r2:
                            break
                        try:
                            tailbytes = os.read(fd, 65536)
                        except OSError:
                            break
                        if not tailbytes:
                            break
                        _send_all(chan, tailbytes, deadline)
                        if tailbytes:
                            _last_byte[0] = tailbytes[-1]
                    break
            except OSError:
                break
    finally:
        stop.set()
        try:
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.1)
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(pid, os.WNOHANG)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        # Put the terminal back. A program we killed never got to run its
        # own cleanup, so the cursor stayed hidden and the shell that
        # followed had an invisible caret -- typing worked and showed
        # nothing. Leave the alternate screen, show the cursor, drop any
        # attributes, and reset the scrolling region.
        try:
            # Everything a killed program never got to switch off.
            #
            # btop turns mouse reporting on (\x1b[?1002h) and turns it off
            # again in its own shutdown -- which only runs if you press q.
            # Kill it with ^C and the mode survives into the shell, so the
            # terminal keeps emitting escape bursts on every click and
            # scroll and looks stuck. Measured on the guest: quitting with
            # q sends ?1002l, quitting with ^C sends none.
            #
            # The rest are the modes the three apps are known to set:
            # ?2026 synchronised output, which btop was mid-way through
            # when it died; ?1 and the keypad, which top sets on entry;
            # and ?2004 bracketed paste. Resetting a mode that was never
            # set is a no-op, and this path only runs when a program was
            # killed rather than allowed to clean up after itself.
            # \x1b[r is NOT in this string, and that is the point.
            #
            # CSI r is DECSTBM, set-scrolling-region, and the VT100 spec
            # says it moves the cursor to the home position. It was sent
            # last, so after every one of these programs the cursor was
            # yanked to row 1 column 1 and the shell drew its prompt
            # there -- on top of the output that was still on screen.
            # Reported as "the bash prompt goes to the top of the
            # fastfetch not the bottom", with nothing at the bottom.
            #
            # Replaying a real capture through a cursor model, with and
            # without DECSTBM homing:
            #
            #     fastfetch's own bytes      cursor row 29, text ends 25
            #     + teardown, no homing      prompt row 29   correct
            #     + teardown, homing         prompt row  0   what was seen
            #
            # So the program was right and the cleanup was wrong.
            # Nothing to restore when there was no terminal. These
            # went out after the program's own bytes on an exec channel,
            # so `fastfetch --format json` came back as valid JSON with
            # \x1b7\x1b[r\x1b8\x1b[?1000l... glued to the end and would
            # not parse. A real box returns the bytes and stops.
            if not _tty:
                raise _NoTeardown()
            tail = (b"\x1b[?1000l\x1b[?1002l\x1b[?1003l"
                    b"\x1b[?1006l\x1b[?1015l"
                    b"\x1b[?2004l\x1b[?2026l"
                    b"\x1b[?1l\x1b>"
                    b"\x1b[?25h\x1b[?7h\x1b[0m")
            if name in ALT_SCREEN:
                # Reset the region while still on the alternate screen:
                # homing a screen we are about to throw away costs
                # nothing, and ?1049l then restores the main screen along
                # with the cursor position saved when the program started.
                tail = b"\x1b[r\x1b[?1049l" + tail
            elif not _last_byte[0] == 0x0a:
                # A one-shot leaves the cursor wherever its last line
                # ended, so the prompt needs a fresh line -- but only if
                # the program did not already end one. fastfetch does:
                # its colour blocks finish with \r\n, and adding another
                # put the prompt a blank line lower than a real terminal
                # shows it. Measured against fastfetch on a real box,
                # which leaves exactly one \r\n before the next output.
                tail = b"\r\n" + tail
            # A one-shot never entered the alternate screen, so there is no
            # saved cursor to come back to. Reset the region between an
            # explicit save and restore, so DECSTBM's homing is undone
            # rather than inherited by the prompt.
            if name not in ALT_SCREEN:
                tail = b"\x1b7\x1b[r\x1b8" + tail
            _send_all(chan, tail, time.time() + 5)
        except Exception:                                      # noqa: BLE001
            pass
        chan.settimeout(old_timeout)
    log_event(event="realtui_end", session=session, src_ip=peer[0],
              app=name, chunks=served)
    return served
