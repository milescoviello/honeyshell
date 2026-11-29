#!/usr/bin/env python3
"""A minimal SSH honeypot around honeyshell, to see how the pieces fit.

    pip install paramiko
    python3 examples/ssh_server.py             # listens on 127.0.0.1:2222
    ssh -p 2222 root@127.0.0.1                 # any password is accepted
    ssh -p 2222 root@127.0.0.1 'uname -a'      # one command, no shell

Every event the emulator reports is printed as a line of JSON. Each client
address gets its own fake box, kept for as long as this process runs, so a
file written in one login is there in the next.

This is a demonstration, not a hardened honeypot: no rate limits, no
payload store, no isolation. Read docs/embedding.md before pointing the
internet at anything built from it. HOST and PORT in the environment
change where it listens.
"""

import json
import os
import socket
import sys
import threading

import paramiko

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
import fakeshell  # noqa: E402

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "2222"))
HOST_KEY = paramiko.RSAKey.generate(2048)

BOXES = {}                  # client address -> its fake machine
BOXES_LOCK = threading.Lock()


def box_for(addr):
    """One VFS per source address, shared by all of its connections."""
    with BOXES_LOCK:
        if addr not in BOXES:
            BOXES[addr] = fakeshell.VFS()
        return BOXES[addr]


def log(**event):
    print(json.dumps(event, default=str), flush=True)


class Server(paramiko.ServerInterface):
    """Lets everyone in and records what each channel asks for."""

    def __init__(self):
        self.user = "root"
        self.pty = None                       # (term, cols, rows)
        self.command = None                   # set for `ssh host 'cmd'`
        self.ready = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        log(event="login", user=username, password=password)
        self.user = username
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return (paramiko.OPEN_SUCCEEDED if kind == "session"
                else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        self.pty = (term.decode() if isinstance(term, bytes) else term,
                    width, height)
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode("utf-8", "replace")
        self.ready.set()
        return True


def make_shell(server, peer, exec_mode):
    sh = fakeshell.Shell(vfs=box_for(peer[0]), user=server.user,
                         peer=peer[0], peer_port=peer[1], local_port=PORT,
                         log=log)
    sh.exec_mode = exec_mode
    if server.pty:
        sh.term, sh.cols, sh.rows = server.pty
    return sh


def run(sh, line):
    """What the client sees for one line: stdout, then stderr."""
    out = sh.run(line)
    err = "".join(sh._err)          # stderr collects here; the listener
    sh._err.clear()                 # owns it, as it owns the prompt
    return out, err


def exec_session(chan, sh, command):
    out, err = run(sh, command)
    chan.sendall(out.encode())
    chan.sendall_stderr(err.encode())
    chan.send_exit_status(sh.last_rc)


def typed_lines(chan):
    """Lines typed at a pty, echoed back as they come, with backspace.

    A generator, because one packet can carry several lines (a paste, or a
    bot that sends its whole script at once) and none of them may be lost.
    It ends at ^D on an empty line, or when the client goes away.
    """
    buf, last = "", ""
    while True:
        data = chan.recv(1024)
        if not data:
            return
        for ch in data.decode("utf-8", "replace"):
            if ch == "\n" and last == "\r":      # CR LF is one Enter
                pass
            elif ch in "\r\n":
                chan.sendall(b"\r\n")
                yield buf
                buf = ""
            elif ch == "\x03":                     # ^C: abandon the line
                chan.sendall(b"^C\r\n")
                yield ""
                buf = ""
            elif ch == "\x04" and not buf:         # ^D on an empty line
                return
            elif ch in "\x7f\x08":
                if buf:
                    buf = buf[:-1]
                    chan.sendall(b"\b \b")
            elif ch.isprintable():
                buf += ch
                chan.sendall(ch.encode())
            last = ch


def interactive_session(chan, sh):
    host = getattr(sh.fs, "hostname", fakeshell.HOST)
    home = sh.cwd
    sigil = "#" if sh.user == "root" else "$"

    def prompt():
        short = "~" if sh.cwd == home else sh.cwd
        chan.sendall(("%s@%s:%s%s " % (sh.user, host, short, sigil)).encode())

    prompt()
    for line in typed_lines(chan):
        if line.strip().split()[:1] == ["exit"]:
            break
        out, err = run(sh, line)
        chan.sendall((out + err).replace("\n", "\r\n").encode())
        prompt()
    chan.sendall(b"logout\r\n")
    chan.send_exit_status(0)


def handle(client, peer):
    transport = paramiko.Transport(client)
    transport.add_server_key(HOST_KEY)
    transport.local_version = "SSH-2.0-OpenSSH_10.0p2 Debian-7"
    server = Server()
    try:
        transport.start_server(server=server)
        chan = transport.accept(30)
        if chan is None or not server.ready.wait(30):
            return
        log(event="session", src_ip=peer[0], user=server.user,
            command=server.command)
        if server.command is not None:
            exec_session(chan, make_shell(server, peer, True), server.command)
        else:
            interactive_session(chan, make_shell(server, peer, False))
        chan.close()
        transport.join(10)                # let the client hang up first
    except (EOFError, OSError, paramiko.SSHException) as exc:
        log(event="disconnect", src_ip=peer[0], reason=repr(exc))
    finally:
        transport.close()


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(16)
    print("listening on %s:%d -- try: ssh -p %d root@%s"
          % (HOST, PORT, PORT, HOST), file=sys.stderr, flush=True)
    while True:
        client, peer = sock.accept()
        threading.Thread(target=handle, args=(client, peer),
                         daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
