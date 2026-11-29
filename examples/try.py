#!/usr/bin/env python3
"""Try honeyshell: a shell on the fake box, in your own terminal.

    python3 examples/try.py            # log in as root
    python3 examples/try.py deploy     # or as another account on the box

Everything happens in memory, inside this Python process. Nothing you type
runs on your computer: even `rm -rf / --no-preserve-root` happens to the fake
box only. Type `exit` (or press Ctrl-D) to leave; the fake box is gone when
you do.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
import fakeshell  # noqa: E402


def main():
    user = sys.argv[1] if len(sys.argv) > 1 else "root"
    sh = fakeshell.Shell(user=user, peer="203.0.113.9", peer_port=50022)
    host = sh.run("hostname").strip() or "localhost"
    home = sh.cwd
    sigil = "#" if user == "root" else "$"
    print("honeyshell: you are %s on %s, a Debian 13 box that exists only in "
          "memory.\nTry: uname -a, ls -la /, ps aux, df -h, last, nvidia-smi, "
          "apt install lsof.  Type exit to leave.\n" % (user, host))
    while True:
        short = "~" if sh.cwd == home else sh.cwd
        try:
            line = input("%s@%s:%s%s " % (user, host, short, sigil))
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line.strip() in ("exit", "logout"):
            break
        out = sh.run(line)
        err = "".join(sh._err)
        sh._err.clear()
        sys.stdout.write(out + err)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
