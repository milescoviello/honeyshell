#!/usr/bin/env python3
"""python3's os, subprocess and stdlib modules answer like python 3.13 does.
Found by the 2026-11-22 overnight Qwen pass and measured on trixie's
python 3.13.5 (hp-test):
  F10  os.listdir('/nope')        FileNotFoundError with errno/filename
  F167 os.remove/mkdir/makedirs/rename/rmdir/chmod/stat  were missing
  F168 os.path.join('/', 'etc')   '/etc' (was '//etc'); posixpath semantics
  F166 os.environ                 a full mapping; KeyError with python's frame
  F15/F239 file objects           name/mode/closed/readline/iteration; bytes
                                  to a text file is a TypeError; a missing
                                  parent directory fails at open()
  F11/F64/F169 subprocess         CompletedProcess/Popen/CalledProcessError,
                                  bytes unless text=True, getoutput
  F5/F47 collections itertools functools datetime pathlib shutil io zlib
         logging threading socket platform -- importable, persona-backed

GOLDEN is stdout, stderr and exit status from real Debian 13 (trixie,
GNU bash 5.2.37, the hp-test container), each case run as `bash -c CASE`
as root in a fresh empty /tmp/g.

Usage:  python3 -W ignore pysim3test.py      (expect N/N)
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell                                               # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r" % (name, got, want))


GOLDEN = [
    ('python3 -c $\'import os\\ntry:\\n    os.listdir("/nope")\\nexcept FileNotFoundError as e:\\n    print("FNF", e.errno, e.filename)\'; echo rc=$?',
     'FNF 2 /nope\nrc=0\n',
     '', 0),
    ('python3 -c \'import os; os.listdir("/nope")\'; echo rc=$?',
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 1, in <module>\n    import os; os.listdir("/nope")\n               ~~~~~~~~~~^^^^^^^^^\nFileNotFoundError: [Errno 2] No such file or directory: \'/nope\'', 0),
    ('python3 -c $\'import os\\nos.makedirs("/tmp/g/a/b")\\nopen("/tmp/g/a/b/f", "w").write("hey")\\nprint(sorted(os.listdir("/tmp/g/a/b")), os.path.getsize("/tmp/g/a/b/f"), os.stat("/tmp/g/a/b/f").st_size, os.path.isfile("/tmp/g/a/b/f"), os.path.isdir("/tmp/g/a"))\\nos.rename("/tmp/g/a/b/f", "/tmp/g/a/b/h")\\nos.remove("/tmp/g/a/b/h")\\nos.rmdir("/tmp/g/a/b")\\nprint(os.path.exists("/tmp/g/a/b"))\'',
     "['f'] 3 3 True True\nFalse\n",
     '', 0),
    ('python3 -c $\'import os\\ntry:\\n    os.mkdir("/tmp/g")\\nexcept FileExistsError as e:\\n    print("FEE", e)\'',
     "FEE [Errno 17] File exists: '/tmp/g'\n",
     '', 0),
    ('python3 -c $\'import os\\ntry:\\n    os.remove("/tmp/g")\\nexcept IsADirectoryError as e:\\n    print("IAD", e)\'',
     "IAD [Errno 21] Is a directory: '/tmp/g'\n",
     '', 0),
    ('python3 -c $\'import os\\nprint(os.path.join("/", "etc"), os.path.join("a", "/b"), os.path.join("a", "b", "c"), os.path.dirname("/a/b/"), repr(os.path.basename("/a/b/")), os.path.splitext("x.tar.gz"), os.path.normpath("/a//b/../c"), os.path.isabs("x"))\'',
     "/etc /b a/b/c /a/b '' ('x.tar', '.gz') /a/c False\n",
     '', 0),
    ('python3 -c $\'import os\\nprint(type(os.environ).__name__, isinstance(len(os.environ), int))\\ntry:\\n    os.environ["NOPE_X"]\\nexcept KeyError as e:\\n    print("KE", e)\'',
     "_Environ True\nKE 'NOPE_X'\n",
     '', 0),
    ('python3 -c \'import os; os.environ["NOPE_X"]\'; echo rc=$?',
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 1, in <module>\n    import os; os.environ["NOPE_X"]\n               ~~~~~~~~~~^^^^^^^^^^\n  File "<frozen os>", line 717, in __getitem__\nKeyError: \'NOPE_X\'', 0),
    ('python3 -c $\'import os\\nos.environ["ZZ"] = "1"\\nprint(os.environ.get("ZZ"), os.getenv("ZZ"), "ZZ" in os.environ)\'',
     '1 1 True\n',
     '', 0),
    ('python3 -c $\'import os\\nprint(os.path.exists("/proc/cpuinfo"))\\ntry:\\n    open("/nope/dir/f", "w")\\nexcept FileNotFoundError as e:\\n    print("FNF", e)\'',
     "True\nFNF [Errno 2] No such file or directory: '/nope/dir/f'\n",
     '', 0),
    ('python3 -c $\'f = open("/tmp/g/t.txt", "w")\\nprint(f.name, f.mode, f.closed)\\nf.write("a\\\\nb\\\\n")\\nf.close()\\nprint(f.closed)\\nf = open("/tmp/g/t.txt")\\nprint(repr(f.readline()), repr(f.read(1)), list(f))\'',
     "/tmp/g/t.txt w False\nTrue\n'a\\n' 'b' ['\\n']\n",
     '', 0),
    ('python3 -c $\'with open("/tmp/g/t2", "w") as f:\\n    f.write(b"x")\'; echo rc=$?',
     'rc=1\n',
     'Traceback (most recent call last):\n  File "<string>", line 2, in <module>\n    f.write(b"x")\n    ~~~~~~~^^^^^^\nTypeError: write() argument must be str, not bytes', 0),
    ('python3 -c $\'import subprocess\\nr = subprocess.run(["echo", "hi"], capture_output=True)\\nprint(r.returncode, r.stdout, r.stderr)\\nr = subprocess.run("echo hi", shell=True, capture_output=True, text=True)\\nprint(repr(r.stdout))\\nprint(subprocess.getoutput("echo x; echo y"))\\nprint(subprocess.getstatusoutput("false"))\'',
     "0 b'hi\\n' b''\n'hi\\n'\nx\ny\n(1, '')\n",
     '', 0),
    ('python3 -c $\'import subprocess\\ntry:\\n    subprocess.check_output("exit 3", shell=True)\\nexcept subprocess.CalledProcessError as e:\\n    print(e.returncode, e)\'',
     "3 Command 'exit 3' returned non-zero exit status 3.\n",
     '', 0),
    ('python3 -c $\'import subprocess\\nprint(subprocess.run("echo hi", shell=True))\'',
     "hi\nCompletedProcess(args='echo hi', returncode=0)\n",
     '', 0),
    ('python3 -c $\'import subprocess\\np = subprocess.Popen(["echo", "po"], stdout=subprocess.PIPE)\\nout, err = p.communicate()\\nprint(out, err, p.returncode)\'',
     "b'po\\n' None 0\n",
     '', 0),
    ('python3 -c $\'import collections, itertools, functools\\nprint(collections.Counter("aab").most_common(1), list(itertools.chain([1], [2])), functools.reduce(lambda a, b: a * b, [1, 2, 3, 4]))\\nP = collections.namedtuple("P", "x y")\\np = P(1, 2)\\nprint(p, p.x, p[1])\'',
     "[('a', 2)] [1, 2] 24\nP(x=1, y=2) 1 2\n",
     '', 0),
    ('python3 -c $\'import json\\ntry:\\n    json.loads("{bad")\\nexcept json.JSONDecodeError as e:\\n    print("JDE", e)\\nexcept ValueError:\\n    print("VE")\'',
     'JDE Expecting property name enclosed in double quotes: line 1 column 2 (char 1)\n',
     '', 0),
    ("python3 -c 'import platform; print(platform.python_version(), platform.system(), platform.python_implementation())'",
     '3.13.5 Linux CPython\n',
     '', 0),
    ('python3 -c \'import sys; print(sys.path[0] == "", sys.version_info[:2], sys.platform, sys.byteorder)\'',
     'True (3, 13) linux little\n',
     '', 0),
    ("python3 -c 'import datetime; print(datetime.timedelta(hours=25), datetime.date(2026, 1, 2).isoformat())'",
     '1 day, 1:00:00 2026-01-02\n',
     '', 0),
    ('python3 -c \'from pathlib import Path; p = Path("/tmp/g/x.tar.gz"); print(p.name, p.suffix, p.suffixes, p.stem, p.parent, p.parts, repr(p))\'',
     "x.tar.gz .gz ['.tar', '.gz'] x.tar /tmp/g ('/', 'tmp', 'g', 'x.tar.gz') PosixPath('/tmp/g/x.tar.gz')\n",
     '', 0),
    ('python3 -c $\'from pathlib import Path\\nPath("/tmp/g/w.txt").write_text("ww")\\nprint(Path("/tmp/g/w.txt").read_text(), Path("/tmp/g/w.txt").exists(), sorted(x.name for x in Path("/tmp/g").iterdir()))\'',
     "ww True ['w.txt']\n",
     '', 0),
    ('python3 -c \'import shutil; print(shutil.which("ls"), shutil.which("nopecmd"))\'',
     '/usr/bin/ls None\n',
     '', 0),
    ('python3 -c \'import io; b = io.BytesIO(); b.write(b"z"); print(b.getvalue())\'',
     "b'z'\n",
     '', 0),
    ('python3 -c \'import logging; logging.warning("w %d", 5); logging.info("no")\'',
     '',
     'WARNING:root:w 5', 0),
    ("python3 -c $'import threading\\nr = []\\nt = threading.Thread(target=r.append, args=(7,))\\nt.start(); t.join()\\nprint(r, threading.current_thread().name)'",
     '[7] MainThread\n',
     '', 0),
    ('python3 -c \'print("{0} {1[0]} {x}".format("a", [9], x=3), "%s-%d" % ("q", 4), f"{1+1:03d}")\'',
     'a 9 3 q-4 002\n',
     '', 0),
    ('python3 -c $\'import socket\\nprint(socket.gethostbyname("localhost"), socket.htons(1))\'',
     '127.0.0.1 256\n',
     '', 0),
    ('python3 -c $\'import zlib, base64, binascii, struct\\nprint(zlib.decompress(zlib.compress(b"hi")), base64.b64decode("aGk="), binascii.hexlify(b"\\\\x01"), struct.pack("<I", 1))\'',
     "b'hi' b'hi' b'01' b'\\x01\\x00\\x00\\x00'\n",
     '', 0),
]


for case, out, err, rc in GOLDEN:
    sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.23",
                         peer_port=40888)
    sh.run("mkdir -p /tmp/g; cd /tmp/g")
    sh._err[:] = []
    sh.exec_mode = True
    got = sh.run(case)
    got_err = "\n".join(str(e).rstrip("\n") for e in sh._err)
    check("stdout:  %s" % case[:60], got, out)
    check("stderr:  %s" % case[:60], got_err, err)
    check("status:  %s" % case[:60], sh.last_rc or 0, rc)

passed = sum(1 for x in CHECKS if x)
for f in FAILS:
    print(" ", f)
print("   pysim3: %d/%d" % (passed, len(CHECKS)))
sys.exit(1 if FAILS else 0)
