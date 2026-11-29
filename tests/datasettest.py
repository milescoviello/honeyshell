#!/usr/bin/env python3
"""The dataset files had no bytes, and the box had no zstd to read them.

On 2026-10-17 the most careful visitor this box has had spent forty minutes
working through it -- wp-config, the training configs, `ls /data` -- and
the last two things it did were:

    head -c 5242880 /data/raw/dump-00.jsonl.zst | md5sum   -> MemoryError
    zstdcat /data/raw/dump-00.jsonl.zst | head -2          -> not found

It never came back. The 41 GB dumps and the 10 GiB shards were described
to the VFS as ELF images of that size, so any read synthesised the whole
thing (and would have started `7f 45 4c 46` where zstd starts
`28 b5 2f fd`); and a box holding six .jsonl.zst files that a job reads
every hour had no zstd package.

Now they are bigdata.py blobs, served by range: a zstd stream whose first
megabyte really decodes to JSONL, and tar shards whose every member sits at
a computable offset. zstd is the system libzstd through ctypes, and every
message below was measured from zstd 1.5.7+dfsg-1 on trixie
(measurements/trixie-2026-11-19/).

Usage:  python3 tests/datasettest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import hashlib
import json
import os
import sys
import tempfile
import time

TMP = tempfile.mkdtemp(prefix="dataset-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")
os.environ.setdefault("HONEY_PERSONA", "default")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bigdata                                                # noqa: E402
import fakeshell as fs                                        # noqa: E402
import dataplan                                               # noqa: E402

# The first export's size is the plan's now (dataplan: ~38-39 GB, a
# function of the box's first boot), not the fixed 41,231,686,041 every
# raw dump used to share -- six identical sizes was a review's tell.
SZ = dataplan.exports(fs.SETUP_TS, time.time())[0][1]
import persona                                                # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


S = fs.Shell(fs.VFS(), peer="203.0.113.78", user="root")
S.exec_mode = True
S._sleep_left = 0.0          # the suite does not need the real waits


def run(cmd):
    try:
        out = S.run(cmd)
        err = "".join(S._err)
        S._err.clear()
        return (out or ""), err, S.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


D = "/data/raw/" + persona.DUMP_FMT % 0
SH = "/data/shards/shard-00000.tar"

# --- the visitor's two commands ---------------------------------------
t0 = time.time()
out, err, rc = run("head -c 5242880 %s | md5sum" % D)
check("head -c 5MB of a dump hashes instead of crashing",
      (rc, len(out.split()[0]) if out else 0), (0, 32),
      "MemoryError here was the end of the 2026-10-17 visit")
check("...and quickly", time.time() - t0 < 5, True)
out, err, rc = run("zstdcat %s | head -2" % D)
lines = out.splitlines()
check("zstdcat prints two JSONL records", len(lines), 2)
check("...that parse, with the SFT shape",
      sorted(json.loads(lines[0])) if lines else None,
      ["id", "messages", "meta", "source"])
check("zstd is installed, by dpkg's account",
      run("dpkg -l zstd | tail -1")[0].split()[:3],
      ["ii", "zstd", "1.5.7+dfsg-1"])
check("zstdcat is the link the package ships",
      run("readlink /usr/bin/zstdcat")[0], "zstd\n")
check("zstd -V", run("zstd -V")[0],
      "*** Zstandard CLI (64-bit) v1.5.7, by Yann Collet ***\n")
check("zstdcat -V is terse, as measured", run("zstdcat -V")[0], "1.5.7\n")

# --- the bytes ----------------------------------------------------------
check("a dump starts with the zstd magic",
      run("head -c 4 %s | od -An -tx1" % D)[0].split(), ["28", "b5", "2f", "fd"],
      "it was an ELF image: 7f 45 4c 46")
check("ls -l keeps the real size",
      run("ls -l %s" % D)[0].split()[4], str(SZ))
check("wc -c agrees with ls", run("wc -c %s" % D)[0].split()[0],
      str(SZ))
head = run("head -c 1048576 %s | md5sum" % D)[0]
check("two reads of the same range agree",
      run("head -c 1048576 %s | md5sum" % D)[0], head)
deep = bigdata.dump_range(D, SZ, 30000 << 20, 64)
check("dd skip= reaches 30 GB in",
      run("dd if=%s bs=1M skip=30000 count=1 2>/dev/null | head -c 64 | "
          "od -An -tx1" % D)[0].split(),
      ["%02x" % b for b in deep])
tail = bigdata.dump_range(D, SZ, SZ - 16, 16)
check("tail -c reads the real end of the file",
      run("tail -c 16 %s | od -An -tx1" % D)[0].split(),
      ["%02x" % b for b in tail],
      "tail had only the leading read cap, so its 'end' was 8 MiB in")
s1 = run("sha256sum %s" % D)[0]
check("sha256sum is stable across runs", run("sha256sum %s" % D)[0], s1)
check("...and names the file", s1.split()[1:], [D])

if bigdata.available():
    pre, raw = bigdata._dump_prefix(D)
    plain, status = bigdata.decompress(pre, 64 << 20)
    check("the stored prefix is real zstd that libzstd decodes",
          (status, plain[:1]), ("truncated", b"{"),
          "truncated, because the frame goes on past the prefix")
    first = plain.split(b"\n", 1)[0].decode()
    check("...to the same first record zstdcat prints",
          first, lines[0] if lines else None)

# --- zstd -l / -t on a dump --------------------------------------------
out = run("zstd -l %s" % D)[0].splitlines()
check("zstd -l header", out[0] if out else None,
      "Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename")
check("zstd -l row: streamed frame, size unknown",
      out[1] if len(out) > 1 else None,
      "     1      0    %.1f GiB" % (SZ / 2.0 ** 30) + " " * 23
      + "XXH64  " + D)

# --- zstd on ordinary files, every message measured ----------------------
run("mkdir -p /zt && printf 'hello zstd\\n' > /zt/a.txt")
out, err, rc = run("cd /zt && zstd a.txt")
check("compressing prints the measured summary",
      (err, rc),
      ("a.txt                :218.18%   (    11 B =>     24 B, a.txt.zst) \n",
       0))
check("zstdcat round-trips", run("zstdcat /zt/a.txt.zst")[0], "hello zstd\n")
check("zstd -l on a small file: the unit is right-aligned in four",
      run("zstd -l /zt/a.txt.zst")[0].splitlines()[1],
      "     1      0      24   B        11   B  0.458  XXH64  /zt/a.txt.zst")
out, err, rc = run("cd /zt && zstd a.txt")
check("an existing output is refused over ssh",
      (err, rc), ("zstd: a.txt.zst already exists; overwrite (y/n) ? Not "
                  "overwritten  \n \n", 1))
check("a .zst compresses again rather than being refused",
      run("cd /zt && zstd -q a.txt.zst && ls a.txt.zst.zst")[0],
      "a.txt.zst.zst\n")
check("decompressing a file with no known suffix",
      run("zstd -d /zt/a.txt")[1:],
      ("zstd: /zt/a.txt: unknown suffix (.zst/.tzst/.gz/.tgz/.lzma/.xz/.txz/"
       ".lz4/.tlz4 expected). Can't derive the output file name. Specify it "
       "with -o dstFileName. Ignoring.\n", 1))
check("a missing input",
      run("zstdcat /zt/nope.zst")[1:],
      ("zstd: can't stat /zt/nope.zst : No such file or directory -- "
       "ignored \n", 1))
run("head -c 20 /zt/a.txt.zst > /zt/t.zst")
check("a truncated stream", run("zstdcat /zt/t.zst")[1:],
      ("t.zst : Read error (39) : premature end \n".replace(
          "t.zst", "/zt/t.zst"), 1))
check("zstdcat passes plain text through (-f)",
      run("zstdcat /zt/a.txt")[::2], ("hello zstd\n", 0))
check("-l from stdin", run("cat /zt/a.txt.zst | zstd -l")[1:],
      ("zstd: --list does not support reading from standard input \n"
       "No files given \n", 1))
check("an unknown option prints the short help",
      run("zstd --frobnicate")[1].splitlines()[0],
      "Incorrect parameter: --frobnicate ")
check("zstdgrep prefixes with several files",
      run("zstdgrep -c hello /zt/a.txt.zst /zt/a.txt.zst")[0],
      "/zt/a.txt.zst:1\n/zt/a.txt.zst:1\n")
check("zstdcat reads gzip too (the package links zlib)",
      run("echo zzz | gzip > /zt/g.gz; zstdcat /zt/g.gz")[0], "zzz\n")

# --- shards -------------------------------------------------------------
size = int(run("stat -c %%s %s" % SH)[0] or 0)
check("a shard is a whole number of 10240-byte tar records",
      size % bigdata.RECORD, 0, "tarfile pads every archive it closes")
out = run("tar tvf %s | head -2" % SH)[0].splitlines()
check("tar tvf lists the first sample",
      [x.split()[-1] for x in out],
      ["000000000.json", "000000000.input_ids.npy"])
meta = run("tar xOf %s 000000002.json" % SH)[0]
check("tar xOf extracts a member, and it is valid JSON",
      json.loads(meta)["__key__"] if meta else None, "000000002",
      "the key was a zero-padded JSON number, which no parser accepts")
npy = bigdata.member_bytes(SH, "shard-00000", size, "000000002.input_ids.npy",
                           0, (0, 0, "", ""))
check("the npy member's header is numpy's v1.0",
      npy[:6] if npy else None, b"\x93NUMPY")
# file pads after the name so the answers line up (trixie, measured).
_w = max(len(D), len(SH)) + 1
check("file(1) on the dataset blobs",
      run("file %s %s" % (D, SH))[0],
      "%-*s Zstandard compressed data (v0.8+), Dictionary ID: None\n"
      "%-*s POSIX tar archive\n" % (_w, D + ":", _w, SH + ":"))

# --- copies -------------------------------------------------------------
# The 2026-10-17 visitor also ran `dd if=dump of=/tmp/...`; a copy made
# out of what a read can reach was an 8 MiB file with another checksum.
run("cp %s /tmp/copy.zst" % D)
check("cp keeps the real size", run("stat -c %s /tmp/copy.zst")[0].strip(),
      str(SZ))
check("...and the same checksum",
      run("sha256sum /tmp/copy.zst")[0].split()[0], s1.split()[0])
out, err, rc = run("dd if=%s of=/tmp/dd.zst bs=1M" % D)
check("dd of= copies the whole file", run("stat -c %s /tmp/dd.zst")[0].strip(),
      str(SZ))
check("...and says so", err.splitlines()[-1].split(" copied")[0]
      if err else None, "%d bytes (%d GB, %d GiB)" % (
          SZ, round(SZ / 1e9), round(SZ / 2.0 ** 30)))
check("dd count= copies a prefix with the same bytes",
      run("dd if=%s of=/tmp/dd10.zst bs=1M count=2 2>/dev/null; "
          "cmp /tmp/dd10.zst <(head -c 2097152 %s) && echo same" % (D, D))[0],
      "same\n")

for f in FAILS:
    print(" ", f)
print("   dataset: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
