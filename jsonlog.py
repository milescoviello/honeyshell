"""The capture's JSON-lines event logs, rotated before they fill the guest.

ssh.jsonl and http.jsonl were appended to forever: 284 MB and 692 MB live on
a 2 GB VM. Anything that reads one whole gets slower without bound, and
reading http.jsonl inside honeypot-ssh was proven to OOM-kill the unit --
every session dropped, port 22 refused until systemd restarted it.

append() rotates a log once it reaches ROTATE_BYTES, checked by the writer
on each append and under the writer's own lock, so a line is never split
and nothing is truncated: the full file is renamed, the next line starts a
new one. Lines are written exactly as before.

Rotated names are timestamped (ssh.jsonl.20261122T201500.123456Z), not shifted
.1/.2/.3. honeypot-sync tars the log directory and rsyncs it into the
archive without --delete, so a unique name is copied once and kept there
for good; shifting names would overwrite the archive's older generations on
every rotation. The guest itself keeps only the newest KEEP.
"""

import glob
import os
import re
import time

ROTATE_BYTES = int(os.environ.get("HONEY_LOG_ROTATE_BYTES", str(64 << 20)))
KEEP = int(os.environ.get("HONEY_LOG_KEEP", "3"))

_GEN = re.compile(r"^(\d{8}T\d{6}\.\d{6}Z)(?:-(\d+))?$")


def _key(path, base):
    m = _GEN.match(path[len(base) + 1:])
    return (m.group(1), int(m.group(2) or 0))


def rotated(path):
    """The rotated generations of `path`, oldest first."""
    out = []
    for p in glob.glob(glob.escape(path) + ".*"):
        suffix = p[len(path) + 1:]
        if _GEN.match(suffix):
            out.append(p)
    # The stamp is fixed-width, so its text order is time order; a
    # collision within one microsecond carries "-N" after it.
    return sorted(out, key=lambda p: _key(p, path))


def rotate(path, now=None):
    """Rename `path` to its timestamped generation; drop all but KEEP."""
    t = time.time() if now is None else now
    stamp = "%s.%06dZ" % (time.strftime("%Y%m%dT%H%M%S", time.gmtime(t)),
                          int(round((t % 1) * 1e6)) % 1000000)
    # A name is never reused, even after the guest prunes it: the archive
    # keeps every generation under its name, and reusing one would overwrite
    # it there. A collision takes the next number above any existing one.
    same = [_key(g, path)[1] for g in rotated(path)
            if _key(g, path)[0] == stamp]
    dst = "%s.%s" % (path, stamp)
    if same or os.path.exists(dst):
        dst = "%s.%s-%d" % (path, stamp, max(same + [0]) + 1)
    os.rename(path, dst)
    gens = rotated(path)
    for old in gens[:max(0, len(gens) - KEEP)]:
        try:
            os.remove(old)
        except OSError:
            pass
    return dst


def append(path, line, limit=None):
    """Append one JSON line (no trailing newline), rotating first if the
    file would pass `limit` bytes. Call under the writer's lock."""
    limit = ROTATE_BYTES if limit is None else limit
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    if size and size + len(line.encode("utf-8")) + 1 > limit:
        rotate(path)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())
