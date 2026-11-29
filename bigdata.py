"""Large synthetic data files, served as byte ranges and never materialised.

The dataset under /data is tens of terabytes: six 41 GB zstd dumps and two
thousand ~10 GiB webdataset shards. They used to be described to the VFS as
ELF images of that size, so the first `head -c 5242880 dump-00.jsonl.zst`
asked elf_body() for 41 GB, raised MemoryError, and the session got a crash
instead of bytes -- on the files that drew the most careful visitor this box
has had. `head -c 16 | xxd` on one would also have printed `7f 45 4c 46`
where every zstd file starts `28 b5 2f fd`.

Everything here is deterministic in (key, offset), so two reads of the same
range agree, `tail -c` agrees with `dd skip=`, and nothing depends on what
was read before.

zstd itself is the system's libzstd through ctypes. It is already on every
Debian 13 box (apt, dpkg and systemd link it), so nothing new is installed
on the machine we expect to be compromised, and attacker-supplied .zst files
decode with the real implementation rather than a reimplementation of it.
Same reasoning, and the same pattern, as the ML-KEM primitive in mlkem_kex.
Every decompression is bounded: a zstd bomb is one command away.
"""

import bisect
import ctypes
import ctypes.util
import hashlib
import json
import random
import struct
import tarfile
import threading
import zlib

# ---------------------------------------------------------------- libzstd

ZSTD_MAGIC = 0xFD2FB528
ZSTD_c_compressionLevel = 100
ZSTD_c_checksumFlag = 201
ZSTD_c_contentSizeFlag = 200
ZSTD_e_continue, ZSTD_e_flush, ZSTD_e_end = 0, 1, 2
ZSTD_CONTENTSIZE_UNKNOWN = (1 << 64) - 1
ZSTD_CONTENTSIZE_ERROR = (1 << 64) - 2


class _InBuf(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t),
                ("pos", ctypes.c_size_t)]


class _OutBuf(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t),
                ("pos", ctypes.c_size_t)]


_LIB = None
_LIB_LOCK = threading.Lock()


def _lib():
    """The system libzstd, or None. Loaded once, on first use."""
    global _LIB
    if _LIB is not None:
        return _LIB or None
    with _LIB_LOCK:
        if _LIB is not None:
            return _LIB or None
        name = ctypes.util.find_library("zstd") or "libzstd.so.1"
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            _LIB = False
            return None
        sz, vp, cp = ctypes.c_size_t, ctypes.c_void_p, ctypes.c_char_p
        sig = {
            "ZSTD_versionString": ([], cp),
            "ZSTD_isError": ([sz], ctypes.c_uint),
            "ZSTD_getErrorName": ([sz], cp),
            "ZSTD_createCCtx": ([], vp),
            "ZSTD_freeCCtx": ([vp], sz),
            "ZSTD_CCtx_setParameter": ([vp, ctypes.c_int, ctypes.c_int], sz),
            "ZSTD_CCtx_setPledgedSrcSize": ([vp, ctypes.c_ulonglong], sz),
            "ZSTD_compressStream2": ([vp, ctypes.POINTER(_OutBuf),
                                      ctypes.POINTER(_InBuf), ctypes.c_int],
                                     sz),
            "ZSTD_createDCtx": ([], vp),
            "ZSTD_freeDCtx": ([vp], sz),
            "ZSTD_decompressStream": ([vp, ctypes.POINTER(_OutBuf),
                                       ctypes.POINTER(_InBuf)], sz),
            "ZSTD_findFrameCompressedSize": ([cp, sz], sz),
            "ZSTD_getFrameContentSize": ([cp, sz], ctypes.c_ulonglong),
            "ZSTD_CStreamOutSize": ([], sz),
            "ZSTD_DStreamOutSize": ([], sz),
        }
        try:
            for fn, (args, res) in sig.items():
                f = getattr(lib, fn)
                f.argtypes, f.restype = args, res
        except AttributeError:
            _LIB = False
            return None
        _LIB = lib
        return lib


def available():
    return _lib() is not None


def version():
    lib = _lib()
    return lib.ZSTD_versionString().decode() if lib else "1.5.7"


def _err(lib, code):
    return lib.ZSTD_getErrorName(code).decode("latin-1", "replace")


class Compressor:
    """A streaming compressor: feed() and flush() never end the frame.

    That is what a dump being written by `zstd -T0 < pipe` looks like from
    the outside -- no content size in the header, a checksum promised, and
    a frame that only ends at EOF -- and it is what lets a prefix of the
    stream be served on its own: decompress it and you get records, then
    the same "premature end" a truncated real file gives.
    """

    def __init__(self, level=3, checksum=True, pledged=None):
        self.lib = _lib()
        if self.lib is None:
            raise RuntimeError("libzstd unavailable")
        self.cctx = self.lib.ZSTD_createCCtx()
        self.lib.ZSTD_CCtx_setParameter(self.cctx, ZSTD_c_compressionLevel,
                                        level)
        self.lib.ZSTD_CCtx_setParameter(self.cctx, ZSTD_c_checksumFlag,
                                        1 if checksum else 0)
        if pledged is not None:
            self.lib.ZSTD_CCtx_setPledgedSrcSize(self.cctx, pledged)
        self.chunk = self.lib.ZSTD_CStreamOutSize()

    def _run(self, data, mode):
        lib = self.lib
        src = ctypes.create_string_buffer(data, len(data)) if data else None
        inb = _InBuf(ctypes.cast(src, ctypes.c_void_p) if src else None,
                     len(data), 0)
        dst = ctypes.create_string_buffer(self.chunk)
        out = []
        while True:
            outb = _OutBuf(ctypes.cast(dst, ctypes.c_void_p), self.chunk, 0)
            rem = lib.ZSTD_compressStream2(self.cctx, ctypes.byref(outb),
                                           ctypes.byref(inb), mode)
            if lib.ZSTD_isError(rem):
                raise RuntimeError(_err(lib, rem))
            out.append(dst.raw[:outb.pos])
            if mode == ZSTD_e_continue:
                if inb.pos >= inb.size:
                    break
            elif rem == 0:
                break
        return b"".join(out)

    def feed(self, data):
        return self._run(data, ZSTD_e_continue)

    def flush(self):
        return self._run(b"", ZSTD_e_flush)

    def end(self, data=b""):
        return self._run(data, ZSTD_e_end)

    def close(self):
        if self.cctx:
            self.lib.ZSTD_freeCCtx(self.cctx)
            self.cctx = None

    def __del__(self):
        try:
            self.close()
        except Exception:                                     # noqa: BLE001
            pass


def compress(data, level=3, checksum=True):
    """One complete frame, the way the zstd CLI writes a regular file:
    content size in the header (the CLI knows it from stat) and an XXH64
    checksum."""
    c = Compressor(level, checksum, pledged=len(data))
    try:
        return c.end(data)
    finally:
        c.close()


def decompress(data, limit):
    """(bytes, status) for every frame in `data`, stopping at `limit` bytes.

    status is "ok" when the input ended on a frame boundary, "truncated"
    when it ended inside a frame, "limit" when the output cap was reached,
    or "error:<libzstd's name for it>". Skippable frames -- pzstd writes one
    in front of every frame -- are passed over by libzstd itself.
    """
    lib = _lib()
    if lib is None:
        return b"", "error:Unknown frame descriptor"
    if not data:
        return b"", "ok"
    dctx = lib.ZSTD_createDCtx()
    try:
        src = ctypes.create_string_buffer(data, len(data))
        inb = _InBuf(ctypes.cast(src, ctypes.c_void_p), len(data), 0)
        step = lib.ZSTD_DStreamOutSize()
        dst = ctypes.create_string_buffer(step)
        out, total, last = [], 0, 0
        while inb.pos < inb.size or last:
            outb = _OutBuf(ctypes.cast(dst, ctypes.c_void_p), step, 0)
            before = inb.pos
            last = lib.ZSTD_decompressStream(dctx, ctypes.byref(outb),
                                             ctypes.byref(inb))
            if lib.ZSTD_isError(last):
                return b"".join(out), "error:" + _err(lib, last)
            if outb.pos:
                out.append(dst.raw[:outb.pos])
                total += outb.pos
                if total >= limit:
                    return b"".join(out)[:limit], "limit"
            if inb.pos == before and outb.pos == 0:
                break
            if inb.pos >= inb.size and outb.pos < step:
                break
        return b"".join(out), ("truncated" if last else "ok")
    finally:
        lib.ZSTD_freeDCtx(dctx)


def is_zstd(data):
    if len(data) < 4:
        return False
    m = struct.unpack("<I", data[:4])[0]
    return m == ZSTD_MAGIC or (m & 0xFFFFFFF0) == 0x184D2A50


def frames(data):
    """What `zstd -l` reports: a list of frame dicts, plus an error string.

    Each dict has compressed (bytes), content (int or None), checksum
    (bool), window (bytes), skippable (bool) and dictid.
    """
    lib = _lib()
    res, pos, n = [], 0, len(data)
    while pos < n:
        if n - pos < 4:
            return res, "truncated"
        magic = struct.unpack("<I", data[pos:pos + 4])[0]
        if (magic & 0xFFFFFFF0) == 0x184D2A50:
            if n - pos < 8:
                return res, "truncated"
            size = 8 + struct.unpack("<I", data[pos + 4:pos + 8])[0]
            res.append({"skippable": True, "compressed": size,
                        "content": None, "checksum": False, "window": 0,
                        "dictid": 0})
            pos += size
            continue
        if magic != ZSTD_MAGIC:
            return res, "unknown"
        hdr = _frame_header(data[pos:pos + 18])
        chunk = data[pos:]
        csize = lib.ZSTD_findFrameCompressedSize(chunk, len(chunk)) \
            if lib else None
        if csize is None or lib.ZSTD_isError(csize):
            hdr.update(skippable=False, compressed=n - pos, incomplete=True)
            res.append(hdr)
            return res, "truncated"
        cs = lib.ZSTD_getFrameContentSize(chunk, len(chunk))
        hdr.update(skippable=False, compressed=csize,
                   content=None if cs >= ZSTD_CONTENTSIZE_ERROR else cs)
        res.append(hdr)
        pos += csize
    return res, ""


def _frame_header(b):
    """Window size, dictionary id and checksum flag, from RFC 8878 3.1.1."""
    if len(b) < 6:
        return {"window": 0, "dictid": 0, "checksum": False, "content": None}
    fhd = b[4]
    single = (fhd >> 5) & 1
    checksum = bool((fhd >> 2) & 1)
    did_flag = fhd & 3
    fcs_flag = fhd >> 6
    p = 5
    window = 0
    if not single:
        wd = b[p]
        p += 1
        exp, mant = wd >> 3, wd & 7
        base = 1 << (10 + exp)
        window = base + (base // 8) * mant
    did_len = (0, 1, 2, 4)[did_flag]
    dictid = int.from_bytes(b[p:p + did_len], "little") if did_len else 0
    p += did_len
    fcs_len = (1 if single else 0, 2, 4, 8)[fcs_flag]
    content = None
    if fcs_len:
        content = int.from_bytes(b[p:p + fcs_len], "little")
        if fcs_len == 2:
            content += 256
        if single:
            window = content
    return {"window": window, "dictid": dictid, "checksum": checksum,
            "content": content}


# ---------------------------------------------------------- synthetic SFT

# Supervised fine-tuning records for an assistant that answers questions
# about running and operating software. Deliberately free of anything that
# reads as personal data: no names, no emails, no phone numbers, no order
# numbers. A dump that looked like a customer database would be one an
# attacker might publish, and fake PII is still a harm to whoever it
# happens to collide with.
_TOPICS = (
    ("nginx", "a reverse proxy", ("upstream timed out", "502 Bad Gateway",
                                  "client intended to send too large body")),
    ("PostgreSQL", "the database", ("too many connections",
                                    "could not serialize access",
                                    "checkpoints are occurring too frequently")),
    ("systemd", "a service", ("start request repeated too quickly",
                              "Main process exited, code=killed",
                              "Dependency failed")),
    ("Docker", "a container", ("no space left on device",
                               "OCI runtime create failed",
                               "port is already allocated")),
    ("Kubernetes", "a deployment", ("CrashLoopBackOff", "ImagePullBackOff",
                                    "OOMKilled")),
    ("Python", "a worker", ("ModuleNotFoundError", "RecursionError",
                            "MemoryError")),
    ("Redis", "the cache", ("OOM command not allowed",
                            "MISCONF Redis is configured to save RDB",
                            "max number of clients reached")),
    ("git", "the repository", ("non-fast-forward", "detached HEAD",
                               "refusing to merge unrelated histories")),
    ("cron", "a scheduled job", ("No MTA installed, discarding output",
                                 "bad minute", "command not found")),
    ("TLS", "the certificate", ("certificate has expired",
                                "unable to get local issuer certificate",
                                "handshake failure")),
)
_ASKS = (
    "Our {tool} setup keeps failing with \"{err}\". What should I check first?",
    "I'm seeing \"{err}\" from {what} after a deploy. How do I debug this?",
    "Can you explain what \"{err}\" means in {tool} and how to fix it?",
    "What's the safest way to recover when {what} reports \"{err}\"?",
    "Is \"{err}\" in {tool} something I can ignore, or is it a real problem?",
    "We get \"{err}\" a few times a day. How do I find the root cause?",
    "Write a short runbook entry for \"{err}\" in {tool}.",
    "How would you monitor {what} so we hear about \"{err}\" before users do?",
)
_OPEN = (
    "Start by confirming the error is current rather than a stale log line.",
    "That message usually points at a resource limit rather than a bug.",
    "The quickest way in is to reproduce it on purpose with logging turned up.",
    "Before changing anything, capture the state so you can compare later.",
    "This one is common, and the fix depends on which side is saturated.",
)
_STEPS = (
    "Check the service logs around the first occurrence, not the latest one.",
    "Compare the configured limit with what the process is actually using.",
    "Look at what changed in the last deploy, including configuration.",
    "Run the failing step by hand with verbose output enabled.",
    "Confirm the dependency it talks to is healthy and reachable.",
    "Check disk space and inode usage on every volume it writes to.",
    "Make sure clocks are in sync; skew breaks more than it seems to.",
    "Restart only the affected component and watch whether it recurs.",
    "Raise the limit temporarily to confirm the diagnosis, then size it properly.",
    "Add an alert on the leading indicator rather than on the error itself.",
)
_CLOSE = (
    "If it comes back after that, collect a fresh trace and compare the two.",
    "Write down what you found so the next person does not start from zero.",
    "Once it is stable, turn verbose logging back off.",
    "Treat a repeat as a capacity question rather than a configuration one.",
)
_SOURCES = ("ops-forum", "runbooks", "tickets-anon", "docs-qa", "synthetic")
_SVCS = ("api", "worker", "web", "ingest", "billing", "search", "auth",
         "scheduler", "gateway", "export")


def _excerpt(r, err):
    """A few log lines pasted under the question, the way people paste them.

    Without these the text was template sentences and compressed about 15x,
    so `zstd -t` on a 41 GB dump would have reported 600 GB of JSONL --
    three times what chat-format SFT data actually compresses to. Request
    ids, pids, ports and latencies are the entropy real pastes carry.
    Addresses are RFC1918 only: nothing here names a real host.
    """
    t = 1735689600 + r.randrange(0, 300 * 86400)
    svc = "%s-%05x" % (r.choice(_SVCS), r.getrandbits(20))
    lines = []
    for _ in range(r.randint(2, 5)):
        t += r.randrange(1, 900)
        ms = r.randrange(1000)
        stamp = "%s.%03dZ" % (_iso(t), ms)
        lines.append(
            "%s %s [pid %d] %s request_id=%012x upstream=10.%d.%d.%d:%d "
            "%.3fs" % (stamp, svc, r.randrange(300, 65000), err,
                       r.getrandbits(48), r.randrange(256), r.randrange(256),
                       r.randrange(1, 255), r.choice((80, 443, 5432, 6379,
                                                       8080, 9000)),
                       r.random() * 30))
    return "\n".join(lines)


def _iso(t):
    import time as _t
    return _t.strftime("%Y-%m-%dT%H:%M:%S", _t.gmtime(t))


def sft_record(key, i):
    """Record `i` of the dump named by `key`, as one JSON line."""
    r = random.Random("%s:%d" % (key, i))
    tool, what, errs = r.choice(_TOPICS)
    err = r.choice(errs)
    ask = r.choice(_ASKS).format(tool=tool, what=what, err=err)
    if r.random() < 0.7:
        ask += "\n\n" + _excerpt(r, err)
    steps = r.sample(_STEPS, r.randint(3, 5))
    body = " ".join([r.choice(_OPEN)]
                    + ["%d. %s" % (k + 1, s) for k, s in enumerate(steps)]
                    + [r.choice(_CLOSE)])
    rec = {
        "id": "%s-%09d" % (hashlib.sha1(key.encode()).hexdigest()[:8], i),
        "source": r.choice(_SOURCES),
        "messages": [{"role": "user", "content": ask},
                     {"role": "assistant", "content": body}],
        "meta": {"lang": "en", "quality": round(0.55 + r.random() * 0.44, 3),
                 "tokens": 40 + len(body) // 4,
                 "minhash": "%016x" % r.getrandbits(64)},
    }
    return json.dumps(rec, ensure_ascii=False) + "\n"


def sft_text(key, start, limit):
    """JSONL from record `start`, up to `limit` bytes (whole lines only,
    except that the last line is cut at the limit the way a capped stream
    cuts it)."""
    out, total, i = [], 0, start
    while total < limit:
        line = sft_record(key, i)
        out.append(line)
        total += len(line)
        i += 1
    return "".join(out)[:limit]


# ------------------------------------------------------------ zstd dumps

DUMP_PREFIX = 1 << 20          # compressed bytes that really decode
_dump_cache = {}
_dump_lock = threading.Lock()


def _dump_prefix(key):
    """(compressed prefix, uncompressed bytes it holds). Cached per key.

    Built by compressing records until about DUMP_PREFIX compressed bytes
    exist, flushing every few hundred records so the prefix ends on a
    block boundary. Without libzstd the prefix is just the frame header
    and the rest of the file is filler -- the decoder that would notice is
    missing too.
    """
    with _dump_lock:
        hit = _dump_cache.get(key)
        if hit is not None:
            return hit
        if not available():
            hit = (struct.pack("<I", ZSTD_MAGIC) + b"\x04\x58", 0)
        else:
            c = Compressor(level=3, checksum=True)
            parts, raw, size, i = [], 0, 0, 0
            try:
                while size < DUMP_PREFIX:
                    batch = "".join(sft_record(key, i + k) for k in range(400))
                    i += 400
                    raw += len(batch)
                    b = c.feed(batch.encode()) + c.flush()
                    parts.append(b)
                    size += len(b)
            finally:
                c.close()
            hit = (b"".join(parts), raw)
        if len(_dump_cache) > 16:
            _dump_cache.clear()
        _dump_cache[key] = hit
        return hit


def _filler(key, start, length):
    """High-entropy bytes, which is what the inside of a zstd stream is.
    64 KiB blocks of SHAKE-256, so any range is a few C calls."""
    out, blk = [], 1 << 16
    first, last = start // blk, (start + length - 1) // blk
    for b in range(first, last + 1):
        data = hashlib.shake_256(("%s#%d" % (key, b)).encode()).digest(blk)
        lo = start - b * blk if b == first else 0
        hi = start + length - b * blk if b == last else blk
        out.append(data[lo:hi])
    return b"".join(out)


def dump_range(key, size, start, length):
    if start >= size or length <= 0:
        return b""
    length = min(length, size - start)
    pre, _raw = _dump_prefix(key)
    out = []
    if start < len(pre):
        take = pre[start:start + length]
        out.append(take)
        start += len(take)
        length -= len(take)
    if length > 0:
        out.append(_filler(key, start, length))
    return b"".join(out)


def dump_uncompressed(key, size):
    """What the whole dump would decompress to, from the prefix's ratio."""
    pre, raw = _dump_prefix(key)
    if not pre or not raw:
        return size * 4
    return int(size * raw / len(pre))


def dump_text(key, limit):
    """zstdcat of the dump, up to `limit` bytes."""
    return sft_text(key, 0, limit)


# ---------------------------------------------------- webdataset shards

#: One sample is two members at fixed sizes, so any byte of a shard can be
#: computed without reading the ones before it. The metadata JSON has only
#: fixed-width fields, which keeps its length constant without padding.
NPY_TOKENS = 4096
VOCAB = 128256                 # Llama 3's tokenizer
_NPY_HDR = (b"\x93NUMPY\x01\x00" + struct.pack("<H", 118)
            + b"{'descr': '<i4', 'fortran_order': False, 'shape': (4096,), }"
            .ljust(117) + b"\n")
NPY_SIZE = len(_NPY_HDR) + NPY_TOKENS * 4
_BLK = 512
RECORD = 20 * _BLK             # tarfile pads an archive to this


def _pad(n):
    return (n + _BLK - 1) // _BLK * _BLK


def _meta(shard, row, sha):
    # "__key__" as a zero-padded string, the way webdataset names a sample:
    # a JSON number cannot carry leading zeros, and a fixed width is what
    # keeps every member the same size.
    return ('{"__key__": "%09d", "shard": "%s", "tokens": %d, "sha1": "%s"}'
            % (row, shard, NPY_TOKENS, sha)).encode()


_META_SIZE = len(_meta("shard-00000", 0, "0" * 40))
STRIDE = _BLK + _pad(_META_SIZE) + _BLK + _pad(NPY_SIZE)


def shard_samples(size):
    """How many whole samples fit, leaving room for the end-of-archive."""
    return max(0, (size - 2 * _BLK) // STRIDE)


def shard_round(size):
    """The largest size <= `size` a real tar could have: a multiple of the
    10240-byte record tarfile pads to. Whatever is left after the last whole
    sample is the end-of-archive blocks plus padding, and that is always at
    least the two zero blocks a valid archive needs, because STRIDE is a
    multiple of 512 and a record is twenty of them."""
    return max(RECORD, size // RECORD * RECORD)


def _tarhdr(name, size, mtime, uid, gid, uname, gname):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mtime, ti.mode = size, int(mtime), 0o644
    ti.uid, ti.gid, ti.uname, ti.gname = uid, gid, uname, gname
    return ti.tobuf(format=tarfile.USTAR_FORMAT)


def _sample(key, shard, idx, mtime, owner):
    """The STRIDE bytes of sample `idx` in shard `shard`."""
    uid, gid, uname, gname = owner
    seed = "%s/%s/%d" % (key, shard, idx)
    toks = hashlib.shake_256(seed.encode()).digest(NPY_TOKENS * 4)
    arr = b"".join(struct.pack("<i", v % VOCAB)
                   for v in struct.unpack("<%dI" % NPY_TOKENS, toks))
    npy = _NPY_HDR + arr
    row = idx
    meta = _meta(shard, row, hashlib.sha1(npy).hexdigest())
    base = "%09d" % row
    return b"".join((
        _tarhdr(base + ".json", len(meta), mtime, uid, gid, uname, gname),
        meta.ljust(_pad(len(meta)), b"\0"),
        _tarhdr(base + ".input_ids.npy", len(npy), mtime, uid, gid, uname,
                gname),
        npy.ljust(_pad(len(npy)), b"\0"),
    ))


def shard_range(key, shard, size, start, length, mtime, owner):
    if start >= size or length <= 0:
        return b""
    length = min(length, size - start)
    n = shard_samples(size)
    out, pos, end = [], start, start + length
    while pos < end:
        idx = pos // STRIDE
        if idx >= n:
            out.append(b"\0" * (end - pos))     # end-of-archive and padding
            break
        body = _sample(key, shard, idx, mtime, owner)
        lo = pos - idx * STRIDE
        hi = min(STRIDE, end - idx * STRIDE)
        out.append(body[lo:hi])
        pos = idx * STRIDE + hi
    return b"".join(out)


def shard_members(shard, size, mtime, owner, limit):
    """(name, size, mtime, uname, gname) for each member, up to `limit`."""
    uid, gid, uname, gname = owner
    n = shard_samples(size)
    for idx in range(min(n, (limit + 1) // 2)):
        base = "%09d" % idx
        yield base + ".json", _META_SIZE, mtime, uname, gname
        yield base + ".input_ids.npy", NPY_SIZE, mtime, uname, gname


def member_bytes(key, shard, size, name, mtime, owner):
    """The bytes of one member, or None if the shard has no such member."""
    base, _, ext = name.partition(".")
    if not base.isdigit() or ext not in ("json", "input_ids.npy"):
        return None
    idx = int(base)
    if idx >= shard_samples(size):
        return None
    body = _sample(key, shard, idx, mtime, owner)
    if ext == "json":
        return body[_BLK:_BLK + _META_SIZE]
    off = _BLK + _pad(_META_SIZE) + _BLK
    return body[off:off + NPY_SIZE]


# ------------------------------------------------------ torch checkpoints
#
# /data/runs/<run>/checkpoints/step-N/mp_rank_0R_model_states.pt is what
# DeepSpeed's torch.save() writes for tensor-parallel rank R of the 70B run.
# They were ELF images of 35 GB until 2026-11-23, so any read built the
# whole image and raised MemoryError: `head -c 1024` on one is the last
# thing the 10-17 visitor ran, and two credential sweeps that grep -r'd
# /data died the same way (all 32 MemoryError exec_crashed in the capture).
# A real .pt starts "PK\x03\x04", not "\x7fELF".
#
# The layout is torch 2.11's, measured byte for byte against real saves
# (one of 4.6 GB, so the zip64 paths are measured too): miniz STORE
# entries with flags 0x0808, every member's data aligned to 64 bytes by an
# "FB" extra field of 'Z's, a data descriptor after each member, members
# in the order data.pkl, .format_version, .storage_alignment, byteorder,
# data/0..N-1, version, .data/serialization_id, then the central
# directory, a zip64 end record and locator, and the classic end record.
# data.pkl is pickle protocol 2 exactly as Python's pickler writes torch's
# reduce of each tensor. The tensor bytes are bf16 drawn the way trained
# weights are distributed; nothing past the requested range is built.

CKPT_HIDDEN, CKPT_INTER, CKPT_LAYERS = 8192, 28672, 80
CKPT_VOCAB, CKPT_HEADS, CKPT_KV_HEADS, CKPT_TP = 128256, 64, 8, 4


def ckpt_tensors(tp=CKPT_TP, layers=CKPT_LAYERS):
    """(name, shape, kind) of one tensor-parallel rank's state dict, in the
    order a Llama-3.1-70B module yields them. Column-parallel weights are
    split on dim 0, row-parallel on dim 1, norms are replicated."""
    h, i = CKPT_HIDDEN, CKPT_INTER
    hd = h // CKPT_HEADS
    q, kv = h // tp, CKPT_KV_HEADS * hd // tp
    out = [("model.embed_tokens.weight", (CKPT_VOCAB // tp, h), "w")]
    for n in range(layers):
        p = "model.layers.%d." % n
        out += [(p + "self_attn.q_proj.weight", (q, h), "w"),
                (p + "self_attn.k_proj.weight", (kv, h), "w"),
                (p + "self_attn.v_proj.weight", (kv, h), "w"),
                (p + "self_attn.o_proj.weight", (h, q), "w"),
                (p + "mlp.gate_proj.weight", (i // tp, h), "w"),
                (p + "mlp.up_proj.weight", (i // tp, h), "w"),
                (p + "mlp.down_proj.weight", (h, i // tp), "w"),
                (p + "input_layernorm.weight", (h,), "n"),
                (p + "post_attention_layernorm.weight", (h,), "n")]
    out += [("model.norm.weight", (h,), "n"),
            ("lm_head.weight", (CKPT_VOCAB // tp, h), "w")]
    return out


class _Pickle2:
    """The subset of pickle protocol 2 a DeepSpeed state dict needs, written
    opcode for opcode the way CPython's pickler writes it (memo numbering,
    int widths, tuple opcodes, batched SETITEMS), so the bytes match a real
    save rather than merely loading."""

    def __init__(self):
        self.b, self.memo = bytearray(b"\x80\x02"), {}

    def put(self, key=None):
        n = len(self.memo)
        if key is not None:
            self.memo[key] = n
        else:
            self.memo[("anon", n)] = n
        self.b += (b"q" + bytes([n])) if n < 256 else \
            (b"r" + struct.pack("<I", n))

    def get(self, key):
        n = self.memo.get(key)
        if n is None:
            return False
        self.b += (b"h" + bytes([n])) if n < 256 else \
            (b"j" + struct.pack("<I", n))
        return True

    def int(self, v):
        if 0 <= v <= 0xFF:
            self.b += b"K" + bytes([v])
        elif 0 <= v <= 0xFFFF:
            self.b += b"M" + struct.pack("<H", v)
        elif -(1 << 31) <= v < (1 << 31):
            self.b += b"J" + struct.pack("<i", v)
        else:
            raw = v.to_bytes((v.bit_length() >> 3) + 1, "little", signed=True)
            self.b += b"\x8a" + bytes([len(raw)]) + raw

    def str(self, s, shared=False):
        if shared and self.get(("s", s)):
            return
        raw = s.encode()
        self.b += b"X" + struct.pack("<I", len(raw)) + raw
        self.put(("s", s) if shared else None)

    def glob(self, mod, name):
        if self.get(("g", mod, name)):
            return
        self.b += b"c" + mod.encode() + b"\n" + name.encode() + b"\n"
        self.put(("g", mod, name))

    def tup(self, items):
        if not items:
            # EMPTY_TUPLE, and unmemoised, as pickle.py's save_tuple does.
            # (len - 1) indexed TUPLE3 for a shape-() tensor's size and
            # stride, and the optimizer's scalar step made data.pkl
            # unloadable.
            self.b += b")"
            return
        if len(items) <= 3:
            for x in items:
                self.val(x)
            self.b += (b"\x85", b"\x86", b"\x87")[len(items) - 1]
        else:
            self.b += b"("
            for x in items:
                self.val(x)
            self.b += b"t"
        self.put()

    def items(self, pairs):
        pairs = list(pairs)
        for k in range(0, len(pairs), 1000):
            batch = pairs[k:k + 1000]
            if len(batch) > 1:
                self.b += b"("
            for key, v in batch:
                self.val(key)
                self.val(v)
            self.b += b"u" if len(batch) > 1 else b"s"

    def val(self, v):
        if v is None:
            self.b += b"N"
        elif v is True or v is False:
            self.b += b"\x88" if v else b"\x89"
        elif isinstance(v, int):
            self.int(v)
        elif isinstance(v, float):
            self.b += b"G" + struct.pack(">d", v)
        elif isinstance(v, str):
            self.str(v, shared=v in ("storage", "cpu"))
        elif isinstance(v, tuple) and v and v[0] == "__ordered__":
            self.glob("collections", "OrderedDict")
            self.b += b")R"
            self.put()
            self.items(v[1])
        elif isinstance(v, tuple) and v and v[0] == "__set__":
            self.glob("__builtin__", "set")
            self.b += b"]"
            self.put()
            self.b += b"\x85"
            self.put()
            self.b += b"R"
            self.put()
        elif isinstance(v, tuple) and v and v[0] == "__size__":
            # torch.Size, as its reduce pickles it: Size((d0, d1, ...))
            self.glob("torch", "Size")
            self.tup((tuple(v[1]),))
            self.b += b"R"
            self.put()
        elif isinstance(v, tuple) and v and v[0] == "__tensor__":
            _, key, shape = v[:3]
            storage = v[3] if len(v) > 3 else "BFloat16Storage"
            numel = 1
            for d in shape:
                numel *= d
            stride, acc = [], 1
            for d in reversed(shape):
                stride.insert(0, acc)
                acc *= d
            self.glob("torch._utils", "_rebuild_tensor_v2")
            self.b += b"("
            self.b += b"("
            self.str("storage", shared=True)
            self.glob("torch", storage)
            self.str(key)
            self.str("cpu", shared=True)
            self.int(numel)
            self.b += b"t"
            self.put()
            self.b += b"Q"
            self.int(0)
            self.tup(tuple(shape))
            self.tup(tuple(stride))
            self.b += b"\x89"
            self.glob("collections", "OrderedDict")
            self.b += b")R"
            self.put()
            self.b += b"t"
            self.put()
            self.b += b"R"
            self.put()
        elif isinstance(v, tuple):
            self.tup(v)
        elif isinstance(v, list):
            self.b += b"]"
            self.put()
            if len(v) == 1:
                self.val(v[0])
                self.b += b"a"
            elif v:
                self.b += b"("
                for x in v:
                    self.val(x)
                self.b += b"e"
        elif isinstance(v, dict):
            self.b += b"}"
            self.put()
            self.items(v.items())
        else:
            raise TypeError(type(v))

    def dump(self, v):
        self.val(v)
        self.b += b"."
        return bytes(self.b)


def ckpt_state(step, tensors):
    """The dict DeepSpeed 0.16's engine passes to torch.save for one rank."""
    return {
        "module": ("__ordered__", [(n, ("__tensor__", str(k), shape))
                                   for k, (n, shape, _kind)
                                   in enumerate(tensors)]),
        "buffer_names": [],
        "optimizer": None,
        "param_shapes": None,
        "frozen_param_shapes": None,
        "shared_params": {},
        "frozen_param_fragments": None,
        "lr_scheduler": None,
        "data_sampler": None,
        "random_ltd": None,
        "sparse_tensor_module_names": ("__set__",),
        "skipped_steps": 0,
        "global_steps": step,
        "global_samples": step * 16,
        "dp_world_size": 1,
        "mp_world_size": CKPT_TP,
        "ds_config": {"train_micro_batch_size_per_gpu": 1,
                      "gradient_accumulation_steps": 16,
                      "bf16": {"enabled": True},
                      # TP 4, DP 1: the mp_rank files are full tensor-
                      # parallel shards, which is ZeRO-1's layout. Stage 3
                      # would have left zero_pp_rank_* files instead.
                      "zero_optimization": {"stage": 1}},
        "ds_version": "0.16.4",
    }


_ALIGN = 64
_U32 = 0xFFFFFFFF


def _crc(key, name):
    return int.from_bytes(hashlib.sha256(
        ("%s|%s" % (key, name)).encode()).digest()[:4], "little")


class _Zip:
    """torch 2.11's PyTorchStreamWriter (miniz), laid out without bytes."""

    def __init__(self, key, prefix):
        self.key, self.prefix = key, prefix
        self.parts = []          # (offset, length, ("lit", bytes) | ("t", i))
        self.cd = []
        self.pos = 0

    def _emit(self, length, src):
        self.parts.append((self.pos, length, src))
        self.pos += length

    def member(self, name, size, src):
        name = (self.prefix + "/" + name).encode()
        off = self.pos
        z64 = b""
        if size >= _U32:
            # miniz leaves the compressed size 0 here; the central
            # directory and the descriptor carry both.
            z64 = struct.pack("<HHQQ", 1, 16, size, 0)
        elif off >= _U32:
            z64 = struct.pack("<HHQ", 1, 8, off)
        base = off + 30 + len(name) + len(z64) + 4
        pad = (-base) % _ALIGN
        extra = z64 + struct.pack("<HH", 0x4246, pad) + b"Z" * pad
        hdr = (b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 0, 0x0808, 0, 0, 0,
                                           0, 0, 0, len(name), len(extra))
               + name + extra)
        self._emit(len(hdr), ("lit", hdr))
        self._emit(size, src)
        # A member whose bytes exist gets its real CRC-32, so `unzip -t` /
        # zipfile agree on data.pkl and the small records; a tensor's is
        # derived, since its bytes are never all built.
        crc = (zlib.crc32(src[1]) if src[0] == "lit"
               else _crc(self.key, name.decode()))
        if z64:
            desc = b"PK\x07\x08" + struct.pack("<IQQ", crc, size, size)
        else:
            desc = b"PK\x07\x08" + struct.pack("<III", crc, size, size)
        self._emit(len(desc), ("lit", desc))
        self.cd.append((name, size, off, crc))

    def finish(self):
        cd_off = self.pos
        out = bytearray()
        for name, size, off, crc in self.cd:
            x = b""
            s32, o32 = size, off
            if size >= _U32:
                x = struct.pack("<HHQQ", 1, 16, size, size)
                s32 = _U32
            elif off >= _U32:
                x = struct.pack("<HHQ", 1, 8, off)
                o32 = _U32
            out += (b"PK\x01\x02"
                    + struct.pack("<HHHHHHIIIHHHHHII", 0, 0, 0x0808, 0, 0, 0,
                                  crc, s32, s32, len(name), len(x), 0, 0, 0,
                                  0, o32)
                    + name + x)
        n = len(self.cd)
        eocd64 = self.pos + len(out)
        out += (b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 0x031E, 45, 0,
                                            0, n, n, len(out), cd_off))
        out += b"PK\x06\x07" + struct.pack("<IQI", 0, eocd64, 1)
        cdlen = eocd64 - cd_off
        out += (b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, n, n, cdlen,
                                            min(cd_off, _U32), 0))
        self._emit(len(out), ("lit", bytes(out)))


_ckpt_cache = {}
_ckpt_sizes = {}
_ckpt_lock = threading.Lock()


def ckpt_layout(key, prefix, step, tensors=None, state=None):
    """(parts, total size, part offsets) for one checkpoint file. `key`
    (the path) seeds the content, the CRCs and the serialization id;
    `prefix` is the archive folder torch names after the file's stem.
    Cached: the pickle for 723 tensors is ~90 KB and every read needs the
    offsets."""
    ck = (key, prefix, step, tensors is None, state is None)
    with _ckpt_lock:
        hit = _ckpt_cache.get(ck)
        if hit is not None:
            return hit
    tensors = tensors if tensors is not None else ckpt_tensors()
    pkl = _Pickle2().dump(state if state is not None
                          else ckpt_state(step, tensors))
    sid = "".join(str(b % 10) for b in hashlib.shake_256(
        ("sid|" + key).encode()).digest(40))
    z = _Zip(key, prefix)
    z.member("data.pkl", len(pkl), ("lit", pkl))
    z.member(".format_version", 1, ("lit", b"1"))
    z.member(".storage_alignment", 2, ("lit", b"64"))
    z.member("byteorder", 6, ("lit", b"little"))
    for k, (_n, shape, kind) in enumerate(tensors):
        numel = 1
        for d in shape:
            numel *= d
        z.member("data/%d" % k, numel * (4 if kind == "f" else 2),
                 ("t", k, kind))
    z.member("version", 2, ("lit", b"3\n"))
    z.member(".data/serialization_id", 40, ("lit", sid.encode()))
    z.finish()
    hit = (z.parts, z.pos, [q[0] for q in z.parts])
    with _ckpt_lock:
        if len(_ckpt_cache) > 8:
            _ckpt_cache.clear()
        _ckpt_cache[ck] = hit
    return hit


def _iwidth(v):
    return 1 if v <= 0xFF else 2 if v <= 0xFFFF else 4 if v < (1 << 31) \
        else 8


def ckpt_size(prefix, step):
    """The file's length. Only the pickle's two step counters change it,
    and only through how many bytes pickle spends on them, so one build per
    (prefix, widths) serves every checkpoint -- a VFS is made per source IP
    and must not build 96 pickles to answer `ls -l`."""
    ck = (prefix, _iwidth(step), _iwidth(step * 16))
    with _ckpt_lock:
        hit = _ckpt_sizes.get(ck)
    if hit is None:
        hit = ckpt_layout("size", prefix, step)[1]
        with _ckpt_lock:
            _ckpt_sizes[ck] = hit
    return hit


# High byte of a little-endian bf16, for N(0, 0.02) weights: the exponent
# bands measured from that distribution (0x3c holds |x| in [2^-7, 2^-5),
# 58%; 0x3b 22%; 0x3d 12%; 0x3a 6%; smaller 2%), each sign half of the
# table. A norm weight sits near 1.0, which is 0x3f80.
_W_HI = bytes((b"\x3c" * 74 + b"\x3b" * 29 + b"\x3d" * 15 + b"\x3a" * 8
               + b"\x39" * 2) + (b"\xbc" * 74 + b"\xbb" * 29 + b"\xbd" * 15
                                 + b"\xba" * 8 + b"\xb9" * 2))
_N_HI = b"\x3f" * 256
_N_LO = bytes(0x70 + (b % 0x20) for b in range(256))


def _tensor_bytes(key, k, kind, start, length):
    """Bytes [start, start+length) of tensor k's storage."""
    if length <= 0:
        return b""
    if kind == "f":
        # fp32, little-endian: the high byte carries sign and exponent, at
        # the same magnitudes the bf16 weights have (a bf16 is fp32's top
        # half), every fourth byte.
        lo = start & 3
        raw = _filler("%s/t%d" % (key, k), start - lo, length + lo + 4)
        out = bytearray(raw)
        out[3::4] = raw[3::4].translate(_W_HI)
        return bytes(out[lo:lo + length])
    raw = _filler("%s/t%d" % (key, k), start - (start & 1),
                  length + (start & 1) + 1)
    out = bytearray(raw)
    if kind == "n":
        out[1::2] = raw[1::2].translate(_N_HI)
        out[0::2] = raw[0::2].translate(_N_LO)
    else:
        out[1::2] = raw[1::2].translate(_W_HI)
    lo = start & 1
    return bytes(out[lo:lo + length])


def ckpt_range(key, prefix, step, size, start, length, layout=None):
    parts, total, offs = layout or ckpt_layout(key, prefix, step)
    size = min(size, total)
    if start >= size or length <= 0:
        return b""
    end = min(size, start + length)
    i = bisect.bisect_right(offs, start) - 1
    out = []
    while start < end and i < len(parts):
        off, ln, src = parts[i]
        lo, hi = start - off, min(ln, end - off)
        if hi > lo:
            if src[0] == "lit":
                out.append(src[1][lo:hi])
            else:
                out.append(_tensor_bytes(key, src[1], src[2], lo, hi - lo))
            start = off + hi
        i += 1
    return b"".join(out)


# ---------------------------------------------------------------------------
# DeepSpeed ZeRO-3 checkpoints of the QLoRA run (sftrun): what
# engine.save_checkpoint(exclude_frozen_parameters=True) writes per rank.
# The optimizer shard holds the rank's partition of the trainable params as
# fp32 master weights and Adam's two moments; the model states hold no
# weights (they are partitioned) -- their names and shapes, the scheduler
# and the config. Same torch zip writer as above.

DS_VERSION = "0.19.2"


def _ds_config():
    import sftrun
    return {"train_micro_batch_size_per_gpu": sftrun.MICRO,
            "gradient_accumulation_steps": sftrun.ACCUM,
            "bf16": {"enabled": True},
            "zero_optimization": {
                "stage": 3, "overlap_comm": True,
                "stage3_gather_16bit_weights_on_model_save": False},
            "optimizer": {"type": "AdamW", "params": {
                "lr": sftrun.LR, "weight_decay": 0.0}},
            "scheduler": {"type": "WarmupCosineLR", "params": {
                "warmup_num_steps": sftrun.WARMUP,
                "total_num_steps": sftrun.MAX_STEPS,
                "cos_min_ratio": sftrun.LR_MIN / sftrun.LR}},
            "gradient_clipping": 1.0}


def _ds_optim(step):
    import sftrun
    part = sftrun.PART
    tensors = [("fp32_flat_groups.0", (part,), "f"),
               ("exp_avg", (part,), "f"), ("exp_avg_sq", (part,), "f"),
               ("step", (), "f")]
    t = [("__tensor__", str(k), shape, "FloatStorage")
         for k, (_n, shape, _kd) in enumerate(tensors)]
    state = {
        "optimizer_state_dict": {
            "zero_stage": 3, "loss_scaler": None,
            "dynamic_loss_scale": False, "overflow": False,
            "partition_count": sftrun.WORLD,
            "optimizer_state_dict": {
                "state": {0: {"step": t[3], "exp_avg": t[1],
                              "exp_avg_sq": t[2]}},
                "param_groups": [{
                    "lr": sftrun.lr_at(step), "betas": (0.9, 0.999),
                    "eps": 1e-08, "weight_decay": 0.0, "amsgrad": False,
                    "foreach": None, "maximize": False, "capturable": False,
                    "differentiable": False, "fused": None,
                    "decoupled_weight_decay": True, "params": [0]}]},
            "fp32_flat_groups": [t[0]]},
        "ds_config": _ds_config(), "ds_version": DS_VERSION}
    return tensors, state


def _ds_model(step):
    import sftrun
    names = sftrun.adapter_tensors()
    tensors = [(n.replace("base_model.model.", "", 1), (0,), "w")
               for n, _shp in names]
    state = {
        "module": ("__ordered__", [
            (n, ("__tensor__", str(k), shape))
            for k, (n, shape, _kd) in enumerate(tensors)]),
        "buffer_names": [], "optimizer": None,
        "param_shapes": [("__ordered__", [
            (n.replace("base_model.model.", "", 1), ("__size__", shp))
            for n, shp in names])],
        "frozen_param_shapes": None, "shared_params": {},
        "frozen_param_fragments": None,
        "lr_scheduler": {"warmup_num_steps": sftrun.WARMUP,
                         "total_num_steps": sftrun.MAX_STEPS,
                         "last_batch_iteration": step - 1,
                         "_last_lr": [sftrun.lr_at(step)]},
        "data_sampler": None, "random_ltd": None,
        "sparse_tensor_module_names": ("__set__",), "skipped_steps": 0,
        "global_steps": step,
        "global_samples": step * sftrun.MICRO * sftrun.ACCUM * sftrun.WORLD,
        "dp_world_size": sftrun.WORLD, "mp_world_size": 1,
        "ds_config": _ds_config(), "ds_version": DS_VERSION,
        "step": step}
    return tensors, state


def ds_layout(kind, key, step, rank):
    """("dsoptim" | "dsmodel") -> the torch zip layout of one rank's file."""
    tensors, state = (_ds_optim if kind == "dsoptim" else _ds_model)(step)
    stem = key.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return ckpt_layout(key, stem, step, tensors, state)


def ds_optim_size(step, rank):
    # Under the file's own name: torch's zip spells it in every member,
    # so a stand-in name sized the file to a different layout than the
    # one its bytes are served from, and the end record missed the end.
    return ds_layout("dsoptim", "/bf16_zero_pp_rank_%d_mp_rank_00_optim_states"
                     ".pt" % rank, step, rank)[1]


def ds_model_size(step, rank):
    return ds_layout("dsmodel", "/zero_pp_rank_%d_mp_rank_00_model_states.pt"
                     % rank, step, rank)[1]


def ds_range(kind, key, step, rank, size, start, length):
    lay = ds_layout(kind, key, step, rank)
    return ckpt_range(key, None, step, size, start, length, layout=lay)


_LORA_HDR = []


def lora_header():
    """adapter_model.safetensors' length word and header (sftrun's 1,120
    LoRA tensors, bf16, in name order), padded to 8 as safetensors pads."""
    if _LORA_HDR:
        return _LORA_HDR[0]
    import json as _json
    import sftrun
    hdr, off = {"__metadata__": {"format": "pt"}}, 0
    for n, shp in sftrun.adapter_tensors():
        nb = 2 * shp[0] * shp[1]
        hdr[n] = {"dtype": "BF16", "shape": list(shp),
                  "data_offsets": [off, off + nb]}
        off += nb
    js = _json.dumps(hdr, separators=(",", ":")).encode()
    js += b" " * ((8 - len(js) % 8) % 8)
    out = (struct.pack("<Q", len(js)) + js, off)
    _LORA_HDR.append(out)
    return out


def lora_size():
    hdr, data = lora_header()
    return len(hdr) + data


def lora_range(key, start, length):
    hdr, data = lora_header()
    size = len(hdr) + data
    end = min(size, start + length)
    out = []
    if start < len(hdr):
        out.append(hdr[start:min(end, len(hdr))])
        start = len(hdr)
    if start < end:
        out.append(_tensor_bytes(key, 0, "w", start - len(hdr), end - start))
    return b"".join(out)
