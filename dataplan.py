"""What /data holds and when each file got there: one plan that the seed,
df, du, the training log and the jobs all read.

The review (2026-11-27) found templated data: six raw exports of exactly
41,231,686,041 bytes written an hour apart on the minute, 2,048 shards of
exactly 10,794,178,560 bytes (2.6 MB a "sample" -- 650k tokens -- for a run
that trains on 4,096-token sequences), and a shard builder started hourly
that never produced a file. Now:

  raw/dump-00.jsonl.zst   the first full export of the ticket corpus
  raw/dump-NN.jsonl.zst   a weekly delta every Sunday night, 250-420 MB
  shards/shard-NNNNN.tar  prepare_shards.py's output from each export:
                          4,096 samples of 4,096 tokens a shard (75.5 MB),
                          numbered on from the last; each export's last
                          shard holds what was left, so it is smaller
  shards/.done            the exports already sharded
  queue/, out/            batch_infer's nightly input and output, a fortnight
  runs/<run>/             the fine-tuning run (sftrun)
  hf/                     the model the run loads (hfcache)

Every time and size is a function of the box's first boot and the clock.
"""

import time
import zlib

import persona

#: Tokens in one shard: prepare_shards.py's PER_SHARD samples of 4,096.
SHARD_SAMPLES, SAMPLE_TOKENS = 4096, 4096
#: Compressed export bytes per token, as zstd -19 left the ticket JSONL.
ZST_PER_TOKEN = 1.15
_DAY = 86400


def _h(*parts):
    return zlib.crc32("|".join(str(p) for p in parts).encode())


def shard_bytes(samples):
    """A shard tar's size for that many samples, as bigdata lays them out:
    header + meta + header + npy per sample, the end-of-archive blocks,
    padded to tarfile's 10,240-byte record."""
    import bigdata
    n = samples * bigdata.STRIDE + 2 * 512
    return -(-n // bigdata.RECORD) * bigdata.RECORD


def _sunday_after(t):
    lt = time.localtime(t)
    d = time.mktime(lt[:3] + (0, 0, 0, 0, 0, -1))
    while time.localtime(d).tm_wday != 6 or d <= t:
        # +26 h then back to midnight: a day is 23 or 25 hours long when
        # the clocks change, and +24 h from midnight on a 25-hour day lands
        # on the same date (an endless loop on the first Sunday in Nov).
        d += _DAY + 7200
        d = time.mktime(time.localtime(d)[:3] + (0, 0, 0, 0, 0, -1))
    return d


def exports(setup, now):
    """[(name, size, mtime)] of /data/raw: the full export 26 days before
    the first boot on record, then a delta each Sunday at ~00:15-00:55."""
    full = setup - 26 * _DAY - 4 * 3600 - (_h("full", int(setup)) % 7200)
    out = [(persona.DUMP_FMT % 0,
            38_000_000_000 + _h("sz0", int(setup)) % 1_400_000_000, full)]
    d = _sunday_after(full + 6 * _DAY)
    k = 1
    while d + 900 < now:
        t = d + 900 + _h("exp", int(d)) % 2400
        if t > now:
            break
        out.append((persona.DUMP_FMT % k,
                    250_000_000 + _h("sz", int(d)) % 170_000_000, t))
        k += 1
        d = _sunday_after(d + 3600)
    return out


def shards(setup, now):
    """[(name, size, mtime, export)] of /data/shards, oldest first:
    prepare_shards.py cuts each export as it lands (cron at :05 hourly
    finds it), ~9.3 s a shard."""
    out = []
    n = 0
    for name, size, t in exports(setup, now):
        toks = int(size / ZST_PER_TOKEN)
        samples = toks // SAMPLE_TOKENS
        full, rest = divmod(samples, SHARD_SAMPLES)
        start = time.mktime(time.localtime(t + 3600)[:4] + (5, 0, 0, 0, -1))
        for i in range(full + (1 if rest else 0)):
            mt = start + 40 + (i + 1) * 9.3 + (_h("sh", n) % 900) / 1000.0
            if mt > now:
                break
            cnt = SHARD_SAMPLES if i < full else rest
            out.append(("shard-%05d.tar" % n, shard_bytes(cnt), mt, name))
            n += 1
    return out


def shards_at(setup, t):
    """How many shards existed at t (what a run started then globbed)."""
    return len(shards(setup, t))


def corpus_at(setup, t):
    """(shards, samples) in /data/shards at t: what train.py's glob and
    its sample count found when a process started then."""
    sh = shards(setup, t)
    return len(sh), sum(_samples(sz) for _n, sz, _t, _e in sh)


def _samples(size):
    """The samples in a shard of this size (shard_bytes's inverse)."""
    import bigdata
    if size >= shard_bytes(SHARD_SAMPLES):
        return SHARD_SAMPLES
    return max(0, (size - 2 * 512) // bigdata.STRIDE)


_PREP = {}


def prep_window(setup, now):
    """(start, end) of the shard build in progress at now, else None.

    Asked on every workload.active() call -- hundreds per /proc rebuild --
    so: no export in the last two hours means no build, without cutting
    2,000 shards to find out, and an answer holds for its second."""
    key = (int(setup), int(now))
    if key in _PREP:
        return _PREP[key]
    ex = exports(setup, now)
    if not ex or now - ex[-1][2] > 2 * 3600:
        got = None
    else:
        got = _prep_window(setup, now)
    if len(_PREP) > 64:
        _PREP.clear()
    _PREP[key] = got
    return got


def _prep_window(setup, now):
    sh = shards(setup, now + 7200)
    by = {}
    for name, _sz, mt, exp in sh:
        by.setdefault(exp, []).append(mt)
    for exp, mts in by.items():
        s, e = min(mts) - 49.3, max(mts) + 2
        if s <= now < e:
            return (s, e)
    return None


def queue_days(now, keep=14):
    """The nights batch_infer has had work for: [(date, queue file size,
    queued at, out size, finished at)], the last `keep`, finished ones
    only once the night's run has passed its end."""
    out = []
    lt = time.localtime(now)
    day0 = time.mktime(lt[:3] + (0, 0, 0, 0, 0, -1))
    for back in range(keep, -1, -1):
        day = time.mktime(time.localtime(day0 - back * _DAY + 7200)[:3]
                          + (0, 0, 0, 0, 0, -1))
        q_at = day + 5400 + _h("q", int(day)) % 600
        if q_at > now:
            continue
        qsz = 38_000_000 + _h("qs", int(day)) % 52_000_000
        fin = day + 6 * 3600 + 1800 + _h("f", int(day)) % 3000
        out.append((time.strftime("%Y%m%d", time.localtime(day)), qsz, q_at,
                    int(qsz * 1.31) if fin <= now else None, fin))
    return out
