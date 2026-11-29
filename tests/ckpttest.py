#!/usr/bin/env python3
"""The /data checkpoints: torch.save's zip, served as ranges, never built.

Since 2026-11-27 the run is QLoRA under ZeRO-3 (sftrun), so what is on
disk is DeepSpeed's bf16_zero_pp_rank_R_mp_rank_00_optim_states.pt and
zero_pp_rank_R_mp_rank_00_model_states.pt per rank plus the adapter
(zero3_case); the tensor-parallel layout below still pins the zip writer.

The 96 files /data/runs/<run>/checkpoints/step-N/mp_rank_0R_model_states.pt
were declared as 35 GB ELF images. elf_body() builds an image whole, so any
read -- `head -c 1024`, `md5sum`, `wc -c`, `file`, a `grep -r` that reached
/data -- asked for 35 GB and raised MemoryError. ssh_honeypot answers that
with an empty reply and rc 0, which also swallows whatever the command had
already printed. Every one of the 32 MemoryError exec_crashed events in the
capture to 2026-11-22 is this: the 10-17 visitor (203.0.113.85), whose
last command was `head -c 1024 .../mp_rank_00_model_states.pt`, and two
credential sweeps (45.115.26.x) grepping /data. The 11-19 fix moved the
dumps and shards to BIG_KINDS and missed these. And an ELF is the wrong
thing to find anyway: a torch save starts "PK\\x03\\x04".

The layout was measured, not guessed. bigdata's writer was compared byte
for byte against real torch 2.11 saves: a one-layer 70B tensor-parallel
shard (1.48 GB, identical apart from CRCs and the random serialization id)
and a 4.6 GB save whose head and tail are pinned below, which is where the
zip64 fields live. The pickle is checked here by loading it with a
restricted Unpickler, so this suite needs no torch.

Run from ~/opsec/honeypot:  python3 -W ignore ckpttest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import collections
import hashlib
import io
import os
import pickle
import resource
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bigdata                                                  # noqa: E402
import fakeshell as fs                                          # noqa: E402

ok = bad = 0


def check(name, got, want):
    global ok, bad
    if got == want:
        ok += 1
        print("  ok   %s" % name)
    else:
        bad += 1
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))


class _Range(io.RawIOBase):
    """A seekable view of a checkpoint that reads through ckpt_range, so
    zipfile walks the real central directory without the 35 GB. With
    `reader` (start, length -> bytes) and `size`, any range-served file."""

    def __init__(self, key, prefix, step, reader=None, size=None):
        self.k, self.p, self.s = key, prefix, step
        self.n = size if size is not None else bigdata.ckpt_size(prefix, step)
        self.reader = reader
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, off, whence=0):
        self.pos = (off if whence == 0 else self.pos + off if whence == 1
                    else self.n + off)
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.n - self.pos
        if self.reader is not None:
            b = self.reader(self.pos, min(n, max(0, self.n - self.pos)))
        else:
            b = bigdata.ckpt_range(self.k, self.p, self.s, self.n, self.pos,
                                   n)
        self.pos += len(b)
        return b

    def readinto(self, buf):
        b = self.read(len(buf))
        buf[:len(b)] = b
        return len(b)


class _Torchless(pickle.Unpickler):
    """Loads data.pkl the way torch.load would see it, with stand-ins."""

    def find_class(self, mod, name):
        if (mod, name) == ("collections", "OrderedDict"):
            return collections.OrderedDict
        if (mod, name) in (("builtins", "set"), ("__builtin__", "set")):
            return set
        if (mod, name) == ("torch._utils", "_rebuild_tensor_v2"):
            return lambda st, off, size, stride, rg, hooks: (
                "T", st, off, size, stride)
        if (mod, name) in (("torch", "BFloat16Storage"),
                           ("torch", "FloatStorage")):
            return name
        if (mod, name) == ("torch", "Size"):
            return tuple
        raise pickle.UnpicklingError("unexpected global %s.%s" % (mod, name))

    def persistent_load(self, pid):
        return pid


# The 4.6 GB measurement (torch 2.11, 2026-11-23): {"module": {embed (2.3e9
# bf16), norm (8192)}, "global_steps": 21500}. These are the bytes that do
# not depend on content: the zip64 local header of the >4 GiB member, the
# local header of a member past 4 GiB, and the end records.
Z64_DATA0_LOCAL = (
    "504b03040000080800000000000000000000000000000000000"
    "01e002e006d705f72616e6b5f30305f6d6f64656c5f7374617465732f646174612f30"
    "01001000006e2e12010000000000000000000000464216005a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a")
Z64_VERSION_LOCAL = (
    "504b03040000080800000000000000000000000000000000000"
    "01f002b006d705f72616e6b5f30305f6d6f64656c5f7374617465732f76657273696f"
    "6e0100080058b22e120100000046421b00" + "5a" * 27)
Z64_END = (
    "504b06062c000000000000001e032d000000000000000000080000000000000008000000"
    "00000000c30200000000000080b32e1201000000504b06070000000043b62e1201000000"
    "01000000504b0506000000000800080" "0c3020000ffffffff0000")


def zip64_case():
    z = bigdata._Zip("/k", "mp_rank_00_model_states")
    z.member("data.pkl", 318, ("lit", b"\0" * 318))
    z.member(".format_version", 1, ("lit", b"1"))
    z.member(".storage_alignment", 2, ("lit", b"64"))
    z.member("byteorder", 6, ("lit", b"little"))
    z.member("data/0", 4600000000, ("t", 0, "w"))
    z.member("data/1", 16384, ("t", 1, "n"))
    z.member("version", 2, ("lit", b"3\n"))
    z.member(".data/serialization_id", 40, ("lit", b"0" * 40))
    z.finish()
    return z


def main():
    print("ckpttest: the zip writer against torch's own bytes")
    z = zip64_case()
    check("4.6 GB save: total length", z.pos, 4600018597)
    lits = [p for p in z.parts if p[2][0] == "lit"]
    by_off = {p[0]: p[2][1] for p in lits}
    check("zip64 local header of a member over 4 GiB (csize 0 in it)",
          by_off[854].hex(), Z64_DATA0_LOCAL)
    check("local header of a member past 4 GiB carries its offset",
          by_off[4600017496].hex(), Z64_VERSION_LOCAL)
    check("zip64 end record, locator and classic end record",
          lits[-1][2][1][-98:].hex(), Z64_END)
    check("data descriptors are 8-byte after a zip64 member",
          len([p for p in lits if p[2][1][:4] == b"PK\x07\x08"
               and len(p[2][1]) == 24]), 4)

    print("ckpttest: one rank's real checkpoint")
    key = ("/data/runs/%s/checkpoints/step-21500/mp_rank_02_model_states.pt"
           % fs.persona.SFT_RUN)
    pre = "mp_rank_02_model_states"
    n = bigdata.ckpt_size(pre, 21500)
    check("a 70B bf16 tensor-parallel quarter is ~35.28 GB", n // 10 ** 7,
          3527)
    zf = zipfile.ZipFile(_Range(key, pre, 21500))
    names = [i.filename for i in zf.infolist()]
    check("zipfile reads the central directory", len(names), 729)
    check("members in torch's order", (names[:4], names[-2:]),
          (["%s/data.pkl" % pre, "%s/.format_version" % pre,
            "%s/.storage_alignment" % pre, "%s/byteorder" % pre],
           ["%s/version" % pre, "%s/.data/serialization_id" % pre]))
    check("every member is STORE, flags 0x0808",
          {(i.compress_type, i.flag_bits) for i in zf.infolist()},
          {(0, 0x0808)})
    check("every member's data is 64-byte aligned",
          all(_data_off(key, pre, i) % 64 == 0
              for i in zf.infolist()[:40] + zf.infolist()[-3:]), True)
    check("small members carry their real CRC-32 (zipfile verifies it)",
          len(zf.read("%s/data.pkl" % pre)) > 80000, True)
    st = _Torchless(io.BytesIO(zf.read("%s/data.pkl" % pre))).load()
    mod = st["module"]
    check("the state dict is DeepSpeed's", (sorted(st)[:3], st["mp_world_size"],
                                            st["global_steps"]),
          (["buffer_names", "data_sampler", "dp_world_size"], 4, 21500))
    check("723 tensors, Llama-3.1-70B order",
          (len(mod), list(mod)[0], list(mod)[-1]),
          (723, "model.embed_tokens.weight", "lm_head.weight"))
    q = mod["model.layers.0.self_attn.q_proj.weight"]
    check("q_proj is a column-parallel quarter", (q[3], q[4], q[1][4]),
          ((2048, 8192), (8192, 1), 2048 * 8192))
    o = mod["model.layers.79.self_attn.o_proj.weight"]
    check("o_proj is a row-parallel quarter", o[3], (8192, 2048))
    check("storage keys follow first use", (mod["model.embed_tokens.weight"]
                                           [1][2], o[1][2]), ("0", "715"))
    check("sizes add up: data/N lengths are numel*2",
          zf.getinfo("%s/data/1" % pre).file_size, 2048 * 8192 * 2)
    check("version / byteorder / alignment",
          (zf.read("%s/version" % pre), zf.read("%s/byteorder" % pre),
           zf.read("%s/.storage_alignment" % pre)),
          (b"3\n", b"little", b"64"))
    sid = zf.read("%s/.data/serialization_id" % pre)
    check("serialization id is 40 decimal digits",
          (len(sid), sid.isdigit()), (40, True))
    # A norm weight sits near 1.0 (bf16 0x3f80); a projection near zero.
    info = zf.getinfo("%s/data/8" % pre)       # layers.0 input_layernorm
    nb = bigdata.ckpt_range(key, pre, 21500, n, _data_off(key, pre, info), 64)
    check("a norm weight reads as values near 1.0",
          {nb[i + 1] for i in range(0, 64, 2)}, {0x3f})
    wb = bigdata.ckpt_range(key, pre, 21500, n,
                            _data_off(key, pre, zf.getinfo(
                                "%s/data/1" % pre)), 4096)
    vals = [abs(struct.unpack("<f", b"\0\0" + wb[i:i + 2])[0])
            for i in range(0, len(wb), 2)]
    check("a projection weight reads as small values (|x| < 0.13)",
          max(vals) < 0.13 and sum(vals) / len(vals) > 0.005, True)
    a = bigdata.ckpt_range(key, pre, 21500, n, 123456789, 1000)
    b = bigdata.ckpt_range(key, pre, 21500, n, 123456000, 2000)[789:1789]
    check("ranges agree wherever they start", a, b)
    check("two ranks differ", bigdata.ckpt_range(
        key.replace("02", "01"), "mp_rank_01_model_states", 21500, n,
        123456789, 64) != a[:64], True)

    print("ckpttest: the shell, under a 4 GiB address-space cap")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, hard))
    try:
        sh = fs.Shell(fs.VFS())
        sh.exec_mode = True
        d = "/data/runs/%s/checkpoints" % fs.persona.SFT_RUN
        f = sh.run("ls -d %s/global_step*/bf16_zero_pp_rank_0_*optim_states.pt"
                   " | tail -1" % d).strip()
        check("there is a checkpoint to read", f.endswith(".pt"), True)
        for cmd, want in (
                ("head -c 4 %s | od -An -c" % f, "   P   K 003 004\n"),
                ("file %s" % f, "%s: Zip archive data, at least v0.0 to "
                 "extract, compression method=store\n" % f),
                ("stat -c %%s %s" % f, "%d\n" % fs.node_size(
                    sh.fs.nodes[f]))):
            try:
                got = sh.run(cmd)
            except MemoryError:
                got = "MemoryError"
            check(cmd.split()[0] + " on a checkpoint", got, want)
        for cmd in ("head -c 1024 %s > /tmp/ckpt.bin; stat -c %%s /tmp/ckpt.bin"
                    % f, "wc -c < %s" % f, "tail -c 22 %s | od -An -tx1" % f,
                    "dd if=%s bs=1M count=1 2>/dev/null | wc -c" % f,
                    "echo before; md5sum %s >/dev/null; echo after" % f):
            try:
                got = sh.run(cmd)
                err = None
            except MemoryError as e:
                got, err = "", e
            check("no MemoryError: " + cmd.split(";")[0][:50], err, None)
        check("head -c 1024 copies 1024 bytes",
              sh.run("head -c 1024 %s | wc -c" % f), "1024\n")
        check("the tail is the classic end record",
              sh.run("tail -c 22 %s | od -An -tx1 | head -1" % f).split()[:4],
              ["50", "4b", "05", "06"])
        check("output printed before a read is kept",
              sh.run("echo =P1=; head -c 2 %s; echo; echo =END=" % f),
              "=P1=\nPK\n=END=\n")
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))

    zero3_case()
    print("\nckpttest: passed %d, failed %d" % (ok, bad))
    return 1 if bad else 0


def zero3_case():
    """The QLoRA run's checkpoint as DeepSpeed 0.19 writes it with
    exclude_frozen_parameters: per rank, the optimizer's fp32 partition
    and Adam moments, and a model-states file holding only the LoRA
    weights' names and shapes; the adapter beside them in safetensors."""
    import json
    import sftrun
    print("\nckpttest: a ZeRO-3 QLoRA checkpoint (bf16_zero_pp_rank_R_...)")
    step, rank = 2400, 1
    key = "/data/runs/x/checkpoints/global_step2400/" \
        "bf16_zero_pp_rank_1_mp_rank_00_optim_states.pt"
    n = bigdata.ds_optim_size(step, rank)
    check("an optimizer shard is the fp32 partition three times over",
          n // 10 ** 6, 3 * sftrun.PART * 4 // 10 ** 6)
    zf = zipfile.ZipFile(_Range(key, None, step, size=n, reader=lambda a, b:
                                bigdata.ds_range("dsoptim", key, step, rank,
                                                 n, a, b)))
    stem = key.rsplit("/", 1)[1][:-3]
    st = _Torchless(io.BytesIO(zf.read(stem + "/data.pkl"))).load()
    osd = st["optimizer_state_dict"]
    check("zero_stage 3 over 4 partitions",
          (osd["zero_stage"], osd["partition_count"]), (3, sftrun.WORLD))
    check("the flat fp32 group is this rank's share",
          osd["fp32_flat_groups"][0][3], (sftrun.PART,))
    check("ds_config and ds_version ride along",
          (st["ds_version"], st["ds_config"]["zero_optimization"]["stage"]),
          (bigdata.DS_VERSION, 3))
    mkey = key.replace("bf16_zero_pp_rank_1_mp_rank_00_optim_states",
                       "zero_pp_rank_1_mp_rank_00_model_states")
    m = bigdata.ds_model_size(step, rank)
    zm = zipfile.ZipFile(_Range(mkey, None, step, size=m, reader=lambda a, b:
                                bigdata.ds_range("dsmodel", mkey, step, rank,
                                                 m, a, b)))
    ms = _Torchless(io.BytesIO(zm.read(
        "zero_pp_rank_1_mp_rank_00_model_states/data.pkl"))).load()
    check("model states: LoRA only, frozen base excluded",
          (len(ms["module"]), ms["frozen_param_shapes"]), (1120, None))
    check("global_steps and samples follow the step",
          (ms["global_steps"], ms["global_samples"]),
          (step, step * sftrun.MICRO * sftrun.ACCUM * sftrun.WORLD))
    hdr = bigdata.lora_range("/a", 0, 8)
    hl = struct.unpack("<Q", hdr)[0]
    meta = json.loads(bigdata.lora_range("/a", 8, hl))
    names = [k for k in meta if k != "__metadata__"]
    check("adapter_model.safetensors: 1120 bf16 LoRA tensors",
          (len(names), {meta[k]["dtype"] for k in names}), (1120, {"BF16"}))
    check("its size is header + 2 x trainable",
          bigdata.lora_size(), 8 + hl + 2 * sftrun.TRAINABLE)


def _data_off(key, pre, info):
    """Where a member's bytes start: after its local header and extra."""
    hdr = bigdata.ckpt_range(key, pre, 21500, bigdata.ckpt_size(pre, 21500),
                             info.header_offset, 30)
    nl, xl = struct.unpack("<HH", hdr[26:30])
    return info.header_offset + 30 + nl + xl


if __name__ == "__main__":
    sys.exit(main())
