"""The Hugging Face cache under $HF_HOME (/data/hf) that from_pretrained and
AutoTokenizer left for the persona's model -- the base the run loads.

There were no weights on the box at all: no ~/.cache/huggingface, no
*.safetensors, no config.json anywhere, under a training job whose own
source calls AutoModelForCausalLM.from_pretrained (outside review,
2026-11-27). This lays the cache out as huggingface_hub does:

  hub/models--<org>--<name>/blobs/<sha256 or git blob id>
  hub/models--<org>--<name>/refs/main            the commit
  hub/models--<org>--<name>/snapshots/<commit>/<file> -> ../../blobs/<id>
  hub/models--<org>--<name>/.no_exist/<commit>/  files looked for, absent
  hub/.locks/models--<org>--<name>/<id>.lock
  token                                          the login the gated
                                                 model needed

with the commit, names and sizes the Hub publishes (hfcachedata). The
small files are the real bytes; a weights shard is its real size, opens
with a safetensors header listing the tensors the published index puts in
it, at the shapes Llama-3 70B has, and bf16 after that.
"""

import hashlib
import json
import struct

import hfcachedata

HF_HOME = "/data/hf"
#: The 70B's tensors (all bf16): name -> shape.
_H, _I, _V, _KV = 8192, 28672, 128256, 1024


def _shape(name):
    if name in ("model.embed_tokens.weight", "lm_head.weight"):
        return [_V, _H]
    if name == "model.norm.weight" or name.endswith("layernorm.weight"):
        return [_H]
    for k, s in (("q_proj", [_H, _H]), ("o_proj", [_H, _H]),
                 ("k_proj", [_KV, _H]), ("v_proj", [_KV, _H]),
                 ("gate_proj", [_I, _H]), ("up_proj", [_I, _H]),
                 ("down_proj", [_H, _I])):
        if name.endswith(k + ".weight"):
            return s
    return [_H]


def model_dir(model_id):
    return "%s/hub/models--%s" % (HF_HOME, model_id.replace("/", "--"))


def files(model_id):
    """[(rfilename, size, blob id, lfs)] the cache holds for the model."""
    m = hfcachedata.MODELS.get(model_id) or \
        next(iter(hfcachedata.MODELS.values()))
    return m["files"]


def commit(model_id):
    m = hfcachedata.MODELS.get(model_id)
    if m is not None:
        return m["sha"]
    return hashlib.sha1(model_id.encode()).hexdigest()


_HDR = {}


def safetensors_header(model_id, fname, size):
    """The 8-byte length and the JSON header of one weights shard, padded
    with spaces to what its size leaves after the tensors' bytes (the
    header safetensors writes is space-padded to 8 bytes too)."""
    key = (model_id, fname, size)
    hit = _HDR.get(key)
    if hit is not None:
        return hit
    idx = json.loads(hfcachedata.body(model_id,
                                      "model.safetensors.index.json") or b"{}")
    names = sorted(n for n, f in idx.get("weight_map", {}).items()
                   if f == fname)
    hdr, off = {"__metadata__": {"format": "pt"}}, 0
    for n in names:
        shp = _shape(n)
        nb = 2
        for d in shp:
            nb *= d
        hdr[n] = {"dtype": "BF16", "shape": shp, "data_offsets": [off,
                                                                  off + nb]}
        off += nb
    js = json.dumps(hdr, separators=(",", ":")).encode()
    room = size - 8 - off
    if room >= len(js):
        js = js + b" " * (room - len(js))
    out = struct.pack("<Q", len(js)) + js
    _HDR[key] = out
    return out


def shard_range(model_id, fname, size, start, length):
    """Bytes [start, start+length) of a weights shard: its header, then
    bf16 noise of trained-weight magnitude, generated for the range only."""
    hdr = safetensors_header(model_id, fname, size)
    out = bytearray()
    end = min(size, start + length)
    if start < len(hdr):
        out += hdr[start:min(end, len(hdr))]
        start = len(hdr)
    pos = start
    while pos < end:
        blk = pos // 4096
        d = hashlib.blake2b(("%s|%d" % (fname, blk)).encode(),
                            digest_size=64).digest()
        chunk = bytearray()
        while len(chunk) < 4096:
            for i in range(0, 64, 2):
                lo = d[i]
                hi = 0x3c - (d[i + 1] % 3) + (0x80 if d[i + 1] & 0x40 else 0)
                chunk += bytes((lo, hi))
            d = hashlib.blake2b(d, digest_size=64).digest()
        a = pos % 4096
        take = min(4096 - a, end - pos)
        out += chunk[a:a + take]
        pos += take
    return bytes(out)


def token(model_id):
    """$HF_HOME/token: the user's access token (hf_ and 34 letters and
    digits), as `huggingface-cli login` stores it -- no newline."""
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    d = hashlib.sha256(("hf-token|" + model_id).encode()).digest()
    return "hf_" + "".join(alpha[b % len(alpha)] for b in d[:34])
