"""The fine-tuning run on GPUs 0-3, as one model every surface reads.

An outside review (2026-11-27) took the box for real and then took the run
apart: a "70B" job whose ranks held 28 GB each under ZeRO stage 1 (a bf16
70B needs ~140 GB a rank for that), checkpoints that were model states
only (engine.save_checkpoint always writes the optimizer's), a 523,000-step
log of 3,816 bytes with a cadence of 8,333 s +/- 1 s, an lr 13x past its
own schedule, and no model weights anywhere on the box.

So the run is now what fits four 32 GB cards: QLoRA on the persona's
70B model (persona.SFT_MODEL) -- the base loaded 4-bit (nf4, double
quant, bf16 compute and storage, as ZeRO-3 needs), LoRA r=64 alpha=16 on
every linear layer -- sharded over ranks 0-3 with DeepSpeed ZeRO-3. The
numbers follow from that and from each other:

  trainable   828,375,040   = 80 layers x 64 x (q 16384 + k 9216 + v 9216
                              + o 16384 + gate 36864 + up 36864 + down 36864)
  per step    262,144 tokens = seq 4096 x micro 1 x accum 16 x world 4
  ~1,240 tok/s on 4 x RTX 5090 -> ~211 s a step, every one a little
  different; a line every 10 steps, a checkpoint every 100, three kept
  optimizer shard  207,093,760 fp32 x 3 (master, exp_avg, exp_avg_sq)
                   = 2.49 GB a rank, bf16_zero_pp_rank_R_mp_rank_00_...
  max_steps 48,000 (12.6B tokens of the 34.4B in /data/shards), warmup
  200, cosine from 1e-4 to 1e-5.

A reboot kills it; it comes back from the last checkpoint when the ML user
starts it again (workload.RESTART_HAND) and loses what it did since.
"""

import math
import time
import zlib

import persona

MODEL = persona.SFT_MODEL
RUN = persona.SFT_RUN
RUN_DIR = "/data/runs/" + RUN
SEQ_LEN, MICRO, ACCUM, WORLD = 4096, 1, 16, 4
TOKENS_PER_STEP = SEQ_LEN * MICRO * ACCUM * WORLD
TOK_S = 1240.0
SEC_PER_STEP = TOKENS_PER_STEP / TOK_S
LOG_EVERY, SAVE_EVERY, KEEP = 10, 100, 3
MAX_STEPS, WARMUP = 48000, 200
LR, LR_MIN = 1.0e-4, 1.0e-5
LORA_R, LORA_ALPHA, LORA_DROPOUT = 64, 16, 0.05
TRAINABLE = 80 * LORA_R * (16384 + 9216 + 9216 + 16384 + 3 * 36864)
TOTAL_PARAMS = 70553706496
#: The corpus train.py reads (prepare_shards.py's output).
SHARDS, PER_SHARD = 2048, 4096
#: Loading the 4-bit base from the page cache, DeepSpeed's init and the
#: checkpoint's load: the first step this long after the process starts.
LOAD_S = 412.0
#: Writing a checkpoint (~11.6 GB over the four ranks) holds the step loop.
SAVE_S = 71.0
#: One rank's share of the optimizer: master weights and Adam's moments.
PART = TRAINABLE // WORLD


def _u(*parts):
    """A deterministic number in [-1, 1) for this key."""
    return (zlib.crc32("|".join(str(p) for p in parts).encode())
            % 20000) / 10000.0 - 1.0


def lr_at(step):
    """WarmupCosineLR as train.py configures it."""
    if step < WARMUP:
        return LR * (step + 1) / WARMUP
    f = min(1.0, (step - WARMUP) / float(MAX_STEPS - WARMUP))
    return LR_MIN + (LR - LR_MIN) * 0.5 * (1 + math.cos(math.pi * f))


def loss_at(step):
    """A support-ticket SFT loss: fast early drop, slow tail, batch noise."""
    base = 0.74 + 0.86 * math.exp(-step / 1800.0) \
        + 0.06 * math.exp(-step / 15000.0)
    return max(0.3, base + 0.035 * _u("loss", step))


def grad_norm_at(step):
    return 0.31 + 0.9 * math.exp(-step / 400.0) + 0.06 * _u("gn", step)


def _block_secs(block):
    """Seconds for steps [block*10, block*10+10): every step a little
    different, a few blocks slower (another job's I/O, a GC pause)."""
    jit = 0.028 * _u("blk", block)
    if _u("slow", block) > 0.93:
        jit += 0.06 + 0.05 * _u("slowby", block)
    return LOG_EVERY * SEC_PER_STEP * (1.0 + jit)


def timeline(start, restarts=(), now=None):
    """The run's events up to `now`: [(ts, kind, step, detail)], oldest
    first. kind is "start", "step" (a logged step), "save" (begun),
    "saved", "resume". `restarts` is [(down, up)]: killed at `down` (a
    reboot), its process started again at `up`."""
    now = time.time() if now is None else now
    ev = []
    segs = sorted((d, u) for d, u in restarts if d > start)
    t = start
    step = 0
    seg_end = segs[0][0] if segs else float("inf")
    si = 0
    ev.append((t + 9.0, "start", 0, ""))
    t += LOAD_S
    last_saved = 0
    while t < now and step < MAX_STEPS:
        nxt_t = t + _block_secs(step // LOG_EVERY)
        nxt = step + LOG_EVERY
        save = nxt % SAVE_EVERY == 0
        end = nxt_t + (SAVE_S * (1 + 0.04 * _u("save", nxt)) if save else 0)
        if end > seg_end:
            # Killed mid-block: back to the last checkpoint at the restart.
            down, up = segs[si]
            si += 1
            seg_end = segs[si][0] if si < len(segs) else float("inf")
            if up > now:
                break
            step = last_saved
            ev.append((up + 9.0, "resume", step, ""))
            t = up + LOAD_S + 38.0
            continue
        if nxt_t > now:
            break
        step = nxt
        ev.append((nxt_t, "step", step, ""))
        t = nxt_t
        if save:
            ev.append((t + 0.4, "save", step, ""))
            if end > now:
                break
            ev.append((end, "saved", step, "%d" % round(end - t)))
            last_saved = step
            t = end
    return ev


def checkpoints(ev):
    """[(step, saved_at)] of the checkpoints on disk: the last KEEP."""
    out = [(s, ts) for ts, k, s, _d in ev if k == "saved"]
    return out[-KEEP:]


def _ts(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def log_lines(ev, corpus=None):
    """train.log, as train.py's log() writes it. `corpus(ts)` is
    (shards, samples) as the process that started at ts found them."""
    out = []
    for ts, kind, step, detail in ev:
        if kind in ("start", "resume"):
            nsh, nsam = corpus(ts) if corpus else (SHARDS, SHARDS * PER_SHARD)
            out.append("[%s] world %d, %s 4-bit nf4 + LoRA r=%d on all-linear:"
                       " %s trainable of %s (%.2f%%)\n"
                       % (_ts(ts), WORLD, MODEL.split("/")[-1], LORA_R,
                          format(TRAINABLE, ","), format(TOTAL_PARAMS, ","),
                          100.0 * TRAINABLE / TOTAL_PARAMS))
            out.append("[%s] data /data/shards: %d shards, %s samples of %d "
                       "tokens; %s tokens a step, max_steps %d\n"
                       % (_ts(ts + 0.6), nsh, format(nsam, ","), SEQ_LEN,
                          format(TOKENS_PER_STEP, ","), MAX_STEPS))
            if kind == "resume":
                out.append("[%s] resumed from %s/checkpoints/global_step%d "
                           "(step %d)\n" % (_ts(ts + LOAD_S - 12.0), RUN_DIR,
                                            step, step))
        elif kind == "step":
            out.append("[%s] step %d/%d loss %.4f lr %.3e grad_norm %.3f "
                       "tok/s %d\n"
                       % (_ts(ts), step, MAX_STEPS, loss_at(step),
                          lr_at(step), grad_norm_at(step),
                          int(TOK_S * (1 - 0.028 * _u("blk", step // 10 - 1))
                              * (0.97 if _u("slow", step // 10 - 1) > 0.93
                                 else 1.0))))
        elif kind == "save":
            out.append("[%s] saving checkpoint global_step%d\n"
                       % (_ts(ts), step))
        elif kind == "saved":
            out.append("[%s] saved global_step%d in %ss\n"
                       % (_ts(ts), step, detail))
    return out


#: The files engine.save_checkpoint(exclude_frozen_parameters=True) and
#: train.py's own adapter export leave in one global_stepN directory.
def checkpoint_files(step):
    """[(name, kind, size-or-None)] in global_step<step>/; sizes for the
    .pt files come from bigdata's torch-zip layout."""
    out = []
    for r in range(WORLD):
        out.append(("bf16_zero_pp_rank_%d_mp_rank_00_optim_states.pt" % r,
                    "optim", None))
    for r in range(WORLD):
        out.append(("zero_pp_rank_%d_mp_rank_00_model_states.pt" % r,
                    "model", None))
    return out


ADAPTER_CONFIG = """{
  "alpha_pattern": {},
  "auto_mapping": null,
  "base_model_name_or_path": "%s",
  "bias": "none",
  "corda_config": null,
  "eva_config": null,
  "exclude_modules": null,
  "fan_in_fan_out": false,
  "inference_mode": true,
  "init_lora_weights": true,
  "layer_replication": null,
  "layers_pattern": null,
  "layers_to_transform": null,
  "loftq_config": {},
  "lora_alpha": %d,
  "lora_bias": false,
  "lora_dropout": %s,
  "megatron_config": null,
  "megatron_core": "megatron.core",
  "modules_to_save": null,
  "peft_type": "LORA",
  "r": %d,
  "rank_pattern": {},
  "revision": null,
  "target_modules": [
    "down_proj",
    "gate_proj",
    "k_proj",
    "o_proj",
    "q_proj",
    "up_proj",
    "v_proj"
  ],
  "task_type": "CAUSAL_LM",
  "trainable_token_indices": null,
  "use_dora": false,
  "use_qalora": false,
  "use_rslora": false
}""" % (MODEL, LORA_ALPHA, LORA_DROPOUT, LORA_R)


def adapter_tensors():
    """(name, shape) of the LoRA weights save_pretrained writes, in the
    sorted order safetensors keeps them."""
    dims = {"q_proj": (8192, 8192), "k_proj": (8192, 1024),
            "v_proj": (8192, 1024), "o_proj": (8192, 8192),
            "gate_proj": (8192, 28672), "up_proj": (8192, 28672),
            "down_proj": (28672, 8192)}
    out = []
    for n in range(80):
        for mod, (fin, fout) in dims.items():
            sub = "mlp" if mod.endswith(("gate_proj", "up_proj",
                                         "down_proj")) else "self_attn"
            p = "base_model.model.model.layers.%d.%s.%s" % (n, sub, mod)
            out.append((p + ".lora_A.weight", (LORA_R, fin)))
            out.append((p + ".lora_B.weight", (fout, LORA_R)))
    return sorted(out)
