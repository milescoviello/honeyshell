"""What this machine is busy with, defined once.

A box with eight GPUs and nothing running on them is its own tell: an
attacker who lands, sees 640GB of idle VRAM and a load average of zero has
found a machine nobody uses, which is not what an expensive machine looks
like. So it runs work -- and the work has to be the same work everywhere.

One table, read by every surface: the process list ps and top and htop
render, the GPU process table nvidia-smi prints, the memory those jobs
occupy, and the load average. Three of those disagreeing is worse than an
idle box, because an idle box is at least consistent.

Two things make it look lived-in rather than staged:

* Age. The training run started days ago, not at boot and not just now. A
  process whose start time is always "a few minutes ago" is a process that
  restarts whenever someone looks at it.
* A schedule. Some of this only runs at night, the way batch work does.
  Somebody watching across a few hours sees jobs begin and end on the hour
  rather than a photograph that never changes -- and somebody who looks
  once at 03:00 sees a busier machine than somebody who looks at noon.

Everything here is derived from the clock, so two readers a second apart
agree and two readers an hour apart do not have to.
"""

import time

import persona

#: (name, user, argv, cpu_pct, rss_kb, gpus, vram_mib_per_gpu, gpu_util,
#:  age_seconds, hours, unit, threads) -- hours is None for "always", else
#: the hours of the day it runs, local time. unit is the systemd unit the
#: process belongs to, or None for "this is somebody's work, put it in
#: their slice".
#:
#: threads is not decoration. A process cannot use more CPU than its
#: threads allow, so a job at 388% needs at least four of them; ps also
#: flags a multi-threaded process with `l` in STAT, and /proc/<pid>/status
#: has to agree. Measured on a real box: 165% CPU, STAT Rl, Threads 2.
JOBS = (
    # ORDER MATTERS: pids are BASE_PID + i*7, so this list has to run
    # oldest-first. Without a pid wrap -- pid_max is 4194304 and the
    # highest pid here is 21435 -- a process with a larger pid cannot have
    # started earlier, and `ps -eo pid,lstart --sort=pid` puts the two
    # columns side by side. The services used to sit last and so held the
    # highest pids while being the oldest things on the box, which that one
    # command showed. Sorted by descending age: services, train, render,
    # prep. procstarttest checks it.
    # Always-on services somebody would actually have on a box like this.
    ("jupyter", persona.ML_USER,
     "/usr/bin/python3 /usr/local/bin/jupyter-lab --no-browser "
     "--ip=127.0.0.1 --port=8888",
     0.3, 245760, (), 0, 0, 6 * 86400 + 5 * 3600, None, None, 5),
    ("exporter", "prometheus",
     "/usr/local/bin/node_exporter --collector.systemd "
     "--collector.textfile.directory=/var/lib/node_exporter",
     0.1, 30720, (), 0, 0, 6 * 86400 + 5 * 3600, None,
     "node_exporter.service", 9),
    ("dcgm", "root",
     "/usr/bin/dcgm-exporter -f /etc/dcgm-exporter/dcp-metrics-included.csv",
     0.2, 51200, (), 0, 0, 6 * 86400 + 5 * 3600, None,
     "dcgm-exporter.service", 11),
    # The long-running one. Started six days ago, still going: this is the
    # job that makes the machine worth having.
    # torchrun supervises; it does not train. --nproc_per_node=4 means four
    # worker processes, and the launcher holds no CUDA context of its own,
    # so it must not appear in nvidia-smi and must not be burning 388% of a
    # CPU. See WORKERS below for the children it forks.
    ("train", persona.ML_USER,
     "python3 -m torch.distributed.run --nproc_per_node=4 train.py "
     "--config configs/%s.yaml --out /data/runs/%s" % (persona.SFT_RUN, persona.SFT_RUN),
     0.4, 262144, (), 0, 0, 6 * 86400 + 4 * 3600, None, None, 5),
    # Overnight batch. Runs 02:00-07:59 and is simply absent by day.
    ("render", persona.ML_USER,
     "python3 tools/batch_infer.py --shard 3 --gpus 4,5,6,7 "
     "--in /data/queue --out /data/out",
     212.0, 18874368, (4, 5, 6, 7), 21440, 88, 3 * 3600,
     (2, 3, 4, 5, 6, 7), None, 8),
    # The dataset builder: mlops's crontab starts it at :05 every hour,
    # and it exits at once unless an export it has not cut has landed --
    # so it is in ps only while it is cutting one (dataplan.prep_window),
    # under the cron that started it. CPU only.
    ("prep", persona.ML_USER,
     "python3 tools/prepare_shards.py --src /data/raw --dst /data/shards",
     96.0, 6291456, (), 0, 0, 900, None, None, 2),
)

#: Launchers that fork one worker per GPU, and what those children are.
#:
#: `python3 -m torch.distributed.run --nproc_per_node=4` had no children at
#: all, and the launcher's own pid was listed against all four busy GPUs.
#: Both halves are wrong in the same way and either one gives the box away:
#: torchrun execs four workers, one per local rank, and it is those pids --
#: not the launcher's -- that hold the CUDA contexts. A single pid on four
#: GPUs is what a hand-written table looks like, not what a training run
#: looks like.
#:
#: The launcher's 388% CPU and 40 GB RSS move here too, because they were
#: always the workers' to hold. The totals are unchanged on purpose: 0.4 +
#: 4 x 96.9 = 388.0, and 262144 + 4 x 10366592 = 41728512 kB, so the load
#: average and the memory accounting read exactly as they did before.
#:
#: torch.distributed.elastic spawns each worker as
#: `<sys.executable> -u <script> <args>`, which is why the child argv is
#: the script and not the -m form, and why every one of them is identical
#: apart from the rank it is handed through the environment.
WORKERS = {
    "train": {
        "n": 4,
        "argv": ("/usr/bin/python3 -u train.py "
                 "--config configs/%s.yaml --out /data/runs/%s" % (persona.SFT_RUN, persona.SFT_RUN)),
        "cpu": 96.9,
        "rss": 10366592,
        "vram_mib": 27960,
        "util": 97,
        "threads": 12,
        # Workers come up a few seconds after the launcher that spawns
        # them; identical start times across a parent and its children are
        # a thing real process trees do not have.
        "delay": 9,
    },
}

#: PIDs are fixed per job so they do not move under anyone between two
#: commands, and are chosen well above the seeded daemons. Job i sits at
#: BASE_PID + i*7, and a launcher's workers take the slots immediately
#: after it -- four of them fits inside the stride of seven.
BASE_PID = 21400


def _rebooted():
    """Has the persona been rebooted (persona_reboot.py's boot_ts.prev)?
    Read directly: the pid base is needed before fakeshell is."""
    import os
    path = os.environ.get("HONEY_BOOT_TS", "/var/lib/honeypot/boot_ts")
    try:
        return os.path.getsize(path + ".prev") > 0
    except OSError:
        return False


# A box minutes into a boot has not counted to 21400: its daemons sit
# below 900 and the ML user's login a few minutes in took ~1300s, so jobs
# started again after a reboot take pids just past that.
if _rebooted():
    BASE_PID = 1712


def _exe(argv):
    """The path nvidia-smi prints in its process table.

    It prints the executable, not the command line: a real table reads
    `/usr/bin/python3`, never `python3 -m torch.distributed.run --n`.
    """
    head = argv.split()[0]
    return head if head.startswith("/") else "/usr/bin/" + head


#: Jobs that restart every hour, so their start is the top of the current
#: hour rather than a fixed instant. `age` anchors a job to
#: boot + (REF_UPTIME - age), which is correct for something long-running
#: -- train has genuinely been up for weeks -- and wrong for anything
#: recurring: past REF_UPTIME the anchor recedes without bound, so the
#: "hourly, CPU only, short" dataset builder was 15.7 days old on the live
#: box, with `ps` printing an ELAPSED of 15 days beside a 900-second job.
#:
#: It also broke pid ordering. A schedule-anchored job is always recent
#: while an age-anchored one recedes, so the two sort differently as the
#: box ages -- and the local tree sits exactly at REF_UPTIME, where the
#: age-anchored start is still fresh, so the inversion was invisible here
#: and plain on a box with more uptime.
HOURLY = frozenset()
#: Started by cron, not by hand: in ps only inside its window, under
#: cron -> CRON -> sh -c, the line mlops's crontab holds.
CRON_STARTED = frozenset(("prep",))
CRONTAB_LINE = ("5 * * * * cd $HOME/sft && python3 tools/prepare_shards.py "
                "--src /data/raw --dst /data/shards")


def _cron_pid():
    """cron -f's pid in the process table (Shell._PROCS)."""
    try:
        import fakeshell
        for row in fakeshell.Shell._PROCS:
            if row[-1].startswith("/usr/sbin/cron"):
                return int(row[1])
    except Exception:                                          # noqa: BLE001
        pass
    return 498


def _prep_window(now):
    try:
        import dataplan
        return dataplan.prep_window(_setup_ts(), now)
    except Exception:                                          # noqa: BLE001
        return None


def _running(name, hours, now):
    if hours is None:
        return True
    return time.localtime(now).tm_hour in hours


#: The uptime, in seconds, at which the ages in JOBS were written. Job
#: start times are pinned to boot plus (REF_UPTIME - age) so that they
#: were exactly `age` old at that moment and have aged since.
REF_UPTIME = 3549900          # 41.09 days


def _boot_ts():
    """The box's boot instant, from the emulator if it is importable."""
    try:
        import fakeshell
        return fakeshell.BOOT_TS
    except Exception:                                          # noqa: BLE001
        return time.time() - REF_UPTIME


def _setup_ts():
    """The first boot on record, which the jobs' ages were written against
    (fakeshell.SETUP_TS; the same as the boot on a box never rebooted)."""
    try:
        import fakeshell
        return fakeshell.SETUP_TS
    except Exception:                                          # noqa: BLE001
        return _boot_ts()


#: When each job came back after a reboot: a unit with the boot (its
#: After= the network, ~9 s in), anything started by hand when the ML user
#: logged in to start it again -- fakeshell.admin_sessions() has that login.
RESTART_UNIT = 9.1
RESTART_HAND = 151.4 + 47.0


def active(now=None):
    """The jobs running at `now`, as dicts every surface can read."""
    now = time.time() if now is None else now
    boot = _boot_ts()
    out = []
    for i, (name, user, argv, cpu, rss, gpus, vram, util, age,
            hours, unit, threads) in enumerate(JOBS):
        if not _running(name, hours, now):
            continue
        pid = BASE_PID + i * 7
        if name in CRON_STARTED:
            win = _prep_window(now)
            if win is None or win[0] < boot:
                continue
            fired = win[0]
            cron = _cron_pid()
            # cron forks a CRON child per job, which runs the line under
            # /bin/sh -c; sh forks the python3 (dash does not exec the
            # last command of a list).
            out.append({"name": name + "-cron", "user": "root",
                        "cmd": "/usr/sbin/CRON -f", "pid": pid,
                        "exe": "/usr/sbin/cron", "ppid": cron, "cpu": 0.0,
                        "rss": 3328, "gpus": (), "vram_mib": 0, "util": 0,
                        "started": fired + 0.012, "unit": "cron.service",
                        "threads": 1})
            out.append({"name": name + "-sh", "user": user,
                        "cmd": "/bin/sh -c " + CRONTAB_LINE.split(None, 5)[5],
                        "pid": pid + 1, "exe": "/usr/bin/dash",
                        "ppid": pid, "cpu": 0.0, "rss": 1664, "gpus": (),
                        "vram_mib": 0, "util": 0, "started": fired + 0.031,
                        "unit": "cron.service", "threads": 1})
            out.append({"name": name, "user": user, "cmd": argv,
                        "pid": pid + 2, "exe": _exe(argv), "ppid": pid + 1,
                        "cpu": cpu, "rss": rss, "gpus": tuple(gpus),
                        "vram_mib": vram, "util": util,
                        "started": fired + 0.047, "unit": "cron.service",
                        "threads": threads})
            continue
        # A scheduled job started when its window opened, not days ago.
        if name in HOURLY:
            lt = time.localtime(now)
            started = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday,
                                   lt.tm_hour, 0, 0, 0, 0, -1))
        elif hours is not None:
            lt = time.localtime(now)
            start_hour = min(hours)
            # The instant itself, not `now` minus an elapsed count. Written
            # as `now - ((tm_hour - start_hour) * 3600 + tm_min * 60 +
            # tm_sec)` the subtrahend is a whole number of seconds while
            # `now` is fractional, so `now - started` came back an exact
            # integer and only moved when tm_sec ticked over. That is the
            # same quantisation the branch below already carries a comment
            # about -- a job at 212% of a core accumulated nothing for most
            # of every second and then jumped a whole one -- and it hid
            # here because the arithmetic looks like it anchors to the
            # window and very nearly does. mktime gives the real epoch of
            # start_hour:00:00 local today, which does not move at all.
            started = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday,
                                   start_hour, 0, 0, 0, 0, -1))
        else:
            # Anchored to boot, not to "now". This was ``now - age``,
            # which made every long-running job *permanently* exactly
            # `age` seconds old: ps's TIME column never moved, and two
            # `ps` calls a minute apart printed byte-identical CPU times
            # on a box whose load average said four cores were busy.
            # Anything that samples twice -- htop, top, pidstat -- read a
            # process using 388% of a CPU and accumulating nothing.
            #
            # REF_UPTIME is the uptime at which the persona's ages were
            # written, so at that instant `ran` was `age` exactly; after
            # it, jobs age the way real ones do.
            started = _setup_ts() + (REF_UPTIME - age)
            if started < boot:
                # Nothing survives a reboot: the units came back with the
                # boot, the rest when they were started again by hand.
                started = boot + (RESTART_UNIT + i * 0.37 if unit
                                  else RESTART_HAND + i * 6.2)
                if started > now:
                    continue
        out.append({
            "name": name, "user": user, "cmd": argv, "pid": pid,
            "exe": _exe(argv), "ppid": 1,
            "cpu": cpu, "rss": rss, "gpus": tuple(gpus),
            "vram_mib": vram, "util": util, "started": started,
            "unit": unit, "threads": threads,
        })
        spec = WORKERS.get(name)
        if not spec:
            continue
        # One worker per local rank, each pinned to the GPU of that rank,
        # each a child of the launcher above.
        for rank in range(spec["n"]):
            out.append({
                "name": name + "-w%d" % rank, "user": user,
                "cmd": spec["argv"], "pid": pid + 1 + rank,
                "exe": _exe(spec["argv"]), "ppid": pid,
                "cpu": spec["cpu"], "rss": spec["rss"],
                "gpus": (rank,), "vram_mib": spec["vram_mib"],
                "util": spec["util"],
                "started": started + spec.get("delay", 0),
                "unit": unit, "threads": spec["threads"],
                "rank": rank,
            })
    return out


def gpu_jobs(now=None):
    """Only the jobs holding a GPU, for nvidia-smi's process table."""
    return [j for j in active(now) if j["gpus"]]


def load_average(now=None):
    """What these jobs put on the run queue.

    Derived from the same table rather than a separate number: a box whose
    load average does not match the processes in ps is a box where one of
    the two was made up.
    """
    now = time.time() if now is None else now
    total = sum(j["cpu"] for j in active(now)) / 100.0
    # A little drift, so three readings in a row are not identical.
    jitter = ((int(now / 30) % 7) - 3) * 0.04
    one = max(0.0, total + jitter)
    return (one, max(0.0, one * 0.94), max(0.0, one * 0.82))


def threads_of(pid, now=None):
    """How many threads a workload pid has, or None if it is not one."""
    for j in active(now):
        if j["pid"] == pid:
            return j["threads"]
    return None


#: Where each job was started. A daemon sits in /, but a training run is
#: launched from its repository -- torchrun's argv names train.py and
#: configs/ relatively -- and jupyter from its user's home. Every job here
#: had cwd=/, where neither path exists (F62).
PROJECT = "/home/%s/sft" % persona.ML_USER
CWD = {"jupyter": "/home/" + persona.ML_USER, "train": PROJECT,
       "render": PROJECT, "prep": PROJECT, "prep-sh": PROJECT}


def cwd_of(pid, now=None):
    """The directory a workload pid runs in, or None for one that is not."""
    for j in active(now):
        if j["pid"] == pid:
            return CWD.get(j["name"].split("-w", 1)[0])
    return None


def jupyter_runtime(job):
    """jupyter-server's connection file, jpserver-<pid>.json, as 2.x writes
    it (json.dump, indent 2, sorted). No token: the HTTP side serves /lab
    without one, so the file says so too."""
    import json
    port = job["cmd"].rsplit("--port=", 1)[-1].split()[0] \
        if "--port=" in job["cmd"] else "8888"
    return json.dumps({
        "base_url": "/", "hostname": "127.0.0.1", "password": False,
        "pid": job["pid"], "port": int(port),
        "root_dir": CWD["jupyter"], "secure": False, "sock": "",
        "token": "", "url": "http://127.0.0.1:%s/" % port,
        "version": "2.20.0"}, indent=2, sort_keys=True) + "\n"


PROJECT_README = """\
# sft

QLoRA fine-tuning of %(model)s on the ticket corpus: the base
loaded 4-bit (nf4, double quant, bf16 storage so ZeRO-3 can shard it),
LoRA r=64 on every linear layer, DeepSpeed ZeRO-3 across GPUs 0-3. GPUs
4-7 belong to batch_infer at night.

    python3 tools/prepare_shards.py --src /data/raw --dst /data/shards
    nohup python3 -m torch.distributed.run --nproc_per_node=4 train.py \\
        --config configs/%(run)s.yaml --out /data/runs/%(run)s > /dev/null 2>&1 &

prepare_shards runs hourly from %(user)s's crontab and only cuts exports it
has not seen (shards/.done). train.py logs to /data/runs/%(run)s/train.log
and resumes from checkpoints/latest by itself; after a reboot, start it
again as %(user)s with the line above.

A checkpoint is the optimizer's shards and the adapter
(global_stepN/adapter); the base is never written, it is the Hub's.
Merge for serving:

    python3 -c 'from peft import AutoPeftModelForCausalLM as M; M.from_pretrained("/data/runs/%(run)s/checkpoints/global_stepN/adapter").merge_and_unload().save_pretrained("merged")'

HF_HOME=/data/hf (the base is 141 GB; it does not fit in /home).
""" % {"model": persona.SFT_MODEL, "run": persona.SFT_RUN,
       "user": persona.ML_USER}

PROJECT_REQUIREMENTS = """\
torch==2.13.0
deepspeed==0.19.2
transformers==5.13.1
accelerate==1.14.0
peft==0.19.1
bitsandbytes==0.49.2
datasets==5.0.0
zstandard==0.25.0
pyyaml==6.0.3
"""

PROJECT_TRAIN = '''\
#!/usr/bin/env python3
"""QLoRA SFT with DeepSpeed ZeRO-3 on one node.

    torchrun --nproc_per_node=4 train.py --config configs/RUN.yaml --out /data/runs/RUN
"""
import argparse
import glob
import io
import os
import shutil
import tarfile
import time

import deepspeed
import numpy as np
import torch
import torch.distributed as dist
import yaml
from peft import LoraConfig, get_peft_model
from torch.utils.data import DataLoader, IterableDataset
from transformers import AutoModelForCausalLM, BitsAndBytesConfig
from transformers.integrations import HfDeepSpeedConfig


class Shards(IterableDataset):
    """Pre-tokenized samples, NNNNNNNNN.input_ids.npy inside each shard tar."""

    def __init__(self, files, seq_len, rank, world, skip=0):
        self.files = files
        self.seq_len = seq_len
        self.rank, self.world, self.skip = rank, world, skip

    def __iter__(self):
        i = 0
        for path in self.files:
            with tarfile.open(path) as tar:
                for m in tar:
                    if not m.name.endswith(".input_ids.npy"):
                        continue
                    i += 1
                    if i <= self.skip or i % self.world != self.rank:
                        continue
                    ids = np.load(io.BytesIO(tar.extractfile(m).read()))
                    ids = torch.from_numpy(ids[: self.seq_len].astype(np.int64))
                    yield {"input_ids": ids[None], "labels": ids[None].clone()}


def count_samples(files):
    n = 0
    for path in files:
        with tarfile.open(path) as tar:
            n += sum(1 for m in tar if m.name.endswith(".input_ids.npy"))
    return n


def log(path, msg):
    line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    with open(path, "a") as fh:
        fh.write(line + "\\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    cfg = yaml.safe_load(open(args.config))
    q, lc, dsc = cfg["quantization"], cfg["lora"], cfg["deepspeed"]

    deepspeed.init_distributed()
    rank, world = dist.get_rank(), dist.get_world_size()
    torch.cuda.set_device(int(os.environ["LOCAL_RANK"]))
    ckdir = os.path.join(args.out, "checkpoints")
    os.makedirs(ckdir, exist_ok=True)
    logfile = os.path.join(args.out, "train.log")
    if rank == 0 and not os.path.exists(os.path.join(args.out, "config.yaml")):
        shutil.copy(args.config, os.path.join(args.out, "config.yaml"))

    ds_config = {
        "train_micro_batch_size_per_gpu": cfg["micro_batch_size"],
        "gradient_accumulation_steps": cfg["grad_accum"],
        "bf16": {"enabled": cfg.get("bf16", True)},
        "zero_optimization": {
            "stage": dsc["zero_stage"],
            "overlap_comm": dsc["overlap_comm"],
            "stage3_gather_16bit_weights_on_model_save":
                dsc["stage3_gather_16bit_weights_on_model_save"],
        },
        "optimizer": {"type": "AdamW", "params": {"lr": cfg["lr"], "weight_decay": 0.0}},
        "scheduler": {
            "type": "WarmupCosineLR",
            "params": {"warmup_num_steps": cfg["warmup_steps"], "warmup_type": "linear",
                       "total_num_steps": cfg["max_steps"],
                       "cos_min_ratio": cfg["min_lr"] / cfg["lr"]},
        },
        "gradient_clipping": 1.0,
    }
    # Keeps zero.Init on for from_pretrained; must outlive it.
    dschf = HfDeepSpeedConfig(ds_config)  # noqa: F841
    bnb = BitsAndBytesConfig(
        load_in_4bit=q["load_in_4bit"], bnb_4bit_quant_type=q["bnb_4bit_quant_type"],
        bnb_4bit_use_double_quant=q["bnb_4bit_use_double_quant"],
        bnb_4bit_compute_dtype=getattr(torch, q["bnb_4bit_compute_dtype"]),
        bnb_4bit_quant_storage=getattr(torch, q["bnb_4bit_quant_storage"]))
    model = AutoModelForCausalLM.from_pretrained(
        cfg["model"], quantization_config=bnb, torch_dtype=torch.bfloat16,
        attn_implementation="sdpa")
    if cfg.get("gradient_checkpointing"):
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        model.enable_input_require_grads()
    model = get_peft_model(model, LoraConfig(
        r=lc["r"], lora_alpha=lc["alpha"], lora_dropout=lc["dropout"],
        target_modules=lc["target_modules"], task_type="CAUSAL_LM"))
    trainable, total = model.get_nb_trainable_parameters()
    base = total - trainable
    if rank == 0:
        log(logfile, "world %d, %s 4-bit nf4 + LoRA r=%d on all-linear: %s trainable of %s (%.2f%%)" % (
            world, cfg["model"].split("/")[-1], lc["r"], format(trainable, ","),
            format(base, ","), 100.0 * trainable / base))

    engine, _, _, _ = deepspeed.initialize(
        model=model, config=ds_config,
        model_parameters=[p for p in model.parameters() if p.requires_grad])

    files = sorted(glob.glob(os.path.join(cfg["dataset"], "shard-*.tar")))
    tokens_per_step = cfg["seq_len"] * cfg["micro_batch_size"] * cfg["grad_accum"] * world
    if rank == 0:
        log(logfile, "data %s: %d shards, %s samples of %d tokens; %s tokens a step, max_steps %d" % (
            cfg["dataset"], len(files), format(count_samples(files), ","), cfg["seq_len"],
            format(tokens_per_step, ","), cfg["max_steps"]))

    step = 0
    if os.path.exists(os.path.join(ckdir, "latest")):
        path, client = engine.load_checkpoint(ckdir, load_module_strict=False)
        step = (client or {}).get("step", 0)
        if rank == 0:
            log(logfile, "resumed from %s (step %d)" % (path, step))

    skip = step * cfg["micro_batch_size"] * cfg["grad_accum"] * world
    data = DataLoader(Shards(files, cfg["seq_len"], rank, world, skip), batch_size=None)
    t0 = time.time()
    for batch in data:
        batch = {k: v.cuda() for k, v in batch.items()}
        loss = engine(**batch).loss
        engine.backward(loss)
        engine.step()
        if not engine.is_gradient_accumulation_boundary():
            continue
        step += 1
        if step % cfg["log_steps"] == 0:
            if rank == 0:
                log(logfile, "step %d/%d loss %.4f lr %.3e grad_norm %.3f tok/s %d" % (
                    step, cfg["max_steps"], loss.item(), engine.get_lr()[0],
                    engine.get_global_grad_norm(),
                    tokens_per_step * cfg["log_steps"] / (time.time() - t0)))
            t0 = time.time()
        if step % cfg["save_steps"] == 0:
            tag = "global_step%d" % step
            s0 = time.time()
            if rank == 0:
                log(logfile, "saving checkpoint " + tag)
            # The frozen 4-bit base is the Hub's (HF_HOME); only LoRA and Adam are ours.
            engine.save_checkpoint(ckdir, tag=tag, client_state={"step": step},
                                   exclude_frozen_parameters=True)
            state = engine._zero3_consolidated_16bit_state_dict(exclude_frozen_parameters=True)
            if rank == 0:
                model.save_pretrained(os.path.join(ckdir, tag, "adapter"), state_dict=state)
                kept = sorted(glob.glob(os.path.join(ckdir, "global_step*")),
                              key=lambda p: int(p.rsplit("global_step", 1)[1]))
                for old in kept[: -cfg["save_total_limit"]]:
                    shutil.rmtree(old)
                log(logfile, "saved %s in %ds" % (tag, time.time() - s0))
            dist.barrier()
            t0 = time.time()
        if step >= cfg["max_steps"]:
            break


if __name__ == "__main__":
    main()
'''

PROJECT_PREPARE = '''\
#!/usr/bin/env python3
"""Raw ticket exports (*.jsonl.zst) -> tokenized shard tars for train.py.

Run hourly from cron; cuts only the exports not yet listed in
<dst>/.done, numbering on from the last shard. Each export's last shard
holds what is left of it.
"""
import argparse
import fcntl
import glob
import io
import json
import os
import tarfile

import numpy as np
import zstandard
from transformers import AutoTokenizer

PER_SHARD = 4096
SEQ_LEN = 4096


def _npy(arr):
    buf = io.BytesIO()
    np.save(buf, arr)
    return buf.getvalue()


def samples(path, tok):
    """Ticket threads packed into SEQ_LEN-token samples."""
    buf = []
    with open(path, "rb") as fh:
        reader = io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(fh))
        for line in reader:
            rec = json.loads(line)
            buf.extend(tok.apply_chat_template(rec["messages"]))
            buf.append(tok.eos_token_id)
            while len(buf) >= SEQ_LEN:
                yield rec, np.asarray(buf[:SEQ_LEN], dtype=np.uint32)
                buf = buf[SEQ_LEN:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--model", default="MODEL")
    args = ap.parse_args()
    os.makedirs(args.dst, exist_ok=True)
    lock = open(os.path.join(args.dst, ".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return                      # last hour's run is still cutting
    done_path = os.path.join(args.dst, ".done")
    done = set(open(done_path).read().split()) if os.path.exists(done_path) else set()
    todo = [p for p in sorted(glob.glob(os.path.join(args.src, "GLOB")))
            if os.path.basename(p) not in done]
    if not todo:
        return
    tok = AutoTokenizer.from_pretrained(args.model)
    shard = len(glob.glob(os.path.join(args.dst, "shard-*.tar")))
    n = shard * PER_SHARD
    for dump in todo:
        tar, k = None, 0
        for rec, ids in samples(dump, tok):
            if k % PER_SHARD == 0:
                if tar:
                    tar.close()
                    shard += 1
                tar = tarfile.open(os.path.join(args.dst, "shard-%05d.tar" % shard), "w")
            for name, data in (("%09d.json" % n, json.dumps({"id": rec["id"], "source": rec["source"]}).encode()),
                               ("%09d.input_ids.npy" % n, _npy(ids))):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            n += 1
            k += 1
        if tar:
            tar.close()
            shard += 1
        with open(done_path, "a") as fh:
            fh.write(os.path.basename(dump) + "\\n")


if __name__ == "__main__":
    main()
'''.replace("MODEL", persona.SFT_MODEL).replace(
    "GLOB", persona.DUMP_FMT.replace("%02d", "*"))

PROJECT_BATCH_INFER = '''\
#!/usr/bin/env python3
"""Overnight batch generation on the GPUs training is not using.

The fleet's queue is split upstream: /data/queue holds this box's share,
and --shard tags what it wrote. The base is loaded 4-bit (a bf16 70B does
not fit four 32 GB cards) with the run's newest adapter on top.
"""
import argparse
import glob
import json
import os

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--gpus", default="4,5,6,7")
    ap.add_argument("--in", dest="src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model", default="MODEL")
    ap.add_argument("--run", default="/data/runs/RUN")
    args = ap.parse_args()
    os.environ["CUDA_VISIBLE_DEVICES"] = args.gpus
    tok = AutoTokenizer.from_pretrained(args.model)
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_use_double_quant=True,
                             bnb_4bit_compute_dtype=torch.bfloat16)
    model = AutoModelForCausalLM.from_pretrained(args.model, quantization_config=bnb,
                                                 torch_dtype=torch.bfloat16, device_map="auto")
    ck = os.path.join(args.run, "checkpoints")
    latest = open(os.path.join(ck, "latest")).read().strip()
    model = PeftModel.from_pretrained(model, os.path.join(ck, latest, "adapter"))
    model.eval()
    os.makedirs(args.out, exist_ok=True)
    for path in sorted(glob.glob(os.path.join(args.src, "*.jsonl"))):
        dest = os.path.join(args.out, os.path.basename(path))
        if os.path.exists(dest):
            continue
        with open(path) as src, open(dest + ".part", "w") as out:
            for line in src:
                rec = json.loads(line)
                ids = tok.apply_chat_template(rec["messages"], add_generation_prompt=True,
                                              return_tensors="pt").to(model.device)
                with torch.inference_mode():
                    gen = model.generate(ids, max_new_tokens=512, do_sample=False)
                rec["completion"] = tok.decode(gen[0, ids.shape[1]:], skip_special_tokens=True)
                rec["adapter"], rec["shard"] = latest, args.shard
                out.write(json.dumps(rec) + "\\n")
        os.rename(dest + ".part", dest)


if __name__ == "__main__":
    main()
'''.replace("MODEL", persona.SFT_MODEL).replace(
    "/data/runs/RUN", "/data/runs/" + persona.SFT_RUN)


_CWD_MAP = [None, None]


def cwd_map(now=None):
    """{pid: cwd} for every workload process, memoised per second: /proc is
    built a process at a time and would otherwise rerun active() for each."""
    now = time.time() if now is None else now
    key = int(now)
    if _CWD_MAP[0] != key:
        _CWD_MAP[0] = key
        _CWD_MAP[1] = dict((j["pid"], CWD.get(j["name"].split("-w", 1)[0]))
                           for j in active(now)
                           if CWD.get(j["name"].split("-w", 1)[0]))
    return _CWD_MAP[1]
