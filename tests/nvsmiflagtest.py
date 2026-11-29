#!/usr/bin/env python3
"""The nvidia-smi flags a miner actually types.

This box advertises eight RTX 5090s, which is bait that works: a
GPU-hunting botnet runs a six-command script against it, and this week's
digest has an address trying the account names `claude`, `nvidia` and
`ollama`. The table itself is byte-exact -- its rules and headers match a
real driver's to the column. The flags around it were not.

Measured against driver 580.142 on a real NVIDIA host, 2026-10-02:

    nvidia-smi -i 0 --query-gpu=name    all eight lines, not one
    nvidia-smi -i 99 ...                all eight lines; real: "No devices
                                        were found", rc 6
    nvidia-smi -q                       colon at column 43; real: 56
    nvidia-smi -q -d TEMPERATURE        every section of every card; real:
                                        the Temperature subtree only
    nvidia-smi -q -d BOGUS              accepted; real: "Failed to parse
                                        --display/-d flags", rc 2
    nvidia-smi pmon                     the full bordered dashboard
    nvidia-smi dmon                     the full bordered dashboard

`-i 0` is how every script that touches one card is written, and ignoring
it means a miner pinning itself to one GPU gets the whole box back.
`pmon` is how anyone checks what is holding a card, which is the first
thing someone does before taking one.

The geometry below is measured, not guessed: pmon's two header lines are
78 and 75 characters, its rows are 83 with fields ending at columns 5, 16,
22, 29, 36, 43, 50, 57 and 64 and the command left-justified from 68.
dmon is 83 throughout. The trailing space on every one of those lines is
the driver's.

Usage:  python3 tests/nvsmiflagtest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import re
import sys

import fakeshell

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


sh = fakeshell.Shell(vfs=fakeshell.VFS(), peer="198.51.100.88",
                     peer_port=43600)
sh.run("true")


def t(cmd):
    o = sh.run(cmd)
    return ((o[0] if isinstance(o, tuple) else o) or "")


def rc(cmd):
    return t("%s >/dev/null 2>&1; echo $?" % cmd).strip()


def ends(line):
    return [m.end() for m in re.finditer(r"\S+", line)]


def nth(seq, i, default=""):
    """seq[i] or a default. Against a build where pmon still draws the
    dashboard these lists are empty, and this suite has to report that as
    a difference rather than raise IndexError and take the rest with it."""
    try:
        return seq[i]
    except (IndexError, KeyError):
        return default


# ---- -i selects one card
check("-i 0 returns one card, not the box",
      t("nvidia-smi -i 0 --query-gpu=name --format=csv,noheader"
        ).strip().count("\n"), 0,
      "a miner pinning itself to one GPU got all eight lines back")
check("-i 2 -L names that card",
      t("nvidia-smi -i 2 -L").strip().split(":")[0], "GPU 2")
check("-i 2 -L returns one line",
      len(t("nvidia-smi -i 2 -L").strip().splitlines()), 1)
check("an index the box does not have is refused",
      t("nvidia-smi -i 99 --query-gpu=name --format=csv,noheader").strip(),
      "No devices were found")
check("...and exits 6, as the driver does", rc("nvidia-smi -i 99 -L"), "6")
_uuid3 = nth(nth(t("nvidia-smi -L").splitlines(), 3).split("UUID: "), 1,
              "none").rstrip(")")
check("a uuid selects its card too",
      t("nvidia-smi -i %s -L" % _uuid3).strip().split(":")[0], "GPU 3",
      "scripts pin by UUID so a reboot cannot renumber the card under them")

# ---- -q is the most parsed output this tool has
q = t("nvidia-smi -q")
cols = sorted(set(ln.index(":") + 1 for ln in q.splitlines() if " : " in ln))
check("-q puts the colon where the driver puts it", cols, [56],
      "every key line was thirteen characters short of the real column")

# ---- -d narrows the dump instead of widening it
qt = t("nvidia-smi -q -d TEMPERATURE")
check("-d TEMPERATURE keeps the temperature subtree",
      "GPU Current Temp" in qt, True)
check("...and drops the sections it did not ask for",
      any(x in qt for x in ("Product Name", "Power Readings",
                            "FB Memory Usage", "Utilization")), False,
      "the flag whose job is to narrow the dump printed every section of "
      "every card")
check("...and still carries the header block",
      "Attached GPUs" in qt and "==============NVSMI LOG==============" in qt,
      True)
check("the temperature subtree has the fields a driver reports",
      all(k in qt for k in ("GPU T.Limit Temp", "GPU Shutdown T.Limit Temp",
                            "GPU Slowdown T.Limit Temp",
                            "GPU Max Operating T.Limit Temp",
                            "GPU Target Temperature", "Memory Current Temp")),
      True, "it had one line where the driver prints eight")
# the T.Limit rows are headroom, so they have to agree with the other two
def temp(label):
    """A temperature out of the -q dump, or None when the build has none.

    Guarded: against a build with one temperature line this has to FAIL,
    not raise, or it takes the rest of the suite down with it.
    """
    m = re.search(r"%s\s+: (-?\d+) C" % re.escape(label), qt)
    return int(m.group(1)) if m else None


cur, tgt, lim = (temp("GPU Current Temp"), temp("GPU Target Temperature"),
                 temp("GPU T.Limit Temp"))
check("T.Limit is the headroom to the target",
      None if None in (cur, tgt, lim) else lim, 
      None if None in (cur, tgt, lim) else tgt - cur,
      "measured on a real driver: 26 C current, 84 target, 58 T.Limit")
check("the three temperatures the relationship needs are all reported",
      [k for k, v in (("current", cur), ("target", tgt), ("t.limit", lim))
       if v is None], [])

check("an unknown section is refused",
      t("nvidia-smi -q -d BOGUS").strip(),
      "Failed to parse --display/-d flags")
check("...and exits 2", rc("nvidia-smi -q -d BOGUS"), "2")

# ---- pmon, the per-process monitor
p = t("nvidia-smi pmon -c 1").split("\n")
check("pmon is not the dashboard", nth(p, 0).startswith("# gpu"), True,
      "it drew the full bordered table, which is not what pmon prints")
check("pmon's first header line is the driver's", len(nth(p, 0)), 78)
check("pmon's second header line is the driver's", len(nth(p, 1)), 75)
prows = [l for l in p if re.match(r"^\s+\d+\s", l)]
check("pmon has a row per card", len(prows), 8,
      "a card with nothing on it still gets a line of dashes")
check("pmon rows are the driver's width", sorted(set(len(r) for r in prows)),
      [83])
check("pmon's numeric columns land where the driver's do",
      ends(nth(prows, 0))[:9], [5, 16, 22, 29, 36, 43, 50, 57, 64])
check("...for an idle card too", ends(nth(prows, -1))[:9],
      [5, 16, 22, 29, 36, 43, 50, 57, 64])
check("pmon walks the cards in order",
      [int(r.split()[0]) for r in prows], list(range(8)),
      "not every idle card first and the busy ones after")
check("pmon prints the bare executable name",
      nth(nth(prows, 0).split(), -1), "python3",
      "the table elides long paths; pmon does not print paths at all")

# ---- dmon, the per-device monitor
d = t("nvidia-smi dmon -c 1").split("\n")
check("dmon is not the dashboard", nth(d, 0).startswith("# gpu"), True)
check("dmon's header is the driver's", [len(nth(d, 0)), len(nth(d, 1))],
      [83, 83])
drows = [l for l in d if re.match(r"^\s+\d+\s", l)]
check("dmon has a row per card", len(drows), 8)
check("dmon rows are the driver's width", sorted(set(len(r) for r in drows)),
      [83])

# ---- the subcommand is not always argv[1]
check("-i 0 pmon is still pmon",
      nth(t("nvidia-smi -i 0 pmon -c 1").split("\n"), 0
          ).startswith("# gpu"), True,
      "`nvidia-smi -i 0 pmon` is how anyone watches one card")
check("...and reports only that card",
      len([l for l in t("nvidia-smi -i 0 pmon -c 1").split("\n")
           if re.match(r"^\s+\d+\s", l)]), 1)
check("-i 5 dmon reports only that card",
      [l.split()[0] for l in t("nvidia-smi -i 5 dmon -c 1").split("\n")
       if re.match(r"^\s+\d+\s", l)], ["5"])

# ---- and the table itself still agrees with the flags
util_q = dict(
    (r.split(", ")[0], r.split(", ")[2])
    for r in t("nvidia-smi --query-gpu=index,name,utilization.gpu "
               "--format=csv,noheader").strip().splitlines())
check("every card the query names has a dmon row",
      sorted(util_q), sorted(l.split()[0] for l in drows))

for f in FAILS:
    print(" ", f)
print("   nvsmiflag: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
