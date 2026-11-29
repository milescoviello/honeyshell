#!/usr/bin/env python3
"""The ML box's Python side holds together: torch, pip and the training repo.

ps showed torchrun and four workers training on the GPUs nvidia-smi listed
as busy, and jupyter-lab run by python3 -- while `import torch` failed,
pip was "command not found", /usr/lib/python3/dist-packages did not exist,
/usr/local/bin/jupyter-lab was an ELF, and every one of those processes
had cwd=/ beside a command line naming train.py and configs/ relatively
(F62). Shapes are measured: pip 26.1.2's console script, banner, list,
show and PEP 668 refusal from get-pip.py in a trixie container; the file
lists from the real wheels; python3-apt's from its package.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import re
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
os.environ.setdefault("HONEY_SLEEP_CAP", "10")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402
import persona                                                  # noqa: E402
import workload                                                 # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.67")
s.exec_mode = True


def run(cmd):
    del s._err[:]
    return s.run(cmd)


def both(cmd):
    out = run(cmd)
    return out, "".join(s._err)


SITE = "/usr/local/lib/python3.13/dist-packages"

# --- jupyter-lab is pip's console script, and ps runs it as one --------
eq("jupyter-lab is the script pip writes", run("cat /usr/local/bin/jupyter-lab"),
   "#!/usr/bin/python3\nimport sys\nfrom jupyterlab.labapp import main\n"
   "if __name__ == '__main__':\n"
   "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
   "    sys.exit(main())\n")
eq("...164 bytes, as measured", run("stat -c %s /usr/local/bin/jupyter-lab"),
   "164\n")
eq("ps runs it with python3",
   "/usr/bin/python3 /usr/local/bin/jupyter-lab" in run("ps -eo args"), True)
ver = run("pip show jupyterlab | sed -n 2p").split()[-1]
eq("jupyter-lab --version is the installed jupyterlab",
   run("jupyter-lab --version"), ver + "\n")

# --- torch imports, and agrees with nvidia-smi --------------------------
eq("import torch works", both("python3 -c 'import torch'"), ("", ""))
eq("torch's version is the wheel's own version.py",
   run("python3 -c 'import torch; print(torch.__version__, torch.version.cuda)'"),
   "2.13.0+cu130 13.0\n")
gpus = run("nvidia-smi -L").splitlines()
eq("CUDA sees the cards nvidia-smi lists",
   run("python3 -c 'import torch; print(torch.cuda.is_available(), "
       "torch.cuda.device_count())'"), "True %d\n" % len(gpus))
eq("...by the same name", run("python3 -c 'import torch; print("
                              "torch.cuda.get_device_name(0))'"),
   gpus[0].split(": ", 1)[1].split(" (UUID")[0] + "\n")
free, total = (int(x) for x in re.findall(r"\d+", run(
    "python3 -c 'import torch; print(torch.cuda.mem_get_info(0))'")))
used0 = int(run("nvidia-smi -i 0 --query-gpu=memory.used --format=csv,"
                "noheader,nounits"))
eq("a training card has little free, by nvidia-smi's own count",
   free < total - used0 * 2 ** 20 + 1, True)
eq("CUDA_VISIBLE_DEVICES narrows it",
   run("CUDA_VISIBLE_DEVICES=1,2 python3 -c 'import torch; "
       "print(torch.cuda.device_count())'"), "2\n")
eq("torch.__file__ is under dist-packages",
   run("python3 -c 'import torch; print(torch.__file__)'"),
   SITE + "/torch/__init__.py\n")
eq("...and that file is there", run("test -f %s/torch/__init__.py && echo y"
                                    % SITE), "y\n")

# --- pip -----------------------------------------------------------------
BANNER = "pip 26.1.2 from %s/pip (python 3.13)\n" % SITE
for spell in ("pip -V", "pip3 --version", "pip3.13 -V", "python3 -m pip -V",
              "/usr/local/bin/pip -V"):
    eq(spell, run(spell), BANNER)
listed = dict(l.split("==") for l in run("pip list --format=freeze").split())
on_disk = set(re.findall(r"^(.+)-([^-]+)\.dist-info$", run(
    "ls %s" % SITE), re.M))
# ...and the Debian packages' egg-info in /usr/lib/python3/dist-packages:
# python3-apt's, unattended-upgrades' (VM 940's file list), and whatever
# else an installed package puts there.
# A name in both (PyYAML) is listed once, the pip tree's: first on sys.path.
_names = {k.lower().replace("-", "_") for k, v in on_disk}
on_disk |= {(k, v) for k, v in re.findall(
    r"^(.+)-([^-]+)\.(?:egg|dist)-info$",
    run("ls /usr/lib/python3/dist-packages"), re.M)
    if k.lower().replace("-", "_") not in _names}
eq("pip list is the dist-info on the disk, the system's egg-info included",
   set((k.lower().replace("-", "_"), v) for k, v in listed.items()),
   set((k.lower().replace("-", "_"), v) for k, v in on_disk))
for pkg, v in (("torch", "2.13.0"), ("deepspeed", "0.19.2"),
               ("jupyterlab", ver), ("pip", "26.1.2"), ("python-apt", "3.0.0")):
    eq("pip list has " + pkg, listed.get(pkg), v)
eq("pip freeze leaves pip out", "pip==" in run("pip freeze"), False)
eq("pip show names the location", run("pip show torch | grep ^Location"),
   "Location: %s\n" % SITE)
eq("...and who needs it", "deepspeed" in run(
    "pip show torch | grep ^Required-by"), True)
# apt-listchanges' METADATA (trixie's, batch 35) says Requires-Dist: debconf,
# and no distribution is called that -- debconf's Python module ships with
# no dist-info -- so pip check on this disk names it, as it would on the
# guest. Everything the ML stack itself needs is there.
eq("pip check finds only what trixie's own metadata leaves dangling",
   run("pip check; echo rc=$?"),
   "apt-listchanges 4.8 requires debconf, which is not installed.\nrc=1\n")
out, err = both("pip install requests; echo rc=$?")
eq("PEP 668 refuses a system install", (out, err.split("\n")[0]),
   ("rc=1\n", "error: externally-managed-environment"))
eq("...unless told to break it, then already satisfied",
   run("cd /root; pip install --break-system-packages requests 2>/dev/null"),
   "Requirement already satisfied: requests in %s (%s)\n"
   % (SITE, listed["requests"]))
eq("an unknown command", both("pip frobnicate; echo rc=$?"),
   ("rc=1\n", 'ERROR: unknown command "frobnicate"\n'))
eq("pip show -f lists RECORD", "  torch/version.py\n" in run(
    "pip show -f torch"), True)
rec = run("grep '^torch/version.py,' %s/torch-2.13.0.dist-info/RECORD" % SITE)
eq("RECORD's size is the file's", rec.strip().rsplit(",", 1)[-1],
   run("stat -c %%s %s/torch/version.py" % SITE).strip())
eq("...whose text is the wheel's", run("grep ^__version__ %s/torch/version.py"
                                       % SITE), "__version__ = '2.13.0+cu130'\n")
eq("a CUDA stack's worth of bytes", int(run(
    "du -sk %s" % SITE).split()[0]) > 4 * 1024 * 1024, True)

# --- python3-apt ---------------------------------------------------------
# python3-apt's files, beside the other packages that install there
# (unattended-upgrades' egg-info, VM 940's list; F265's python3-dbus,
# -yaml, -netplan ...): every entry is some installed package's.
_dp = run("ls /usr/lib/python3/dist-packages").split()
eq("/usr/lib/python3/dist-packages has python3-apt",
   [n for n in ["apt", "apt_inst-stubs",
                "apt_inst.cpython-313-x86_64-linux-gnu.so", "apt_pkg-stubs",
                "apt_pkg.cpython-313-x86_64-linux-gnu.so", "aptsources",
                "python_apt-3.0.0.egg-info"] if n not in _dp], [])
eq("...and every entry there belongs to an installed package",
   [n for n in _dp if "no path found" in run(
       "dpkg -S /usr/lib/python3/dist-packages/%s 2>&1" % n)], [])
eq("...and dpkg owns it", run("dpkg -S /usr/lib/python3/dist-packages/apt/"
                              "cache.py"),
   "python3-apt: /usr/lib/python3/dist-packages/apt/cache.py\n")

# --- the training repo the jobs run from --------------------------------
launcher = next(j for j in workload.active() if j["name"] == "train")
proj = run("readlink /proc/%d/cwd" % launcher["pid"]).strip()
eq("torchrun runs from the repo", proj, workload.PROJECT)
eq("...which holds what its argv names",
   run("cd %s && ls train.py configs/%s.yaml" % (proj, persona.SFT_RUN)),
   "configs/%s.yaml\ntrain.py\n" % persona.SFT_RUN)
eq("...and the run's config is the one it saved",
   run("cmp -s %s/configs/%s.yaml /data/runs/%s/config.yaml && echo same"
       % (proj, persona.SFT_RUN, persona.SFT_RUN)), "same\n")
w1 = launcher["pid"] + 2
eq("a worker's rank is in its environment",
   run("tr '\\0' '\\n' < /proc/%d/environ | grep -E '^(LOCAL_RANK|PWD)='"
       % w1), "PWD=%s\nLOCAL_RANK=1\n" % proj)
jup = next(j for j in workload.active() if j["name"] == "jupyter")
eq("jupyter's connection file names its pid and port",
   run("python3 -c 'import json; d=json.load(open(\"/home/%s/.local/share/"
       "jupyter/runtime/jpserver-%d.json\")); print(d[\"pid\"], d[\"port\"])'"
       % (persona.ML_USER, jup["pid"])), "%d 8888\n" % jup["pid"])

print("   mlenv: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
