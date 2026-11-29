#!/usr/bin/env python3
"""The live box answered to an identity anyone could read on GitHub.

this repository went public on 2026-11-03 with web01's whole
identity in it -- hostname, addresses, the mlops account, the sft-70b run,
the /data/raw dumps and ACCOUNT_PW. Anyone could recognise the box from
the public source and follow it to its owner.

persona.py now holds every identifying value, with the old identity as its
public default, and the live one sits in persona_local.py, which never
ships. This suite loads the live persona and checks two things: that the
new identity reaches every surface someone would look at, and that none of
the old values survive anywhere on the box. It skips itself, rather than
passing vacuously, where persona_local.py is absent (the public tree).

Usage:  python3 tests/personatest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="persona-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")
os.environ["HONEY_PERSONA"] = "local"
os.environ["HONEY_SSHDLOG"] = os.path.join(TMP, "nostore")

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if not os.path.exists(os.path.join(HERE, "persona_local.py")):
    print("   persona: no persona_local.py here (public tree) -- skipped")
    sys.exit(0)
sys.path.insert(0, HERE)
import fakeshell as fs                                        # noqa: E402
import persona                                                # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


OLD = ["web01", "example.net", "172.31.", "mlops", "sft-70b",
       "0e:ff:3a:1c:44:07", "52:54:00:9a:3f:12",
       "4f2a9c1b7e3d48a6b5c0d9e8f7a61234", "7c1f8d3a-9e42", "b41c9e2a",
       "9c3e5f17", "7B4C-19EA", "PHAC24170084", "10.8.0.6", "10.8.0.4",
       "Llama-3.1-70B", "dump-0", "01101FAC", "00101FAC", "ML Ops"]
check("the live persona is the one loaded", persona.HOST != "web01", True)

S = fs.Shell(fs.VFS(), peer="203.0.113.80", user="root")
S.exec_mode = True


def run(cmd):
    try:
        out = S.run(cmd)
        S._err.clear()
        return out or ""
    except Exception as exc:                      # noqa: BLE001
        return "EXCEPTION %s: %s" % (type(exc).__name__, exc)


leaks = []
for path, node in list(S.fs.nodes.items()):
    if any(o in path for o in OLD):
        leaks.append("path " + path)
    if node.is_dir or node.link is not None or node.elf or node.blob:
        continue
    text = (node.content or b"")[:4 << 20].decode("latin-1", "replace")
    leaks.extend("%s in %s" % (o, path) for o in OLD if o in text)
check("no old identity value in any file or path", leaks[:10], [],
      "an old value anywhere is a string match against the public repo")

CMDS = ["hostname", "hostname -f", "uname -a", "cat /etc/hosts", "ip -4 addr",
        "ip route", "cat /proc/net/route", "cat /proc/net/arp", "ip neigh",
        "cat /sys/class/net/eth0/address", "hostnamectl", "blkid",
        "lsblk -o NAME,SERIAL,UUID", "getent passwd 1001", "ps aux",
        "ls /data/raw /data/runs", "w", "last", "env", "sudo -l",
        "netstat -rn", "ifconfig", "arp -n", "journalctl -n 200 --no-pager",
        "cat /root/.bash_history", "udevadm info -n /dev/nvme0n1",
        "python3 -c 'import socket,platform;print(socket.gethostname(),"
        "platform.node())'", "mysql -e 'select @@hostname'"]
bad = []
for c in CMDS:
    out = run(c)
    bad.extend("%s: %s" % (c, o) for o in OLD if o in out)
check("no old identity value in what the usual commands print", bad[:10], [])

check("hostname", run("hostname"), persona.HOST + "\n")
check("hostname -f", run("hostname -f"), persona.FQDN + "\n")
check("eth0 carries the persona's address",
      persona.LOCAL_IP in run("ip -4 addr show eth0"), True)
check("the default route is the persona's gateway",
      run("ip route").splitlines()[0].split()[:3],
      ["default", "via", persona.GATEWAY])
check("/proc/net/route encodes that gateway",
      fs._hexle(persona.GATEWAY) in run("cat /proc/net/route"), True)
check("the gateway's MAC in the ARP table", persona.GW_MAC in run(
    "cat /proc/net/arp"), True)
check("machine-id", run("cat /etc/machine-id").strip(), persona.MACHINE_ID)
# fstab names the root partition (PARTUUID, as the cloud image's does);
# the filesystem's UUID is blkid's and the ESP's grub stub's.
check("the root filesystem's UUID in blkid and the ESP's grub.cfg",
      (persona.ROOT_UUID in run("cat /boot/efi/EFI/debian/grub.cfg"),
       persona.ROOT_UUID in run("blkid")), (True, True))
check("the training account", run("getent passwd 1001").split(":")[0],
      persona.ML_USER)
check("the run directory", persona.SFT_RUN in run("ls /data/runs"), True)
check("the dumps", run("ls /data/raw").split()[0],
      persona.DUMP_FMT % 0)
check("the accounts that let you in are unchanged",
      fs.Shell.ACCOUNT_PW, persona.ACCOUNT_PW)

for f in FAILS:
    print(" ", f)
print("   persona: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
