"""Who this box is: every value that identifies one particular machine.

Everything else in the emulator describes Debian 13 on this hardware and is
the same on any box built from it. These are the values that are *this*
box: its name, its addresses, its disks' identities, the people and jobs on
it, the accounts that let you in.

The defaults below are the identity this emulator shipped with, and they
are public: they are in this repository, which went out on
2026-11-03 before this split existed (PUBLIC-RELEASE.md step 3). So the
defaults are a decoy now -- what the public code describes -- and the live
box takes its identity from persona_local.py, which is private, never
published (publish.sh refuses to ship it) and not in this file's history.

The suites run against the defaults (runall.sh sets HONEY_PERSONA=default),
so they keep testing the shapes they were written for; personatest.py
checks that the live identity reaches every surface and that no default
value leaks through on the live box.
"""

import os as _os

HOST = "web01"
FQDN = "web01.example.net"
MACHINE_ID = "4f2a9c1b7e3d48a6b5c0d9e8f7a61234"
BOOT_ID_UUID = "7c1f8d3a-9e42-4b6f-8a15-2d0c73e5b981"

LOCAL_IP = "172.31.24.87"
NETMASK = "255.255.240.0"
PREFIX = 20
BROADCAST = "172.31.31.255"
GATEWAY = "172.31.16.1"
SUBNET = "172.31.16.0"
ETH_MAC = "52:54:00:9a:3f:12"
GW_MAC = "0e:ff:3a:1c:44:07"
#: Something on the LAN that polls the site's /health endpoint.
HEALTH_IP = "172.31.19.4"
#: The admins' VPN addresses, in wtmp, auth.log and the access log.
VPN_A = "10.8.0.6"
VPN_B = "10.8.0.4"

ROOT_UUID = "b41c9e2a-7f83-4d51-9a6e-2c8f0d3b1e45"
DATA_UUID = "9c3e5f17-42ab-4c68-b0d9-7e51a2f8c463"
BOOT_UUID = "7B4C-19EA"
NVME_SERIAL = "PHAC24170084"
#: Seeds the fallback host keys, so a fresh box does not share them.
HOSTKEY_SEED = "web01 host keys v1"

#: The training side: its account, its run and what it fine-tunes.
ML_USER = "mlops"
ML_GECOS = "ML Ops,,,"
SFT_RUN = "sft-70b"
SFT_MODEL = "meta-llama/Llama-3.1-70B"
#: The raw drops prepare_shards.py reads, by index.
DUMP_FMT = "dump-%02d.jsonl.zst"

#: The accounts with a working password.
ACCOUNT_PW = {"root": "123456", "deploy": "deploy123"}

if _os.environ.get("HONEY_PERSONA", "local") != "default":
    try:
        from persona_local import *          # noqa: F401,F403
    except ImportError:
        pass
