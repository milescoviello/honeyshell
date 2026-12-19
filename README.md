# honeyshell

**A fake Linux shell for honeypots.** Hand it a command an attacker typed and
it answers the way a real Debian 13 server would, from a simulated machine that
lives entirely in memory. Nothing the attacker types ever runs on the
host.

Project page: [milescoviello.com/projects/honeyshell](https://milescoviello.com/projects/honeyshell/)

[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![suites: 346](https://img.shields.io/badge/suites-346-brightgreen.svg)](SUITES.md)
[![known failures: 0](https://img.shields.io/badge/known%20failures-0-brightgreen.svg)](docs/testing.md#known-failures)

## Who it is for

An SSH honeypot is only useful if attackers stay long enough to show what
they came to do. Most fake shells give themselves
away within a few commands: `uname` says one kernel and `/proc` another, `ps`
shows nothing running, a file written a second ago is missing from `ls`.
honeyshell's whole design rule is that **every way of asking the box a
question gets the same answer**.

It is a **library, not a complete honeypot**: the embedding program brings the network listener
(paramiko, asyncssh, …), the logging and the isolation —
[docs/embedding.md](docs/embedding.md) shows how, and says what to take
seriously before exposing it.

## Try it in 30 seconds

It needs Python 3 and nothing else. (Python 3.13 on Debian 13 is what the
suites check against.)

```sh
git clone https://github.com/milescoviello/honeyshell.git
cd honeyshell
python3 examples/try.py
```

That opens a root prompt on the fake box, `web01`. Try `uname -a`,
`ls -la /`, `ps aux`, `df -h`, `last`, `nvidia-smi`, or `lsof` (missing, as on
stock Debian, until `apt install lsof`). Whatever is typed, even
`rm -rf / --no-preserve-root`, happens to the fake box only. `exit` leaves,
and the box is gone with it.

## Use it from Python

```python
import fakeshell

sh = fakeshell.Shell()
print(sh.run("uname -r"))
# 6.12.118+deb13-cloud-amd64

sh.run("echo 'payload' > /tmp/x; chmod 4755 /tmp/x")
print(sh.run("find /tmp -perm -4000 -type f"))
# /tmp/x
```

`Shell.run()` takes what the attacker typed — pipes, redirects, loops,
variables and all — and returns what they would see. Keep one `VFS` per
attacker address and pass it to every `Shell` made for them, and files
they write stay there when they reconnect:

```python
import fakeshell

box = fakeshell.VFS()                      # one simulated machine
shell = fakeshell.Shell(vfs=box, peer="203.0.113.9", log=print)
reply = shell.run(line_from_your_ssh_channel)
```

## Put it behind SSH

[`examples/ssh_server.py`](examples/ssh_server.py) is a whole, small SSH
honeypot (about 200 lines, using [paramiko](https://www.paramiko.org/)) that
shows the wiring: password logins, a prompt with line editing, `ssh host
'cmd'` exec requests, one box per client address, and every event printed as
JSON.

```sh
pip install paramiko
python3 examples/ssh_server.py            # listens on 127.0.0.1:2222
ssh -p 2222 root@127.0.0.1                # any password works
```

It is a starting point, not a hardened honeypot.
[docs/embedding.md](docs/embedding.md) covers the rest: every constructor
argument, the download and payload callbacks, keeping a box across restarts,
and containment.

## How it works

- **A whole machine in memory.** `fakeshell.VFS()` is the filesystem — about
  50,000 files, most of them a real Debian 13 install's, plus `/proc`, `/sys`,
  `/dev` and the logs — with processes, accounts, network state and a clock.
- **A shell on top.** `Shell.run()` parses bash and runs each command against
  that machine with an emulation of the real tool: coreutils, `ps`, `ss`,
  `systemctl`, `apt`/`dpkg`, `git`, `awk`, `sed`, Python one-liners and
  several hundred more.
- **One source of truth.** Every command reads the same state, so `df` agrees
  with `du`, `ps` with `/proc`, `w` with `last` and auth.log, and a file's
  date with the command in `.bash_history` that wrote it.
- **Nothing executes.** `wget` and `curl` hand the URL to the `download`
  callback; what an attacker drops becomes a file in the fake filesystem; and
  everything notable comes to the `log` callback as an event.
- **Who the box is** — hostname, addresses, users, GPUs, the job it is
  running — lives in `persona.py`. Unchanged, a honeypot shares a
  fingerprint with every other unchanged one.

## How it stays believable

The commands an attacker reaches for first are the ones that describe the
machine, and those are the ones that have to agree with each other:

<details>
<summary>See a longer example: simulated files and package installation</summary>

```python
print(sh.run("file -b /bin/ls | cut -d, -f1-2"))
# ELF 64-bit LSB pie executable, x86-64

print(sh.run("file -b /usr/bin/python3.13 | cut -d, -f1-2"))
# ELF 64-bit LSB executable, x86-64       <- Debian builds python3.13 without PIE

sh.run("echo Zm9v | base64 -d > /bin/.x; chmod +x /bin/.x")
print(sh.run("file -b /bin/.x"))
# ASCII text            <- read out of the bytes, not guessed from the path

print(sh.run("lsof -p 1 2>&1"))
# -bash: lsof: command not found    <- stock Debian 13 does not ship it

sh.run("apt-get install -y lsof")
print(sh.run("lsof -p 1 | awk '{print $1, $4, $5, $NF}' | head -4"))
# COMMAND FD TYPE NAME
# systemd cwd DIR /
# systemd rtd DIR /
# systemd txt REG /usr/lib/systemd/systemd

print(sh.run("dpkg -l lsof | tail -1"))
# ii  lsof           4.99.4+dfsg-2 amd64        utility to list open files
```
</details>

`file` reads the ELF header it is handed — class, machine, linkage, build id —
rather than answering from the filename. `lsof` is absent until it is
installed, because it is absent on a stock Debian 13; once it is, its column
widths are computed per invocation the way the real one computes them, its
inodes are the ones `stat` reports, and `dpkg` knows it is there. All of it
was built from measurements against a real Debian 13 box, not from memory.

Most of what is on the emulated disk was measured on a real Debian 13 cloud
VM, file for file, and the emulator was fixed wherever replayed sessions
disagreed with it. The box also has a past that adds up: an image installed on
its first boot, a setup session whose every file is dated at the line in
root's `.bash_history` that wrote it, unattended upgrades and kernel reboots
that dpkg's logs and `last -x` agree on, and admins whose logins — including
one under way — read the same in `w`, `last`, `ps`, `loginctl`, `ss` and
auth.log.

A honeypot is rarely detected because it is missing a command. It is detected
because it **contradicts itself**. So the design rule here is not "implement
more commands", it is **every way of asking a question must give the same
answer** — see [docs/design.md](docs/design.md) for what that costs and what
it buys.

| | |
|---|---:|
| Emulator | 93,796 lines |
| Command names | 492 |
| Suites | 346 |
| Test code | 94,126 lines |

Command count is `cmd_*` entry points on `Shell` — 468 `def cmd_`
definitions plus aliases such as `cmd_mawk = cmd_awk`, for 492 names total; dispatch is
`getattr(self, "cmd_" + name.replace("-", "_"))`, so that attribute count is
the set of names the shell answers to. Count it with
`len([a for a in dir(fakeshell.Shell) if a.startswith("cmd_")])`. Line counts
are plain `wc -l`, suites are what `./run-suites.sh` runs; both move with
every sweep, so treat them as the size of the thing rather than a constant.

## What is in here

The root holds the two starting files: `fakeshell.py`, the emulator
(`import fakeshell` from the repository directory), and `persona.py`, which
says who the box is. The other modules are in `lib/`, the measured data and
its archives in `data/`, the suites in `tests/`, and the two runnable
examples above in `examples/`; `fakeshell` puts `lib/` and `data/` on the
import path itself, so nothing needs installing.

| File | Lines | Job |
|---|---:|---|
| `fakeshell.py` | 93,796 | The emulator: the VFS, the shell language, and every command |
| `lib/awkemu.py` | 1,959 | awk — attackers pipe nearly everything through it |
| `lib/localedb.py` | 1,164 | Locale data, so `LC_ALL=` actually changes what commands print |
| `lib/sedemu.py` | 810 | sed |
| `lib/netbase.py` | 559 | `/etc/services`, protocols, rpc, ethertypes — whole files, not samples |
| `lib/tzdb.py` | 536 | Timezone data |
| `lib/skeldb.py` | 29 | `/etc/skel` |
| `persona.py` | 64 | Who the box is — hostname, addresses, disks, accounts, the workload. Change it before deploying |
| `lib/adminlog.py` | 492 | The admins' logins: one schedule behind `last`, `w`, auth.log, syslog and every `.bash_history` |
| `lib/pysim.py` | 5,648 | Enough Python for the one-liners attackers run, with Python's own errors |
| `data/` | — | What the box *is*, measured on a real Debian 13 cloud VM: every package's file list, dpkg's database, conffiles, the CA store, kernels, udev rules, man pages, the package history |

The measured package files' *bytes* ship as two archives in `data/`,
`pkgfiles.zip` and `pkgfiles2.zip` (each under GitHub's per-file limit), read
only when a file is.

`tests/` contains all 346 suites; `SUITES.md` lists the one question each asks. It is
generated from the suites' own docstrings, so it cannot drift from them.

```sh
./run-suites.sh                  # all of them; prints only failures
python3 -W ignore tests/difftest.py  # just one
./run-suites.sh --list               # list suites without running them
```

## Documentation

- [docs/design.md](docs/design.md) — why self-consistency is the design rule,
  with the concrete cases, and what the emulated box actually is.
- [docs/embedding.md](docs/embedding.md) — using `fakeshell.Shell` in a
  listener: the constructor, the VFS and threading contract, persistence
  across reconnects, the log stream, and the deployment warnings.
- [docs/testing.md](docs/testing.md) — running the suites, why CI uses a
  `debian:trixie` container, what "differential" means here, and how a known
  failure would be tolerated.
- [CHANGELOG.md](CHANGELOG.md) — what changed between releases, and why.
- [CONTRIBUTING.md](CONTRIBUTING.md) — the bar a patch has to clear.

## Before deploying it

Both of these are repeated in [docs/embedding.md](docs/embedding.md), because
they are the two things most likely to be skipped and most expensive to skip.

- **The persona is generic here.** A plain hostname, an `example.net` FQDN, a
  plausible but invented site — all of it in `persona.py`. Deployed unchanged, its fingerprint is the same as
  every other unchanged deployment. Change the hostname, the domain, the package set
  and the file tree.
- **A published emulator is a detectable emulator.** The quirks the suites
  pin down are, from the other side, a signature. That is the cost of
  publishing this, and it is worth being clear-eyed that the cost is real.

`fakeshell` is only the shell. Wiring it to a network listener, capturing what
arrives, and containing the host are the embedder's job — and the containment is the
part to take seriously. This code assumes it runs on a machine already
accepted as expendable.

## Provenance

This was extracted from a private repository that runs a live
internet-facing honeypot. It is a **fork, not a mirror**: the deployment, the
capture pipeline, the live persona and the operational notes stayed behind.

Attacker addresses in comments have been replaced with RFC 5737 documentation
addresses (`203.0.113.x`, `198.51.100.x`). The sentences around them are
untouched, because the reason a fix exists is the most useful thing a comment
can say — most of the docstrings in here record a real bug and what it cost,
and that is the actual documentation of why the emulator is shaped as it is.

## Licence

MIT — see `LICENSE`.
