# Changelog

Each entry is a question the emulator used to answer inconsistently, and every
fix is pinned by a suite. The full list of suites, one line each, is in
[SUITES.md](SUITES.md).

## v0.4.3 — 2026-11-30

### Emulator fixes

- **A URL without `http://` is a URL.** `curl localhost` was "try 'curl
  --help'" with exit 2, and `curl 127.0.0.1/robots.txt` (or `wget
  localhost/...`) went out as a download instead of asking the box's own
  nginx. 127.0.1.1 (the hostname's address in `/etc/hosts`),
  `ip6-localhost` and `0.0.0.0` are this box too. A bare name that is not
  this box is "Could not resolve host" with exit 6, as on Debian 13
  (`curlbarehosttest.py`).
- **curl speaks 8.14.1:** "Could not connect to server" (8.5 said
  "Couldn't"), and a bare `curl` prints its `--help` or `--manual` hint on
  stderr, not stdout.
- **A case reads its stdin.** `esac < file`, `esac <<< word` and a
  here-document after `esac` were "case: command not found", and `echo hi
  | case $x in *) cat;; esac` printed nothing. The arms now share the
  input as one stream, falling-through arms included (`loopredirtest.py`).
- **`timeout` reports the kill, not the clock.** It decided 124 by reading
  the time after the command, so a wait that came back a fraction of a
  millisecond early made `timeout 1 md5sum /dev/urandom` exit 0 now and
  then on GitHub's runner. What blocked until the deadline now says so
  (`triagetest.py` reruns its timed cases with every wait 1 ms short).
- **syslog is dated by its newest line.** For a few minutes after a user's
  cron job, `/var/log/syslog` was dated on the schedule's whole minute
  (`12:05:00.000000000`) under a line stamped `12:05:00.040377`: a file
  rsyslog wrote, landing exactly on the second (`timetest.py`).
- **No log is dated before its own last line.** syslog's date was read off
  its last line to the second and then given an unrelated fraction
  (`12:39:01.424` under a line at `12:39:01.848`), and every login left
  `auth.log` 50 ms older than the user-manager lines it had just written.
  Both now carry their newest line's stamp (`timetest.py` samples three
  hours of moments).

### Testing

- `devmodeltest` reads the NUMA node's meminfo and `/proc/meminfo` at one
  instant. The figures move every second, as a real box's do, and GitHub's
  runner was slow enough between the two reads to compare two different
  seconds.
- `boottstest` lets uptime's span move on by the minute boundaries that can
  fall between its two restarts; the boot stamp itself must still match
  exactly.
- `disktooltest` picks misc devices by the link's `10:N` name, not by
  `" 10:"` anywhere in `ls -l`'s line, which matched the clock whenever
  the boot fell in the ten o'clock hour; `refdifftest` reads `free` and
  `top` at one instant.
- `scripttest` runs its 340 chmod cases on one box, a fresh directory
  each, as the real side uses one machine. A new box per case was nearly
  all of its time, and it ran past its 900 s on GitHub's runner; it now
  takes about a third as long, with the same output for every case.

## v0.4.2 — 2026-11-29

CI was red for v0.4.0 and v0.4.1: eleven suites failed on GitHub's runner.
Most were suites assuming parts of the private site that this repository
does not ship, or the CI container running as root; two were real bugs.

### Emulator fixes

- **`curl localhost` no longer crashes the shell** when the WordPress module
  is absent. Static files still come off the disk; what only the site could
  render is nginx's own 404.
- **Fresh boot stamps keep microseconds.** With two decimals, files dated
  off the first boot landed on exactly `.000000000` for about one fresh box
  in a hundred.
- **Loops take heredocs and here-strings.** `while read -r x; do ...; done
  <<'EOF'` was "command not found" and `done <<< word` tried to open a file
  named `<<`; `for`, `until` and `if` had the same bug (`loopredirtest.py`).

### Repository and testing

- **Every suite keeps its docstring.** The export put its path header above
  `r"""` docstrings, so 51 suites had none and `SUITES.md` said
  "(no docstring)" for them.
- Suites that read the site's rows, the portal's table or the PHP
  interpreter ask only where those modules exist; `boottstest` makes its
  unwritable directory unwritable for root too; `dirstamptest` knows the
  nightly dump's file is rewritten at 03:17.
- `adminlivetest` leaves what the boot dates (`/proc`, `/sys`, `/run`,
  `/dev`) to its own check: on a box that never rebooted, the first boot is
  this boot.
- `probesuite` uses every CPU it is given, and the slow suites get two
  hours in `run-suites.sh`.

## v0.4.1 — 2026-11-28

### Repository

- **The root is two files.** `fakeshell.py` and `persona.py` stay where
  `import fakeshell` finds them; the other modules moved to `lib/`, the
  measured data and its archives to `data/`. `fakeshell` adds both to the
  import path itself, so the API and the way you import it are unchanged.
- **Two runnable examples.** `examples/try.py` gives you a prompt on the fake
  box in your terminal, with nothing to install; `examples/ssh_server.py` is
  a small paramiko SSH honeypot showing the wiring a listener needs.
- **The README starts from zero:** what this is and who it is for, how to try
  it, how it works, and how to put it behind SSH, before the detail.

## v0.4.0 — 2026-11-28

Most of this release came from replaying sessions against a real Debian 13
cloud VM and fixing every place the two disagreed.

### Emulator fixes

- **The package set is a real install's.** Every installed package carries
  its measured file list, `dpkg -S`/`-L`/`-s` answer from it, `/usr/bin` and
  `/usr/sbin` hold what trixie ships at its sizes and build dates, `awk` is
  gawk, and the alternatives are the measured ones. Conffiles, the CA store,
  udev's rules, `/etc` beyond the package lists and the cloud image's own
  packages (cloud-init, vim, netcat, tcpdump, screen, AppArmor) are real.
- **The package history adds up.** Upgrades, kernel installs and their
  removals follow each package's changelog, and `dpkg.log`, apt's
  `history.log`, unattended-upgrades' log, `/var/backups` and the files dpkg
  unpacked all tell the same story.
- **Files are dated by what made them.** A file is dated by its package's
  build, the image, the first boot, or the admin command that wrote it.
  Nothing is born before the filesystem, and nothing carries a date that no
  record on the box accounts for.
- **The admins' logins are one schedule.** `last`, `lastlog`, `auth.log`,
  syslog and each account's `.bash_history` are read from it, and a login
  under way shows up in `w`, `who`, `users`, `last`, `ps`, `loginctl` and
  `ss` with its own pty.
- **The machine's identity is in `persona.py`** (hostname, addresses, disks,
  accounts, the workload), apart from the code that describes Debian 13.
- **Hardware as the cloud kernel registers it:** `/dev`, `/sys/class`,
  `/proc/devices`, the q35 AHCI CD-ROM, NVMe, the ESP's boot chain, ext4 and
  e2fs tools, `blkid` and `lsblk`.
- **Shell and commands:** GNU `rm`'s failsafes for `rm -rf /` and `.`; `ps
  -t`, bundled `-fu`/`-fp`, and `-f` without `-e`; `git`, `tmux`, `jq` and
  `patch`; Python's own reprs and error messages in the Python emulation;
  UTF-8 end to end; `systemctl status` as trixie prints it.

### Repository and testing

- **344 suites**, up from 237, and **no known failures**: `scripttest.py`'s
  three Python 3.13 traceback cases now match.
- The slowest suites (`probesuite`, `lateraltest` and a few others) get an
  hour in `run-suites.sh`, so a slower CI runner does not fail them on time.
- The measured package files' bytes ship as `pkgfiles.zip` and
  `pkgfiles2.zip`.
- The export from the private tree now produces this repository's layout
  directly, so the `tests/` move, the README and the runner checks survive
  the next export.

## v0.3.0 — 2026-11-03

### Emulator fixes

- **Systemd state probes agree.** `systemctl is-system-running` now reports a
  state, and `systemctl list-units --state=...` filters the displayed units.
- **Partition udev lookups work.** `udevadm info` now resolves the emulated
  block partitions and reports their partition properties and device links.

### Repository and testing

- **Tests live in `tests/`.** The 237 suites moved out of the repository root;
  direct suite invocations should now use `python3 tests/<suite>.py`. The
  root-level `import fakeshell` API is unchanged.
- **Suite discovery fails closed.** The runner refuses to report success if
  the tests directory is missing, unreadable, or contains no suites. Use
  `./run-suites.sh --list` to see what it will run.
- **The README has a quick start** and states upfront that the emulator is a
  library, not a complete SSH honeypot.
- **Cross-command memory checks use a pinned snapshot.** This avoids a live
  memory tick between `free` and `top` producing a false CI failure; the
  emulator's normal dynamic memory behavior is unchanged.
- **Known limitation:** `scripttest.py` still has three Python 3.13 traceback
  formatting differences; the runner reports that suite as a known failure.
  See [docs/testing.md](docs/testing.md#known-failures).

- **`run-suites.sh` runs the suites in a pool.** Serially they took 64 minutes
  in CI. Suites whose assertions are about timing, load or scheduling still run
  first and alone; everything else runs `$(nproc)` wide. `JOBS=1` restores the
  old one-at-a-time behaviour. Results are reported in name order, so two runs
  diff cleanly, and suite output is written straight to files rather than
  through a command substitution, which had been dropping NUL bytes with a
  warning per suite.

## v0.2.0 — 2026-09-23

| | v0.1.0 | v0.2.0 |
|---|---:|---:|
| Suites | 140 | 237 |
| Emulator | 36,854 lines | 60,213 lines |
| Commands | 347 | 378 |
| Known failures tolerated by CI | 1 | 1 |

### Testing

- **awk's escaped-ampersand case is fixed.** `awktest.py`, v0.1.0's one
  tolerated failure, now reports 97/97 against the reference awk and 47/47
  against mawk 1.3.4, and CI no longer tolerates it.
- **One suite is newly declared.** `scripttest.py` differs from Python 3.13.5
  in three of 423 cases, all traceback formatting for an uncaught exception
  under `python3 -c`. It is listed by name in `run-suites.sh` and explained in
  [docs/testing.md](docs/testing.md); every other failure still fails CI.
- **The README's examples are run.** `readmetest.py` executes every Python
  block in it and requires each `print()` to produce the output written
  beneath it, whole. Nothing had checked them before, and one had drifted:
  v0.1.0's `df` example described the disk of an earlier persona.

### What a binary is

- **`file` reads the file.** It used to answer every ELF with one canned
  string, so a static 32-bit i386 binary was described as a 64-bit dynamically
  linked PIE, and every stock binary reported the same BuildID while
  `sha256sum` said they differed. It now reads class, machine, type, linkage,
  interpreter, build id, ABI tag and symbol table from the header, and
  separates a PIE from a shared object by `DF_1_PIE` the way `file` does.
  Measured against `file` 5.46 on a real Debian 13 box: 211 of 217 paths
  byte-identical.
- **A dropped binary is its bytes, not its filename.** An uploaded file named
  `sshd` or `ls` no longer answers as that program.
- **Installable tools answer `--version`** with the text the Debian package
  prints, and agree with `dpkg` about the version. `--help` is measured for the
  96 coreutils programs that have one, and for the interpreters and downloaders.
- Packages and the filesystem reconcile: `dpkg -L`, `dpkg -V`, merged-`/usr`,
  held packages, shared-library ownership, and binaries that were replaced or
  deleted and have to stay that way.

### Persistence surfaces

The places an intruder writes to stay on a box, and the commands that show
them, now agree with each other: cron (including `crontab`'s refusals and
cron's own log), systemd system and `--user` units and the `systemctl` verbs
that inspect them, apt hooks, `/etc/rc.local`, `/etc/profile.d`, udev rules,
`sudoers`, password aging, `chattr +i` on files and directories, and `sshd -T`
against the config it claims to describe.

### Describing the machine

Hardware, storage and devices answer the same question the same way across
every reader: CPU topology and `/sys/devices/system/cpu`, block queues and the
`lsblk` columns that read them, partition UUIDs, `lspci` and `pci.ids`,
virtualisation hints, `/proc/sys` in full, disk usage including running out of
space, and the journal's own size against the disk's.

### Processes

`/proc/<pid>` agrees with `ps`, and `ps` has both its personalities (BSD and
UNIX options). Start times, threads, CPU use, memory maps, locks and the files
a process holds open are consistent across readers. `lsof` is absent until it
is installed, as on stock Debian, and once installed its columns and inodes
agree with `stat`.

### The shell language

`exit` ends the shell from inside loops, branches, `case` and functions; a
malformed line runs none of itself rather than its good half; `PS2` continuation
behaves like bash's; `$?` and `${PIPESTATUS[@]}` agree; operators inside quotes
stay inside quotes; file-descriptor redirections, `VAR=value cmd` prefixes,
`trap`, `nohup`, redirects at directories and the no-terminal case all match
bash.

### Networking and logs

Routes, the neighbour table, interface state and unix sockets have one source
each, read four ways. journald and rsyslog are two stores, messages go where
the box's rsyslog config says, and log rotation times agree everywhere they are
recorded.

## v0.1.0 — 2026-08-24

First public release: the emulator, 140 differential suites, and the
documentation in `docs/`.
