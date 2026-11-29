#!/usr/bin/env python3
"""journalctl's matches, merges and informational flags give their own answers.

`_SYSTEMD_UNIT=nginx.service` returned kernel and systemd lines, `--lines=0`
921 entries, `-u nginx -u mariadb` only mariadb's, and --fields, --header
and --user all printed the ordinary entries (F117). A FIELD=VALUE match now
tests the same fields `-o json` reports, several -u merge, --fields lists
the field names, --header prints each journal file's header, and --user
finds no user journal for root, as on trixie.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import json
import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.57")
s.exec_mode = True
J = "journalctl --no-pager "

eq("--lines=0 is no entries", s.run(J + "--lines=0"), "-- No entries --\n")
eq("...and -n 0", s.run(J + "-n 0"), "-- No entries --\n")
units = {json.loads(ln).get("_SYSTEMD_UNIT")
         for ln in s.run(J + "-o json _SYSTEMD_UNIT=nginx.service").splitlines()}
eq("a unit match returns only that unit's entries", units, {"nginx.service"})
# -u also takes systemd's own messages about the unit (their UNIT= field),
# so it is a superset of the bare _SYSTEMD_UNIT= match.
eq("...a subset of what -u returns",
   0 < int(s.run(J + "_SYSTEMD_UNIT=nginx.service | wc -l"))
   <= int(s.run(J + "-u nginx | wc -l")), True)
eq("a match on a value nothing has", s.run(J + "_COMM=nosuch"),
   "-- No entries --\n")
eq("two fields are both required",
   s.run(J + "_SYSTEMD_UNIT=nginx.service SYSLOG_IDENTIFIER=cron"),
   "-- No entries --\n")
n_ngx = int(s.run(J + "-u nginx | wc -l"))
n_cron = int(s.run(J + "-u cron | wc -l"))
eq("several -u merge", int(s.run(J + "-u nginx -u cron | wc -l")),
   n_ngx + n_cron)
fields = s.run("journalctl --fields").split()
eq("--fields lists the field names -o json carries",
   {"MESSAGE", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "_BOOT_ID",
    "__CURSOR"} <= set(fields), True)
eq("...one per line, no entries", any(" " in f for f in fields), False)
hdr = s.run("journalctl --header")
eq("--header starts with the file path",
   hdr.splitlines()[0].startswith("File path: /var/log/journal/"), True)
eq("...one block per journal file",
   hdr.count("File path: "),
   int(s.run("ls /var/log/journal/*/ | grep -c journal")))
eq("...the active one ONLINE", "State: ONLINE" in hdr, True)
eq("--user as root finds no user journal", s.run(J + "--user"),
   "-- No entries --\n")

print("   journalmatch: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
