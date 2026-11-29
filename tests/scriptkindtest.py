#!/usr/bin/env python3
"""The third kind of file, which this box did not have.

`file /usr/bin/egrep` said

    ELF 64-bit LSB pie executable, x86-64, dynamically linked

Debian's egrep is forty-one bytes of shell:

    #!/bin/sh
    cmd=${0##*/}
    exec grep -E "$@"

All 908 modelled executables were compared against the guest by reading
their first four bytes. 622 are ELF on both, and 113 of the 114 symlinks
were already right -- the link modelling is sound. The gap is the third
kind: **26 programs the guest ships as a #! script were modelled here as
compiled binaries**, plus `/usr/bin/py3versions`, a symlink on Debian and
an ELF here.

Nobody has to go looking. `head -1 $(which egrep)`, `file /usr/sbin/service`
and `cat /usr/bin/zcat` are ordinary things to type.

## why twelve and not twenty-seven

Sweep 295's rule, one layer up. Only 12 of the 27 belong to a package whose
version this persona matches:

    adduser 3.152          ca-certificates 20250419   grep 3.11-4
    less 668-1             libpam-modules-bin 1.7.0-5 lsb-release 12.1-1
    python3-minimal 3.13.5-1

The other 15 belong to bash, debianutils, gzip, init-system-helpers,
libc-bin and openssl, where the guest is patched ahead -- `gzip 1.13-1`
here against `1.13-1+deb13u1` there. Taking the guest's bytes for those
would pin the file to a version this box does not claim. Their kind is
still wrong; their content has to come from the persona's own version,
which is a separate sweep. The check at the bottom freezes that, so the
table cannot be "completed" from the guest by someone who skips the
version column.

## the part that nearly shipped broken

Giving these paths real bytes made the shell *run* them: `echo aaa | egrep a`
went silent, and `lsb_release -a` died with a bash syntax error inside
Debian's own 2,834-byte script. A stock script's bytes exist so `cat`,
`head`, `file` and `md5sum` tell the truth, not so this emulator executes
Debian's shell code -- the same reasoning the stock *binaries* already used,
one branch up. They dispatch natively while the bytes are still Debian's,
and the moment an attacker overwrites one, their script runs instead. Both
halves are checked below.

Usage:  python3 tests/scriptkindtest.py
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import hashlib
import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="scriptkind-")
os.environ["HONEY_LOG_DIR"] = TMP
os.environ["HONEY_DOWNLOAD_DIR"] = os.path.join(TMP, "downloads")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs                                        # noqa: E402

try:
    import scriptdb
except ImportError:                                            # noqa: BLE001
    scriptdb = None

CHECKS, FAILS = [], []


def check(name, got, want, note=""):
    ok = got == want
    CHECKS.append(ok)
    if not ok:
        FAILS.append("FAIL %s\n  got  %r\n  want %r%s"
                     % (name, got, want, "\n  -- " + note if note else ""))


def sh():
    s = fs.Shell(fs.VFS(), peer="203.0.113.77", user="root")
    s.exec_mode = True
    return s


def run(cmd, s=None):
    try:
        s = s or sh()
        out = s.run(cmd)
        err = "".join(s._err)
        s._err.clear()
        return (out or ""), err, s.last_rc
    except Exception as exc:                      # noqa: BLE001
        return "", "EXCEPTION %s: %s" % (type(exc).__name__, exc), "exc"


# ---------------------------------------------------------------------------
# the twelve, each md5 read off the guest on 2026-10-04
# ---------------------------------------------------------------------------
GUEST = {
    # bzip2's bzgrep and libpam-runtime's Perl pair, same version as the
    # reference VM (refdiff batch 15).
    "/usr/bin/bzgrep": (3775, "ea2b49b839dc7b65fae1c98b04921c9a"),
    "/usr/sbin/pam-auth-update": (21441, "db00f40afc9a1eb9d2bf8c0c5ce278ac"),
    "/usr/sbin/pam_getenv": (2890, "f599dc6c03a2251b3b53ecd115d5b0e9"),
    # gzip 1.13-1, the persona's version, from snapshot.debian.org
    # (refdiff 11): not the guest's +deb13u1, whose CVE-2026-41991 fix
    # rewrote gzexe's and zdiff's mktemp fallback.
    "/usr/bin/gunzip": (2335, "c5e447de172a08388bf7c3f1f921aaf0"),
    "/usr/bin/zcat": (1973, "fa5318f2617d9496214e1f3f2b4f8057"),
    # gzip 1.13-1+deb13u1's, as VM 940 has it (refdiff 88): the older
    # trixie's was 6436 / 2b8a2f0a469a41591c5b76d04851a3ef.
    "/usr/bin/gzexe": (6469, "d2a764d06e17da383364f9b6fa58495e"),
    "/usr/bin/zgrep": (8199, "99a7363f2882018ba6d91741757cc5a3"),
    "/usr/bin/zegrep": (29, "00a56ed99986d72fd5967de74d69470c"),
    "/usr/bin/zfgrep": (29, "997a6cfb1a2b3f88160ffa320d29d735"),
    # Sweep 346. which.debianutils from pve-ultra's debianutils 5.23 (the
    # persona's 5.23.1 ships the same 1080 bytes); unattended-upgrade from
    # the guest's 2.12, the persona's own version.
    "/usr/bin/which.debianutils": (1080, "ab8756489c29bf0874203379ba4ca908"),
    "/usr/bin/unattended-upgrade": (108830,
                                    "b4def6636d9452e7452c4ff5c1143ecb"),
    "/usr/bin/egrep": (41, "66c2dba5f7a4da50676c2be1250ee661"),
    "/usr/bin/fgrep": (41, "3572d58e12b0784accb464a3d5d5be21"),
    "/usr/bin/rgrep": (30, "449ab80d285c0965c814c89a8264a6a1"),
    "/usr/bin/lesspipe": (9047, "51313d822665ed76ff1bccb8874e8724"),
    "/usr/bin/lsb_release": (2834, "20b917ef272d19d1dc5ad6117bbccf7d"),
    "/usr/bin/py3clean": (7770, "53cd0a958485684ebc3fe6b606a48ee0"),
    "/usr/bin/py3compile": (13305, "fe3278823f4d6e42ec301407e6472969"),
    "/usr/sbin/adduser": (59426, "5b2da41831d7dd7d77cf3060703a12b1"),
    "/usr/sbin/deluser": (21209, "7c5b62809964d6e40d859f827e219070"),
    "/usr/sbin/pam_namespace_helper":
        (467, "71e2f8a1d4106b730062a656f38fe832"),
    "/usr/sbin/update-ca-certificates":
        (5672, "ee3cf04e9e6dafe4d402dbb30c5519a5"),
    "/usr/share/python3/py3versions.py":
        (12816, "3f75ccac055673252e8fbb146ef495d0"),
    # zstd 1.5.7+dfsg-1, measured in a trixie container on 2026-11-19.
    "/usr/bin/zstdgrep": (3869, "4e16657238c1d51e2067380425cea68c"),
    "/usr/bin/zstdless": (197, "f96f2accbe640e420a7cfd312d411732"),
    # The rest of /usr/share/python3, because dpkg -L lists it and a
    # listing that names files which are not there is the defect one
    # `dpkg -L python3-minimal | xargs ls` turns up.
    "/usr/share/python3/debian_defaults":
        (530, "32fcdf6686785d7329ad168e1b257c9a"),
    "/usr/share/python3/debpython/__init__.py":
        (1878, "9e7b1962d04cc7119849c82292377dc6"),
    "/usr/share/python3/debpython/files.py":
        (3390, "cd3c06f2a5ff66ef2b573d8e641d8307"),
    "/usr/share/python3/debpython/interpreter.py":
        (13517, "24d5ab5e2a7162e810d3e24a19ce2a98"),
    "/usr/share/python3/debpython/option.py":
        (1886, "3bf0a76547d108836fb9783248b6b8d4"),
    "/usr/share/python3/debpython/version.py":
        (14257, "b50be770e81c12e2e86fb270e9470682"),
}

#: `stat -c %a` on the guest. py3versions.py is executable because
#: /usr/bin/py3versions points at it; the modules dpkg installs as data
#: are 0644, and a 0755 on them is a mode dpkg -V never recorded.
MODES = {
    "/usr/share/python3/debian_defaults": "644",
    "/usr/share/python3/debpython/__init__.py": "644",
    "/usr/share/python3/debpython/files.py": "644",
    "/usr/share/python3/debpython/interpreter.py": "644",
    "/usr/share/python3/debpython/option.py": "644",
    "/usr/share/python3/debpython/version.py": "644",
    "/usr/share/python3/py3versions.py": "755",
    "/usr/bin/egrep": "755",
    "/usr/bin/zstdgrep": "755",
    "/usr/bin/zstdless": "755",
    "/usr/sbin/adduser": "755",
    # Sweep 346: which.debianutils (debianutils 5.23, same 1080 bytes in
    # the persona's 5.23.1) and unattended-upgrade (2.12, the guest's own).
    "/usr/bin/which.debianutils": "755",
    "/usr/bin/unattended-upgrade": "755",
}

check("there is a table of the scripts this box ships",
      scriptdb is not None and isinstance(
          getattr(scriptdb, "SCRIPTS", None), dict), True,
      "every one of these paths was a synthesised ELF")
_tbl = getattr(scriptdb, "SCRIPTS", {}) if scriptdb else {}
check("it holds exactly the version-matched paths and no others",
      sorted(_tbl), sorted(GUEST))

_wrong = []
for _p, (_sz, _md) in sorted(GUEST.items()):
    _body = _tbl.get(_p)
    if _body is None:
        _wrong.append((_p, "absent"))
        continue
    _b = _body.encode("utf-8")
    if len(_b) != _sz or hashlib.md5(_b).hexdigest() != _md:
        _wrong.append((_p, "%d/%s" % (len(_b), hashlib.md5(_b).hexdigest())))
check("every stored script is the guest's bytes exactly", _wrong, [],
      "size and md5 both, because a script that is merely script-shaped "
      "is a different file from the one dpkg recorded")

# ---------------------------------------------------------------------------
# and the filesystem serves them
# ---------------------------------------------------------------------------
_s = sh()
_bad = []
for _p, (_sz, _md) in sorted(GUEST.items()):
    _out, _, _ = run("md5sum %s" % _p, _s)
    _got = _out.split()[0] if _out.split() else "(nothing)"
    _sout, _, _ = run("stat -c %%s %s" % _p, _s)
    if _got != _md or _sout.strip() != str(_sz):
        _bad.append((_p, _got, _sout.strip()))
check("md5sum and stat agree with the table on every one", _bad, [])

_modes = []
for _p, _want in sorted(MODES.items()):
    _got, _, _ = run("stat -c %%a %s" % _p, _s)
    if _got.strip() != _want:
        _modes.append((_p, _got.strip(), _want))
check("each one carries the mode dpkg installed it with", _modes, [],
      "the data modules are 0644; marking them executable is a difference "
      "`dpkg -V` would report on a real box")

check("file calls egrep a shell script",
      run("file /usr/bin/egrep")[0].strip(),
      "/usr/bin/egrep: POSIX shell script, ASCII text executable",
      "it said ELF 64-bit LSB pie executable")
check("head reads egrep's shebang",
      run("head -1 /usr/bin/egrep")[0], "#!/bin/sh\n")
check("...and cat reads the whole forty-one bytes",
      run("cat /usr/bin/egrep")[0],
      '#!/bin/sh\ncmd=${0##*/}\nexec grep -E "$@"\n')
check("lsb_release is a script too",
      run("head -1 /usr/bin/lsb_release")[0], "#!/bin/sh\n")
check("and adduser is perl",
      run("head -1 /usr/sbin/adduser")[0], "#! /usr/bin/perl -T\n")

# ---------------------------------------------------------------------------
# py3versions: a symlink, and its target has to be there
# ---------------------------------------------------------------------------
check("py3versions is a symlink",
      run("readlink /usr/bin/py3versions")[0].strip(),
      "../share/python3/py3versions.py",
      "a link whose target is missing is worse than the ELF it replaced")
check("file says so as well",
      run("file /usr/bin/py3versions")[0].strip(),
      "/usr/bin/py3versions: symbolic link to ../share/python3/py3versions.py")
check("the target exists and reads through the link",
      run("head -1 /usr/bin/py3versions")[0], "#! /usr/bin/python3\n")
check("dpkg owns the target", run("dpkg -S /usr/share/python3/py3versions.py")[0].strip(),
      "python3-minimal: /usr/share/python3/py3versions.py",
      "the file was created without telling dpkg, which disclaimed the "
      "only thing the new link points at")
_L = run("dpkg -L python3-minimal")[0].split("\n")
check("dpkg -L lists the share tree",
      sorted(set(["/usr/share/python3",
                  "/usr/share/python3/py3versions.py",
                  "/usr/share/python3/debpython/version.py"]) - set(_L)), [])

# ---------------------------------------------------------------------------
# what py3versions answers, measured on the guest
# ---------------------------------------------------------------------------
_USAGE = ("usage: py3versions [-v] [-h] [-d|--default] [-s|--supported] "
          "[-i|--installed] \n")
for _flag in ("-i", "-s", "-d", "--installed",
              "--min-supported", "--max-supported"):
    check("py3versions %s names the interpreter" % _flag,
          run("py3versions %s" % _flag)[::2], ("python3.13\n", 0))
for _flag in ("-v -i", "-v -s", "-v -d"):
    check("py3versions %s prints just the number" % _flag,
          run("py3versions %s" % _flag)[::2], ("3.13\n", 0))
check("py3versions with no argument is a usage error",
      run("py3versions")[1:], (_USAGE, 1))
check("...and so is -v on its own",
      run("py3versions -v")[1:], (_USAGE, 1))
check("-r has no control file to read",
      run("py3versions -r")[1:],
      ("py3versions: error parsing Python3-Version attribute\n", 1),
      "the guest fails parsing rather than printing a version")
check("...named or not", run("py3versions -r debian/control")[1:],
      ("py3versions: error parsing Python3-Version attribute\n", 1))
check("--help prints the options and exits 0",
      (run("py3versions --help")[0].split("\n")[0],
       "--max-supported" in run("py3versions --help")[0],
       run("py3versions --help")[2]),
      ("Usage: [-v] [-h] [-d|--default] [-s|--supported] [-i|--installed] ",
       True, 0))
check("an unknown option is rc 2 and the usage LINE, not the whole help",
      run("py3versions -x")[1:],
      ("Usage: [-v] [-h] [-d|--default] [-s|--supported] [-i|--installed] \n"
       "\n"
       "py3versions: error: no such option: -x\n", 2),
      "optparse prints get_usage() here, which is one line")

# ---------------------------------------------------------------------------
# the regression this change nearly shipped
# ---------------------------------------------------------------------------
check("egrep still greps", run("echo aaa | egrep a")[::2], ("aaa\n", 0),
      "giving it real bytes made the shell run Debian's script instead of "
      "the native implementation, and it went silent")
check("fgrep still greps", run("echo aaa | fgrep a")[::2], ("aaa\n", 0))
check("egrep by absolute path too",
      run("echo aaa | /usr/bin/egrep a")[::2], ("aaa\n", 0))
check("lsb_release still answers",
      run("lsb_release -i")[::2], ("Distributor ID:\tDebian\n", 0),
      "it died with a bash syntax error from inside its own 2,834 bytes")

# ...but the attacker's bytes are not ours
_a = sh()
run("echo aaa | egrep a", _a)
_out, _, _ = run("printf '#!/bin/sh\\necho PWNED\\n' > /usr/bin/egrep; "
                 "chmod +x /usr/bin/egrep; echo aaa | egrep a", _a)
check("an overwritten stock script runs the attacker's version", _out,
      "PWNED\n",
      "the native dispatch is conditional on the bytes still being "
      "Debian's -- this box has already watched someone replace "
      "/usr/bin/last")

# ---------------------------------------------------------------------------
# the fifteen that must NOT be filled in from the guest
# ---------------------------------------------------------------------------
DRIFTED = sorted([
    "/usr/bin/bashbug", "/usr/bin/c_rehash", "/usr/bin/deb-systemd-helper",
    "/usr/bin/ldd", "/usr/bin/savelog",
    "/usr/bin/tzselect", "/usr/sbin/invoke-rc.d",
    "/usr/sbin/service", "/usr/sbin/update-rc.d",
])
# gzip's were fetched at the persona's own version (1.13-1, from
# snapshot.debian.org) -- the fix this section asked for -- and are in
# GUEST now with 1.13-1's sizes and md5s, not the guest's +deb13u1.
check("the version-drifted paths are deliberately absent",
      sorted(set(DRIFTED) & set(_tbl)), [],
      "bash, debianutils, gzip, init-system-helpers, libc-bin and openssl "
      "are all patched ahead of this persona; the guest's bytes for these "
      "belong to a version this box does not claim. Fixing them means "
      "fetching the persona's own version, not copying the guest")

for f in FAILS:
    print(" ", f)
print("   scriptkind: %d checks, %d differ" % (len(CHECKS), len(FAILS)))
sys.exit(1 if FAILS else 0)
