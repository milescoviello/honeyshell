#!/usr/bin/env python3
"""Braced parameters, associative arrays and comments, as bash reads them.

Running trixie's own scripts (F265 put blkdeactivate, cloud-localds and
the rest on the disk with their real bytes) found four things the shell
had always got wrong, live:

  * "${1}", "${0}", "${#}" and "${@}" were empty -- only the unbraced
    spellings resolved, so every installer that writes "${1}" ran with no
    arguments, and cloud-localds printed "Usage:  [ options ]";
  * a `<<` inside a comment opened a here-document (cloud-localds'
    `## <<insert default variables here>>`), swallowing the script;
  * there were no associative arrays: `declare -A m=([k]=v)` stored the
    text, `m=([a]=1)` made an indexed array of the strings "[a]=1", and a
    subshell turned a real one indexed again;
  * quoted "${@}" was one word where "$@" was many.

Every expectation is bash 5.2's (trixie) behaviour.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as fs  # noqa: E402

CHECKS, FAILS = [], []


def check(name, got, want):
    CHECKS.append(name)
    if got != want:
        FAILS.append(name)
        print("  FAIL %s\n       got  %r\n       want %r" % (name, got, want))
    else:
        print("  ok   %s" % name)


V = fs.VFS()


def run(cmd):
    sh = fs.Shell(vfs=V, user="root")
    sh.exec_mode = True
    out = sh.run(cmd)
    return out, "".join(sh._err)


def main():
    check("braced positionals", run('set -- a "b c"; echo "[${1}] [${2}]"')[0],
          "[a] [b c]\n")
    check("...inside a function", run('f(){ echo "<${1}>"; }; f p')[0],
          "<p>\n")
    check("${#} ${@} ${*}", run('set -- a b; echo "${#} ${@} ${*}"')[0],
          "2 a b a b\n")
    check("${0##*/} of bash -c", run("bash -c 'echo ${0##*/}' /x/y/zz")[0],
          "zz\n")
    check("an unset positional still takes its default",
          run('set -- a; echo "[${5:-d}] [${1:-x}]"')[0], "[d] [a]\n")
    check('quoted "${@}" is one word per parameter',
          run('set -- a "b c"; for x in "${@}"; do echo "<$x>"; done')[0],
          "<a>\n<b c>\n")
    check("...in an argument list too",
          run('set -- a "b c"; printf "<%s>" "${@}"; echo')[0], "<a><b c>\n")

    V.write("/tmp/hc.sh", b"#!/bin/bash\n## <<insert defaults here>>\n"
            b"echo after\n", mode=0o755)
    out, err = run("/tmp/hc.sh")
    check("a << in a comment opens nothing", (out, err), ("after\n", ""))

    check("declare -A NAME=( [k]=v )",
          run('declare -A m=([a]=1 [b]=2); echo "${m[a]} ${m[b]} ${#m[@]}"')
          [0], "1 2 2\n")
    check("keys, in the order set",
          run('declare -A m; m=([x]=1 [y]=2); echo "${!m[@]}"')[0], "x y\n")
    check("quoted and variable keys",
          run('declare -A m=(["/"]=1); k=/; echo "${m[$k]} ${m["$k"]}"')[0],
          "1 1\n")
    check("a key with brackets in it",
          run('declare -A m; m["[SWAP]"]=1; echo "${!m[@]}"')[0], "[SWAP]\n")
    check("+= adds a key", run('declare -A m=([a]=1); k=b; m+=(["$k"]=2); '
                               'echo "${#m[@]}"')[0], "2\n")
    check("unset removes one", run('declare -A m=([a]=1 [b]=2); unset m[a]; '
                                   'echo "${!m[@]}"')[0], "b\n")
    check("it survives a subshell",
          run('declare -A m=([k]=v); echo $(echo "${m[k]}")')[0], "v\n")
    check("declare -p prints bash's shape",
          run('declare -A m=([a]=1 ["b c"]=2); declare -p m')[0],
          'declare -A m=([a]="1" ["b c"]="2" )\n')
    check("an indexed array is unchanged",
          run('a=(1 2 3); echo "${a[1]} ${#a[@]} ${!a[@]}"')[0], "2 3 0 1 2\n")

    check("blkdeactivate runs as on trixie (VM 940, batch 30)",
          run("blkdeactivate; echo rc=$?"),
          ("Deactivating block devices:\nrc=0\n", ""))
    check("cloud-localds names itself",
          run("cloud-localds 2>&1 | head -1")[0],
          "Usage: cloud-localds [ options ] output user-data [meta-data]\n")

    print("bashparamtest: %d checks, %d failed" % (len(CHECKS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
