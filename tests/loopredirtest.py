#!/usr/bin/env python3
r"""A here-document, here-string or file after `done`, `fi` or `esac` is its stdin.

`while read -r x; do echo "$x"; done <<'EOF'` printed "command not found"
and returned 127, and `done <<< hello` returned 1 with "<<: No such file or
directory", while piping the same input into the same loop worked. Found on
the live endpoint (findings.md, 2026-11-29). In a longer script the loop
was skipped and a successful final printf masked it with rc 0.

Both were _run_compound's trailing-redirect pattern. It knew `<file`,
`>file`, `2>&1` and `&>`, but not the extractor's here-document marker, so
the guard decided this was not a compound and the whole loop ran as one
command. And its `<\s*\S+` read `<<< hello` as `<` and a file named "<<".
`for`, `until` and `if` shared both.

A case had it worse: its arms got no stdin at all. `esac < file`, `esac
<<< word` and a here-document were "case: command not found" (only `esac >
file` had a fallback), and `echo hi | case $x in *) cat;; esac` printed
nothing. The arms now read the case's stdin as one stream, as `{ read a;
cat; }` does, falling-through arms included.

Every expectation below is Debian 13's bash 5.2.37 (debian:trixie),
measured 2026-11-29: stdout, then the status as `rc=N`, with nothing on
stderr. Usage:  python3 -W ignore loopredirtest.py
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
import fakeshell as fs                                          # noqa: E402

PASS, FAIL = [], []

#: (name, script, Debian's stdout + "rc=N")
CASES = [
    ('quoted_heredoc_into_while',
     'while read -r x; do echo "$x"; done <<\'EOF\'\nhello\nEOF',
     'hello\nrc=0'),
    ('multiline_while_with_heredoc',
     'while read -r x\ndo\n  echo "$x"\ndone <<\'EOF\'\nhello\nworld\nEOF',
     'hello\nworld\nrc=0'),
    ('herestring_into_while',
     'while read -r x; do echo "$x"; done <<< hello',
     'hello\nrc=0'),
    ('piped_input_still_works',
     'printf \'a\\nb\\n\' | while read -r x; do echo "$x"; done',
     'a\nb\nrc=0'),
    ('a_later_printf_cannot_mask_the_loop',
     'while read -r x; do echo "$x"; done <<\'EOF\'\nhello\nEOF\nprintf \'end\\n\'',
     'hello\nend\nrc=0'),
    ('herestring_quoted_words',
     'while read -r a b; do echo "$b-$a"; done <<< "one two"',
     'two-one\nrc=0'),
    ('herestring_quoted_variable',
     'v=\'p q\'; while read -r a; do echo "[$a]"; done <<<"$v"',
     '[p q]\nrc=0'),
    ('herestring_command_substitution',
     'while read -r a; do echo "[$a]"; done <<< $(echo a b)',
     '[a b]\nrc=0'),
    ('herestring_then_stderr_redirect',
     'while read -r a; do echo "[$a]"; done <<< \'x y\' 2>/dev/null; echo rc=$?',
     '[x y]\nrc=0\nrc=0'),
    ('unquoted_heredoc_expands_when_run',
     'n=3; while read -r a; do echo "$a $n"; done <<EOF\nv=$n\nEOF',
     'v=3 3\nrc=0'),
    ('dash_heredoc_strips_tabs',
     'while read -r a; do echo "$a"; done <<-EOF\n\tindented\n\tEOF',
     'indented\nrc=0'),
    ('heredoc_loop_into_a_pipe',
     'while read -r a; do echo "$a"; done <<EOF | tr a-z A-Z\nup\nEOF',
     'UP\nrc=0'),
    ('loop_status_is_the_bodys',
     'while read -r a; do false; done <<< a; echo rc=$?',
     'rc=1\nrc=0'),
    ('heredoc_then_output_redirect',
     'while read -r a; do echo "$a"; done <<EOF > /tmp/hdo\nfile\nEOF\ncat /tmp/hdo',
     'file\nrc=0'),
    ('for_body_reads_the_heredoc',
     'for w in 1 2; do read -r l; echo "$w:$l"; done <<EOF\nA\nB\nEOF',
     '1:A\n2:B\nrc=0'),
    ('if_takes_a_herestring',
     'if read -r a; then echo "yes $a"; else echo no; fi <<< z',
     'yes z\nrc=0'),
    ('until_with_quoted_heredoc',
     'until ! read -r a; do echo "<$a>"; done <<\'EOF\'\n$HOME\nEOF',
     '<$HOME>\nrc=0'),
    ('nested_loops_each_their_own',
     'while read -r a; do while read -r b; do echo "$a$b"; done <<< in; done <<< out',
     'outin\nrc=0'),
    ('file_redirect_unchanged',
     'printf \'f\\n\' > /tmp/lf; while read -r a; do echo "$a"; done < /tmp/lf',
     'f\nrc=0'),
    ('case_reads_a_file_after_esac',
     'printf \'b\\nc\\n\' > /tmp/ci; case x in x) read l; echo "got $l";; esac < /tmp/ci',
     'got b\nrc=0'),
    ('case_takes_a_herestring',
     'case x in x) cat;; esac <<< hs',
     'hs\nrc=0'),
    ('case_takes_a_heredoc',
     'case x in x) cat;; esac <<EOF\nhd $((1+1))\nEOF',
     'hd 2\nrc=0'),
    ('piped_input_reaches_a_case_arm',
     'echo hi | case x in x) cat;; esac',
     'hi\nrc=0'),
    ('a_case_arm_reads_and_cat_gets_the_rest',
     'printf \'a\\nb\\n\' | case x in x) read l; echo "got $l"; cat;; esac',
     'got a\nb\nrc=0'),
    ('a_case_leaves_the_rest_of_the_stream',
     'printf \'a\\nb\\n\' | { case x in x) read l; echo "got $l";; esac; cat; }',
     'got a\nb\nrc=0'),
    ('falling_through_arms_read_in_turn',
     'printf \'1\\n2\\n3\\n\' | case x in x) read a;& y) read b; echo $a $b;; esac',
     '1 2\nrc=0'),
    ('no_arm_matches_status_zero',
     'case x in y) cat;; esac <<< in',
     'rc=0'),
    ('case_herestring_and_output_file',
     'case x in x) cat;; esac <<< in > /tmp/co; cat /tmp/co',
     'in\nrc=0'),
]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("  FAIL %-44s %s" % (name, detail))


def run(script):
    s = fs.Shell(fs.VFS(), user="root", peer="203.0.113.77")
    s.exec_mode = True
    out = s.run(script)
    err = "".join(s._err)
    body = out.rstrip("\n")
    return (body + "\n" if body else "") + "rc=%d" % s.last_rc, err


def main():
    for name, script, want in CASES:
        try:
            got, err = run(script)
        except Exception as exc:                              # noqa: BLE001
            check(name, False, "crashed: %r" % (exc,))
            continue
        check(name, got == want and not err,
              "want %r got %r stderr %r" % (want, got, err))
    print("   loopredir: %d checks, %d differ" % (len(PASS) + len(FAIL),
                                                len(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
