# AGENTS.md

**Reread this file often and never drop a rule from it.** This repository is public: write everything (code,
comments, docs, commits, issues, PRs) as neutral project text for any reader. No personal names, private hosts or
IPs, tokens, details of any real deployment, or "you" addressed to a maintainer.

honeyshell is a fake Debian 13 shell for SSH honeypots, a library. See [README.md](README.md),
[CONTRIBUTING.md](CONTRIBUTING.md) and [docs/](docs/).

## Check before every push

`./run-suites.sh` on a Debian 13 host (CI uses a `debian:trixie` container) must print
`unexpected failures: 0`. Every suite is listed in `SUITES.md`.

## Rules

- Every way of asking the box a question gets the same answer. A change that adds or alters behaviour adds a suite
  that asks the coherence question, not only an expected-output assertion.
- Reference values come from a real Debian 13 host, pasted verbatim (column widths and trailing spaces included),
  never written from memory or measured on another system.
- Nothing executes: no `subprocess`, no `exec`, no shell. Fetched payloads go into the fake filesystem or the
  embedder's callbacks, never onto the host's disk.
- `persona.py` stays generic (`example.net`, invented site). No real deployment's persona in the repo.
- Comments explain why, usually by naming the bug a line fixes and what it cost.

## GitHub workflow

- An issue for every task and bug. One branch per topic, one PR per branch with `Fixes #N`.
- Label every issue and PR (type, area, priority p0-p2) and put it in a milestone.
- Conventional Commits for commits and PR titles. PR body: What, Tested, checklist.
- Merge your own PR once CI passes and the diff review is clean.
- Docs change in the same commit as the code. Few, short markdown files; notes and logs go in the PR or issue.
- Author `milescoviello`. No emojis.
