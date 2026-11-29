"""git 2.47.3's read side, over a repository in the box's filesystem.

The box carries git (the admin's `apt install -y git tmux jq`) and one
repository: the deploy repo's .git left in /var/www/html (gitbait), which
the web server also leaks. This reads it the way git does -- HEAD, loose
and packed refs, zlib-compressed loose objects, the index -- so status,
log, show, branch, ls-files, cat-file and the rest answer from the
repository's own bytes, and answer differently for a repository an
attacker changed. Formats are git 2.47.3's (VM 940, refdiff 103).

`fs` is anything with read(path) -> bytes|None, isdir(path) and
listdir(path); paths are absolute.
"""

import re
import struct
import time
import zlib


class GitError(Exception):
    """`fatal: <msg>`, status 128."""


class Repo(object):
    def __init__(self, fs, gitdir, worktree):
        self.symbolic = {}
        self.fs = fs
        self.gitdir = gitdir.rstrip("/")
        self.worktree = worktree.rstrip("/") or "/"

    # -- refs ---------------------------------------------------------------
    def _read(self, rel):
        return self.fs.read(self.gitdir + "/" + rel)

    def head(self):
        """(symbolic ref or None, sha or None)."""
        raw = (self._read("HEAD") or b"").decode("latin-1").strip()
        if raw.startswith("ref: "):
            ref = raw[5:].strip()
            return ref, self.ref(ref)
        return None, raw or None

    def packed(self):
        out = {}
        for ln in (self._read("packed-refs") or b"").decode(
                "latin-1").splitlines():
            if ln.startswith(("#", "^")) or " " not in ln:
                continue
            sha, name = ln.split(" ", 1)
            out[name.strip()] = sha.strip()
        return out

    def ref(self, name):
        raw = self._read(name)
        if raw is not None:
            v = raw.decode("latin-1").strip()
            if v.startswith("ref: "):
                return self.ref(v[5:].strip())
            return v or None
        return self.packed().get(name)

    def refs(self):
        """{refname: sha}: loose under refs/, then packed."""
        out = dict(self.packed())

        def walk(rel):
            path = self.gitdir + "/" + rel
            for n in sorted(self.fs.listdir(path) or []):
                sub = rel + "/" + n
                if self.fs.isdir(self.gitdir + "/" + sub):
                    walk(sub)
                else:
                    v = (self._read(sub) or b"").decode("latin-1").strip()
                    if re.fullmatch(r"[0-9a-f]{40}", v):
                        out[sub] = v
                    elif v.startswith("ref: "):
                        # origin/HEAD -> origin/main: listed at its target
                        tgt = self.ref(v[5:].strip())
                        if tgt:
                            out[sub] = tgt
                            self.symbolic[sub] = v[5:].strip()
        if self.fs.isdir(self.gitdir + "/refs"):
            walk("refs")
        return dict(sorted(out.items()))

    # -- objects ------------------------------------------------------------
    def obj(self, sha):
        raw = self._read("objects/%s/%s" % (sha[:2], sha[2:]))
        if raw is None:
            return None, None
        try:
            data = zlib.decompress(raw)
        except zlib.error:
            return None, None
        hdr, _, body = data.partition(b"\0")
        kind = hdr.split(b" ")[0].decode()
        return kind, body

    def all_objects(self):
        out = []
        base = self.gitdir + "/objects"
        for d in sorted(self.fs.listdir(base) or []):
            if len(d) == 2 and self.fs.isdir(base + "/" + d):
                for f in sorted(self.fs.listdir(base + "/" + d) or []):
                    out.append(d + f)
        return out

    def resolve(self, rev):
        """A revision to a sha: HEAD, a ref, a short or full sha,
        <rev>^, <rev>~N, <rev>^{tree}."""
        if rev is None:
            return None
        m = re.match(r"^(.*?)\^\{(\w*)\}$", rev)
        if m:
            sha = self.resolve(m.group(1))
            if sha and m.group(2) == "tree":
                c = self.commit(sha)
                return c["tree"] if c else None
            return sha
        m = re.match(r"^(.*?)(\^+|~(\d*))$", rev)
        if m and m.group(1):
            sha = self.resolve(m.group(1))
            n = (len(m.group(2)) if m.group(2).startswith("^")
                 else int(m.group(3) or 1))
            for _ in range(n):
                c = self.commit(sha) if sha else None
                sha = c["parents"][0] if c and c["parents"] else None
            return sha
        if rev in ("HEAD", "@"):
            return self.head()[1]
        for cand in (rev, "refs/" + rev, "refs/tags/" + rev,
                     "refs/heads/" + rev, "refs/remotes/" + rev,
                     "refs/remotes/%s/HEAD" % rev):
            v = self.ref(cand)
            if v:
                return v
        if re.fullmatch(r"[0-9a-f]{4,40}", rev):
            hits = [s for s in self.all_objects() if s.startswith(rev)]
            if len(hits) == 1:
                return hits[0]
        return None

    def commit(self, sha):
        kind, body = self.obj(sha)
        if kind != "commit":
            return None
        head, _, msg = body.decode("utf-8", "replace").partition("\n\n")
        c = {"sha": sha, "tree": None, "parents": [], "author": "",
             "committer": "", "message": msg}
        for ln in head.splitlines():
            k, _, v = ln.partition(" ")
            if k == "tree":
                c["tree"] = v
            elif k == "parent":
                c["parents"].append(v)
            elif k in ("author", "committer"):
                c[k] = v
        return c

    def tree(self, sha):
        """[(mode, name, sha)] in tree order."""
        kind, body = self.obj(sha)
        if kind != "tree":
            return []
        out, i = [], 0
        while i < len(body):
            sp = body.index(b" ", i)
            nul = body.index(b"\0", sp)
            mode = body[i:sp].decode()
            name = body[sp + 1:nul].decode("utf-8", "replace")
            out.append((mode, name, body[nul + 1:nul + 21].hex()))
            i = nul + 21
        return out

    def walk_tree(self, sha, prefix=""):
        """[(mode, path, sha)] for every blob under a tree."""
        out = []
        for mode, name, s in self.tree(sha):
            if mode.startswith("4"):
                out.extend(self.walk_tree(s, prefix + name + "/"))
            else:
                out.append((mode, prefix + name, s))
        return out

    def history(self, sha):
        out, seen = [], set()
        stack = [sha] if sha else []
        while stack:
            s = stack.pop(0)
            if s in seen:
                continue
            seen.add(s)
            c = self.commit(s)
            if c is None:
                continue
            out.append(c)
            stack.extend(c["parents"])
        return out

    # -- index --------------------------------------------------------------
    def index(self):
        """[(path, sha, mode)] from .git/index (version 2)."""
        raw = self._read("index") or b""
        if len(raw) < 12 or raw[:4] != b"DIRC":
            return []
        n = struct.unpack(">I", raw[8:12])[0]
        out, i = [], 12
        for _ in range(n):
            if i + 62 > len(raw):
                break
            mode = struct.unpack(">I", raw[i + 24:i + 28])[0]
            sha = raw[i + 40:i + 60].hex()
            flags = struct.unpack(">H", raw[i + 60:i + 62])[0]
            nlen = flags & 0xfff
            name = raw[i + 62:i + 62 + nlen].decode("utf-8", "replace")
            out.append((name, sha, "%o" % mode))
            entry = 62 + nlen
            i += entry + (8 - entry % 8 or 8) if entry % 8 else entry + 8
        return out


def ident_parts(ident):
    """'Name <mail> 1750000000 +0000' -> (name, mail, epoch, tz)."""
    m = re.match(r"^(.*) <([^>]*)> (\d+) ([+-]\d{4})$", ident)
    if not m:
        return ident, "", 0, "+0000"
    return m.group(1), m.group(2), int(m.group(3)), m.group(4)


def git_date(epoch, tz):
    """git's default date: `Sun Jun 15 15:06:40 2025 +0000`."""
    sign = 1 if tz[0] == "+" else -1
    off = sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    t = time.gmtime(epoch + off)
    return "%s %d %s %s" % (time.strftime("%a %b", t), t.tm_mday,
                            time.strftime("%H:%M:%S %Y", t), tz)


def find_repo(fs, cwd):
    """(gitdir, worktree) for the repository containing cwd, or None."""
    p = cwd.rstrip("/") or "/"
    while True:
        cand = (p if p != "/" else "") + "/.git"
        if fs.isdir(cand) and fs.read(cand + "/HEAD") is not None:
            return cand, p
        if p == "/":
            return None
        p = p.rsplit("/", 1)[0] or "/"


# -- the readers' formats ------------------------------------------------

def blob_sha(data):
    import hashlib
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def short(sha):
    return sha[:7]


def decorations(repo, sha):
    """`HEAD -> main, origin/main` for a commit, git's order."""
    href, hsha = repo.head()
    out = []
    names = [(n, s) for n, s in repo.refs().items() if s == sha]
    head_branch = href[len("refs/heads/"):] if href and \
        href.startswith("refs/heads/") else None
    if hsha == sha:
        if head_branch and any(n == href for n, _s in names):
            out.append("HEAD -> " + head_branch)
        else:
            out.append("HEAD")
    for n, _s in names:
        if n == href:
            continue
        if n.startswith("refs/heads/"):
            out.append(n[len("refs/heads/"):])
    rem = [n[len("refs/remotes/"):] for n, _s in names
           if n.startswith("refs/remotes/")]
    # A symbolic ref follows the refs it points at: origin/main, origin/HEAD.
    out.extend(sorted(rem, key=lambda r: (r.endswith("/HEAD"), r)))
    for n, _s in names:
        if n.startswith("refs/tags/"):
            out.append("tag: " + n[len("refs/tags/"):])
    return out


def worktree_state(repo, fs):
    """(deleted, modified, untracked) against the index."""
    idx = repo.index()
    tracked = {p for p, _s, _m in idx}
    deleted, modified = [], []
    for p, sha, _m in idx:
        full = repo.worktree.rstrip("/") + "/" + p
        body = fs.read(full)
        if body is None:
            deleted.append(p)
        elif blob_sha(body) != sha:
            modified.append(p)
    tdirs = set()
    for p in tracked:
        parts = p.split("/")
        for k in range(1, len(parts)):
            tdirs.add("/".join(parts[:k]))
    untracked = []

    def walk(rel):
        base = repo.worktree.rstrip("/") + ("/" + rel if rel else "")
        for n in sorted(fs.listdir(base) or []):
            if not rel and n == ".git":
                continue
            r = (rel + "/" + n) if rel else n
            full = base + "/" + n
            if fs.isdir(full):
                if r in tdirs:
                    walk(r)
                elif _has_files(fs, full):
                    untracked.append(r + "/")
            elif r not in tracked:
                untracked.append(r)
    walk("")
    return deleted, modified, sorted(untracked, key=lambda x: x.encode())


def _has_files(fs, path):
    for n in fs.listdir(path) or []:
        full = path + "/" + n
        if not fs.isdir(full) or _has_files(fs, full):
            return True
    return False


def diff_lines(old, new):
    """Unified diff hunks (as git prints them) between two texts."""
    import difflib
    a = old.splitlines(True)
    b = new.splitlines(True)
    out = []
    for grp in difflib.SequenceMatcher(None, a, b).get_grouped_opcodes(3):
        i1, i2, j1, j2 = grp[0][1], grp[-1][2], grp[0][3], grp[-1][4]

        def rng(s, e):
            n = e - s
            if n == 1:
                return "%d" % (s + 1)
            return "%d,%d" % (s + 1 if n else s, n)
        out.append("@@ -%s +%s @@\n" % (rng(i1, i2), rng(j1, j2)))
        for tag, a1, a2, b1, b2 in grp:
            if tag == "equal":
                out.extend(" " + x for x in a[a1:a2])
                continue
            out.extend("-" + x for x in a[a1:a2])
            out.extend("+" + x for x in b[b1:b2])
    return [x if x.endswith("\n") else x + "\n\\ No newline at end of file\n"
            for x in out]
