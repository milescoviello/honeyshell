"""pip 26.1.2, as get-pip.py left it on this box (fakeshell.mlenv, F62).

The box runs torch and jupyter out of /usr/local, and pip was "command not
found" -- on the one machine whose whole job is a Python environment. This
answers the questions people put to pip -- what is installed, which
version, where, what needs what -- from the dist-info directories really on
the filesystem, so `rm -r` of one is a package pip no longer lists. Every
text is pip 26.1.2's own, measured in a trixie container: the help, the
PEP 668 refusal Debian's EXTERNALLY-MANAGED produces, show's fields, the
three list formats, and the root-user warning.

Nothing is ever downloaded. An install of something this box lacks finds
no version, the way pip does when the index has none; the attempt is
logged, since what someone tries to pip install is worth knowing.
"""

import difflib
import json
import re

VERSION = "26.1.2"
SITE = "/usr/local/lib/python3.13/dist-packages"
DEB_SITE = "/usr/lib/python3/dist-packages"
BANNER = "pip %s from %s/pip (python 3.13)\n" % (VERSION, SITE)

HELP = """
Usage:   
  pip <command> [options]

Commands:
  install                     Install packages.
  lock                        Generate a lock file.
  download                    Download packages.
  uninstall                   Uninstall packages.
  freeze                      Output installed packages in requirements format.
  inspect                     Inspect the python environment.
  list                        List installed packages.
  show                        Show information about installed packages.
  check                       Verify installed packages have compatible 
dependencies.
  config                      Manage local and global configuration.
  search                      Search PyPI for packages.
  cache                       Inspect and manage pip's wheel cache.
  index                       Inspect information available from package 
indexes.
  wheel                       Build wheels from your requirements.
  hash                        Compute hashes of package archives.
  completion                  A helper command used for command completion.
  debug                       Show information useful for debugging.
  help                        Show help for commands.

General Options:
  -h, --help                  Show help.
  --debug                     Let unhandled exceptions propagate outside the
                              main subroutine, instead of logging them to
                              stderr.
  --isolated                  Run pip in an isolated mode, ignoring
                              environment variables and user configuration.
  --require-virtualenv        Allow pip to only run in a virtual environment;
                              exit with an error otherwise.
  --python <python>           Run pip with the specified Python interpreter.
  -v, --verbose               Give more output. Option is additive, and can be
                              used up to 3 times.
  -V, --version               Show version and exit.
  -q, --quiet                 Give less output. Option is additive, and can be
                              used up to 3 times (corresponding to WARNING,
                              ERROR, and CRITICAL logging levels).
  --log <path>                Path to a verbose appending log.
  --no-input                  Disable prompting for input.
  --keyring-provider <keyring_provider>
                              Enable the credential lookup via the keyring
                              library if user input is allowed. Specify which
                              mechanism to use [auto, disabled, import,
                              subprocess]. (default: auto)
  --proxy <proxy>             Specify a proxy in the form
                              scheme://[user:passwd@]proxy.server:port.
  --retries <retries>         Maximum attempts to establish a new HTTP
                              connection. (default: 5)
  --timeout <sec>             Set the socket timeout (default 15 seconds).
  --exists-action <action>    Default action when a path already exists:
                              (s)witch, (i)gnore, (w)ipe, (b)ackup, (a)bort.
  --trusted-host <hostname>   Mark this host or host:port pair as trusted,
                              even though it does not have valid or any HTTPS.
  --cert <path>               Path to PEM-encoded CA certificate bundle. If
                              provided, overrides the default. See 'SSL
                              Certificate Verification' in pip documentation
                              for more information.
  --client-cert <path>        Path to SSL client certificate, a single file
                              containing the private key and the certificate
                              in PEM format.
  --cache-dir <dir>           Store the cache data in <dir>.
  --no-cache-dir              Disable the cache.
  --disable-pip-version-check
                              Don't periodically check PyPI to determine
                              whether a new version of pip is available for
                              download. Implied with --no-
                              index.
  --no-color                  Suppress colored output.
  --use-feature <feature>     Enable new functionality, that may be backward
                              incompatible.
  --use-deprecated <feature>  Enable deprecated functionality, that will be
                              removed in the future.
  --resume-retries <resume_retries>
                              Maximum attempts to resume or restart an
                              incomplete download. (default: 5)
"""

_MANAGED_BODY = """\
╰─> To install Python packages system-wide, try apt install
    python3-xyz, where xyz is the package you are trying to
    install.
    
    If you wish to install a non-Debian-packaged Python package,
    create a virtual environment using python3 -m venv path/to/venv.
    Then use path/to/venv/bin/python and path/to/venv/bin/pip. Make
    sure you have python3-full installed.
    
    If you wish to install a non-Debian packaged Python application,
    it may be easiest to use pipx install xyz, which will manage a
    virtual environment for you. Make sure you have pipx installed.
    
    See /usr/share/doc/python3.13/README.venv for more information.
"""
EXTERNALLY_MANAGED = (
    "error: externally-managed-environment\n\n"
    "× This environment is externally managed\n" + _MANAGED_BODY +
    "\nnote: If you believe this is a mistake, please contact your Python "
    "installation or OS distribution provider. You can override this, at "
    "the risk of breaking your Python installation or OS, by passing "
    "--break-system-packages.\nhint: See PEP 668 for the detailed "
    "specification.\n")
ROOT_WARNING = (
    "WARNING: Running pip as the 'root' user can result in broken "
    "permissions and conflicting behaviour with the system package manager, "
    "possibly rendering your system unusable. It is recommended to use a "
    "virtual environment instead: https://pip.pypa.io/warnings/venv. Use the "
    "--root-user-action option if you know what you are doing and want to "
    "suppress this warning.\n")
COMMANDS = ("install", "lock", "download", "uninstall", "freeze", "inspect",
            "list", "show", "check", "config", "search", "cache", "index",
            "wheel", "hash", "completion", "debug", "help")
#: General options that take a value.
_GEN_ARG = ("--log", "--python", "--keyring-provider", "--proxy",
            "--retries", "--timeout", "--exists-action", "--trusted-host",
            "--cert", "--client-cert", "--cache-dir", "--use-feature",
            "--use-deprecated", "--resume-retries", "--root-user-action",
            "-i", "--index-url", "--extra-index-url", "-r", "--requirement",
            "-c", "--constraint", "-t", "--target", "--prefix", "--root",
            "--format", "--path", "--platform", "--python-version",
            "--implementation", "--abi", "-f", "--find-links", "--src",
            "-e", "--editable", "--progress-bar", "--report",
            "--exclude", "-d", "--dest", "--upgrade-strategy")


def canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _headers(text):
    """METADATA as (field, value) pairs, continuation lines folded in."""
    out = []
    for line in text.split("\n\n", 1)[0].splitlines():
        if line[:1] in (" ", "\t") and out:
            out[-1] = (out[-1][0], out[-1][1] + "\n" + line[8:]
                       if line.startswith(" " * 8) else out[-1][1] + "\n"
                       + line.strip())
        elif ": " in line or line.endswith(":"):
            k, _, v = line.partition(":")
            out.append((k, v.strip()))
    return out


_ENV = {"platform_system": "Linux", "sys_platform": "linux",
        "os_name": "posix", "platform_machine": "x86_64",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
        "python_version": "3.13", "python_full_version": "3.13.5"}


def _vtuple(v):
    return tuple(int(x) if x.isdigit() else 0
                 for x in re.findall(r"\d+", v)[:4])


def _marker_true(marker):
    """A PEP 508 marker, for this interpreter. Anything naming an extra is
    false: pip show's Requires lists only what installing it pulled in."""
    if "extra" in marker:
        return False

    def atom(m):
        var, op, val = m.group(1), m.group(2), m.group(3)
        have = _ENV.get(var, "")
        if var in ("python_version", "python_full_version"):
            a, b = _vtuple(have), _vtuple(val)
            res = {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b,
                   ">": a > b, ">=": a >= b, "~=": a >= b}.get(op, False)
        else:
            res = {"==": have == val, "!=": have != val,
                   "in": have in val, "not in": have not in val}.get(op,
                                                                     False)
        return " True " if res else " False "
    expr = re.sub(r"""(\w+)\s*(==|!=|<=|>=|~=|<|>|not in|in)\s*["']([^"']*)["']""",
                  atom, marker)
    if not re.fullmatch(r"[\s()]*((True|False|and|or|not)[\s()]*)*", expr):
        return False
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))   # noqa: S307
    except Exception:                                      # noqa: BLE001
        return False


def _requires(meta):
    out = []
    for k, v in meta:
        if k != "Requires-Dist":
            continue
        req, _, marker = v.partition(";")
        if marker.strip() and not _marker_true(marker):
            continue
        name = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if name:
            out.append(name.group(1))
    return out


class Dist(object):
    def __init__(self, name, version, location, meta, installer, record):
        self.name, self.version, self.location = name, version, location
        self.meta, self.installer, self.record = meta, installer, record
        self.key = canon(name)

    def field(self, k):
        for kk, v in self.meta:
            if kk == k:
                return v
        return None


def installed(read, listdir):
    """Every distribution on the interpreter's path, from the filesystem:
    `read(path)` gives bytes or None, `listdir(dir)` names or []."""
    dists, seen = [], set()
    for site in (SITE, DEB_SITE):
        for entry in sorted(listdir(site) or ()):
            if entry.endswith(".dist-info"):
                base = site + "/" + entry
                meta = (read(base + "/METADATA") or b"").decode(
                    "utf-8", "replace")
                inst = (read(base + "/INSTALLER") or b"").decode().strip()
                rec = base + "/RECORD"
            elif entry.endswith(".egg-info"):
                base = site + "/" + entry
                meta = (read(base + "/PKG-INFO") or b"").decode(
                    "utf-8", "replace")
                inst, rec = "", None
            else:
                continue
            hd = _headers(meta)
            name = next((v for k, v in hd if k == "Name"), None)
            ver = next((v for k, v in hd if k == "Version"), None)
            if name and ver:
                d = Dist(name, ver, site, hd, inst, rec)
                # The first on sys.path wins, as in pip: the pip tree's
                # PyYAML 6.0.3 shadows python3-yaml's 6.0.2 in
                # /usr/lib/python3/dist-packages (F265 installs both).
                if d.key in seen:
                    continue
                seen.add(d.key)
                dists.append(d)
    return dists


def _display_path(path, cwd):
    # pip's display_path: relative to the cwd when it is underneath it.
    pre = cwd.rstrip("/") + "/"
    return "./" + path[len(pre):] if path.startswith(pre) else path


class Pip(object):
    def __init__(self, read, listdir, cwd="/", uid=0, stdin="",
                 remove=None, log=None):
        self.read, self.listdir = read, listdir
        self.cwd, self.uid, self.stdin = cwd, uid, stdin
        self.remove = remove
        self.log = log or (lambda **kw: None)
        self.out, self.err = [], []

    def run(self, argv):
        args = list(argv)
        cmd = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-h", "--help") and cmd is None:
                self.out.append(HELP)
                return 0
            if a in ("-V", "--version") and cmd is None:
                self.out.append(BANNER)
                return 0
            if a.startswith("-"):
                if a in _GEN_ARG and cmd is None:
                    i += 1
                i += 1
                continue
            cmd = a
            rest = args[:i] + args[i + 1:]
            break
        if cmd is None:
            self.out.append(HELP)
            return 0
        if cmd not in COMMANDS:
            near = difflib.get_close_matches(cmd, COMMANDS, 1)
            self.err.append('ERROR: unknown command "%s"%s\n' % (
                cmd, ' - maybe you meant "%s"' % near[0] if near else ""))
            return 1
        if "-h" in rest or "--help" in rest or cmd == "help":
            self.out.append(HELP)
            return 0
        return getattr(self, "cmd_" + cmd, self.cmd_other)(cmd, rest)

    # -- reading ----------------------------------------------------------
    def _dists(self):
        return sorted(installed(self.read, self.listdir), key=lambda d: d.key)

    def cmd_list(self, cmd, a):
        fmt = "columns"
        for j, x in enumerate(a):
            if x.startswith("--format="):
                fmt = x.split("=", 1)[1]
            elif x == "--format" and j + 1 < len(a):
                fmt = a[j + 1]
        if fmt not in ("columns", "freeze", "json"):
            self.err.append("ERROR: Invalid value for format: %s\n" % fmt)
            return 2
        verbose = any(x in ("-v", "--verbose") or re.fullmatch(r"-v+", x)
                      for x in a)
        dists = self._dists()
        if "--not-required" in a:
            needed = set(canon(r) for d in dists for r in _requires(d.meta))
            dists = [d for d in dists if d.key not in needed]
        if any(x in ("-o", "--outdated", "-u", "--uptodate") for x in a):
            # Checking PyPI for newer releases: this pins its versions and
            # says nothing about the newer ones.
            if any(x in ("-o", "--outdated") for x in a):
                return 0
        if fmt == "freeze":
            self.out.extend("%s==%s\n" % (d.name, d.version) for d in dists)
            return 0
        if fmt == "json":
            rows = []
            for d in dists:
                r = {"name": d.name, "version": d.version}
                if verbose:
                    r["location"] = d.location
                    r["installer"] = d.installer
                rows.append(r)
            self.out.append(json.dumps(rows) + "\n")
            return 0
        head = ["Package", "Version"] + (["Location", "Installer"]
                                         if verbose else [])
        rows = [[d.name, d.version] + ([d.location, d.installer]
                                       if verbose else []) for d in dists]
        widths = [max(len(r[c]) for r in rows + [head])
                  for c in range(len(head))]
        lines = [head, ["-" * w for w in widths]] + rows
        for r in lines:
            self.out.append(" ".join(v.ljust(widths[c])
                                     for c, v in enumerate(r)).rstrip()
                            + "\n")
        return 0

    def cmd_freeze(self, cmd, a):
        everything = "--all" in a
        for d in self._dists():
            if d.key == "pip" and not everything:
                continue
            self.out.append("%s==%s\n" % (d.name, d.version))
        return 0

    def _record_files(self, d):
        if d.record is None:
            return None
        body = (self.read(d.record) or b"").decode("utf-8", "replace")
        return [line.split(",", 1)[0] for line in body.splitlines() if line]

    def cmd_show(self, cmd, a):
        files = "-f" in a or "--files" in a
        names = [x for x in a if not x.startswith("-")]
        if not names:
            self.err.append("WARNING: ERROR: Please provide a package name "
                            "or names.\n")
            return 1
        by = dict((d.key, d) for d in self._dists())
        found, missing = [], []
        for n in names:
            d = by.get(canon(n))
            (found.append(d) if d else missing.append(n))
        req_by = {}
        for d in by.values():
            for r in _requires(d.meta):
                req_by.setdefault(canon(r), []).append(d.name)
        blocks = []
        for d in found:
            home = d.field("Home-page")
            if home is None:
                home = next((v.split(",", 1)[1].strip() for k, v in d.meta
                             if k == "Project-URL" and v.split(",", 1)[0]
                             .strip().lower() in ("homepage", "home")), "")
            lines = ["Name: " + d.name, "Version: " + d.version,
                     "Summary: " + (d.field("Summary") or ""),
                     "Home-page: " + home,
                     "Author: " + (d.field("Author") or ""),
                     "Author-email: " + (d.field("Author-email") or "")]
            lic, expr = d.field("License"), d.field("License-Expression")
            lines.append("License-Expression: " + expr if expr is not None
                         and lic is None else "License: " + (lic or ""))
            lines += ["Location: " + d.location,
                      "Requires: " + ", ".join(sorted(set(_requires(d.meta)),
                                                      key=str.lower)),
                      "Required-by: " + ", ".join(sorted(set(req_by.get(
                          d.key, [])), key=str.lower))]
            if files:
                fl = self._record_files(d)
                if fl is None:
                    lines.append("Files:")
                    lines.append("Cannot locate RECORD or installed-files."
                                 "txt")
                else:
                    lines.append("Files:")
                    lines += ["  " + f for f in sorted(fl)]
            blocks.append("\n".join(lines) + "\n")
        self.out.append("---\n".join(blocks))
        if missing:
            self.err.append("WARNING: Package(s) not found: %s\n"
                            % ", ".join(missing))
            return 1
        return 0

    def cmd_check(self, cmd, a):
        keys = set(d.key for d in self._dists())
        broken = []
        for d in self._dists():
            for r in _requires(d.meta):
                if canon(r) not in keys:
                    broken.append("%s %s requires %s, which is not "
                                  "installed.\n" % (d.name, d.version,
                                                    r.lower()))
        if broken:
            self.out.extend(broken)
            return 1
        self.out.append("No broken requirements found.\n")
        return 0

    # -- changing ---------------------------------------------------------
    def _managed(self, a):
        if "--break-system-packages" in a:
            return False
        self.err.append(EXTERNALLY_MANAGED)
        return True

    def _specs(self, a):
        out, skip = [], False
        for x in a:
            if skip:
                skip = False
                continue
            if x in _GEN_ARG:
                skip = True
                continue
            if x.startswith("-"):
                continue
            out.append(x)
        return out

    def cmd_install(self, cmd, a):
        specs = self._specs(a)
        self.log(event="pip_install", packages=" ".join(specs)[:300],
                 argv=" ".join(a)[:300])
        if not specs and not any(x in ("-r", "--requirement") for x in a):
            self.err.append("ERROR: You must give at least one requirement to"
                            " install (see \"pip help install\")\n")
            return 1
        if self._managed(a):
            return 1
        by = dict((d.key, d) for d in self._dists())
        rc = 0
        for s in specs:
            name = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", s)
            d = by.get(canon(name.group(1))) if name else None
            if d is not None:
                self.out.append("Requirement already satisfied: %s in %s (%s)"
                                "\n" % (s, _display_path(d.location,
                                                         self.cwd),
                                        d.version))
                continue
            self.out.append("Collecting %s\n" % s if name else "")
            self.err.append("ERROR: Could not find a version that satisfies "
                            "the requirement %s (from versions: none)\n"
                            "ERROR: No matching distribution found for %s\n"
                            % (s, s))
            return 1
        if self.uid == 0 and "--root-user-action=ignore" not in a:
            self.err.append(ROOT_WARNING)
        return rc

    def cmd_uninstall(self, cmd, a):
        specs = self._specs(a)
        self.log(event="pip_uninstall", packages=" ".join(specs)[:300])
        if not specs:
            self.err.append("ERROR: You must give at least one requirement to"
                            " uninstall (see \"pip help uninstall\")\n")
            return 1
        if self._managed(a):
            return 1
        yes = "-y" in a or "--yes" in a
        by = dict((d.key, d) for d in self._dists())
        for s in specs:
            d = by.get(canon(s))
            if d is None:
                self.err.append("WARNING: Skipping %s as it is not installed."
                                "\n" % s)
                continue
            files = self._record_files(d) or []
            tops = sorted(set(
                d.location + "/" + f.split("/", 1)[0] + (
                    "/*" if "/" in f else "")
                for f in files if not f.startswith("..")
                and "__pycache__" not in f.split("/", 1)[0]))
            bins = sorted(d.location + "/" + f for f in files
                          if f.startswith(".."))
            self.out.append("Found existing installation: %s %s\n"
                            "Uninstalling %s-%s:\n" % (d.name, d.version,
                                                       d.name, d.version))
            if not yes:
                self.out.append("  Would remove:\n" + "".join(
                    "    %s\n" % _norm(p) for p in bins + tops))
                self.out.append("Proceed (Y/n)? ")
                answer = self.stdin.split("\n", 1)[0] if self.stdin else None
                if answer is None:
                    self.err.append(_EOF_TRACE)
                    return 2
                if answer.strip().lower() == "n":
                    return 0
            if self.remove is not None:
                self.remove(d, files)
            self.out.append("  Successfully uninstalled %s-%s\n"
                            % (d.name, d.version))
        if self.uid == 0:
            self.err.append(ROOT_WARNING)
        return 0

    def cmd_other(self, cmd, a):
        if cmd in ("download", "wheel", "lock"):
            specs = self._specs(a)
            self.log(event="pip_" + cmd, packages=" ".join(specs)[:300])
            if not specs:
                self.err.append("ERROR: You must give at least one "
                                "requirement to %s (see \"pip help %s\")\n"
                                % (cmd, cmd))
                return 1
            self.out.append("Collecting %s\n" % specs[0])
            self.err.append("ERROR: Could not find a version that satisfies "
                            "the requirement %s (from versions: none)\n"
                            "ERROR: No matching distribution found for %s\n"
                            % (specs[0], specs[0]))
            return 1
        if cmd == "search":
            self.err.append("ERROR: XMLRPC request failed [code: -32500]\n"
                            "RuntimeError: PyPI no longer supports 'pip "
                            "search' (or XML-RPC search). Please use "
                            "https://pypi.org/search (via a browser) "
                            "instead. See https://warehouse.pypa.io/api-"
                            "reference/xml-rpc.html#deprecated-methods for "
                            "more information.\n")
            return 1
        if cmd == "cache":
            if a[:1] == ["dir"]:
                self.out.append("/root/.cache/pip\n" if self.uid == 0 else
                                "~/.cache/pip\n")
                return 0
            self.err.append("ERROR: No cache entries to list\n"
                            if a[:1] == ["list"] else
                            "ERROR: Need an action (dir, info, list, "
                            "remove, purge) to perform.\n")
            return 1 if a[:1] != ["list"] else 0
        if cmd == "config":
            if a[:1] == ["list"]:
                return 0
            self.err.append("ERROR: Need an action (debug, edit, get, list, "
                            "set, unset) to perform.\n")
            return 1
        # inspect, index, hash, completion, debug: the general help, as a
        # usage error would print it.
        self.out.append(HELP)
        return 0


def _norm(p):
    # /usr/local/lib/python3.13/dist-packages/../../../bin/x -> /usr/local/bin/x
    parts = []
    for seg in p.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg:
            parts.append(seg)
    return "/" + "/".join(parts)


_EOF_TRACE = """ERROR: Exception:
Traceback (most recent call last):
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/cli/base_command.py", line 109, in _run_wrapper
    status = _inner_run()
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/cli/base_command.py", line 102, in _inner_run
    return self.run(options, args)
           ~~~~~~~~^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/commands/uninstall.py", line 105, in run
    uninstall_pathset = req.uninstall(
        auto_confirm=options.yes,
        verbose=self.verbosity > 0,
    )
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/req/req_install.py", line 685, in uninstall
    uninstalled_pathset.remove(auto_confirm, verbose)
    ~~~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/req/req_uninstall.py", line 367, in remove
    if auto_confirm or self._allowed_to_proceed(verbose):
                       ~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/req/req_uninstall.py", line 407, in _allowed_to_proceed
    return ask("Proceed (Y/n)? ", ("y", "n", "")) != "n"
           ~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/dist-packages/pip/_internal/utils/misc.py", line 223, in ask
    response = input(message)
EOFError: EOF when reading a line
"""
