#!/usr/bin/env python3
"""Everyone else's SSH traffic, written the way sshd and logind log it.

This box takes about 4,000 SSH connections a day, and its auth.log showed
the visitor reading it and almost nobody else: 44 sshd lines in the journal
across 41 days, two "Failed password" lines in auth.log. An internet-facing
box with root:123456 is a wall of brute force, and every attacker knows it,
because they are part of the wall.

The capture already holds every connection. This renders them -- after the
fact, from the capture log, in a separate process -- into per-day files
that fakeshell merges into auth.log, syslog, the journal and `last`. It
never touches the capture path, so a bug here costs log realism, not
captures.

Runs from honeypot-sshdlog.timer as the honey user, every minute, reading
only what was appended since the last run. A first run with no state
renders everything since the persona's boot.

Formats are measured, not remembered: OpenSSH 10.0p1-7+deb13u4 and
rsyslog 8.2504 in a trixie container, and pve-ultra's own journal for the
logind and user-manager lifecycle. See measurements/trixie-2026-11-19/.

Store line: epoch <TAB> facility <TAB> tag <TAB> pid <TAB> message
  facility is auth (auth.log), daemon (syslog) or wtmp (one closed pty
  session for `last`: user, tty, host, login, logout in the message).
"""

import hashlib
import ipaddress
import json
import os
import sys
import time

import jsonlog
import logsafe

STORE = os.environ.get("HONEY_SSHDLOG", "/var/lib/honeypot/sshdlog")
CAPTURE = os.path.join(os.environ.get("HONEY_LOG_DIR", "/var/log/honey"),
                       "ssh.jsonl")
BOOT_FILE = os.environ.get("HONEY_BOOT_TS", "/var/lib/honeypot/boot_ts")
LOGIND_FILE = os.environ.get("HONEY_LOGIND_SEQ",
                             "/var/lib/honeypot/logind_seq")
STATE = os.path.join(STORE, "state.json")

#: Never rendered: our own verification, the website's demo pods, the
#: operator's addresses. The same rule fakeshell applies to the nginx logs.
OURS = {"127.0.0.1", "10.10.10.1", "10.10.10.10", "::1"}
for _env in ("HONEY_PUBLIC_IP", "HONEY_ADMIN_IPS"):
    OURS.update(x.strip() for x in os.environ.get(_env, "").split(",")
                if x.strip())

#: Accounts in the persona's /etc/passwd. A name outside this set is an
#: "Invalid user"; inside it, a wrong password is a PAM failure with
#: unix_chkpwd -- which is what sshd does for www-data or mysql too.
PASSWD = {"root": 0, "daemon": 1, "bin": 2, "sys": 3, "sync": 4, "games": 5,
          "man": 6, "lp": 7, "mail": 8, "news": 9, "uucp": 10, "proxy": 13,
          "www-data": 33, "backup": 34, "list": 38, "irc": 39, "_apt": 42,
          "nobody": 65534, "systemd-network": 998, "systemd-timesync": 996,
          "messagebus": 100, "sshd": 104, "mysql": 106, "deploy": 1000,
          "prometheus": 114}
try:
    import persona as _persona
    PASSWD[_persona.ML_USER] = 1001
except ImportError:                                           # noqa: BLE001
    PASSWD["mlops"] = 1001
LOGIND_PID = 401                 # systemd-logind in the persona's ps
MAX_AUTH = 6
_LOGIND_BASE = 12


def ours(ip):
    if not ip or ip in OURS:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved


def boot_ts():
    try:
        with open(BOOT_FILE) as fh:
            return float(fh.read().strip())
    except (OSError, ValueError):
        return time.time() - 41 * 86400


def prev_boots():
    """The boots before the current one (persona_reboot.py writes them
    beside the boot stamp, as fakeshell reads them): [(start, shutdown)]."""
    out = []
    try:
        with open(BOOT_FILE + ".prev") as fh:
            for line in fh:
                p = line.split()
                if len(p) >= 2:
                    out.append((float(p[0]), float(p[1])))
    except (OSError, ValueError):
        return []
    return sorted(out)


def setup_ts(boot=None):
    """The first boot on record -- what the store has to reach back to:
    `last` reads wtmp rows from it, the rotated auth logs a week of them."""
    pb = prev_boots()
    return pb[0][0] if pb else (boot_ts() if boot is None else boot)


def _h(*parts):
    return int(hashlib.sha1("|".join(str(p) for p in parts).encode())
               .hexdigest()[:8], 16)


def session_sshd_pid(n):
    """fakeshell's rule, so ps, auth.log and this agree."""
    return 1800 + (max(0, n - _LOGIND_BASE) * 3) % 2000


def fail_pid(ts):
    return 3000 + int(ts) % 900


# ------------------------------------------------------------- rendering

def _who(user):
    return ("user %s" % user) if user in PASSWD else ("invalid user %s" % user)


#: A user manager starting and stopping, measured on pve-ultra (trixie,
#: systemd 257), less the GnuPG sockets this persona does not have.
_MGR_START = (
    "Queued start job for default target default.target.",
    "Created slice app.slice - User Application Slice.",
    "Reached target paths.target - Paths.",
    "Reached target timers.target - Timers.",
    "Starting ssh-agent.socket - OpenSSH Agent socket...",
    "Listening on ssh-agent.socket - OpenSSH Agent socket.",
    "Reached target sockets.target - Sockets.",
    "Reached target basic.target - Basic System.",
    "Reached target default.target - Main User Target.",
)
_MGR_STOP = (
    "Activating special unit exit.target...",
    "Stopped target default.target - Main User Target.",
    "Stopped target basic.target - Basic System.",
    "Stopped target paths.target - Paths.",
    "Stopped target sockets.target - Sockets.",
    "Stopped target timers.target - Timers.",
    "Stopping ssh-agent.socket - OpenSSH Agent socket...",
    "Closed ssh-agent.socket - OpenSSH Agent socket.",
    "Removed slice app.slice - User Application Slice.",
    "Reached target shutdown.target - Shutdown.",
    "Finished systemd-exit.service - Exit the Session.",
    "Reached target exit.target - Exit the Session.",
)


def render(sess, numbering, active):
    """Store rows for one finished connection.

    `numbering` hands out logind numbers for accepted sessions that did not
    record one; `active` tracks open sessions per user so the user manager
    starts on a user's first session and stops ten seconds after their last,
    as it does on pve-ultra.
    """
    ip, port = sess["ip"], sess["port"]
    t0 = sess["t0"]
    end = sess.get("t1") or (sess.get("last", t0) + 1)
    rows = []

    def add(t, tag, pid, msg, fac="auth"):
        rows.append((t, fac, tag, pid, msg))

    acc = sess.get("accepted")
    if acc is not None:
        n = sess.get("logind") or numbering(acc["t"])
        pid = session_sshd_pid(n)
    else:
        n, pid = None, fail_pid(t0)
    var = _h(sess["id"]) % 100

    hf = sess.get("handshake_failed")
    attempts = sess.get("attempts", [])
    if hf is not None and not attempts and acc is None:
        err = hf.get("error", "")
        if "kex" in err or "negotiat" in err or "acceptable" in err:
            add(t0, "sshd-session", pid,
                "Unable to negotiate with %s port %d: no matching key "
                "exchange method found. Their offer: diffie-hellman-group14-"
                "sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-"
                "group1-sha1 [preauth]" % (ip, port))
        elif var < 60:
            add(t0, "sshd-session", pid, "error: kex_exchange_identification:"
                " Connection closed by remote host")
            add(t0, "sshd-session", pid, "Connection closed by %s port %d"
                % (ip, port))
        elif var < 85:
            add(t0, "sshd-session", pid, "error: kex_exchange_identification:"
                " read: Connection reset by peer")
            add(t0, "sshd-session", pid, "Connection reset by %s port %d"
                % (ip, port))
        else:
            add(t0, "sshd-session", pid, "banner exchange: Connection from "
                "%s port %d: invalid format" % (ip, port))
        return rows

    last_user = None
    chk = pid + 2
    for k, at in enumerate(attempts):
        user, t = at["user"], at["t"]
        last_user = user
        if user not in PASSWD:
            if k == 0 or attempts[k - 1]["user"] != user:
                add(t, "sshd-session", pid, "Invalid user %s from %s port %d"
                    % (user, ip, port))
            add(t, "sshd-session", pid,
                "pam_unix(sshd:auth): check pass; user unknown")
            add(t, "sshd-session", pid,
                "pam_unix(sshd:auth): authentication failure; logname= uid=0 "
                "euid=0 tty=ssh ruser= rhost=%s " % ip)
        else:
            add(t, "unix_chkpwd", chk,
                "password check failed for user (%s)" % user)
            chk += 1
            add(t, "sshd-session", pid,
                "pam_unix(sshd:auth): authentication failure; logname= uid=0 "
                "euid=0 tty=ssh ruser= rhost=%s  user=%s" % (ip, user))
        add(t + 2.2, "sshd-session", pid, "Failed password for %s from %s "
            "port %d ssh2" % (("invalid user " + user) if user not in PASSWD
                              else user, ip, port))

    if acc is None:
        tend = max(end, (attempts[-1]["t"] + 2.5) if attempts else t0)
        if attempts and (len(attempts) >= MAX_AUTH or sess.get("maxtries")):
            u = last_user or ""
            add(tend, "sshd-session", pid, "error: maximum authentication "
                "attempts exceeded for %s from %s port %d ssh2 [preauth]"
                % (("invalid user " + u) if u not in PASSWD else u, ip, port))
            add(tend, "sshd-session", pid, "Disconnecting %s %s port %d: Too "
                "many authentication failures [preauth]"
                % ("authenticating user " + u if u in PASSWD
                   else "invalid user " + u, ip, port))
        elif attempts or sess.get("pubkey"):
            # An empty username is a real attempt too ("Invalid user  from"
            # with two spaces, as sshd prints it), so test for None.
            u = last_user if last_user is not None else (
                sess.get("pubkey") or "")
            who = ("authenticating user " + u if u in PASSWD
                   else "invalid user " + u)
            if var < 62:
                add(tend, "sshd-session", pid, "Connection closed by %s %s "
                    "port %d [preauth]" % (who, ip, port))
            else:
                add(tend, "sshd-session", pid, "Received disconnect from %s "
                    "port %d:11: Bye Bye [preauth]" % (ip, port))
                add(tend, "sshd-session", pid, "Disconnected from %s %s port "
                    "%d [preauth]" % (who, ip, port))
        else:
            if var < 70:
                add(tend, "sshd-session", pid, "Connection closed by %s port "
                    "%d [preauth]" % (ip, port))
            else:
                add(tend, "sshd-session", pid, "Received disconnect from %s "
                    "port %d:11: Bye Bye [preauth]" % (ip, port))
                add(tend, "sshd-session", pid, "Disconnected from %s port %d "
                    "[preauth]" % (ip, port))
        return rows

    # An accepted login: the session's whole life, as pve-ultra logs one.
    user, ta = acc["user"], acc["t"]
    uid = PASSWD.get(user, 0)
    if acc.get("method") == "publickey":
        kt = {"ssh-rsa": "RSA", "ssh-ed25519": "ED25519"}.get(
            acc.get("key_type", ""), "ECDSA" if "ecdsa" in acc.get(
                "key_type", "") else "RSA")
        fp = acc.get("fp") or ""
        add(ta, "sshd-session", pid, "Accepted publickey for %s from %s port "
            "%d ssh2: %s %s" % (user, ip, port, kt, fp))
    else:
        add(ta, "sshd-session", pid, "Accepted password for %s from %s port "
            "%d ssh2" % (user, ip, port))
    # The offsets are VM 940's own login, to the millisecond (refdiff 109):
    # sshd's two lines 3 ms apart, logind's 50 ms in, the user manager's
    # PAM session at 93 ms and its number two later, the scope at 246 ms.
    add(ta + 0.0027, "sshd-session", pid, "pam_unix(sshd:session): session "
        "opened for user %s(uid=%d) by %s(uid=0)" % (user, uid, user))
    first = active.start(user, ta)
    if first:
        add(ta + 0.0304, "systemd", 1, "Created slice user-%d.slice - User "
            "Slice of UID %d." % (uid, uid), "daemon")
        add(ta + 0.0317, "systemd", 1, "Starting user-runtime-dir@%d.service "
            "- User Runtime Directory /run/user/%d..." % (uid, uid), "daemon")
    add(ta + 0.0499, "systemd-logind", LOGIND_PID, "New session %d of user "
        "%s." % (n, user))
    if first:
        mgr = numbering(ta, after=n)
        active.manager[user] = mgr
        add(ta + 0.0549, "systemd", 1, "Finished user-runtime-dir@%d.service "
            "- User Runtime Directory /run/user/%d." % (uid, uid), "daemon")
        add(ta + 0.0575, "systemd", 1, "Starting user@%d.service - User "
            "Manager for UID %d..." % (uid, uid), "daemon")
        # The user's own systemd, as pve-ultra logs one: its PAM session
        # (tag "(systemd)", in auth.log), then its startup. GnuPG's sockets
        # are left out because this persona has no gnupg installed;
        # ssh-agent.socket ships with openssh-client, which it has.
        mpid = pid + 4
        active.mpid[user] = mpid
        add(ta + 0.0929, "(systemd)", mpid, "pam_unix(systemd-user:session): "
            "session opened for user %s(uid=%d) by %s(uid=0)"
            % (user, uid, user))
        add(ta + 0.0950, "systemd-logind", LOGIND_PID, "New session %d of "
            "user %s." % (mgr, user))
        for k, msg in enumerate(_MGR_START):
            add(ta + 0.2174 + k * 0.0016, "systemd", mpid, msg, "daemon")
        add(ta + 0.2442, "systemd", mpid, "Startup finished in %dms."
            % (120 + _h(sess["id"], "mgr") % 90), "daemon")
        add(ta + 0.2443, "systemd", 1, "Started user@%d.service - User "
            "Manager for UID %d." % (uid, uid), "daemon")
    add(ta + 0.2464, "systemd", 1, "Started session-%d.scope - Session %d of "
        "User %s." % (n, n, user), "daemon")
    te = max(end, ta + 0.5)
    if sess.get("pty"):
        # A session with a tty: sshd's utmp logout fails on a box that keeps
        # wtmp in wtmpdb, and says so first (VM 940, refdiff 95 and 109).
        add(te - 0.0003, "sshd-session", pid, "syslogin_perform_logout: "
            "logout() returned an error")
    add(te, "sshd-session", pid + 1, "Received disconnect from %s port %d:11:"
        " disconnected by user" % (ip, port))
    add(te + 0.0001, "sshd-session", pid + 1, "Disconnected from user %s %s "
        "port %d" % (user, ip, port))
    add(te + 0.0199, "sshd-session", pid, "pam_unix(sshd:session): session "
        "closed for user %s" % user)
    add(te + 0.0225, "systemd", 1, "session-%d.scope: Deactivated "
        "successfully." % n, "daemon")
    add(te + 0.0236, "systemd-logind", LOGIND_PID, "Session %d logged out. "
        "Waiting for processes to exit." % n)
    add(te + 0.0245, "systemd-logind", LOGIND_PID, "Removed session %d." % n)
    if active.end(user, te):
        # UserStopDelaySec=10 s, then the manager's teardown, timed as VM
        # 940's was (refdiff 109).
        ts = te + 10.2515
        mgr = active.manager.pop(user, None)
        add(ts, "systemd", 1, "Stopping user@%d.service - User Manager for "
            "UID %d..." % (uid, uid), "daemon")
        mpid = active.mpid.pop(user, pid + 4)
        for off, msg in zip((0.0020, 0.0021, 0.0022, 0.0023, 0.0024, 0.0025,
                             0.0029, 0.0381, 0.0388, 0.03885, 0.0390,
                             0.0391), _MGR_STOP):
            add(ts + off, "systemd", mpid, msg, "daemon")
        if mgr:
            add(ts + 0.0557, "systemd-logind", LOGIND_PID, "Removed session "
                "%d." % mgr)
        for off, msg in (
                (0.0567, "user@%d.service: Deactivated successfully." % uid),
                (0.0571, "Stopped user@%d.service - User Manager for UID %d."
                 % (uid, uid)),
                (0.1278, "Stopping user-runtime-dir@%d.service - User Runtime "
                 "Directory /run/user/%d..." % (uid, uid)),
                (0.1526, "run-user-%d.mount: Deactivated successfully." % uid),
                (0.1537, "user-runtime-dir@%d.service: Deactivated "
                 "successfully." % uid),
                (0.1541, "Stopped user-runtime-dir@%d.service - User Runtime "
                 "Directory /run/user/%d." % (uid, uid)),
                (0.1557, "Removed slice user-%d.slice - User Slice of UID %d."
                 % (uid, uid))):
            add(ts + off, "systemd", 1, msg, "daemon")
    if sess.get("pty"):
        add(ta, "wtmp", 0, "%s\t%s\t%s\t%.0f\t%.0f"
            % (user, "pts/%d" % active.tty(ta, te), ip, ta, te), "wtmp")
    return rows


class Active:
    """Open sessions per user, for the user manager and pts numbering."""

    def __init__(self, state):
        self.open = {u: list(v) for u, v in state.get("active", {}).items()}
        self.manager = dict(state.get("manager", {}))
        self.mpid = dict(state.get("mpid", {}))
        self.ttys = list(state.get("ttys", []))

    def _prune(self, user, t):
        self.open[user] = [e for e in self.open.get(user, []) if e > t]

    def start(self, user, t):
        self._prune(user, t)
        first = not self.open[user]
        self.open[user].append(float("inf"))
        return first

    def end(self, user, t):
        lst = self.open.get(user, [])
        if float("inf") in lst:
            lst.remove(float("inf"))
        lst.append(t + 10)
        self._prune(user, t)
        return not [e for e in self.open[user] if e > t + 10]

    def tty(self, t0, t1):
        self.ttys = [(a, b) for a, b in self.ttys if b > t0]
        used = {i for i, (a, b) in enumerate(self.ttys) if a <= t0 < b}
        n = 0
        while n in used:
            n += 1
        self.ttys.append((t0, t1))
        return n

    def dump(self):
        return {"active": {u: [e for e in v if e != float("inf")]
                           for u, v in self.open.items()},
                "manager": self.manager, "mpid": self.mpid,
                "ttys": self.ttys[-50:]}


# --------------------------------------------------------------- ingest

def _user(e):
    """The event's username, safe for a TSV field and a log line. New events
    arrive vis()-encoded from ssh_honeypot; clean() is idempotent on those and
    still neutralises a TAB or newline in anything captured before that."""
    return logsafe.clean(e.get("username") or "")


def _event_into(sessions, e, boot):
    sid = e.get("session")
    ts = _ts(e.get("ts", ""))
    if sid is None or ts is None or ts < boot:
        return None
    ip = e.get("src_ip")
    t = e.get("event")
    s = sessions.get(sid)
    if t == "connect":
        if ours(ip):
            return None
        sessions[sid] = s = {"id": sid, "ip": ip,
                             "port": int(e.get("src_port") or 0), "t0": ts,
                             "last": ts,
                             "client": logsafe.clean(e.get("client_version"))
                             if e.get("client_version") is not None else None}
        return None
    if s is None and t == "handshake_failed" and not ours(ip):
        # A connection that never got past the banner is logged without a
        # connect event -- only handshake_failed, then disconnect. Those
        # are the box's commonest sshd lines (kex_exchange_identification
        # and banner exchange errors), so they must not be skipped.
        sessions[sid] = s = {"id": sid, "ip": ip,
                             "port": int(e.get("src_port") or 0), "t0": ts,
                             "last": ts, "client": None}
    if s is None:
        return None
    s["last"] = ts
    if t == "auth_password":
        if e.get("accepted"):
            s["accepted"] = {"user": _user(e), "t": ts,
                             "method": "password"}
        else:
            s.setdefault("attempts", []).append(
                {"user": _user(e), "t": ts})
    elif t == "auth_publickey":
        s["pubkey"] = _user(e)
    elif t == "login" and e.get("method") == "publickey":
        s["accepted"] = {"user": _user(e), "t": ts,
                         "method": "publickey",
                         "fp": e.get("fingerprint_sha256", ""),
                         "key_type": e.get("key_type", "")}
    elif t == "logind_session" and e.get("number"):
        s.setdefault("logind", int(e["number"]))
    elif t == "handshake_failed":
        s["handshake_failed"] = {"error": logsafe.clean(e.get("error", ""))}
    elif t == "max_auth_tries":
        s["maxtries"] = True
    elif t == "pty_request":
        s["pty"] = True
    elif t == "disconnect":
        s["t1"] = ts
        return sid
    return None


def _ts(stamp):
    try:
        from datetime import datetime
        return datetime.fromisoformat(stamp).timestamp()
    except (TypeError, ValueError):
        return None


class Numbering:
    """logind numbers for sessions that did not record one.

    History before the capture logged numbers is interpolated between the
    boot (12, as fakeshell's estimate starts) and the live counter as it
    stood when this store was first built, and kept strictly increasing --
    so a visitor's own session number is always above every rendered one,
    as it would be on a box that has handed them all out in order.
    """

    def __init__(self, state, boot):
        self.boot = boot
        self.last = int(state.get("last_number", _LOGIND_BASE))
        anchor = state.get("anchor")
        if anchor is None:
            try:
                with open(LOGIND_FILE) as fh:
                    live = int(fh.read().strip())
                at = os.path.getmtime(LOGIND_FILE)
            except (OSError, ValueError):
                live, at = _LOGIND_BASE + 3000, time.time()
            anchor = [at, live]
        self.anchor = anchor

    def __call__(self, t, after=None):
        at, live = self.anchor
        span = max(1.0, at - self.boot)
        est = _LOGIND_BASE + int(max(0.0, t - self.boot) / span
                                 * (live - _LOGIND_BASE))
        n = max(self.last + 1, est, (after or 0) + 1)
        self.last = n
        return n

    def seen(self, n):
        if n > self.last:
            self.last = n


def run(store=STORE, capture=CAPTURE, now=None):
    now = time.time() if now is None else now
    os.makedirs(store, exist_ok=True)
    state_path = os.path.join(store, "state.json")
    try:
        with open(state_path) as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    boot = boot_ts()
    setup = setup_ts(boot)
    if state.get("boot") and abs(state["boot"] - boot) > 1:
        if any(abs(s - state["boot"]) < 1 for s, _e in prev_boots()):
            # The persona rebooted (persona_reboot.py): what was rendered
            # stays rendered -- auth.log already showed it -- and logind
            # numbers from the boot again, as it does on any machine.
            state["boot"] = boot
            state["last_number"] = _LOGIND_BASE
            state["anchor"] = [boot, _LOGIND_BASE]
        else:
            state = {}                  # a different box's store: start over
    try:
        st = os.stat(capture)
    except OSError:
        return 0
    offset = state.get("offset", 0)
    # The capture rotates (jsonlog). If the file we were reading has been
    # renamed away, finish it from where we stopped, read any generation
    # rotated after it, then the new file from the top -- re-reading only
    # the new file would drop everything logged between the last run and
    # the rotation.
    gens = []
    old_ino = state.get("inode")
    if old_ino is not None and old_ino != st.st_ino:
        found = False
        for rp in jsonlog.rotated(capture):
            try:
                rst = os.stat(rp)
            except OSError:
                continue
            if found:
                gens.append((rp, 0, rst.st_ino))
            elif rst.st_ino == old_ino:
                found = True
                if offset <= rst.st_size:
                    gens.append((rp, offset, rst.st_ino))
        offset = 0
    elif offset > st.st_size:
        offset = 0
    gens.append((capture, offset, st.st_ino))
    cur_ino = gens[0][2]
    offset = gens[0][1]
    sessions = state.get("open", {})
    numbering = Numbering(state, boot)
    active = Active(state)
    out = {}
    done = 0
    buffered = 0

    def flush():
        """Rows to disk and the offset that produced them, together.

        The first run renders everything since the boot -- about two
        million rows -- so holding them until the end would not fit the
        unit's MemoryMax, and a kill midway would leave rows on disk with
        no saved offset, to be written a second time on the next run.
        """
        nonlocal out, buffered, cur_ino, offset
        for day, rows in out.items():
            with open(os.path.join(store, day + ".tsv"), "a",
                      encoding="utf-8") as fh:
                for t, fac, tag, pid, msg in rows:
                    fh.write("%.6f\t%s\t%s\t%d\t%s\n"
                             % (t, fac, tag, pid, msg.replace("\n", " ")))
        out, buffered = {}, 0
        st_ = {"offset": offset, "inode": cur_ino, "boot": boot,
               "open": sessions, "last_number": numbering.last,
               "anchor": numbering.anchor}
        st_.update(active.dump())
        tmp = state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(st_, fh)
        os.replace(tmp, state_path)

    for path, start, ino in gens:
        cur_ino, offset = ino, start
        try:
            fh = open(path, "rb")
        except OSError:
            continue
        with fh:
            fh.seek(offset)
            while True:
                raw = fh.readline()
                if not raw or not raw.endswith(b"\n"):
                    break
                offset += len(raw)
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                fin = _event_into(sessions, e, setup)
                if fin is None:
                    continue
                s = sessions.pop(fin)
                if s.get("logind"):
                    numbering.seen(s["logind"])
                for row in render(s, numbering, active):
                    day = time.strftime("%Y%m%d", time.gmtime(row[0]))
                    out.setdefault(day, []).append(row)
                    buffered += 1
                done += 1
                if buffered >= 20000:
                    flush()
    # A connection with no disconnect for six hours is finished as of its
    # last event: the service restarted under it, or the event was lost.
    for sid in [k for k, s in sessions.items() if now - s["last"] > 21600]:
        s = sessions.pop(sid)
        for row in render(s, numbering, active):
            day = time.strftime("%Y%m%d", time.gmtime(row[0]))
            out.setdefault(day, []).append(row)
        done += 1
    flush()
    # Older than the first boot on record: nothing reads it. (Pruning at
    # the current boot would have dropped, at a reboot, the week of auth
    # logs and the wtmp rows `last` shows back to that first boot.)
    cut = time.strftime("%Y%m%d", time.gmtime(setup - 86400))
    for name in os.listdir(store):
        if name.endswith(".tsv") and name[:8] < cut:
            try:
                os.remove(os.path.join(store, name))
            except OSError:
                pass
    return done


if __name__ == "__main__":
    n = run()
    if "-v" in sys.argv:
        print("rendered %d sessions" % n)
