"""The admins' own sessions: one schedule, and every record of them read
from it.

Root's ~/.bash_history used to be a generator cycling twenty canned
blocks -- 480 lines, 83 distinct commands, the same three-line nginx check
fifteen times -- written apart from everything else that remembers a
login. So the box contradicted itself: twenty-six sessions in the history
and four root logins in `last`; nine `apt upgrade -y` and no manual run in
apt's history.log; the stack installed by root's `apt install` while
apt's own log says deploy's `sudo apt-get install`; a weekly deploy login
in auth.log that `last` never saw; a history file last written on a day
nobody logged in, with mode 0644 where bash creates it 0600.

Here a session is decided once -- who, from where, when, for how long,
what they typed, what they ran through su and sudo -- and wtmp, lastlog,
auth.log, syslog and each user's history are all read from it.

Deterministic: the candidates are drawn from a seed that never changes,
over a horizon that never changes, and then only filtered (by the boots on
record and the clock), so a session that has been shown once is shown the
same way forever, and the next one appears when its logout is past.
"""

import random
import zlib

DAY = 86400.0

#: How many lines each account's bash keeps. root's .bashrc on Debian
#: (base-files) and deploy's two-line one set nothing, so bash's default
#: 500; the ML user has /etc/skel's, HISTFILESIZE=2000 and ignoreboth.
HISTFILESIZE = {"root": 500, "deploy": 500}
SKEL_HISTFILESIZE = 2000


def _rng(*parts):
    return random.Random(zlib.crc32("\0".join(str(p) for p in parts)
                                    .encode()))


class Session(object):
    """One login. `cmds` is [(t, owner, command)]: owner is whose shell
    typed it (the login user, or the target of an `su -` inside it).
    `su` is [(t_in, t_out, target)], `sudo` is [(t, runas, command, pwd)],
    `reloads` is [(t, unit)] -- the side effects other logs record."""

    __slots__ = ("user", "uid", "tty", "host", "port", "method", "t_in",
                 "t_out", "wtmp", "kind", "cmds", "su", "sudo", "reloads")

    def __init__(self, user, uid, host, t_in, t_out, method="password",
                 kind="normal", wtmp=True):
        self.user, self.uid, self.host = user, uid, host
        self.t_in, self.t_out = t_in, t_out
        self.method, self.kind, self.wtmp = method, kind, wtmp
        self.tty = "pts/0"
        self.port = 40000 + zlib.crc32(("port %s %.0f" % (user, t_in))
                                       .encode()) % 25000
        self.cmds, self.su, self.sudo, self.reloads = [], [], [], []

    @property
    def dur(self):
        return self.t_out - self.t_in


# --------------------------------------------------------------- commands

class _Typist(object):
    """Lays commands out in time and slips now and then: a mistyped
    command, bash's complaint, and the corrected one."""

    TYPOS = {
        "systemctl": ("sytemctl", "systemclt", "systmectl"),
        "nvidia-smi": ("nvidia-smu", "nvida-smi", "nvidia-sim"),
        "tail": ("tial", "tai"),
        "journalctl": ("journaltcl", "jounralctl"),
        "less": ("lses",),
        "grep": ("gerp", "grpe"),
        "htop": ("hotp",),
        "cd": ("cd..",),
    }

    def __init__(self, r, t, owner):
        self.r, self.t, self.owner, self.out = r, t, owner, []

    def type(self, cmd, think=(4, 40), slip=0.035):
        self.t += self.r.uniform(*think)
        first = cmd.split(" ", 1)[0]
        if first in self.TYPOS and self.r.random() < slip:
            bad = self.r.choice(self.TYPOS[first])
            rest = cmd[len(first):]
            self.out.append((self.t, self.owner, bad + rest
                             if bad != "cd.." else bad))
            self.t += self.r.uniform(2, 6)
        self.out.append((self.t, self.owner, cmd))

    def wait(self, secs):
        self.t += secs


def _pick(r, items, lo=1, hi=None):
    hi = len(items) if hi is None else min(hi, len(items))
    return r.sample(items, r.randint(min(lo, hi), hi))


class Commands(object):
    """What each account does in a session, against what is on the box."""

    def __init__(self, ctx):
        self.c = ctx
        self.run = "/data/runs/" + ctx["run"]
        self.ml = ctx["ml_user"]

    # root's errands -----------------------------------------------------
    def root_errands(self, r, t):
        c = self.c
        training = t >= c["sft_t0"]
        errands = [self.health, self.health, self.gpu, self.web, self.web,
                   self.logs, self.disk, self.db, self.procs, self.net]
        if training:
            errands += [self.train_check, self.train_check, self.gpu,
                        self.su_ml]
        n = r.choice((1, 2, 2, 2, 3, 3, 3, 4, 5))
        return r.sample(errands, min(n, len(errands)))

    def health(self, r, ty):
        for cmd in _pick(r, ["uptime", "w", "free -h", "df -h", "df -h /data",
                             "free -m", "top -bn1 | head -15",
                             "vmstat 1 5"], 1, 3):
            ty.type(cmd)
        if r.random() < 0.3:
            ty.type(r.choice(["htop", "btop"]), think=(3, 10))
            ty.wait(r.uniform(20, 240))

    def gpu(self, r, ty):
        opts = ["nvidia-smi", "nvidia-smi", "nvidia-smi -L",
                "nvidia-smi --query-gpu=index,temperature.gpu,power.draw,"
                "utilization.gpu,memory.used --format=csv",
                "nvidia-smi -q -d TEMPERATURE | less", "nvidia-smi topo -m"]
        for cmd in _pick(r, opts, 1, 2):
            ty.type(cmd)
        if r.random() < 0.35:
            ty.type("watch -n %d nvidia-smi" % r.choice((1, 2, 2, 5)))
            ty.wait(r.uniform(30, 400))

    def train_check(self, r, ty):
        run = self.run
        if r.random() < 0.4:
            ty.type("cd " + run)
            ty.type(r.choice(["ls", "ls -la", "ls -lt"]))
            log, ck = "train.log", "checkpoints"
        else:
            log, ck = run + "/train.log", run + "/checkpoints"
        opts = ["tail -n %d %s" % (r.choice((20, 30, 50, 50, 100, 200)), log),
                "tail -f " + log, "ls -lt %s | head" % ck,
                "ls %s" % ck, "du -sh " + ck, "cat %s/latest" % ck,
                "grep -c 'step ' " + log, "less " + log]
        for cmd in _pick(r, opts, 1, 3):
            ty.type(cmd)
            if cmd.startswith(("tail -f", "less")):
                ty.wait(r.uniform(20, 300))
        if r.random() < 0.3:
            ty.type("cd")

    def web(self, r, ty):
        opts = ["systemctl status nginx", "systemctl status nginx php8.4-fpm",
                "systemctl status php8.4-fpm mariadb",
                "tail -n %d /var/log/nginx/error.log" % r.choice((20, 50, 100)),
                "tail -f /var/log/nginx/access.log",
                "grep -c wp-login /var/log/nginx/access.log",
                "awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c "
                "| sort -rn | head",
                "curl -sI http://localhost/ | head -5", "nginx -t",
                "grep ' 50[0-9] ' /var/log/nginx/access.log | tail"]
        for cmd in _pick(r, opts, 1, 3):
            ty.type(cmd)
            if cmd.startswith("tail -f"):
                ty.wait(r.uniform(15, 120))

    def logs(self, r, ty):
        opts = ["last | head -20", "last -n 15", "last -x | head",
                "grep -c 'Failed password' /var/log/auth.log",
                "grep 'Accepted' /var/log/auth.log | tail",
                "journalctl -p err -b --no-pager | tail -30",
                "journalctl -u ssh --since today | tail -20",
                "journalctl --since '1 hour ago' --no-pager | less",
                "dmesg -T | tail -30", "systemctl --failed",
                "tail -n 30 /var/log/unattended-upgrades/"
                "unattended-upgrades.log"]
        for cmd in _pick(r, opts, 1, 3):
            ty.type(cmd)

    def disk(self, r, ty):
        opts = ["df -h", "df -h /data", "df -i", "du -sh /var/log",
                "du -sh /data/*", "ls -lh /data/raw",
                "zstd -l /data/raw/*.jsonl.zst", "ls /data/shards | wc -l",
                "du -sh /data/shards", "lsblk"]
        for cmd in _pick(r, opts, 1, 3):
            ty.type(cmd)

    def db(self, r, ty):
        opts = ["mysql -e 'show databases;'",
                "mysql -e 'show processlist;'",
                "mariadb-admin status", "ls -lh /root/backup.sql",
                "head -20 /root/backup.sql",
                "systemctl status mariadb"]
        for cmd in _pick(r, opts, 1, 2):
            ty.type(cmd)

    def procs(self, r, ty):
        opts = ["ps aux --sort=-%cpu | head", "ps aux --sort=-%mem | head",
                "ps -u %s -o pid,etime,cmd" % self.ml, "pstree -p | less",
                "ps aux | grep python"]
        for cmd in _pick(r, opts, 1, 2):
            ty.type(cmd)

    def net(self, r, ty):
        for cmd in _pick(r, ["ss -tlnp", "ss -s", "ip -br a", "ip r",
                             "ss -tnp | grep -c ESTAB"], 1, 2):
            ty.type(cmd)

    def su_ml(self, r, ty, sess=None):
        """root becomes the ML user for a look; what is typed in that
        shell is the ML user's history, written when it exits."""
        ty.type("su - " + self.ml)
        t_in = ty.t
        sub = _Typist(r, ty.t, self.ml)
        for cmd in _pick(r, ["nvidia-smi", "tail -n 20 %s/train.log"
                             % self.run, "crontab -l", "ls",
                             "ls /data/runs/%s/checkpoints" % self.c["run"],
                             "du -sh /data/hf"], 1, 3):
            sub.type(cmd)
        sub.type("exit", think=(2, 8))
        ty.out.extend(sub.out)
        ty.t = sub.t
        if sess is not None:
            sess.su.append((t_in, ty.t, self.ml))

    # deploy -------------------------------------------------------------
    def deploy_session(self, r, ty, sess, may_reload):
        ty.type(r.choice(["cd /var/www/html", "cd /var/www/html",
                          "cd /var/www"]))
        opts = ["ls", "ls -la", "tail -n %d /var/log/nginx/error.log"
                % r.choice((30, 50, 100)),
                "grep -c wp-login /var/log/nginx/access.log",
                "tail -f /var/log/nginx/access.log", "php -v",
                "df -h /var/www", "du -sh /var/www/html/wp-content/uploads",
                "ls -lt /var/www/html/wp-content/uploads/2026 | head",
                "mysql -u p2p_app -p p2p_dist -e 'select count(*) from "
                "wp_posts;'",
                "mysql -u p2p_app -p p2p_dist -e 'select option_value from "
                "wp_options where option_name=\"siteurl\";'",
                "curl -sI https://localhost/ -k | head -3",
                "grep ' 404 ' /var/log/nginx/access.log | tail"]
        for cmd in _pick(r, opts, 1, 4):
            ty.type(cmd)
            if cmd.startswith("tail -f"):
                ty.wait(r.uniform(10, 90))
        if r.random() < 0.18:
            ty.type("sudo systemctl status php8.4-fpm")
            sess.sudo.append((ty.t, "root", "/usr/bin/systemctl status "
                              "php8.4-fpm", "/var/www/html"))
        if may_reload and r.random() < 0.11:
            ty.type("sudo nginx -t")
            sess.sudo.append((ty.t, "root", "/usr/sbin/nginx -t",
                              "/var/www/html"))
            ty.type("sudo systemctl reload nginx")
            sess.sudo.append((ty.t, "root", "/usr/bin/systemctl reload nginx",
                              "/var/www/html"))
            sess.reloads.append((ty.t + 0.031, "nginx"))

    # the ML user --------------------------------------------------------
    def ml_session(self, r, ty):
        run = self.c["run"]
        ty.type(r.choice(["cd sft", "cd ~/sft", "nvidia-smi"]))
        opts = ["nvidia-smi", "tail -n 50 /data/runs/%s/train.log" % run,
                "tail -f /data/runs/%s/train.log" % run,
                "ls /data/runs/%s/checkpoints" % run,
                "cat /data/runs/%s/checkpoints/latest" % run,
                "watch -n 5 nvidia-smi", "du -sh /data/hf",
                "ls /data/shards | tail", "crontab -l",
                "python3 -c 'import torch; print(torch.cuda.device_count())'",
                "cat configs/%s.yaml" % run, "ls", "free -h", "df -h /data"]
        for cmd in _pick(r, opts, 1, 4):
            ty.type(cmd)
            if cmd.startswith(("tail -f", "watch")):
                ty.wait(r.uniform(20, 300))


# --------------------------------------------------------------- schedule

def _hour_ok(t, lo, hi):
    """Is t inside [lo, hi) UTC hours (wrapping past midnight)?"""
    h = (t % DAY) / 3600.0
    return lo <= h < hi if lo < hi else (h >= lo or h < hi)


def _draw(r, start, end, mean_gap, hours, dur_med, dur_sd):
    """Session (t_in, t_out) candidates for one account over [start, end):
    gaps around `mean_gap` days, logins inside the account's hours."""
    out = []
    t = start + r.uniform(0.3, 1.5) * mean_gap * DAY
    while t < end:
        day0 = t - (t % DAY)
        lo, hi = hours
        h = r.uniform(lo, hi if hi > lo else hi + 24) % 24
        t_in = day0 + h * 3600 + r.uniform(0, 3599)
        dur = min(4 * 3600, max(90, r.lognormvariate(dur_med, dur_sd)))
        out.append((t_in, t_in + dur))
        t += max(0.4, r.expovariate(1.0 / mean_gap)) * DAY
    return out


def build(ctx):
    """Every admin session from the install to the horizon, oldest first,
    whether or not it has happened yet; callers filter by the clock."""
    host = ctx["host"]
    cm = Commands(ctx)
    ml, dep = ctx["ml_user"], ctx["deploy_user"]
    uids = ctx["uids"]
    sessions = []

    # -- the provisioning, before wtmpdb existed: deploy logs in, installs
    # the stack with sudo, becomes root with `sudo su -` (so apt records no
    # Requested-By for root's own install), sets the box up, leaves.
    # The image is up a quarter of a minute before apt starts: the login
    # comes as soon as sshd answers, and the line is pasted.
    t0 = ctx["stack_t0"]
    b0 = ctx["boots"][0][0]
    s = Session(dep, uids[dep], ctx["vpn_a"], b0 + 7.9, 0,
                method="publickey", kind="provision", wtmp=False)
    ty = _Typist(_rng(host, "provision"), b0 + 9.0, dep)
    ty.out.append((min(t0 - 4.6, b0 + 9.6), dep,
                   "sudo apt-get update && sudo apt-get install -y "
                   + ctx["stack_pkgs"]))
    ty.t = ctx["pkg_install_ts"] + 6
    ty.type("sudo su -", think=(3, 6))
    su_in = ty.t
    rt = _Typist(_rng(host, "provision root"), ty.t, "root")
    # (command, seconds it kept the terminal) -- an editor, a mysql prompt;
    # squeezed if the box's own records leave less room before git.
    before = ctx["setup_before_tools"]
    room = ctx["admin_tools_t0"] - 40 - rt.t
    need = sum(w + 9 for _c, w in before)
    k = min(1.0, room / need) if need > 0 else 1.0
    for cmd, wait in before:
        rt.type(cmd, think=(5 * k, 12 * k), slip=0.0)
        rt.wait(wait * k)
    rt.out.append((ctx["admin_tools_t0"], "root", "apt install -y git tmux jq"))
    rt.t = ctx["admin_tools_ts"] + 4
    for cmd, wait in ctx["setup_after_tools"]:
        rt.type(cmd, think=(4, 10), slip=0.0)
        rt.wait(wait)
    rt.type("exit", think=(3, 8))
    ty.out.extend(rt.out)
    ty.t = rt.t
    s.su.append((su_in, rt.t, "root"))
    ty.type("exit", think=(2, 6))
    s.cmds, s.t_out = ty.out, ty.t + 0.4
    sessions.append(s)

    # -- the anchors: logins other records already pin down to the second
    # (the console after the first reboot on record, each reboot's root
    # session, the ML user's setup steps and restarts). Their commands come
    # timed: (t, command) for the login user, (t, owner, command) inside an
    # `su -`, whose span is given in `su`.
    for a in ctx["anchors"]:
        # Before the first boot on record wtmp has nothing (wtmpdb begins
        # there); the history still has what was typed.
        s = Session(a["user"], uids[a["user"]], a.get("host", ""),
                    a["t_in"], a["t_out"], kind=a["kind"],
                    method=a.get("method", "password" if a["user"] == "root"
                                 else "publickey"),
                    wtmp=a["t_in"] >= ctx["setup_ts"] - 1)
        if a["kind"] == "console":
            s.tty, s.host = "tty1", ""
        s.cmds = [(c[0], a["user"], c[1]) if len(c) == 2 else tuple(c)
                  for c in a["cmds"] if c[0] < a["t_out"] - 0.5]
        s.su = list(a.get("su", ()))
        s.sudo = list(a.get("sudo", ()))
        sessions.append(s)

    # -- and everything in between, drawn once.
    # wtmpdb on this box begins at the first boot on record (SETUP_TS);
    # nobody logs in between the image's install and that boot.
    start = ctx["setup_ts"] + 0.5 * DAY
    horizon = ctx["pkg_install_ts"] + 3 * 365 * DAY
    plan = [("root", ctx["vpn_b"], 3.6, (13, 24), 7.5, 0.8, "password"),
            (dep, ctx["vpn_a"], 9.0, (14, 22), 6.8, 0.7, "publickey"),
            (ml, ctx["vpn_a"], 8.0, (15, 2), 6.5, 0.8, "publickey")]
    blocked = [(a["t_in"] - 1800, a["t_out"] + 1800)
               for a in ctx["anchors"]]
    for b0, b1 in ctx["boots"]:
        if b1 is not None:
            blocked.append((b1 - 1800, b1 + 900))
    for user, src, gap, hours, dmed, dsd, meth in plan:
        r = _rng(host, "draw", user)
        u_start = start if user != ml else max(start, ctx["sft_t0"] - 3 * DAY)
        for t_in, t_out in _draw(r, u_start, horizon, gap, hours, dmed, dsd):
            if any(lo < t_out and t_in < hi for lo, hi in blocked):
                continue
            s = Session(user, uids[user], src, t_in, t_out, method=meth)
            rr = _rng(host, "cmds", user, int(t_in))
            ty = _Typist(rr, t_in + rr.uniform(2, 9), user)
            if user == "root":
                for errand in cm.root_errands(rr, t_in):
                    if errand == cm.su_ml:
                        errand(rr, ty, s)
                    else:
                        errand(rr, ty)
                if rr.random() < 0.08:
                    ty.type("history | tail -%d" % rr.choice((20, 30, 50)))
                if rr.random() < 0.1:
                    ty.type("clear", think=(1, 4))
            elif user == dep:
                cm.deploy_session(rr, ty, s, may_reload=True)
            else:
                if t_in < ctx["sft_t0"]:
                    continue
                cm.ml_session(rr, ty)
            # Most leave with exit; some close the terminal.
            if rr.random() < 0.78:
                ty.type("exit", think=(2, 10))
            cmds = [c for c in ty.out if c[0] < t_out - 1]
            if not cmds:
                continue
            s.cmds = cmds
            # A login that ended with `exit` was over a moment later, not
            # when its draw said: the history's last line, sshd's logout and
            # wtmp's are one instant. The draw stood, and a root session
            # whose `exit` was typed at +88 s stayed in `last` -- and in `w`,
            # idle at a prompt nobody was at -- for eighteen minutes.
            if cmds[-1][2] == "exit" and cmds[-1][1] == user:
                t_out = s.t_out = cmds[-1][0] + rr.uniform(0.3, 1.1)
            s.su = [x for x in s.su if x[1] < t_out - 1]
            s.sudo = [x for x in s.sudo if x[0] < t_out - 1]
            s.reloads = [x for x in s.reloads if x[0] < t_out - 1]
            sessions.append(s)
    sessions.sort(key=lambda x: x.t_in)
    _ttys(sessions)
    return sessions


def _ttys(sessions):
    """pts numbers: the lowest free one when the session started."""
    open_ = []
    for s in sessions:
        if s.tty == "tty1":
            continue
        open_ = [(e, n) for e, n in open_ if e > s.t_in]
        used = {n for _e, n in open_}
        n = 0
        while n in used:
            n += 1
        s.tty = "pts/%d" % n
        open_.append((s.t_out, n))


def ended(sessions, now):
    """The sessions whose logout is past."""
    return [s for s in sessions if s.t_out <= now]


def histories(sessions, now, skel_users=()):
    """{user: (text, mtime)}: what each account's bash wrote. A shell
    writes its history when it exits -- the login shell at logout, an
    `su -` shell when it is left -- and keeps the last HISTFILESIZE
    lines; an account with /etc/skel's .bashrc (ignoreboth) does not keep
    a line that repeats the one before it or starts with a space."""
    lines, mtime = {}, {}
    flushes = []
    for s in ended(sessions, now):
        own = [(t, c) for t, o, c in s.cmds if o == s.user]
        flushes.append((s.t_out, s.user, own))
        for t_in, t_out, target in s.su:
            sub = [(t, c) for t, o, c in s.cmds
                   if o == target and t_in <= t <= t_out]
            flushes.append((t_out, target, sub))
    flushes.sort(key=lambda f: f[0])
    for t, user, cmds in flushes:
        keep = lines.setdefault(user, [])
        for _t, c in cmds:
            if user in skel_users and (c.startswith(" ") or
                                       (keep and keep[-1] == c)):
                continue
            keep.append(c)
        mtime[user] = t
    out = {}
    for user, keep in lines.items():
        n = SKEL_HISTFILESIZE if user in skel_users else \
            HISTFILESIZE.get(user, 500)
        out[user] = ("".join(c + "\n" for c in keep[-n:]), mtime[user])
    return out
