"""The WordPress database as a real SQL engine (F113).

The mysql client answered a dozen anchored patterns and ERROR 1064 for the
rest, so ORDER BY, LIMIT, LIKE, GROUP BY, DISTINCT, JOIN, IN, CONCAT and
every INSERT, UPDATE and DELETE were syntax errors from a server that had
just answered SHOW TABLES. The tables now live in an in-memory sqlite3
database, one per source filesystem, built from the same rows the site
renders, and statements are translated from MariaDB's dialect where the two
differ. Writes stay: an UPDATE is there for the next mysql process, as it
is on a real server.

sqlite is sandboxed. The authorizer refuses ATTACH, DETACH and PRAGMA (the
only ways out to the host's files), extensions are never enabled, a
progress handler stops any statement after a fixed amount of work, and
lengths are capped.
"""

import hashlib
import re
import sqlite3
import time

#: sqlite VM steps one statement may take: a full scan of every table
#: here is a few thousand; a five-way cross join of them is not.
MAX_STEPS = 2000000
_STEP_EVERY = 1000

_DENY = frozenset((sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH,
                   sqlite3.SQLITE_PRAGMA))


class SqlError(Exception):
    """A MariaDB error: code, SQLSTATE, message."""

    def __init__(self, code, state, msg):
        Exception.__init__(self, msg)
        self.code, self.state, self.msg = code, state, msg


def _affinity(mtype):
    t = mtype.lower()
    if re.match(r"(tiny|small|medium|big)?int", t):
        return "INTEGER"
    if t.startswith(("float", "double", "decimal")):
        return "REAL"
    return "TEXT COLLATE NOCASE"


def _md5(v):
    return None if v is None else hashlib.md5(str(v).encode()).hexdigest()


def _sha1(v):
    return None if v is None else hashlib.sha1(str(v).encode()).hexdigest()


def _sha2(v, bits=256):
    if v is None:
        return None
    fn = {224: hashlib.sha224, 256: hashlib.sha256, 0: hashlib.sha256,
          384: hashlib.sha384, 512: hashlib.sha512}.get(int(bits or 0))
    return fn(str(v).encode()).hexdigest() if fn else None


def _concat(*a):
    if any(x is None for x in a):
        return None
    return "".join(_text(x) for x in a)


def _concat_ws(sep, *a):
    if sep is None:
        return None
    return _text(sep).join(_text(x) for x in a if x is not None)


def _text(v):
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _if(c, a, b):
    return a if c else b


def _find_in_set(s, lst):
    if s is None or lst is None:
        return None
    parts = str(lst).split(",")
    return parts.index(str(s)) + 1 if str(s) in parts else 0


def _locate(sub, s, pos=1):
    if sub is None or s is None:
        return None
    return str(s).lower().find(str(sub).lower(), max(0, int(pos) - 1)) + 1


class WPSql(object):
    def __init__(self, tables, user, database, version, wall):
        """tables: {name: (columns, rows)} where columns are the
        _WP_COLUMNS tuples (name, type, null, key, default, extra)."""
        self.db = db = sqlite3.connect(":memory:", check_same_thread=False)
        db.set_authorizer(self._auth)
        for lim, val in ((getattr(sqlite3, "SQLITE_LIMIT_LENGTH", None),
                          1 << 22),
                         (getattr(sqlite3, "SQLITE_LIMIT_SQL_LENGTH", None),
                          1 << 18),
                         (getattr(sqlite3, "SQLITE_LIMIT_ATTACHED", None), 0)):
            if lim is not None:
                try:
                    db.setlimit(lim, val)
                except Exception:                          # noqa: BLE001
                    pass
        self._steps = 0

        def progress():
            self._steps += _STEP_EVERY
            return 1 if self._steps > MAX_STEPS else 0
        db.set_progress_handler(progress, _STEP_EVERY)
        self.wall = wall
        for name, fn, n in (
                ("CONCAT", _concat, -1), ("CONCAT_WS", _concat_ws, -1),
                ("MD5", _md5, 1), ("SHA1", _sha1, 1), ("SHA", _sha1, 1),
                ("SHA2", _sha2, 2), ("IF", _if, 3),
                ("MOD", lambda a, b: None if a is None or not b else a % b,
                 2),
                ("FIND_IN_SET", _find_in_set, 2), ("LOCATE", _locate, -1),
                ("LCASE", lambda v: None if v is None else str(v).lower(), 1),
                ("UCASE", lambda v: None if v is None else str(v).upper(), 1),
                ("LEFT", lambda s, n: None if s is None else str(s)[:int(n)],
                 2),
                ("RIGHT", lambda s, n: None if s is None else (
                    str(s)[-int(n):] if int(n) else ""), 2),
                ("CHAR_LENGTH", lambda s: None if s is None else len(str(s)),
                 1),
                ("NOW", lambda: self._now(), 0),
                ("SYSDATE", lambda: self._now(), 0),
                ("CURDATE", lambda: self._now()[:10], 0),
                ("CURTIME", lambda: self._now()[11:], 0),
                ("UNIX_TIMESTAMP", lambda *a: int(self.wall()) if not a else
                 _unix(a[0]), -1),
                ("FROM_UNIXTIME", lambda t: None if t is None else
                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(
                     float(t))), 1),
                ("DATABASE", lambda: database(), 0),
                ("SCHEMA", lambda: database(), 0),
                ("USER", lambda: user(), 0),
                ("CURRENT_USER", lambda: user(), 0),
                ("SESSION_USER", lambda: user(), 0),
                ("SYSTEM_USER", lambda: user(), 0),
                ("VERSION", lambda: version, 0),
                ("LAST_INSERT_ID", lambda: self._last_id, 0),
                ("ROW_COUNT", lambda: self._row_count, 0),
                ("FOUND_ROWS", lambda: self._found, 0)):
            db.create_function(name, n, fn, deterministic=False)
        self._last_id = 0
        self._row_count = -1
        self._found = 0
        self.columns = {}
        for name, (cols, rows) in tables.items():
            defs = []
            for c in cols:
                cname, ctype, cnull, ckey, cdef, cextra = c
                if "auto_increment" in (cextra or ""):
                    d = "`%s` INTEGER PRIMARY KEY" % cname
                else:
                    d = "`%s` %s" % (cname, _affinity(ctype))
                    if cnull == "NO":
                        d += " NOT NULL"
                    if cdef is not None:
                        d += " DEFAULT %s" % _lit(cdef)
                defs.append(d)
            db.execute("CREATE TABLE `%s` (%s)" % (name, ", ".join(defs)))
            if rows:
                db.executemany("INSERT INTO `%s` VALUES (%s)" % (
                    name, ",".join("?" * len(cols))), [
                    [_coerce(v, c[1]) for v, c in zip(r, cols)]
                    for r in rows])
            self.columns[name] = list(cols)
        db.commit()

    def _now(self):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.wall()))

    @staticmethod
    def _auth(action, a1, a2, dbname, trigger):
        if action in _DENY:
            return sqlite3.SQLITE_DENY
        if dbname not in (None, "main", "temp"):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def tables(self):
        return [r[0] for r in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]

    def run(self, mysql_sql, dbname):
        """(cols, rows) for a query, (None, affected) for a write."""
        sql = translate(mysql_sql)
        self._steps = 0
        try:
            cur = self.db.execute(sql)
            if cur.description is None:
                self.db.commit()
                n = cur.rowcount if cur.rowcount is not None else 0
                self._row_count = n
                if sql.lstrip()[:6].upper() in ("INSERT", "REPLAC") and \
                        cur.lastrowid:
                    # The FIRST id a multi-row insert generated, as
                    # LAST_INSERT_ID() reports it (hp-test: 1 for two rows).
                    self._last_id = cur.lastrowid - max(0, n - 1)
                return None, n
            cols = [d[0] for d in cur.description]
            rows = [list(r) for r in cur.fetchall()]
            self._found = len(rows)
            self._row_count = -1
            return cols, rows
        except sqlite3.IntegrityError as exc:
            self.db.rollback()
            m = str(exc)
            if "UNIQUE" in m or "PRIMARY" in m:
                raise SqlError(1062, "23000", "Duplicate entry for key "
                               "'PRIMARY'")
            if "NOT NULL" in m:
                col = m.rsplit(".", 1)[-1]
                raise SqlError(1364, "HY000", "Field '%s' doesn't have a "
                               "default value" % col)
            raise SqlError(1452, "23000", m)
        except sqlite3.DatabaseError as exc:
            self.db.rollback()
            raise _map_error(str(exc), mysql_sql, dbname)


_SCRATCH = []


def check_syntax(mysql_sql, dbname):
    """Raise the 1064 a statement earns before any name is looked up.

    MariaDB parses first: `SELECT FROM x` is a syntax error even with no
    database selected (hp-test). sqlite reports syntax before it resolves
    names too, so compiling against an empty database tells the two
    apart: a syntax error, or merely a table that is not there."""
    if not _SCRATCH:
        db = sqlite3.connect(":memory:", check_same_thread=False)
        db.set_authorizer(WPSql._auth)
        _SCRATCH.append(db)
    sql = translate(mysql_sql)
    try:
        _SCRATCH[0].execute("EXPLAIN " + sql)
    except sqlite3.DatabaseError as exc:
        msg = str(exc)
        if "syntax error" in msg or "incomplete input" in msg:
            raise _map_error(msg, mysql_sql, dbname)


def _unix(v):
    try:
        return int(time.mktime(time.strptime(str(v)[:19],
                                             "%Y-%m-%d %H:%M:%S")))
    except ValueError:
        try:
            return int(time.mktime(time.strptime(str(v)[:10], "%Y-%m-%d")))
        except ValueError:
            return 0


def _lit(v):
    if isinstance(v, (int, float)):
        return str(v)
    return "'%s'" % str(v).replace("'", "''")


def _coerce(v, mtype):
    if v is None:
        return None
    if _affinity(mtype) == "INTEGER":
        try:
            return int(v)
        except (TypeError, ValueError):
            return v
    return v


def _map_error(msg, sql, dbname):
    m = re.match(r"no such table: (?:main\.)?(\S+)", msg)
    if m:
        return SqlError(1146, "42S02", "Table '%s.%s' doesn't exist"
                        % (dbname, m.group(1)))
    m = re.match(r"no such column: (\S+)", msg)
    if m:
        col = m.group(1)
        # The clause as MariaDB 11.8 names it (hp-test): 'SELECT',
        # 'WHERE', 'ORDER BY' -- not the 'field list' of older servers.
        low = sql.lower()
        clause = {"update": "SET", "insert": "INSERT INTO",
                  "replac": "INSERT INTO", "delete": "WHERE"}.get(
            low.lstrip()[:6], "SELECT")
        pos = low.find(col.lower().split(".")[-1])
        for kw, name in ((" where ", "WHERE"), (" order by ", "ORDER BY"),
                         (" group by ", "GROUP BY"), (" on ", "ON"),
                         (" having ", "HAVING")):
            k = low.find(kw)
            if 0 <= k < pos:
                clause = name
        return SqlError(1054, "42S22", "Unknown column '%s' in '%s'"
                        % (col, clause))
    m = re.match(r'near "(.*?)": syntax error', msg, re.S)
    if m or "incomplete input" in msg or "syntax error" in msg:
        tok = m.group(1) if m else ""
        k = _find_token(sql, tok) if tok else len(sql)
        return syntax_error(sql, k)
    if "interrupted" in msg:
        return SqlError(1317, "70100", "Query execution was interrupted")
    if "not authorized" in msg:
        return SqlError(1044, "42000", "Access denied for user to database")
    if re.match(r"no such function: (\S+)", msg):
        fn = re.match(r"no such function: (\S+)", msg).group(1)
        return SqlError(1305, "42000", "FUNCTION %s.%s does not exist"
                        % (dbname, fn.lower()))
    if "already exists" in msg:
        t = re.search(r"table (\S+) already exists", msg)
        return SqlError(1050, "42S01", "Table '%s' already exists"
                        % (t.group(1).strip("`") if t else ""))
    return syntax_error(sql, len(sql))


def _find_token(sql, tok):
    """Where sqlite gave up, in the statement as typed."""
    m = re.search(r"(?<![\w])" + re.escape(tok) + r"(?![\w])", sql, re.I)
    return m.start() if m else sql.lower().find(tok.lower())


def syntax_error(sql, at):
    """ERROR 1064 with MariaDB's marker: the text from where parsing stopped,
    80 characters of it, as the server quotes it."""
    near = sql[max(0, at):].strip()
    return SqlError(1064, "42000", "You have an error in your SQL syntax; "
                    "check the manual that corresponds to your MariaDB "
                    "server version for the right syntax to use near '%s' "
                    "at line 1" % near[:80])


def _outside_strings(s, fn):
    """fn applied to the parts of s that are not '...' literals."""
    parts = re.split(r"('(?:[^']|'')*')", s)
    return "".join(p if i % 2 else fn(p) for i, p in enumerate(parts))


def translate(sql):
    """MariaDB's dialect to sqlite's, where they differ.

    Double-quoted strings are strings in MariaDB's default sql_mode (no
    ANSI_QUOTES), and its string literals take backslash escapes; both
    become sqlite single-quoted literals. GROUP_CONCAT's SEPARATOR is
    sqlite's second argument. The rest -- backticks, LIMIT a,b, LIKE's
    case-insensitivity under the tables' NOCASE collation -- is the same.
    """
    out = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in "'\"":
            j = i + 1
            buf = []
            while j < n:
                d = sql[j]
                if d == "\\" and j + 1 < n:
                    buf.append({"n": "\n", "t": "\t", "0": "\0", "r": "\r"}
                               .get(sql[j + 1], sql[j + 1]))
                    j += 2
                    continue
                if d == c:
                    if j + 1 < n and sql[j + 1] == c:
                        buf.append(c)
                        j += 2
                        continue
                    break
                buf.append(d)
                j += 1
            lit = "'" + "".join(buf).replace("'", "''") + "'"
            # MariaDB compares strings under a case-insensitive collation
            # even when neither side is a column ('a' = 'A' is 1, hp-test);
            # sqlite's literals are BINARY. Not after AS: that is an alias.
            if not re.search(r"(?i)\bas\s*$", "".join(out[-8:])):
                lit += " COLLATE NOCASE"
            out.append(lit)
            i = j + 1
            continue
        if c == "`":
            j = sql.find("`", i + 1)
            j = n - 1 if j < 0 else j
            out.append(sql[i:j + 1])
            i = j + 1
            continue
        out.append(c)
        i += 1
    s = "".join(out)
    # `/` is always real division in MariaDB (DIV is the integer one);
    # sqlite divides integers as integers, so 7/2 was 3.
    s = _outside_strings(s, lambda part: re.sub(
        r"(?<![/*])/(?![/*])", "*1.0/", part))
    s = re.sub(r"(?i)\bDIV\b", "/", s)
    s = _outside_strings(s, lambda part: re.sub(r"(?i)\s+MOD\s+", " % ",
                                                part))
    s = re.sub(r"(?i)\bSQL_CALC_FOUND_ROWS\b", "", s)
    s = re.sub(r"(?i)\bseparator\s+('(?:[^']|'')*')\s*\)", r", \1)", s)
    s = re.sub(r"(?i)\bgroup_concat\s*\(\s*distinct\b", "group_concat("
               "DISTINCT ", s)
    return s
