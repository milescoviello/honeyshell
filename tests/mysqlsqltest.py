#!/usr/bin/env python3
"""The mysql client runs real SQL, fails the way MariaDB 11.8 fails, and validates names.

Most SQL was ERROR 1064 -- ORDER BY, LIMIT, LIKE, GROUP BY, DISTINCT, JOIN,
IN, CONCAT and every write (F113); errors lacked the batch client's echo
and "at line N" and quoted the head of the statement (F114); and a
database that does not exist answered queries, @@version_comment said
"Debian 13", and root's account and grants were not Debian's (F115).
Expected values are hp-test's MariaDB 11.8 (the version string aside:
this box's package is 11.8.9, as the guest's), with the server started for the occasion.
"""

# Allow direct execution from any working directory.
import sys as _suite_sys
from pathlib import Path as _suite_path
_suite_root = _suite_path(__file__).resolve().parent.parent
for _suite_dir in (_suite_root / "data", _suite_root / "lib", _suite_root):
    _suite_sys.path.insert(0, str(_suite_dir))

import os
import sys

os.environ.setdefault("HONEY_PERSONA", "default")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fakeshell as F                                           # noqa: E402

PASS = FAIL = 0
FAILS = []

# The rows come from the WordPress module, which the public emulator does
# not ship: its tables are WordPress's schema with nothing in them, so the
# checks that read a row (or need rows to make a join run away) are
# asked only where the site is.
SITE = getattr(F, "wordpress", None) is not None


def eq(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
    else:
        FAIL += 1
        FAILS.append("%s: got %r want %r" % (name, got, want))


s = F.Shell(F.VFS(), peer="198.51.100.73")
s.exec_mode = True


def both(cmd):
    del s._err[:]
    out = s.run(cmd)
    return out, "".join(s._err)


def echo(stmt, code, state, msg, line=1):
    return ("--------------\n%s\n--------------\n\nERROR %d (%s) at line %d: "
            "%s\n" % (stmt, code, state, line, msg))


SYNTAX = ("You have an error in your SQL syntax; check the manual that "
          "corresponds to your MariaDB server version for the right syntax "
          "to use near '%s' at line 1")
DB = "mysql -u root p2p_dist -e "

# --- F114: the batch client's error shape -------------------------------
eq("a syntax error", both("mysql -u root -e 'SELECT FROM x'; echo rc=$?"),
   ("rc=1\n", echo("SELECT FROM x", 1064, "42000", SYNTAX % "FROM x")))
eq("the first error stops the rest",
   both("mysql -u root -e 'select 1; select nope; select 2'; echo rc=$?"),
   ("1\n1\nrc=1\n", echo("select nope", 1054, "42S22",
                         "Unknown column 'nope' in 'SELECT'")))
eq("...at the line it started on, from stdin",
   both("printf 'select 1;\\nselect 2;\\nselect bad syntax here;\\n"
        "select 3;\\n' | mysql -u root; echo rc=$?"),
   ("1\n1\n2\n2\nrc=1\n", echo("select bad syntax here", 1064, "42000",
                               SYNTAX % "here", line=3)))
eq("the clause names are 11.8's",
   both("mysql -u root -e 'select a from (select 1 as a) t where b=1'")[1]
   .splitlines()[-1].split(": ", 1)[1], "Unknown column 'b' in 'WHERE'")
eq("...ORDER BY", both("mysql -u root -e 'select 1 order by zz'")[1]
   .splitlines()[-1].split(": ", 1)[1], "Unknown column 'zz' in 'ORDER BY'")

# --- F115: names are validated, and the server is Debian's --------------
eq("an unknown database at connect",
   both("mysql -u root nosuchdb -e 'select 1'; echo rc=$?"),
   ("rc=1\n", "ERROR 1049 (42000): Unknown database 'nosuchdb'\n"))
eq("...and through use, without an echo",
   both("mysql -u root -e 'use nosuchdb'; echo rc=$?"),
   ("rc=1\n", "ERROR 1049 (42000) at line 1: Unknown database 'nosuchdb'\n"))
eq("a table in a database that is not there",
   both("mysql -u root -e 'select * from nosuchdb.wp_options'")[1]
   .splitlines()[-1], "ERROR 1146 (42S02) at line 1: Table "
   "'nosuchdb.wp_options' doesn't exist")
eq("@@version_comment and version()",
   s.run("mysql -u root -N -e 'select @@version_comment, version()'"),
   "-- Please help get to 10k stars at https://github.com/MariaDB/Server\t"
   "11.8.9-MariaDB-0+deb13u1 from Debian\n")
eq("root's grants", s.run("mysql -u root -N -e 'show grants'"),
   "GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` IDENTIFIED VIA "
   "mysql_native_password USING 'invalid' OR unix_socket WITH GRANT OPTION\n"
   "GRANT PROXY ON ``@`%` TO `root`@`localhost` WITH GRANT OPTION\n")
eq("mysql.user has authentication_string, headed as the view names it",
   s.run("mysql -u root -e 'select user,host,plugin,authentication_string,"
         "password from mysql.user'").splitlines()[:3],
   ["User\tHost\tplugin\tauthentication_string\tPassword",
    "mariadb.sys\tlocalhost\tmysql_native_password\t\t",
    "root\tlocalhost\tmysql_native_password\tinvalid\tinvalid"])
eq("no MySQL password warning", "Using a password" in both(
    "mysql -u root -pxx -e 'select 1' >/dev/null")[1], False)

# --- F113: real SQL on the application's tables -------------------------
eq("ORDER BY and LIMIT", s.run(DB + '"SELECT ID FROM wp_posts ORDER BY ID '
                               'DESC LIMIT 2"').split()[1:],
   [str(x) for x in sorted((int(r[0]) for r in s._wp_rows("posts")[1]),
                           reverse=True)[:2]])
if SITE:
    eq("LIKE, with MariaDB's double-quoted strings", s.run(
        DB + "'SELECT option_name FROM wp_options WHERE option_name LIKE "
        "\"site%\"'"), "option_name\nsiteurl\n")
if SITE:
    eq("DISTINCT and GROUP BY", s.run(
        DB + "'SELECT post_type, COUNT(*) FROM wp_posts GROUP BY post_type'"),
       "post_type\tCOUNT(*)\npost\t%d\n" % len(s._wp_rows("posts")[1]))
eq("a JOIN", s.run(DB + "'SELECT COUNT(*) AS n FROM wp_posts p JOIN "
                   "wp_term_relationships r ON p.ID=r.object_id'").split(),
   ["n", str(len(s._wp_rows("posts")[1]))])
eq("CONCAT ... AS", s.run(DB + "\"SELECT CONCAT(user_login,'|',ID) AS who "
                          "FROM wp_users WHERE ID=1\"").split("\n")[0], "who")
eq("headings are as typed, literals by their content",
   s.run("mysql -u root -e \"select 'it\\'s', \\\"dq\\\", concat('a',NULL), "
         "7/2, 7 div 2, 'A'='a'\""),
   "it's\tdq\tconcat('a',NULL)\t7/2\t7 div 2\t'A'='a'\n"
   "it's\tdq\tNULL\t3.5000\t3\t1\n")
eq("INSERT is there for the next client",
   s.run(DB + "\"INSERT INTO wp_options (option_name,option_value,autoload) "
         "VALUES ('zzq_probe','1','no')\"; " + DB + "\"SELECT COUNT(*) FROM "
         "wp_options WHERE option_name='zzq_probe'\""), "COUNT(*)\n1\n")
if SITE:
    eq("UPDATE changes it", s.run(
        DB + "\"UPDATE wp_options SET option_value='http://e.example/' WHERE "
        "option_name='siteurl'; SELECT ROW_COUNT()\"; " + DB + "\"SELECT "
        "option_value FROM wp_options WHERE option_name='siteurl'\""),
       "ROW_COUNT()\n1\noption_value\nhttp://e.example/\n")
eq("...and mysqldump sees what mysql wrote",
   "'zzq_probe'" in s.run("mysqldump -u root p2p_dist wp_options"), True)
eq("DELETE removes it", s.run(
    DB + "\"DELETE FROM wp_options WHERE option_name='zzq_probe'\"; " + DB
    + "\"SELECT COUNT(*) FROM wp_options WHERE option_name='zzq_probe'\""),
   "COUNT(*)\n0\n")
eq("no database selected", both("mysql -u root -e 'select * from wp_posts'")
   [1].splitlines()[-1], "ERROR 1046 (3D000) at line 1: No database "
   "selected")
eq("the other tables have WordPress's schema",
   s.run(DB + "'describe wp_usermeta'").split("\n")[1].split("\t")[:2],
   ["umeta_id", "bigint(20) unsigned"])
if SITE:
    eq("...and the rows a site has", s.run(
        DB + "\"select meta_value from wp_usermeta where user_id=1 and "
        "meta_key='wp_capabilities'\""),
       'meta_value\na:1:{s:13:"administrator";b:1;}\n')
if SITE:
    eq("mysqldump: integers bare, the sandbox line first",
       (s.run("mysqldump -u root p2p_dist wp_terms").splitlines()[0],
        "(1,'Uncategorized','uncategorized',0)" in s.run(
            "mysqldump -u root p2p_dist wp_terms")),
       ("/*M!999999\\- enable the sandbox mode */ ", True))
eq("a missing table in mysqldump", both(
    "mysqldump -u root p2p_dist nosuch >/dev/null; echo rc=$?"),
   ("rc=6\n", 'mysqldump: Couldn\'t find table: "nosuch"\n'))

# --- the engine stays inside the box --------------------------------------
eq("ATTACH is refused", both(DB + "\"attach database '/etc/passwd' as x\"; "
                             "echo rc=$?")[0], "rc=1\n")
eq("so is PRAGMA", both(DB + "'pragma table_info(wp_users)'; echo rc=$?")[0],
   "rc=1\n")
out, err = both(DB + "'select count(*) from wp_usermeta a, wp_usermeta b, "
                "wp_usermeta c, wp_usermeta d, wp_usermeta e'; echo rc=$?")
if SITE:
    eq("a runaway join is stopped, not run", (out, "interrupted" in err),
       ("rc=1\n", True))

print("   mysqlsql: %d/%d" % (PASS, PASS + FAIL))
for f in FAILS:
    print("FAIL", f)
sys.exit(1 if FAIL else 0)
