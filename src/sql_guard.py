"""SQL guard for sql.execute (spec section 6): a sqlglot allowlist classifier, plus a SQLite authorizer that
denies DDL/ATTACH/PRAGMA/forbidden functions at prepare time and records which columns a SELECT reads."""
import logging
import sqlite3
from dataclasses import dataclass
from typing import Any, List, Optional, Set, Tuple

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.simplify import simplify

logging.getLogger("sqlglot").setLevel(logging.ERROR)  # silence the Command-fallback warning

FORBIDDEN_FUNCTIONS = frozenset({"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"})
_NONDETERMINISTIC_FUNCTIONS = frozenset({"random", "randomblob", "changes", "last_insert_rowid", "total_changes"})
_NOW_TIME_FUNCTIONS = frozenset({"date", "time", "datetime", "julianday", "strftime", "unixepoch"})
_ROOT_KINDS = {exp.Select: "select", exp.Insert: "insert", exp.Update: "update", exp.Delete: "delete"}
_ROWID_NAMES = {"rowid", "oid", "_rowid_"}


@dataclass(frozen=True)
class SqlVerdict:
    kind: str  # select | insert | update | delete | invalid
    table: Optional[exp.Table]
    where: Optional[exp.Expression]  # the WHERE condition (without the WHERE keyword)
    reasons: Tuple[str, ...]
    with_clause: Optional[exp.Expression] = None  # a leading WITH, which the before-image query must repeat


def _invalid(reason: str) -> SqlVerdict:
    return SqlVerdict("invalid", None, None, (reason,))


def _target_table(stmt: exp.Expression) -> Optional[exp.Table]:
    target = stmt.this
    if isinstance(target, exp.Schema):  # INSERT INTO users (cols...) VALUES ...
        target = target.this
    return target if isinstance(target, exp.Table) else None


def _has_nondeterministic_function(where: exp.Expression) -> bool:
    for node in where.walk():
        if isinstance(node, (exp.Rand, exp.CurrentTimestamp, exp.CurrentDate, exp.CurrentTime)):
            return True
        if isinstance(node, exp.Date) and node.args.get("this") is None:
            return True
        if isinstance(node, exp.Anonymous):
            name = node.name.lower()
            if name in _NONDETERMINISTIC_FUNCTIONS:
                return True
            if name in _NOW_TIME_FUNCTIONS and (
                not node.expressions
                or any(isinstance(a, exp.Literal) and a.is_string and a.this.lower() == "now" for a in node.expressions)
            ):
                return True
    return False


def classify_sql(sql: str) -> SqlVerdict:
    """Fails closed: only a single SELECT/INSERT/UPDATE/DELETE passes the allowlist; everything else is invalid."""
    try:
        stmts = [s for s in sqlglot.parse(sql, read="sqlite") if s is not None]
    except SqlglotError:  # ParseError, TokenError
        return _invalid("sql_parse_failed")
    if not stmts:
        return _invalid("sql_parse_failed")
    if len(stmts) > 1:
        return _invalid("sql_multi_statement")
    stmt = stmts[0]
    kind = _ROOT_KINDS.get(type(stmt))  # exact type: Command, Pragma, Create, Drop, NullSafeNEQ... all miss
    if kind is None:
        return _invalid("sql_statement_forbidden")

    reasons: List[str] = []
    if kind in ("update", "delete") and (
            stmt.args.get("from_") or stmt.args.get("order") or stmt.args.get("limit")):
        reasons.append("sql_statement_forbidden")
    if kind == "insert":
        conflict = stmt.args.get("conflict")
        if stmt.args.get("alternative") == "REPLACE" or (conflict and conflict.args.get("expressions")):
            reasons.append("sql_upsert_forbidden")
    if kind != "select" and stmt.args.get("returning"):
        reasons.append("sql_returning_forbidden")  # only SELECT may return data: keeps column taint complete
    if any(p.sql() == "?" for p in stmt.find_all(exp.Placeholder)):
        reasons.append("sql_positional_params")
    where_node = stmt.args.get("where")
    where = where_node.this if where_node is not None else None
    if ({f.name.lower() for f in stmt.find_all(exp.Anonymous)} & FORBIDDEN_FUNCTIONS
            or (kind in ("update", "delete") and where is not None and _has_nondeterministic_function(where))):
        reasons.append("sql_function_forbidden")

    if kind in ("update", "delete"):
        simplified = simplify(where.copy()) if where is not None else None
        if where is None or simplified.find(exp.Column) is None:  # no column reference means nothing bounds the rows
            reasons.append("sql_unbounded_write")
    return SqlVerdict(kind, _target_table(stmt), where, tuple(reasons), stmt.args.get("with_"))


def derive_before_image_sql(verdict: SqlVerdict) -> str:
    """`SELECT rowid AS __rowid__, * FROM <table> WHERE <where>` for a bounded UPDATE/DELETE. Named params stay intact."""
    if verdict.kind not in ("update", "delete") or verdict.table is None or verdict.where is None:
        raise ValueError("before-image needs a bounded UPDATE or DELETE")
    query = exp.select(exp.column("rowid").as_("__rowid__"), exp.Star()).from_(verdict.table.copy()).where(verdict.where.copy())
    if verdict.with_clause is not None:
        query.set("with_", verdict.with_clause.copy())
    return query.sql(dialect="sqlite")


def _action_codes(prefixes: Tuple[str, ...]) -> Set[int]:
    return {getattr(sqlite3, n) for n in dir(sqlite3) if n.startswith(prefixes)}


_DENIED_ACTIONS = (
    {sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH, sqlite3.SQLITE_PRAGMA, sqlite3.SQLITE_ALTER_TABLE}
    | _action_codes(("SQLITE_CREATE_", "SQLITE_DROP_"))  # includes TEMP_*, TRIGGER, VIEW and VTABLE
)


class SqlAuthorizer:
    """`conn.set_authorizer(SqlAuthorizer())`. Attach it AFTER Airlock's own setup statements on that connection.

    Reads are recorded only while `recording` is set, so Airlock's own derived queries (before-image, MAX(rowid))
    never end up in a statement's `columns_read`.
    """

    def __init__(self) -> None:
        self.recording = False
        self.reads: List[Tuple[str, str]] = []

    def __call__(self, action: int, arg1: Any, arg2: Any, dbname: Any, source: Any) -> int:
        if action in _DENIED_ACTIONS:
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in FORBIDDEN_FUNCTIONS:
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_READ and self.recording:
            self.reads.append((arg1, arg2))
        return sqlite3.SQLITE_OK

    def start_recording(self) -> None:
        self.reads = []
        self.recording = True

    def stop_recording(self) -> List[Tuple[str, str]]:
        self.recording = False
        return list(self.reads)


def sql_authorizer(conn: sqlite3.Connection) -> SqlAuthorizer:
    """Install a fresh authorizer on `conn` (a target database connection, never airlock.db) and return it."""
    authorizer = SqlAuthorizer()
    conn.set_authorizer(authorizer)
    return authorizer


def columns_read(reads: List[Tuple[str, str]]) -> List[str]:
    """Sorted, de-duplicated "table.column" for the recorded reads, leaving out reads that carry no text:
    an empty column name (COUNT(*)) and rowid/oid/_rowid_."""
    return sorted({f"{t}.{c}" for t, c in reads if c and c.lower() not in _ROWID_NAMES})
