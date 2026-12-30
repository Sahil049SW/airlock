"""Tool implementations (spec sections 6.3 and 7)."""
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Protocol

import sqlglot
from sqlglot import exp

from src.fakes import FakePaymentsProvider, TicketStore, ToolError, ToolTimeout  # noqa: F401  (re-exported)
from src.sql_guard import classify_sql, columns_read, derive_before_image_sql, sql_authorizer

SELECT_ROW_LIMIT = 200
_RESERVED_PARAM_PREFIX = "__airlock_"


class Tool(Protocol):
    name: str

    def run(self, args: dict, *, idempotency_key: str, timeout_s: float) -> dict: ...


class BlastRadiusExceeded(Exception):
    """An UPDATE/DELETE would touch more rows than allowed. The target transaction has been rolled back."""

    def __init__(self, count: int):
        super().__init__(f"statement would affect {count} rows")
        self.count = count


@dataclass(frozen=True)
class SqlContext:
    """What SqlExecuteTool needs from the gateway beyond the Tool protocol.

    sql_max_rows       the blast-radius cap for UPDATE/DELETE (None = no cap)
    approved_row_count set by execute_approved when a human approved an sql_blast_radius escalation: the cap
                       becomes that row count, so a table that grew since the approval aborts the statement
    prepare_undo       called as prepare_undo(kind, target, payload) BEFORE the target commit, so the saga row exists
                       even if Airlock dies right after the commit
    environment        the environment the gateway decided; SqlExecuteTool connects only to this database
    """

    sql_max_rows: Optional[int] = None
    approved_row_count: Optional[int] = None
    prepare_undo: Optional[Callable[[str, str, dict], None]] = None
    environment: Optional[str] = None


class SqlExecuteTool:
    """sql.execute: runs one classified statement against the environment's database inside BEGIN IMMEDIATE,
    behind the SQLite authorizer. SELECTs report the columns they read; writes return only {"rowcount"}."""

    name = "sql.execute"
    needs_context = True

    def __init__(self, env_dbs: Dict[str, str]):
        self.env_dbs = dict(env_dbs)

    def _connect(self, environment: str, timeout_s: float) -> sqlite3.Connection:
        if environment not in self.env_dbs:
            raise ToolError(f"unknown environment: {environment!r}")
        # cached_statements=0: the authorizer fires at prepare time, so a cached statement would record no reads.
        return sqlite3.connect(self.env_dbs[environment], isolation_level=None, timeout=timeout_s, cached_statements=0)

    def run(self, args: dict, *, idempotency_key: str = "", timeout_s: float = 5.0,
            context: Optional[SqlContext] = None) -> dict:
        context = context or SqlContext()
        sql, params = args["sql"], args.get("params") or {}
        verdict = classify_sql(sql)
        if verdict.reasons:  # the gateway denies these first; refuse again here so the tool is safe on its own
            raise ToolError(f"statement rejected: {', '.join(verdict.reasons)}")

        conn = self._connect(context.environment, timeout_s)
        authorizer = sql_authorizer(conn)  # attached after connection setup, never on airlock.db
        try:
            conn.execute("BEGIN IMMEDIATE")  # holds the write lock: what we count is what we change
            try:
                if verdict.kind == "select":
                    return self._select(conn, authorizer, sql, params)
                table = verdict.table.sql(dialect="sqlite")
                if verdict.kind == "insert":
                    result = self._insert(conn, table, verdict.table.name, sql, params, context)
                else:
                    result = self._update_or_delete(conn, verdict, table, sql, params, context)
            except BaseException:
                self._rollback(conn)
                raise
            try:
                conn.execute("COMMIT")
            except sqlite3.Error as exc:  # we cannot tell whether the commit landed
                raise ToolTimeout(f"commit outcome unknown: {exc}") from exc
            return result
        except sqlite3.Error as exc:
            raise ToolError(str(exc)) from exc
        finally:
            conn.close()

    @staticmethod
    def _rollback(conn: sqlite3.Connection) -> None:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _select(self, conn, authorizer, sql: str, params: dict) -> dict:
        authorizer.start_recording()
        try:
            cur = conn.execute(sql, params)  # the authorizer reports every column read, at prepare time
        finally:
            reads = authorizer.stop_recording()
        fetched = cur.fetchmany(SELECT_ROW_LIMIT + 1)
        conn.execute("COMMIT")
        return {
            "rows": [list(r) for r in fetched[:SELECT_ROW_LIMIT]],
            "truncated": len(fetched) > SELECT_ROW_LIMIT,
            "columns_read": columns_read(reads),
        }

    def _update_or_delete(self, conn, verdict, table: str, sql: str, params: dict, context: SqlContext) -> dict:
        if any(str(k).startswith(_RESERVED_PARAM_PREFIX) for k in params):
            raise ToolError(f"params starting with {_RESERVED_PARAM_PREFIX!r} are reserved")
        cur = conn.execute(derive_before_image_sql(verdict), params)  # Airlock's own read: not recorded
        columns = [d[0] for d in cur.description]  # ["__rowid__", ...table columns]
        before = cur.fetchall()
        if not before:
            return {"rowcount": 0}
        total = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        limit = context.approved_row_count if context.approved_row_count is not None else context.sql_max_rows
        if limit is not None and len(before) > limit:
            raise BlastRadiusExceeded(len(before))
        if context.approved_row_count is None and total > 1 and len(before) == total:
            raise BlastRadiusExceeded(len(before))
        rewritten, rowid_params = _rewrite_write_sql(sql, [r[0] for r in before])
        cur = conn.execute(rewritten, {**params, **rowid_params})
        if cur.rowcount != len(before):
            raise ToolError(f"sql_rowcount_mismatch: expected {len(before)} rows, statement changed {cur.rowcount}")
        if context.prepare_undo:
            context.prepare_undo(
                "sql_restore_rows", verdict.table.name,
                {"op": verdict.kind, "columns": columns, "rows": [list(r) for r in before]},
            )
        return {"rowcount": cur.rowcount}

    def _insert(self, conn, table: str, name: str, sql: str, params: dict, context: SqlContext) -> dict:
        max_before = conn.execute(f"SELECT COALESCE(MAX(rowid), 0) FROM {table}").fetchone()[0]
        cur = conn.execute(sql, params)
        rowcount = cur.rowcount
        new_rowids: List[int] = [r[0] for r in conn.execute(f"SELECT rowid FROM {table} WHERE rowid > :m", {"m": max_before})]
        if context.prepare_undo and new_rowids:
            context.prepare_undo("sql_delete_rows", name, {"rowids": new_rowids})
        return {"rowcount": rowcount}


def _rewrite_write_sql(sql: str, rowids: List[int]) -> tuple[str, Dict[str, int]]:
    stmt = sqlglot.parse_one(sql, read="sqlite")
    if any(str(p.this or "").startswith(_RESERVED_PARAM_PREFIX) for p in stmt.find_all(exp.Placeholder)):
        raise ToolError(f"params starting with {_RESERVED_PARAM_PREFIX!r} are reserved")
    bindings = {f"{_RESERVED_PARAM_PREFIX}rowid_{i}": rowid for i, rowid in enumerate(rowids)}
    pred = exp.In(this=exp.column("rowid"),
                  expressions=[exp.Placeholder(this=name) for name in bindings])
    stmt.set("where", exp.Where(this=pred))
    return stmt.sql(dialect="sqlite"), bindings


class PaymentsRefundTool:
    name = "payments.refund"

    def __init__(self, provider: FakePaymentsProvider):
        self.provider = provider

    def run(self, args: dict, *, idempotency_key: str, timeout_s: float) -> dict:
        try:
            order_id, amount, reason = args["order_id"], args["amount_cents"], args["reason"]
        except KeyError as exc:
            raise ToolError(f"missing argument: {exc.args[0]}") from exc
        return self.provider.refund(order_id, amount, reason, idempotency_key=idempotency_key)


class TicketsReadTool:
    name = "tickets.read"

    def __init__(self, store: TicketStore):
        self.store = store

    def run(self, args: dict, *, idempotency_key: str, timeout_s: float) -> dict:
        ticket_id = args.get("ticket_id")
        if not isinstance(ticket_id, str):
            raise ToolError("ticket_id must be a string")
        return self.store.get(ticket_id)
