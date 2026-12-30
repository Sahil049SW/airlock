"""Saga undos (spec section 9): what a step changed, so an operator can roll a run back.

SQL writes are undoable from before-images. Refunds (and any irreversible effect) cannot be undone, so they get a
`manual` row with operator instructions: that is why irreversible effects need gates *before* they run.
"""
import sqlite3
from typing import Any, Callable, Dict, List, Optional

from src.canonical import dump_json, load_json


def _q(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def prepare_undo(conn: sqlite3.Connection, *, run_id: str, step: int, step_key: str, tool: str, kind: str,
                 target: str, payload: Dict[str, Any], now: int) -> int:
    """Write the undo row as 'prepared' BEFORE the target commit, so it exists even if Airlock dies right after."""
    cur = conn.execute(
        "INSERT INTO saga_undos (run_id, step, step_key, tool, kind, target, payload_json, status, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 'prepared', ?)",
        (run_id, step, step_key, tool, kind, target, dump_json(payload), now),
    )
    return cur.lastrowid


def register_undos(conn: sqlite3.Connection, step_key: str) -> None:
    """The step succeeded: its prepared undos become rollback-able."""
    conn.execute("UPDATE saga_undos SET status = 'registered' WHERE step_key = ? AND status = 'prepared'", (step_key,))


def discard_undos(conn: sqlite3.Connection, step_key: str) -> None:
    """The step failed (nothing changed): its prepared undos are void."""
    conn.execute("UPDATE saga_undos SET status = 'discarded' WHERE step_key = ? AND status = 'prepared'", (step_key,))


def add_manual_undo(conn: sqlite3.Connection, *, run_id: str, step: int, step_key: str, tool: str, target: str,
                    payload: Dict[str, Any], now: int) -> None:
    conn.execute(
        "INSERT INTO saga_undos (run_id, step, step_key, tool, kind, target, payload_json, status, created_at)"
        " VALUES (?, ?, ?, ?, 'manual', ?, ?, 'manual_required', ?)",
        (run_id, step, step_key, tool, target, dump_json(payload), now),
    )


def _restore_rows(target: sqlite3.Connection, table: str, payload: Dict[str, Any]) -> None:
    columns, rows, op = payload["columns"], payload["rows"], payload["op"]
    if op == "delete":  # re-insert each deleted row, including its rowid, exactly as it was
        names = ", ".join(["rowid"] + [_q(c) for c in columns[1:]])
        sql = f"INSERT INTO {_q(table)} ({names}) VALUES ({', '.join('?' for _ in columns)})"
        for row in rows:
            cur = target.execute(sql, tuple(row))
            if cur.rowcount != 1:
                raise RuntimeError(f"restore of {table!r} rowid {row[0]} inserted {cur.rowcount} rows")
    elif op == "update":  # put the old column values back
        assignments = ", ".join(f"{_q(c)} = ?" for c in columns[1:])
        sql = f"UPDATE {_q(table)} SET {assignments} WHERE rowid = ?"
        for row in rows:
            cur = target.execute(sql, (*row[1:], row[0]))
            if cur.rowcount != 1:
                raise RuntimeError(f"restore of {table!r} rowid {row[0]} matched {cur.rowcount} rows")
    else:
        raise ValueError(f"unknown before-image op: {op!r}")


def _apply(target: sqlite3.Connection, undo: Dict[str, Any]) -> None:
    payload = load_json(undo["payload_json"])
    if undo["kind"] == "sql_restore_rows":
        _restore_rows(target, undo["target"], payload)
    elif undo["kind"] == "sql_delete_rows":
        rowids = payload["rowids"]
        cur = target.execute(f"DELETE FROM {_q(undo['target'])} WHERE rowid IN ({', '.join('?' for _ in rowids)})", rowids)
        if cur.rowcount != len(rowids):
            raise RuntimeError(f"restore of {undo['target']!r} rowids {rowids} deleted {cur.rowcount} rows")
    else:
        raise ValueError(f"cannot apply an undo of kind {undo['kind']!r}")


def rollback_run(conn: sqlite3.Connection, run_id: str, operator: str, now: int,
                 env_db: Callable[[str], Optional[str]]) -> List[Dict[str, Any]]:
    """Apply the run's `registered` undos in reverse step order (last in, first out), stopping at the first failure.

    Uses a target connection WITHOUT the agent authorizer (this is an operator action), and never checks freezes
    (a rollback restores the pre-freeze state). `manual` rows are left alone. Returns every undo row of the run in
    the order they were considered, with final statuses.
    """
    undos = [dict(r) for r in conn.execute(
        "SELECT u.*, l.environment FROM saga_undos u JOIN run_ledger l ON l.step_key = u.step_key"
        " WHERE u.run_id = ? ORDER BY u.step DESC, u.undo_id DESC", (run_id,))]
    stopped = False
    for undo in undos:
        if undo["status"] != "registered" or stopped:
            continue
        path = env_db(undo["environment"])
        target = sqlite3.connect(path, isolation_level=None) if path else None
        try:
            if target is None:
                raise ValueError(f"no database registered for environment {undo['environment']!r}")
            target.execute("BEGIN IMMEDIATE")
            try:
                _apply(target, undo)
                target.execute("COMMIT")
            except BaseException:
                target.execute("ROLLBACK")
                raise
            conn.execute("UPDATE saga_undos SET status = 'applied', applied_at = ?, error = NULL WHERE undo_id = ?",
                         (now, undo["undo_id"]))
            undo["status"] = "applied"
        except Exception as exc:  # stop at the first failure: later (earlier-step) undos may depend on this one
            conn.execute("UPDATE saga_undos SET status = 'failed', error = ? WHERE undo_id = ?",
                         (f"{operator}: {type(exc).__name__}: {exc}", undo["undo_id"]))
            undo["status"] = "failed"
            stopped = True
        finally:
            if target is not None:
                target.close()
    return [dict(r) for r in conn.execute(
        "SELECT * FROM saga_undos WHERE run_id = ? ORDER BY step DESC, undo_id DESC", (run_id,))]
