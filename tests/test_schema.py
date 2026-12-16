import sqlite3

import pytest

from src.schema import TABLES, connect, seed_demo_policies


def test_all_five_tables_exist_and_second_connect_is_a_noop(tmp_path):
    path = str(tmp_path / "airlock.db")
    conn = connect(path)
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert set(TABLES) <= names and len(TABLES) == 5
    conn.execute("INSERT INTO environment_freezes (environment, starts_at, ends_at, reason, created_by)"
                 " VALUES ('prod', 1, 2, 'r', 'me')")
    conn.close()
    again = connect(path)  # idempotent: no error, data kept
    assert again.execute("SELECT COUNT(*) FROM environment_freezes").fetchone()[0] == 1
    assert again.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert again.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def _ledger_row(conn, step_key="sk1", **over):
    row = dict(run_id="r", step=1, tool="t", args_json="{}", step_key=step_key, environment="prod", effect="read",
               decision="allow", status="dispatched", created_at=1, updated_at=1)
    row.update(over)
    conn.execute(f"INSERT INTO run_ledger ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})", tuple(row.values()))


def _approval(conn, step_key="sk1", status="pending"):
    conn.execute(
        "INSERT INTO approval_queue (run_id, step, step_key, tool, args_json, args_hash, reason_codes, status,"
        " requested_at, expires_at) VALUES ('r', 1, ?, 't', '{}', 'h', '[]', ?, 1, 2)", (step_key, status))


def test_ux_approval_open_rejects_a_second_open_approval_for_one_step_key(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    _ledger_row(conn)
    _approval(conn, status="pending")
    with pytest.raises(sqlite3.IntegrityError):
        _approval(conn, status="pending")
    with pytest.raises(sqlite3.IntegrityError):
        _approval(conn, status="approved")  # 'pending' and 'approved' both count as open
    conn.execute("UPDATE approval_queue SET status = 'rejected'")
    _approval(conn, status="pending")  # a closed one no longer blocks


def test_ux_ledger_run_step_allows_denied_duplicates_only(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    _ledger_row(conn, "sk1")
    with pytest.raises(sqlite3.IntegrityError):
        _ledger_row(conn, "sk2")  # same (run, step), not denied
    _ledger_row(conn, "sk3", decision="deny", status="denied")
    _ledger_row(conn, "sk4", decision="deny", status="denied")  # denied rows are exempt


def test_check_constraints(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    with pytest.raises(sqlite3.IntegrityError):
        _ledger_row(conn, status="bogus")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO tool_policies (tool, effect, output_trust, updated_at) VALUES ('t', 'read', 'bogus', 1)")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO environment_freezes (environment, starts_at, ends_at, reason, created_by)"
                     " VALUES ('prod', 5, 5, 'r', 'me')")  # ends_at must be > starts_at
    with pytest.raises(sqlite3.IntegrityError):
        _ledger_row(conn, "sk9", step=-1)


def test_seed_policies_match_the_spec(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    seed_demo_policies(conn, 123)
    seed_demo_policies(conn, 124)  # idempotent
    rows = {r["tool"]: dict(r) for r in conn.execute("SELECT * FROM tool_policies")}
    assert set(rows) == {"sql.execute", "payments.refund", "tickets.read"}

    sql = rows["sql.execute"]
    assert (sql["effect"], sql["output_trust"], sql["max_calls_per_run"], sql["sql_max_rows"], sql["timeout_s"]) == (
        "write", "columns", 20, 50, 5)
    assert sql["trusted_columns"] == "users.id,users.plan,orders.id,orders.amount_cents"
    assert sql["auto_approve_max_cents"] is None and sql["auto_approve_run_max_cents"] is None

    refund = rows["payments.refund"]
    assert (refund["effect"], refund["output_trust"], refund["cost_arg"]) == ("irreversible", "trusted", "amount_cents")
    assert (refund["auto_approve_max_cents"], refund["auto_approve_run_max_cents"], refund["max_calls_per_run"]) == (
        10000, 10000, 5)
    assert (refund["dedup_fields"], refund["supports_idempotency_key"], refund["taint_action"]) == (
        "order_id,amount_cents", 1, "approve")

    tickets = rows["tickets.read"]
    assert (tickets["effect"], tickets["output_trust"], tickets["taint_action"], tickets["max_calls_per_run"]) == (
        "read", "untrusted", "allow", 50)
    assert all(r["updated_at"] == 124 and r["enabled"] == 1 and r["default_environment"] == "prod" for r in rows.values())
