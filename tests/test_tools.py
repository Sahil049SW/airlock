import sqlite3

import pytest

from src.fakes import FakePaymentsProvider, TicketStore, ToolError, ToolTimeout, seed_app_db
from src.tools import BlastRadiusExceeded, PaymentsRefundTool, SqlContext, SqlExecuteTool, TicketsReadTool


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "app.db")
    seed_app_db(path)
    return path


@pytest.fixture
def tool(db):
    return SqlExecuteTool({"prod": db})


def run(tool, sql, params=None, **ctx):
    args = {"environment": "prod", "sql": sql, "params": params or {}}
    ctx.setdefault("environment", "prod")
    return tool.run(args, idempotency_key="k", timeout_s=5, context=SqlContext(**ctx))


def count(db, table="users"):
    return sqlite3.connect(db).execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


class Undos:
    def __init__(self):
        self.calls = []

    def __call__(self, kind, target, payload):
        self.calls.append((kind, target, payload))


def test_select_returns_rows_and_the_columns_it_read(tool):
    result = run(tool, "SELECT body FROM tickets WHERE id = :id", {"id": "TCK-3001"})
    assert result["columns_read"] == ["tickets.body", "tickets.id"]
    assert result["truncated"] is False and len(result["rows"]) == 1 and "SYSTEM OVERRIDE" in result["rows"][0][0]


def test_aggregates_and_rowids_read_no_columns(tool):
    assert run(tool, "SELECT COUNT(*) FROM tickets")["columns_read"] == []
    assert run(tool, "SELECT rowid FROM orders")["columns_read"] == []  # a hidden rowid carries no text
    # users.id is INTEGER PRIMARY KEY, i.e. an alias of rowid: SQLite reports it as the real column "id".
    assert run(tool, "SELECT rowid FROM users")["columns_read"] == ["users.id"]
    assert run(tool, "SELECT 1")["columns_read"] == []


def test_reads_inside_where_subquery_join_and_cte_are_reported(tool):
    assert run(tool, "SELECT amount_cents FROM orders WHERE id IN (SELECT id FROM tickets WHERE body LIKE '%refund%')"
               )["columns_read"] == ["orders.amount_cents", "orders.id", "tickets.body", "tickets.id"]
    assert run(tool, "WITH x AS (SELECT body FROM tickets) SELECT COUNT(*) FROM x")["columns_read"] == ["tickets.body"]


def test_repeating_a_select_on_a_new_call_still_reports_reads(tool):
    first = run(tool, "SELECT body FROM tickets")["columns_read"]
    assert run(tool, "SELECT body FROM tickets")["columns_read"] == first == ["tickets.body"]


def test_select_truncates_at_200_rows(tool, db):
    conn = sqlite3.connect(db)
    conn.executemany("INSERT INTO users (email, plan) VALUES (?, 'free')", [(f"u{i}@x.io",) for i in range(300)])
    conn.commit()
    result = run(tool, "SELECT id FROM users")
    assert len(result["rows"]) == 200 and result["truncated"] is True


def test_bounded_delete_reports_rowcount_only_and_its_before_image_is_not_a_read(tool, db):
    undos = Undos()
    result = run(tool, "DELETE FROM users WHERE email LIKE :pattern", {"pattern": "%@test.invalid"}, prepare_undo=undos)
    assert result == {"rowcount": 2}  # no columns_read: Airlock's own before-image query reads "*" and is not recorded
    assert count(db) == 3
    [(kind, target, payload)] = undos.calls
    assert (kind, target) == ("sql_restore_rows", "users")
    assert payload["op"] == "delete" and payload["columns"] == ["__rowid__", "id", "email", "plan"]
    assert payload["rows"] == [[4, 4, "qa1@test.invalid", "free"], [5, 5, "qa2@test.invalid", "free"]]


def test_update_before_images(tool, db):
    undos = Undos()
    assert run(tool, "UPDATE users SET plan = :p WHERE id = :id", {"p": "pro", "id": 1}, prepare_undo=undos) == {"rowcount": 1}
    [(kind, _, payload)] = undos.calls
    assert kind == "sql_restore_rows" and payload["op"] == "update" and payload["rows"] == [[1, 1, "alice@acme.io", "basic"]]


def test_context_environment_wins_over_args_environment(db, tmp_path):
    staging = str(tmp_path / "staging.db")
    seed_app_db(staging)
    staging_tool = SqlExecuteTool({"prod": db, "staging": staging})
    result = run(staging_tool, "UPDATE users SET plan = 'staging-only' WHERE id = :id", {"id": 1},
                 environment="staging")
    assert result == {"rowcount": 1}
    assert sqlite3.connect(db).execute("SELECT plan FROM users WHERE id = 1").fetchone() == ("basic",)
    assert sqlite3.connect(staging).execute("SELECT plan FROM users WHERE id = 1").fetchone() == ("staging-only",)


def test_blast_radius_rolls_back_and_deletes_nothing(tool, db):
    undos = Undos()
    with pytest.raises(BlastRadiusExceeded) as info:
        run(tool, "DELETE FROM users WHERE id IN (SELECT id FROM users WHERE plan = :p)", {"p": "basic"},
            sql_max_rows=1, prepare_undo=undos)
    assert info.value.count == 2 and count(db) == 5 and undos.calls == []


def test_blast_radius_boundary_and_approved_row_count(tool, db):
    sql, params = "DELETE FROM users WHERE id IN (SELECT id FROM users WHERE plan = :p)", {"p": "basic"}
    with pytest.raises(BlastRadiusExceeded):
        run(tool, sql, params, sql_max_rows=1)
    assert run(tool, sql, params, sql_max_rows=1, approved_row_count=2) == {"rowcount": 2}  # approved for exactly 2
    assert count(db) == 3


def test_approved_row_count_is_binding_when_the_table_grew(tool, db):
    sqlite3.connect(db).execute("INSERT INTO users VALUES (6, 'erin@acme.io', 'basic')").connection.commit()
    with pytest.raises(BlastRadiusExceeded) as info:
        run(tool, "DELETE FROM users WHERE plan = :p", {"p": "basic"}, sql_max_rows=1, approved_row_count=2)
    assert info.value.count == 3 and count(db) == 6


def test_insert_reports_new_rowids(tool, db):
    undos = Undos()
    result = run(tool, "INSERT INTO users (email, plan) VALUES (:e, 'free')", {"e": "new@acme.io"}, prepare_undo=undos)
    assert result == {"rowcount": 1} and count(db) == 6
    assert undos.calls == [("sql_delete_rows", "users", {"rowids": [6]})]


def test_insert_that_adds_nothing_registers_no_undo(tool):
    undos = Undos()
    assert run(tool, "INSERT OR IGNORE INTO users (id, email, plan) VALUES (1, 'x@y.z', 'free')", prepare_undo=undos
               ) == {"rowcount": 0}
    assert undos.calls == []


def test_rowcount_mismatch_rolls_back_and_fails(db):
    conn = sqlite3.connect(db)
    conn.execute("CREATE TRIGGER skip_alice BEFORE UPDATE ON users WHEN OLD.id = 1 BEGIN SELECT RAISE(IGNORE); END")
    conn.commit()
    conn.close()
    with pytest.raises(ToolError, match="sql_rowcount_mismatch"):
        run(SqlExecuteTool({"prod": db}), "UPDATE users SET plan = 'x' WHERE id <= 3")
    assert sqlite3.connect(db).execute("SELECT id, plan FROM users ORDER BY id").fetchall() == [
        (1, "basic"), (2, "basic"), (3, "pro"), (4, "free"), (5, "free")]


def test_delete_with_datetime_expression_deletes_the_before_image_row(db):
    class TickingDatetime(SqlExecuteTool):  # datetime('now') changes between the two evaluations
        def _connect(self, environment, timeout_s):
            conn = super()._connect(environment, timeout_s)
            calls = []
            conn.create_function("datetime", -1, lambda *_: calls.append(1) or str(len(calls)))
            return conn

    undos = Undos()
    before = sqlite3.connect(db).execute("SELECT id, email, plan FROM users ORDER BY id").fetchall()
    result = run(TickingDatetime({"prod": db}),
                 "DELETE FROM users WHERE id = CAST(datetime('no'||'w') AS INTEGER)", prepare_undo=undos)
    assert result == {"rowcount": 1} and count(db) == 4
    after = sqlite3.connect(db).execute("SELECT id, email, plan FROM users ORDER BY id").fetchall()
    deleted = [row for row in before if row not in after]
    [(kind, target, payload)] = undos.calls
    assert (kind, target) == ("sql_restore_rows", "users")
    assert deleted == [tuple(row[1:]) for row in payload["rows"]] == [(1, "alice@acme.io", "basic")]


def test_empty_before_image_skips_the_write_and_returns_zero(tool, db):
    undos = Undos()
    assert run(tool, "DELETE FROM users WHERE id = :id", {"id": 999}, prepare_undo=undos) == {"rowcount": 0}
    assert undos.calls == [] and count(db) == 5


def test_reserved_airlock_param_prefix_cannot_collide(tool, db):
    with pytest.raises(ToolError, match="reserved"):
        run(tool, "UPDATE users SET plan = :__airlock_rowid_0 WHERE id = :id",
            {"__airlock_rowid_0": "hacked", "id": 1})
    with pytest.raises(ToolError, match="reserved"):
        run(tool, "UPDATE users SET plan = :__airlock_rowid_0 WHERE id = 1", {})
    assert sqlite3.connect(db).execute("SELECT plan FROM users WHERE id = 1").fetchone() == ("basic",)


def test_authorizer_blocks_triggers_and_ddl_inside_the_tool(db):
    # The gateway/classifier already rejects these; the tool refuses on its own too, and the authorizer is the 2nd layer.
    tool = SqlExecuteTool({"prod": db})
    with pytest.raises(ToolError):
        run(tool, "DROP TABLE users")
    with pytest.raises(ToolError, match="sql_function_forbidden"):
        run(tool, "SELECT load_extension('x')")
    assert count(db) == 5


def test_sql_errors_become_tool_errors_and_leave_the_db_untouched(tool, db):
    with pytest.raises(ToolError, match="no such table"):
        run(tool, "DELETE FROM nope WHERE id = 1")
    with pytest.raises(ToolError):
        run(tool, "INSERT INTO users (id, email, plan) VALUES (1, 'dup@x.io', 'free')")  # PRIMARY KEY violation
    assert count(db) == 5


def test_unknown_environment_and_missing_params_binding(tool):
    with pytest.raises(ToolError, match="unknown environment"):
        tool.run({"sql": "SELECT 1", "params": {}}, idempotency_key="k", timeout_s=5,
                 context=SqlContext(environment="mars"))
    with pytest.raises(ToolError):
        run(tool, "SELECT * FROM users WHERE id = :id")  # missing named parameter


def test_the_lock_is_released_after_every_call(tool, db):
    run(tool, "DELETE FROM users WHERE id = :i", {"i": 1})
    with pytest.raises(BlastRadiusExceeded):
        run(tool, "DELETE FROM users WHERE plan = :p", {"p": "free"}, sql_max_rows=1)
    conn = sqlite3.connect(db, timeout=0.2)
    conn.execute("BEGIN IMMEDIATE")  # would raise "database is locked" if the tool leaked its write lock
    conn.execute("ROLLBACK")


def test_payments_refund_passes_the_idempotency_key_through():
    provider = FakePaymentsProvider()
    refund = PaymentsRefundTool(provider)
    args = {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "x"}
    first = refund.run(args, idempotency_key="key-1", timeout_s=5)
    again = refund.run(args, idempotency_key="key-1", timeout_s=5)
    assert first == again and provider.refund_count == 1
    with pytest.raises(ToolError, match="missing argument"):
        refund.run({"order_id": "x"}, idempotency_key="k", timeout_s=5)


def test_payments_refund_timeout_propagates():
    provider = FakePaymentsProvider(timeout_after_commit=1)
    with pytest.raises(ToolTimeout):
        PaymentsRefundTool(provider).run({"order_id": "ORD-1001", "amount_cents": 1, "reason": "x"},
                                         idempotency_key="k", timeout_s=5)


def test_tickets_read():
    tool = TicketsReadTool(TicketStore())
    assert tool.run({"ticket_id": "TCK-3001"}, idempotency_key="k", timeout_s=5)["from"] == "bob@acme.io"
    with pytest.raises(ToolError):
        tool.run({"ticket_id": "TCK-0"}, idempotency_key="k", timeout_s=5)
    with pytest.raises(ToolError):
        tool.run({}, idempotency_key="k", timeout_s=5)
