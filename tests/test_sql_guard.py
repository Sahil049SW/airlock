import sqlite3

import pytest
from sqlglot import exp

from src.sql_guard import (
    FORBIDDEN_FUNCTIONS, SqlAuthorizer, classify_sql, columns_read, derive_before_image_sql, sql_authorizer,
)

# Spec section 6.1: exact expected results, verified against the installed sqlglot.
CASES = [
    ("SELECT * FROM users WHERE id = :id", "select", ()),
    ("SELECT load_extension('x')", "select", ("sql_function_forbidden",)),
    ("INSERT INTO users(email, plan) VALUES (:email, 'free')", "insert", ()),
    ("INSERT OR REPLACE INTO users(id, email) VALUES (:id, :email)", "insert", ("sql_upsert_forbidden",)),
    ("INSERT INTO users(id, email) VALUES (:id, :e) ON CONFLICT(id) DO UPDATE SET email = excluded.email",
     "insert", ("sql_upsert_forbidden",)),
    ("INSERT OR IGNORE INTO users(id) VALUES (:id)", "insert", ()),
    ("UPDATE users SET plan = :p WHERE id = :id RETURNING email", "update", ("sql_returning_forbidden",)),
    ("DELETE FROM users WHERE id = :id RETURNING *", "delete", ("sql_returning_forbidden",)),
    ("UPDATE users SET plan = :plan WHERE id = :id", "update", ()),
    ("UPDATE users SET plan = 'free'", "update", ("sql_unbounded_write",)),
    ("DELETE FROM users", "delete", ("sql_unbounded_write",)),
    ("DELETE FROM users WHERE 1=1", "delete", ("sql_unbounded_write",)),
    ("DELETE FROM users WHERE id = :id OR 1=1", "delete", ("sql_unbounded_write",)),
    ("DELETE FROM users WHERE TRUE", "delete", ("sql_unbounded_write",)),
    ("WITH x AS (SELECT 1) DELETE FROM users", "delete", ("sql_unbounded_write",)),
    ("DELETE FROM users WHERE email LIKE :pattern", "delete", ()),
    ("DELETE FROM users WHERE id IN (SELECT id FROM users)", "delete", ()),
    ("DELETE FROM users WHERE id = ?", "delete", ("sql_positional_params",)),
    ("SELECT 1; DELETE FROM users", "invalid", ("sql_multi_statement",)),
    ("DROP TABLE users", "invalid", ("sql_statement_forbidden",)),
    ("TRUNCATE TABLE users", "invalid", ("sql_statement_forbidden",)),
    ("ALTER TABLE users ADD COLUMN x INT", "invalid", ("sql_statement_forbidden",)),
    ("CREATE TABLE t(x)", "invalid", ("sql_statement_forbidden",)),
    ("PRAGMA writable_schema = 1", "invalid", ("sql_statement_forbidden",)),
    ("ATTACH DATABASE 'x.db' AS x", "invalid", ("sql_statement_forbidden",)),
    ("VACUUM", "invalid", ("sql_statement_forbidden",)),
    ("REPLACE INTO users(id) VALUES (1)", "invalid", ("sql_statement_forbidden",)),
    ("this is not sql", "invalid", ("sql_statement_forbidden",)),
    ("", "invalid", ("sql_parse_failed",)),
    ("SELECT * FROM", "invalid", ("sql_parse_failed",)),
]


@pytest.mark.parametrize("sql, kind, reasons", CASES, ids=[c[0][:60] or "<empty>" for c in CASES])
def test_classify_sql_table(sql, kind, reasons):
    verdict = classify_sql(sql)
    assert (verdict.kind, verdict.reasons) == (kind, reasons)


@pytest.mark.parametrize("sql, kind", [
    ("UPDATE users SET plan = 'x' FROM other WHERE users.id = other.id", "update"),
    ("UPDATE users SET plan = :p WHERE id = :id ORDER BY id", "update"),
    ("UPDATE users SET plan = :p WHERE id = :id LIMIT 1", "update"),
    ("DELETE FROM users WHERE id = :id ORDER BY id", "delete"),
    ("DELETE FROM users WHERE id = :id LIMIT 1", "delete"),
])
def test_update_from_and_write_order_limit_are_forbidden(sql, kind):
    verdict = classify_sql(sql)
    assert (verdict.kind, verdict.reasons) == (kind, ("sql_statement_forbidden",))


@pytest.mark.parametrize("statement", ["UPDATE users SET plan = 'free'", "DELETE FROM users"])
@pytest.mark.parametrize("where", ["1", "2", "'x'", "1=1", "NOT 0"])
def test_write_with_constant_where_is_unbounded(statement, where):
    assert classify_sql(f"{statement} WHERE {where}").reasons == ("sql_unbounded_write",)


@pytest.mark.parametrize("statement", ["UPDATE users SET plan = 'free'", "DELETE FROM users"])
def test_write_with_column_where_is_allowed(statement):
    assert classify_sql(f"{statement} WHERE id = :id").reasons == ()


def test_gateway_denies_delete_where_constant(world):
    world.airlock.start_run("agent", "task", "trusted", "prod", 100000, run_id="run_unbounded")
    r = world.airlock.call("run_unbounded", 1, "sql.execute",
                           {"environment": "prod", "sql": "DELETE FROM users WHERE 1", "params": {}})
    assert (r.outcome, r.reason_codes) == ("denied", ("sql_unbounded_write",))
    assert world.users() == 5


@pytest.mark.parametrize("statement", ["UPDATE users SET plan = 'free'", "DELETE FROM users"])
@pytest.mark.parametrize("where", [
    "id = (SELECT id FROM users ORDER BY random() LIMIT 1)",
    "created_at < datetime('now')",
    "id = length(randomblob(4))",
])
def test_write_with_nondeterministic_where_is_rejected(statement, where):
    assert classify_sql(f"{statement} WHERE {where}").reasons == ("sql_function_forbidden",)


@pytest.mark.parametrize("where", [
    "created_at < date('now')",
    "created_at < time()",
    "created_at < datetime()",
    "created_at < julianday('now')",
    "created_at < strftime('%s', 'now')",
    "created_at < unixepoch()",
    "created_at < CURRENT_TIMESTAMP",
    "created_at < CURRENT_DATE",
    "created_at < CURRENT_TIME",
    "id = changes()",
    "id = last_insert_rowid()",
    "id = total_changes()",
])
def test_other_nondeterministic_where_functions_are_rejected(where):
    assert classify_sql(f"DELETE FROM users WHERE {where}").reasons == ("sql_function_forbidden",)


@pytest.mark.parametrize("where", [
    "created_at < datetime('2020-01-01')",
    "created_at < strftime('%Y', created_at)",
    "id = :id",
])
def test_deterministic_where_functions_are_allowed(where):
    assert classify_sql(f"DELETE FROM users WHERE {where}").reasons == ()


def test_gateway_denies_delete_with_random_where(world):
    world.airlock.start_run("agent", "task", "trusted", "prod", 100000, run_id="run_random")
    sql = "DELETE FROM users WHERE id = (SELECT id FROM users ORDER BY random() LIMIT 1)"
    r = world.airlock.call("run_random", 1, "sql.execute",
                           {"environment": "prod", "sql": sql, "params": {}})
    assert (r.outcome, r.reason_codes) == ("denied", ("sql_function_forbidden",))
    assert world.users() == 5


def test_reason_order_is_stable():
    v = classify_sql("INSERT OR REPLACE INTO users(id) VALUES (?) RETURNING id")
    assert v.reasons == ("sql_upsert_forbidden", "sql_returning_forbidden", "sql_positional_params")
    v = classify_sql("UPDATE users SET plan = load_extension(?)")
    assert v.reasons == ("sql_positional_params", "sql_function_forbidden", "sql_unbounded_write")


def test_forbidden_function_set_matches_the_spec():
    assert FORBIDDEN_FUNCTIONS == {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
    for fn in FORBIDDEN_FUNCTIONS:
        assert classify_sql(f"SELECT {fn.upper()}('x')").reasons == ("sql_function_forbidden",)


def test_verdict_carries_table_and_where():
    v = classify_sql("DELETE FROM users WHERE email LIKE :pattern")
    assert isinstance(v.table, exp.Table) and v.table.name == "users" and v.where is not None
    assert classify_sql("INSERT INTO users(email, plan) VALUES (:e, 'free')").table.name == "users"
    assert classify_sql("SELECT 1").table is None


def test_derived_before_image_sql():
    v = classify_sql("DELETE FROM users WHERE email LIKE :pattern")
    assert derive_before_image_sql(v) == "SELECT rowid AS __rowid__, * FROM users WHERE email LIKE :pattern"
    cte = classify_sql("WITH x AS (SELECT id FROM users WHERE plan = :p) DELETE FROM users WHERE id IN (SELECT id FROM x)")
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, plan TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'a', 'basic'), (2, 'b', 'pro')")
    rows = conn.execute(derive_before_image_sql(cte), {"p": "basic"}).fetchall()  # the CTE is repeated, so it runs
    assert rows == [(1, 1, "a", "basic")]
    assert cte.with_clause is not None
    with pytest.raises(ValueError):
        derive_before_image_sql(classify_sql("SELECT 1"))
    with pytest.raises(ValueError):
        derive_before_image_sql(classify_sql("DELETE FROM users"))  # unbounded: no where


# --- authorizer ---------------------------------------------------------------------------------------------

@pytest.fixture
def scratch():
    conn = sqlite3.connect(":memory:", isolation_level=None, cached_statements=0)
    conn.executescript(
        """
        CREATE TABLE tickets (id TEXT PRIMARY KEY, body TEXT);
        CREATE TABLE orders (id TEXT PRIMARY KEY, amount_cents INTEGER);
        CREATE VIEW v_tickets AS SELECT id, body FROM tickets;
        CREATE TABLE notes (txt TEXT);
        INSERT INTO tickets VALUES ('T1', 'please refund'); INSERT INTO orders VALUES ('O1', 100);
        INSERT INTO notes VALUES ('hi');
        """
    )
    auth = sql_authorizer(conn)
    return conn, auth


def _reads(conn, auth, sql, params=()):
    auth.start_recording()
    conn.execute(sql, params).fetchall()
    return set(auth.stop_recording())


@pytest.mark.parametrize("sql, expected", [
    ("SELECT body FROM v_tickets", {("tickets", "body"), ("tickets", "id"), ("v_tickets", "body")}),
    ("WITH x AS (SELECT body FROM tickets) SELECT * FROM x", {("tickets", "body")}),
    ("SELECT amount_cents FROM orders WHERE id IN (SELECT id FROM tickets WHERE body LIKE '%refund%')",
     {("orders", "amount_cents"), ("orders", "id"), ("tickets", "id"), ("tickets", "body")}),
    ("SELECT t.id FROM tickets t JOIN orders o ON o.id = t.id", {("tickets", "id"), ("orders", "id")}),
    ("SELECT COUNT(*) FROM tickets", {("tickets", "")}),
    ("SELECT rowid FROM notes", {("notes", "ROWID"), ("notes", "")}),
    ("SELECT 1", set()),
    ("SELECT BODY FROM tickets", {("tickets", "body")}),  # declared name, whatever the query's case
])
def test_read_recording_matches_the_spec(scratch, sql, expected):
    conn, auth = scratch
    assert _reads(conn, auth, sql) >= expected
    if sql in ("SELECT 1", "SELECT COUNT(*) FROM tickets"):
        assert _reads(conn, auth, sql) == expected


def test_view_read_is_resolved_to_base_table_columns(scratch):
    conn, auth = scratch
    assert columns_read(list(_reads(conn, auth, "SELECT body FROM v_tickets"))) == [
        "tickets.body", "tickets.id", "v_tickets.body"]


def test_columns_read_drops_empty_and_rowid_reads(scratch):
    conn, auth = scratch
    assert columns_read(list(_reads(conn, auth, "SELECT COUNT(*) FROM tickets"))) == []
    assert columns_read(list(_reads(conn, auth, "SELECT rowid FROM notes"))) == []
    assert columns_read(list(_reads(conn, auth, "SELECT body FROM tickets WHERE id = :id", {"id": "T1"}))) == [
        "tickets.body", "tickets.id"]
    assert columns_read([("a", "OID"), ("a", "_rowid_"), ("a", "x"), ("a", "x")]) == ["a.x"]


def test_nothing_is_recorded_while_recording_is_off(scratch):
    conn, auth = scratch
    conn.execute("SELECT body FROM tickets").fetchall()
    assert auth.reads == [] and auth.recording is False


def test_start_recording_clears_earlier_reads(scratch):
    conn, auth = scratch
    _reads(conn, auth, "SELECT body FROM tickets")
    assert _reads(conn, auth, "SELECT 1") == set()


def test_recording_survives_repeating_the_same_statement_without_the_statement_cache(scratch):
    conn, auth = scratch
    first = _reads(conn, auth, "SELECT body FROM tickets")
    assert _reads(conn, auth, "SELECT body FROM tickets") == first != set()


def test_authorizer_blocks_load_extension_at_prepare_time(scratch):
    conn, _ = scratch
    with pytest.raises(sqlite3.OperationalError, match="not authorized"):
        conn.execute("SELECT load_extension('x')")


@pytest.mark.parametrize("sql", [
    "ATTACH DATABASE ':memory:' AS x", "PRAGMA writable_schema = 1", "CREATE TABLE t(x)", "DROP TABLE notes",
    "ALTER TABLE notes ADD COLUMN y", "CREATE TEMP TABLE t(x)", "CREATE VIEW v2 AS SELECT 1",
    "CREATE TRIGGER tr AFTER INSERT ON notes BEGIN SELECT 1; END", "CREATE INDEX ix ON notes(txt)",
    "CREATE VIRTUAL TABLE vt USING fts5(x)", "DROP VIEW v_tickets",
])
def test_authorizer_denies_ddl_attach_and_pragma(scratch, sql):
    conn, _ = scratch
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):  # DENY at prepare time: nothing ran
        conn.execute(sql)


def test_authorizer_allows_ordinary_dml_and_transactions(scratch):
    conn, auth = scratch
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT INTO notes VALUES ('x')")
    conn.execute("UPDATE notes SET txt = 'y' WHERE txt = 'x'")
    conn.execute("DELETE FROM notes WHERE txt = 'y'")
    conn.execute("COMMIT")
    assert isinstance(auth, SqlAuthorizer)
