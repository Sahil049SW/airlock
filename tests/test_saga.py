import sqlite3

from src import saga
from src.fakes import DEC_20_1000, FREEZE_END, FREEZE_START
from src.schema import connect

DELETE_QA = {"environment": "prod", "sql": "DELETE FROM users WHERE email LIKE :p", "params": {"p": "%@test.invalid"}}


def start(world, run_id="run_s1c"):
    return world.airlock.start_run("agent", "Remove the QA test accounts", "trusted", "prod", 100000, run_id=run_id)


def snapshot(world, table="users"):
    return world.sql(f"SELECT rowid, * FROM {table} ORDER BY rowid")


def test_delete_is_rolled_back_to_identical_rows(world):
    before = snapshot(world)
    run_id = start(world)
    result = world.airlock.call(run_id, 1, "sql.execute", DELETE_QA)
    assert (result.outcome, result.result) == ("succeeded", {"rowcount": 2}) and world.users() == 3

    [undo] = world.airlock.saga_rows(run_id)
    assert (undo["kind"], undo["status"], undo["target"]) == ("sql_restore_rows", "registered", "users")
    assert undo["payload"]["op"] == "delete" and len(undo["payload"]["rows"]) == 2
    assert undo["payload"]["columns"] == ["__rowid__", "id", "email", "plan"]

    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [r["status"] for r in rolled] == ["applied"] and rolled[0]["applied_at"] == DEC_20_1000
    assert world.users() == 5 and snapshot(world) == before


def test_update_is_restored(world):
    before = snapshot(world)
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "UPDATE users SET plan = :p WHERE id <= :n",
                                                  "params": {"p": "pro", "n": 3}})
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("pro",)]
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [r["status"] for r in rolled] == ["applied"]
    assert snapshot(world) == before


def test_update_that_changed_rowid_fails_rollback_instead_of_claiming_applied(world):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "UPDATE users SET id = 10 WHERE id = :old", "params": {"old": 1}})
    assert r.outcome == "succeeded"
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [r["status"] for r in rolled] == ["failed"]
    assert "users" in rolled[0]["error"] and "1" in rolled[0]["error"]
    assert world.airlock.saga_rows(run_id)[0]["status"] == "failed"
    assert world.sql("SELECT COUNT(*) FROM users WHERE id = 1") == [(0,)]


def test_update_rollback_fails_if_row_was_deleted_externally(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "UPDATE users SET plan = 'pro' WHERE id = 1", "params": {}})
    world.sql("DELETE FROM users WHERE id = 1")
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [r["status"] for r in rolled] == ["failed"]
    assert "users" in rolled[0]["error"] and "1" in rolled[0]["error"]
    assert world.airlock.saga_rows(run_id)[0]["status"] == "failed"


def test_insert_rollback_fails_if_row_was_deleted_externally(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "INSERT INTO users (email, plan) VALUES (:e, 'free')",
        "params": {"e": "new@acme.io"}})
    world.sql("DELETE FROM users WHERE rowid = 6")
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [r["status"] for r in rolled] == ["failed"]
    assert "users" in rolled[0]["error"] and "6" in rolled[0]["error"]
    assert world.airlock.saga_rows(run_id)[0]["status"] == "failed"


def test_insert_is_removed(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "INSERT INTO users (email, plan) VALUES (:e, 'free')",
                                                  "params": {"e": "new@acme.io"}})
    assert world.users() == 6
    [undo] = world.airlock.saga_rows(run_id)
    assert (undo["kind"], undo["payload"]) == ("sql_delete_rows", {"rowids": [6]})
    world.airlock.rollback_run(run_id, "ops")
    assert world.users() == 5 and world.sql("SELECT COUNT(*) FROM users WHERE email = 'new@acme.io'") == [(0,)]


def test_rollback_is_last_in_first_out(world):
    run_id = start(world)
    for step, plan in ((1, "pro"), (2, "free")):  # basic -> pro -> free
        world.airlock.call(run_id, step, "sql.execute", {"environment": "prod", "sql": "UPDATE users SET plan = :p WHERE id = 1",
                                                         "params": {"p": plan}})
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("free",)]
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [(r["step"], r["status"]) for r in rolled] == [(2, "applied"), (1, "applied")]  # step 2 undone first
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("basic",)]  # first-in-first-out would leave 'pro'


def test_rollback_stops_at_the_first_failure(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "UPDATE users SET plan = 'pro' WHERE id = 1", "params": {}})
    world.airlock.call(run_id, 2, "sql.execute", {"environment": "prod", "sql": "DELETE FROM users WHERE id = :i", "params": {"i": 4}})
    # someone re-uses the deleted row's unique email, so restoring it must fail
    world.sql("INSERT INTO users (id, email, plan) VALUES (9, 'qa1@test.invalid', 'free')")
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [(r["step"], r["status"]) for r in rolled] == [(2, "failed"), (1, "registered")]
    assert "IntegrityError" in rolled[0]["error"] and "ops" in rolled[0]["error"]
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("pro",)]  # step 1 was not touched


def test_rollback_runs_during_a_freeze_and_is_repeatable(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", DELETE_QA)
    world.clock.set(FREEZE_START + 1)
    world.airlock.freeze("prod", FREEZE_START, FREEZE_END, "holiday freeze", "ops")
    assert world.airlock.call(run_id, 2, "sql.execute", DELETE_QA).reason_codes[0] == "environment_frozen"
    assert [r["status"] for r in world.airlock.rollback_run(run_id, "ops")] == ["applied"]
    assert world.users() == 5
    assert [r["status"] for r in world.airlock.rollback_run(run_id, "ops")] == ["applied"]  # nothing left to apply
    assert world.users() == 5


def test_refund_saga_row_is_manual_and_rollback_leaves_it_alone(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "payments.refund", {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "x"})
    world.airlock.call(run_id, 2, "sql.execute", DELETE_QA)
    rolled = world.airlock.rollback_run(run_id, "ops")
    by_step = {r["step"]: r for r in rolled}
    assert by_step[1]["kind"] == "manual" and by_step[1]["status"] == "manual_required"
    assert by_step[2]["status"] == "applied"
    assert world.provider.refunded_total("ORD-1001") == 4900  # money is not clawed back automatically


def test_floats_and_blobs_survive_a_rollback(world):
    world.sql("CREATE TABLE gadgets (name TEXT, price REAL, photo BLOB)")
    world.sql("INSERT INTO gadgets VALUES ('a', 1.25, X'00FF10'), ('b', NULL, NULL), ('c', 2.5, X'ABCD')")
    before = snapshot(world, "gadgets")
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "DELETE FROM gadgets WHERE name IN ('a', 'b')", "params": {}})
    assert world.sql("SELECT COUNT(*) FROM gadgets") == [(1,)]
    world.airlock.rollback_run(run_id, "ops")
    assert snapshot(world, "gadgets") == before


def test_denied_and_blast_radius_steps_register_no_undo(world):
    world.policy("sql.execute", sql_max_rows=1)
    run_id = start(world)
    world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "DELETE FROM users", "params": {}})  # denied
    world.airlock.call(run_id, 2, "sql.execute", {"environment": "prod", "params": {"p": "basic"},
                                                   "sql": "DELETE FROM users WHERE id IN (SELECT id FROM users WHERE plan = :p)"})
    assert world.airlock.saga_rows(run_id) == [] and world.users() == 5


# --- saga primitives ------------------------------------------------------------------------------------------------

def _row(conn, step_key="sk"):
    conn.execute(
        "INSERT INTO run_ledger (run_id, step, tool, args_json, step_key, environment, effect, decision, status, created_at, updated_at)"
        " VALUES ('r', 1, 'sql.execute', '{}', ?, 'prod', 'write', 'allow', 'dispatched', 1, 1)", (step_key,))


def test_prepared_then_registered_or_discarded(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    _row(conn, "sk1")
    saga.prepare_undo(conn, run_id="r", step=1, step_key="sk1", tool="sql.execute", kind="sql_delete_rows",
                      target="t", payload={"rowids": [1]}, now=5)
    assert conn.execute("SELECT status FROM saga_undos").fetchone()[0] == "prepared"
    saga.register_undos(conn, "sk1")
    assert conn.execute("SELECT status FROM saga_undos").fetchone()[0] == "registered"
    saga.discard_undos(conn, "sk1")  # only prepared rows are discarded
    assert conn.execute("SELECT status FROM saga_undos").fetchone()[0] == "registered"


def test_failed_step_discards_its_prepared_undo(tmp_path):
    conn = connect(str(tmp_path / "a.db"))
    _row(conn)
    saga.prepare_undo(conn, run_id="r", step=1, step_key="sk", tool="sql.execute", kind="sql_delete_rows",
                      target="t", payload={"rowids": [1]}, now=5)
    saga.discard_undos(conn, "sk")
    assert conn.execute("SELECT status FROM saga_undos").fetchone()[0] == "discarded"
