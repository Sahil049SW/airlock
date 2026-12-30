import json
import re
import sqlite3
import threading

import pytest

from src.canonical import step_key as compute_step_key
from src.fakes import DEC_20_1000, FREEZE_END, FREEZE_START, ToolError, ToolTimeout, seed_app_db
from src.gateway import Airlock
from src.schema import connect
from tests.conftest import make_world

REFUND = {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "damaged"}
DELETE_QA = {"environment": "prod", "sql": "DELETE FROM users WHERE email LIKE :p", "params": {"p": "%@test.invalid"}}


def start(world, run_id="run_t", cap=100000, trust="trusted", task="task"):
    return world.airlock.start_run("agent-1", task, trust, "prod", cap, run_id=run_id)


class Probe:
    """A scriptable tool for exercising the gateway. `behaviour` is called with the args."""

    def __init__(self, name="probe.act", behaviour=None):
        self.name = name
        self.calls = 0
        self.keys = []
        self.behaviour = behaviour or (lambda args: {"ok": True})

    def run(self, args, *, idempotency_key, timeout_s):
        self.calls += 1
        self.keys.append(idempotency_key)
        return self.behaviour(args)


def add_tool(world, tool, **policy):
    columns = {"effect": "write", "supports_idempotency_key": 0, "timeout_s": 5.0, **policy}
    conn = connect(world.airlock_db)
    conn.execute(
        f"INSERT OR REPLACE INTO tool_policies (tool, updated_at, {', '.join(columns)}) VALUES (?, 0, {', '.join('?' for _ in columns)})",
        (tool.name, *columns.values()))
    conn.close()
    world.airlock.tools[tool.name] = tool
    return tool


def row_of(world, run_id, step):
    return [r for r in world.airlock.ledger(run_id) if r["step"] == step][-1]


# --- start_run / close_run -------------------------------------------------------------------------------------

def test_start_run_writes_the_header_row(world):
    run_id = start(world, task="Resolve ticket")
    header = world.airlock.ledger(run_id)[0]
    assert (header["step"], header["tool"], header["decision"], header["status"], header["effect"]) == (
        0, "airlock.run", "header", "run_open", "none")
    assert header["args"] == {"agent_id": "agent-1", "task": "Resolve ticket", "task_trust": "trusted",
                              "environment": "prod", "spend_cap_cents": 100000}
    assert header["step_key"] == compute_step_key(run_id, 0, "airlock.run", header["args"]) and header["taints_run"] == 0


def test_generated_run_ids_look_like_run_plus_12_hex(world):
    run_id = world.airlock.start_run("a", "t", "trusted", "prod", 1)
    assert re.fullmatch(r"run_[0-9a-f]{12}", run_id)


def test_untrusted_task_taints_the_header(world):
    run_id = start(world, trust="untrusted")
    assert world.airlock.ledger(run_id)[0]["taints_run"] == 1


def test_task_trust_has_no_default_and_is_validated(world):
    with pytest.raises(TypeError):
        world.airlock.start_run("a", "t", environment="prod", spend_cap_cents=1)
    with pytest.raises(ValueError):
        world.airlock.start_run("a", "t", "maybe", "prod", 1)
    with pytest.raises(ValueError):
        world.airlock.start_run("a", "t", "trusted", "prod", -1)
    with pytest.raises(ValueError):
        world.airlock.start_run("a", "t", "trusted", "prod", True)


def test_duplicate_run_id_is_rejected(world):
    start(world)
    with pytest.raises(ValueError, match="already exists"):
        start(world)


def test_closed_run_denies_calls_and_unknown_run_is_denied(world):
    run_id = start(world)
    world.airlock.close_run(run_id)
    r = world.airlock.call(run_id, 1, "payments.refund", REFUND)
    assert (r.outcome, r.reason_codes) == ("denied", ("run_closed",))
    r = world.airlock.call("run_nope", 1, "payments.refund", REFUND)
    assert (r.outcome, r.reason_codes) == ("denied", ("run_unknown",))
    with pytest.raises(ValueError):
        world.airlock.close_run("run_nope")
    assert row_of(world, "run_nope", 1)["status"] == "denied"  # every decision is recorded, even for unknown runs


# --- denials are recorded --------------------------------------------------------------------------------------

@pytest.mark.parametrize("step", [0, -3])
def test_invalid_step_is_denied_and_recorded(world, step):
    run_id = start(world)
    r = world.airlock.call(run_id, step, "payments.refund", REFUND)
    assert (r.outcome, r.reason_codes) == ("denied", ("step_invalid",))
    assert world.provider.refund_count == 0


def test_step_zero_cannot_collide_with_the_run_header(world):
    run_id = start(world)
    header = world.airlock.ledger(run_id)[0]
    r = world.airlock.call(run_id, 0, "airlock.run", header["args"])
    assert (r.outcome, r.reason_codes) == ("denied", ("step_invalid",))
    rows = world.airlock.ledger(run_id)
    assert len(rows) == 2 and rows[0] == header and rows[0]["status"] == "run_open"
    denied = row_of(world, run_id, 0)
    assert (denied["decision"], denied["status"], denied["reason_codes"]) == ("deny", "denied", ["step_invalid"])
    assert denied["step_key"] == r.step_key != header["step_key"]


def test_non_string_key_args_are_denied_not_coerced(world):
    run_id = start(world)
    bad = world.airlock.call(run_id, 1, "payments.refund", {**REFUND, 1: "x"})
    good = world.airlock.call(run_id, 2, "payments.refund", {**REFUND, "1": "x"})
    assert (bad.outcome, bad.reason_codes) == ("denied", ("args_invalid",))
    assert row_of(world, run_id, 1)["status"] == "denied"
    assert good.outcome == "succeeded" and good.step_key != bad.step_key


def test_surrogate_args_denied_args_invalid_and_recorded(world):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "payments.refund", {**REFUND, "reason": chr(0xD800)})
    assert (r.outcome, r.reason_codes) == ("denied", ("args_invalid",))
    assert row_of(world, run_id, 1)["status"] == "denied"
    assert world.provider.refund_count == 0


def test_float_args_denied_with_args_invalid_and_recorded(world):
    run_id = start(world)
    bad = {"order_id": "ORD-1001", "amount_cents": 4900.5, "reason": "x"}
    r = world.airlock.call(run_id, 1, "payments.refund", bad)
    assert r.outcome == "denied" and "args_invalid" in r.reason_codes
    assert row_of(world, run_id, 1)["status"] == "denied"
    again = world.airlock.call(run_id, 1, "payments.refund", bad)  # replayed denial: same step_key, no new row
    assert again.step_key == r.step_key and again.outcome == "denied"


def test_unknown_and_disabled_tools(world):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "shell.exec", {"cmd": "rm -rf /"})
    assert (r.outcome, r.reason_codes) == ("denied", ("tool_unknown",))
    assert row_of(world, run_id, 1)["effect"] == "none"
    world.policy("payments.refund", enabled=0)
    r = world.airlock.call(run_id, 2, "payments.refund", REFUND)
    assert (r.outcome, r.reason_codes) == ("denied", ("tool_disabled",))
    # a policy row with no registered implementation is also tool_unknown
    del world.airlock.tools["tickets.read"]
    assert world.airlock.call(run_id, 3, "tickets.read", {"ticket_id": "TCK-3001"}).reason_codes == ("tool_unknown",)


def test_max_calls_per_run_counts_failed_calls_too(world):
    run_id = start(world)
    world.policy("tickets.read", max_calls_per_run=2)
    assert world.airlock.call(run_id, 1, "tickets.read", {"ticket_id": "TCK-3001"}).outcome == "succeeded"
    assert world.airlock.call(run_id, 2, "tickets.read", {"ticket_id": "TCK-404"}).outcome == "failed"
    r = world.airlock.call(run_id, 3, "tickets.read", {"ticket_id": "TCK-3001"})
    assert (r.outcome, r.reason_codes) == ("denied", ("max_calls_exceeded",))


def test_unrouted_tool_cannot_skip_freeze_with_environment_arg(world):
    run_id = start(world)
    world.clock.set(FREEZE_START + 5)
    world.airlock.freeze("prod", FREEZE_START, FREEZE_END, "holiday", "ops", tool_glob="payments.*")
    r = world.airlock.call(run_id, 1, "payments.refund", {**REFUND, "environment": "staging"})
    assert r.outcome == "denied"
    assert "args_invalid" in r.reason_codes and "environment_frozen" in r.reason_codes
    assert row_of(world, run_id, 1)["status"] == "denied"
    assert world.provider.refund_count == 0


def _add_staging_db(world, tmp_path):
    staging = str(tmp_path / "staging.db")
    seed_app_db(staging)
    world.airlock.tools["sql.execute"].env_dbs["staging"] = staging
    return staging


def _order_amount(db, order_id="ORD-1001"):
    return sqlite3.connect(db).execute("SELECT amount_cents FROM orders WHERE id = ?", (order_id,)).fetchone()[0]


def test_sql_execute_uses_policy_default_environment_not_prod(world, tmp_path):
    staging = _add_staging_db(world, tmp_path)
    world.policy("sql.execute", default_environment="staging")
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "sql": "UPDATE orders SET amount_cents = 1 WHERE id = :id", "params": {"id": "ORD-1001"}})
    assert r.outcome == "succeeded"
    assert _order_amount(staging) == 1
    assert _order_amount(world.app_db) == 12900


def test_sql_execute_explicit_environment_routes_to_staging(world, tmp_path):
    staging = _add_staging_db(world, tmp_path)
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "staging", "sql": "UPDATE orders SET amount_cents = 1 WHERE id = :id", "params": {"id": "ORD-1001"}})
    assert r.outcome == "succeeded"
    assert _order_amount(staging) == 1
    assert _order_amount(world.app_db) == 12900


@pytest.mark.parametrize("sql", [
    "DELETE FROM users WHERE id = id",
    "DELETE FROM users WHERE id IS NOT NULL",
    "UPDATE users SET plan = 'x' WHERE id IN (SELECT id FROM users)",
])
def test_whole_table_write_requires_approval(world, sql):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": sql, "params": {}})
    assert (r.outcome, r.reason_codes) == ("awaiting_approval", ("sql_blast_radius",))
    assert world.users() == 5


def test_bounded_write_by_id_still_succeeds(world):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "UPDATE users SET plan = :p WHERE id = :id", "params": {"p": "pro", "id": 1}})
    assert (r.outcome, r.result) == ("succeeded", {"rowcount": 1})
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("pro",)]


def test_single_row_table_can_be_updated_by_id(world):
    world.sql("CREATE TABLE notes (id INTEGER PRIMARY KEY, txt TEXT)")
    world.sql("INSERT INTO notes VALUES (1, 'a')")
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "UPDATE notes SET txt = :t WHERE id = :id", "params": {"t": "b", "id": 1}})
    assert (r.outcome, r.result) == ("succeeded", {"rowcount": 1})
    assert world.sql("SELECT txt FROM notes WHERE id = 1") == [("b",)]


def test_approved_whole_table_delete_runs(world):
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "DELETE FROM users WHERE id = id", "params": {}})
    assert (r.outcome, r.reason_codes) == ("awaiting_approval", ("sql_blast_radius",))
    assert world.users() == 5
    assert world.airlock.approve(r.approval_id, "lead", "approved")["status"] == "approved"
    done = world.airlock.execute_approved(r.approval_id)
    assert (done.outcome, done.result) == ("succeeded", {"rowcount": 5})
    assert world.users() == 0


def test_random_view_update_only_touches_the_before_image_row_and_rolls_back(tmp_path):
    for i in range(30):
        w = make_world(tmp_path, f"random_view_{i}")
        w.sql("CREATE VIEW rview AS SELECT (ABS(random()) % 5) + 1 AS id")
        run_id = f"run_random_{i}"
        w.airlock.start_run("agent", "task", "trusted", "prod", 100000, run_id=run_id)
        r = w.airlock.call(run_id, 1, "sql.execute", {
            "environment": "prod", "sql": "UPDATE users SET plan='hacked' WHERE id = (SELECT id FROM rview)",
            "params": {}})
        assert (r.outcome, r.result) == ("succeeded", {"rowcount": 1})
        [undo] = w.airlock.saga_rows(run_id)
        before = undo["payload"]["rows"][0]
        changed = w.sql("SELECT rowid, id, email, plan FROM users WHERE plan = 'hacked'")
        assert changed == [(before[0], before[1], before[2], "hacked")]
        rolled = w.airlock.rollback_run(run_id, "ops")
        assert [x["status"] for x in rolled] == ["applied"]
        assert w.airlock.saga_rows(run_id)[0]["status"] == "applied"
        assert w.sql("SELECT rowid, id, email, plan FROM users WHERE id = ?", (before[1],)) == [tuple(before)]


def test_id_params_update_and_delete_still_work_and_roll_back(world):
    before = world.sql("SELECT rowid, id, email, plan FROM users ORDER BY rowid")
    run_id = start(world)
    r = world.airlock.call(run_id, 1, "sql.execute", {
        "environment": "prod", "sql": "UPDATE users SET plan = :p WHERE id = :id", "params": {"p": "pro", "id": 1}})
    assert (r.outcome, r.result) == ("succeeded", {"rowcount": 1})
    d = world.airlock.call(run_id, 2, "sql.execute", {
        "environment": "prod", "sql": "DELETE FROM users WHERE id = :id", "params": {"id": 2}})
    assert (d.outcome, d.result) == ("succeeded", {"rowcount": 1})
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("pro",)]
    assert world.sql("SELECT 1 FROM users WHERE id = 2") == []
    rolled = world.airlock.rollback_run(run_id, "ops")
    assert [x["status"] for x in rolled] == ["applied", "applied"]
    assert world.sql("SELECT rowid, id, email, plan FROM users ORDER BY rowid") == before


def test_freeze_glob_and_lift(world):
    run_id = start(world)
    world.clock.set(FREEZE_START + 5)
    fid = world.airlock.freeze("prod", FREEZE_START, FREEZE_END, "holiday", "ops", tool_glob="payments.*")
    assert world.airlock.call(run_id, 1, "payments.refund", REFUND).reason_codes == ("environment_frozen",)
    # the glob does not match sql.execute, and reads are never frozen
    assert world.airlock.call(run_id, 2, "sql.execute", DELETE_QA).outcome == "succeeded"
    world.airlock.lift_freeze(fid, "ops")
    assert world.airlock.call(run_id, 3, "payments.refund", REFUND).outcome == "succeeded"
    with pytest.raises(ValueError):
        world.airlock.lift_freeze(fid, "ops")
    with pytest.raises(sqlite3.IntegrityError):
        world.airlock.freeze("prod", 10, 10, "bad window", "ops")


# --- spec 5.1 table: an existing row answers without re-evaluating ----------------------------------------------

def test_succeeded_step_is_replayed_without_calling_the_tool(world):
    run_id = start(world)
    first = world.airlock.call(run_id, 1, "payments.refund", REFUND)
    again = world.airlock.call(run_id, 1, "payments.refund", REFUND)
    assert (first.outcome, again.outcome) == ("succeeded", "replayed")
    assert again.result == first.result and again.result["refund_id"] == "re_000001" and world.provider.refund_count == 1


def test_denied_step_stays_denied_even_if_the_world_changes(world):
    run_id = start(world)
    world.clock.set(FREEZE_START + 5)
    fid = world.airlock.freeze("prod", FREEZE_START, FREEZE_END, "holiday", "ops")
    assert world.airlock.call(run_id, 1, "payments.refund", REFUND).outcome == "denied"
    world.airlock.lift_freeze(fid, "ops")
    again = world.airlock.call(run_id, 1, "payments.refund", REFUND)
    assert (again.outcome, again.reason_codes) == ("denied", ("environment_frozen",))  # not re-evaluated
    assert world.provider.refund_count == 0


def test_failed_step_replays_failed_and_releases_spend(world):
    run_id = start(world, cap=5000)
    bad = {"order_id": "ORD-9999", "amount_cents": 5000, "reason": "x"}
    r = world.airlock.call(run_id, 1, "payments.refund", bad)
    assert r.outcome == "failed" and "no such order" in r.error
    assert row_of(world, run_id, 1)["cost_cents"] == 0  # the reservation is released
    again = world.airlock.call(run_id, 1, "payments.refund", bad)
    assert (again.outcome, again.error) == ("failed", r.error)
    ok = world.airlock.call(run_id, 2, "payments.refund", {"order_id": "ORD-1001", "amount_cents": 5000, "reason": "y"})
    assert ok.outcome == "succeeded"  # would be spend_cap_exceeded if the failed call still held 5000


def test_awaiting_approval_step_returns_the_same_approval(world):
    run_id = start(world)
    big = {"order_id": "ORD-1003", "amount_cents": 20000, "reason": "x"}
    first = world.airlock.call(run_id, 1, "payments.refund", big)
    again = world.airlock.call(run_id, 1, "payments.refund", big)
    assert first.outcome == again.outcome == "awaiting_approval" and first.approval_id == again.approval_id is not None
    assert len(world.airlock.pending_approvals()) == 1


def test_outcome_unknown_with_idempotency_redispatches_with_the_same_key(world):
    timeouts = {"left": 1}

    def behaviour(args):
        if timeouts["left"]:
            timeouts["left"] -= 1
            raise ToolTimeout("lost")
        return {"done": True}

    run_id = start(world)
    probe = add_tool(world, Probe(behaviour=behaviour), supports_idempotency_key=1)
    first = world.airlock.call(run_id, 1, probe.name, {"x": 1})
    assert first.outcome == "outcome_unknown" and row_of(world, run_id, 1)["attempts"] == 1
    second = world.airlock.call(run_id, 1, probe.name, {"x": 1})
    assert second.outcome == "succeeded" and row_of(world, run_id, 1)["attempts"] == 2
    assert probe.keys[0] == probe.keys[1] == first.step_key  # same downstream idempotency key


def test_redispatch_stops_after_three_attempts(world):
    run_id = start(world)
    probe = add_tool(world, Probe(behaviour=lambda a: (_ for _ in ()).throw(ToolTimeout("always"))), supports_idempotency_key=1)
    outcomes = [world.airlock.call(run_id, 1, probe.name, {"x": 1}).outcome for _ in range(5)]
    assert outcomes == ["outcome_unknown"] * 5 and probe.calls == 3 and row_of(world, run_id, 1)["attempts"] == 3


def test_outcome_unknown_without_idempotency_waits_for_a_human(world):
    run_id = start(world)
    probe = add_tool(world, Probe(behaviour=lambda a: (_ for _ in ()).throw(ToolTimeout("lost"))))
    assert world.airlock.call(run_id, 1, probe.name, {"x": 1}).outcome == "outcome_unknown"
    assert world.airlock.call(run_id, 1, probe.name, {"x": 1}).outcome == "outcome_unknown"
    assert probe.calls == 1  # never re-executed blind


def test_unexpected_tool_exception_is_outcome_unknown_not_failed(world):
    run_id = start(world)
    probe = add_tool(world, Probe(behaviour=lambda a: 1 / 0))
    r = world.airlock.call(run_id, 1, probe.name, {"x": 1})
    assert r.outcome == "outcome_unknown" and "ZeroDivisionError" in r.error


def test_dispatched_is_in_flight_until_twice_the_timeout_then_outcome_unknown(world):
    run_id = start(world)
    first = world.airlock.call(run_id, 1, "payments.refund", REFUND)
    # simulate a crash after the provider committed but before the ledger was updated
    conn = connect(world.airlock_db)
    conn.execute("UPDATE run_ledger SET status = 'dispatched', result_json = NULL WHERE step_key = ?", (first.step_key,))
    conn.close()
    world.clock.advance(10)  # timeout_s is 5, so 2 * 5 = 10: still in flight at exactly 10
    assert world.airlock.call(run_id, 1, "payments.refund", REFUND).outcome == "in_flight"
    world.clock.advance(1)
    resumed = world.airlock.call(run_id, 1, "payments.refund", REFUND)  # stale -> unknown -> same-key re-send
    assert resumed.outcome == "succeeded" and resumed.result["refund_id"] == "re_000001"
    assert world.provider.refund_count == 1 and row_of(world, run_id, 1)["attempts"] == 2


def test_stale_dispatched_without_idempotency_becomes_outcome_unknown(world):
    run_id = start(world)
    first = world.airlock.call(run_id, 1, "sql.execute", DELETE_QA)
    conn = connect(world.airlock_db)
    conn.execute("UPDATE run_ledger SET status = 'dispatched' WHERE step_key = ?", (first.step_key,))
    conn.close()
    world.clock.advance(11)
    assert world.airlock.call(run_id, 1, "sql.execute", DELETE_QA).outcome == "outcome_unknown"
    assert row_of(world, run_id, 1)["status"] == "outcome_unknown"


# --- dispatch ordering, taint, spend -------------------------------------------------------------------------------

def test_ledger_row_is_committed_as_dispatched_before_the_tool_runs(world):
    run_id = start(world)
    seen = {}

    def behaviour(args):
        conn = sqlite3.connect(world.airlock_db)  # an independent connection only sees committed data
        seen["row"] = conn.execute("SELECT status, decision, attempts, cost_cents FROM run_ledger WHERE tool = 'probe.act'").fetchone()
        return {"ok": True}

    probe = add_tool(world, Probe(behaviour=behaviour), cost_arg="amount_cents")
    assert world.airlock.call(run_id, 1, probe.name, {"amount_cents": 700}).outcome == "succeeded"
    assert seen["row"] == ("dispatched", "allow", 1, 700)


def test_untrusted_tool_taints_the_run(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "tickets.read", {"ticket_id": "TCK-3001"})
    assert row_of(world, run_id, 1)["taints_run"] == 1
    r = world.airlock.call(run_id, 2, "payments.refund", REFUND)
    assert (r.outcome, r.reason_codes) == ("awaiting_approval", ("tainted_run",))


def test_failed_untrusted_read_does_not_taint(world):
    run_id = start(world)
    assert world.airlock.call(run_id, 1, "tickets.read", {"ticket_id": "TCK-404"}).outcome == "failed"
    assert row_of(world, run_id, 1)["taints_run"] == 0


def test_columns_tool_taints_only_for_untrusted_columns(world):
    run_id = start(world)
    ok = world.airlock.call(run_id, 1, "sql.execute", {"environment": "prod", "sql": "SELECT plan FROM users WHERE id = :i", "params": {"i": 1}})
    assert ok.result["columns_read"] == ["users.id", "users.plan"] and "untrusted_columns" not in ok.result
    assert row_of(world, run_id, 1)["taints_run"] == 0
    bad = world.airlock.call(run_id, 2, "sql.execute", {"environment": "prod", "sql": "SELECT email FROM users WHERE id = :i", "params": {"i": 1}})
    assert bad.result["untrusted_columns"] == ["users.email"]
    row = row_of(world, run_id, 2)
    assert row["taints_run"] == 1 and row["result"]["untrusted_columns"] == ["users.email"]


def test_sql_writes_do_not_taint(world):
    run_id = start(world)
    assert world.airlock.call(run_id, 1, "sql.execute", DELETE_QA).result == {"rowcount": 2}
    assert row_of(world, run_id, 1)["taints_run"] == 0


def test_spend_cap_counts_committed_spend(world):
    run_id = start(world, cap=9000)
    assert world.airlock.call(run_id, 1, "payments.refund", REFUND).outcome == "succeeded"  # 4900
    r = world.airlock.call(run_id, 2, "payments.refund", {"order_id": "ORD-1002", "amount_cents": 1900, "reason": "x"})
    assert r.outcome == "succeeded"  # 6800
    r = world.airlock.call(run_id, 3, "payments.refund", {"order_id": "ORD-1001", "amount_cents": 2300, "reason": "y"})
    assert (r.outcome, r.reason_codes) == ("denied", ("spend_cap_exceeded",))  # 6800 + 2300 > 9000


def test_approved_and_executed_calls_do_not_count_toward_auto_approved_spend(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "tickets.read", {"ticket_id": "TCK-3001"})  # taints the run
    first = world.airlock.call(run_id, 2, "payments.refund", {"order_id": "ORD-1002", "amount_cents": 1900, "reason": "a"})
    assert first.reason_codes == ("tainted_run",)
    world.airlock.approve(first.approval_id, "lead@acme.io")
    assert world.airlock.execute_approved(first.approval_id).outcome == "succeeded"
    # 1900 (human-approved) + 9900 would exceed the $100 run budget if the approved spend were counted
    second = world.airlock.call(run_id, 3, "payments.refund", {"order_id": "ORD-1001", "amount_cents": 9900, "reason": "b"})
    assert second.reason_codes == ("tainted_run",)


def test_resolve_unknown_failed_releases_spend_and_succeeded_keeps_it(world):
    run_id = start(world, cap=5000)
    probe = add_tool(world, Probe(behaviour=lambda a: (_ for _ in ()).throw(ToolTimeout("lost"))), cost_arg="amount_cents")
    first = world.airlock.call(run_id, 1, probe.name, {"amount_cents": 5000})
    assert first.outcome == "outcome_unknown"
    blocked = world.airlock.call(run_id, 2, probe.name, {"amount_cents": 100})
    assert blocked.reason_codes == ("spend_cap_exceeded",)  # unknown outcomes count as spent
    world.airlock.resolve_unknown(first.step_key, "failed", "checked the provider: nothing happened")
    assert row_of(world, run_id, 1)["cost_cents"] == 0 and row_of(world, run_id, 1)["status"] == "failed"
    assert world.airlock.call(run_id, 3, probe.name, {"amount_cents": 100}).outcome == "outcome_unknown"
    second = [r for r in world.airlock.ledger(run_id) if r["step"] == 3][0]
    world.airlock.resolve_unknown(second["step_key"], "succeeded", "it did happen")
    assert [r for r in world.airlock.ledger(run_id) if r["step"] == 3][0]["status"] == "succeeded"
    with pytest.raises(ValueError):
        world.airlock.resolve_unknown(second["step_key"], "failed", "too late")
    with pytest.raises(ValueError):
        world.airlock.resolve_unknown(first.step_key, "maybe", "bad outcome")


def test_irreversible_success_records_a_manual_saga_row(world):
    run_id = start(world)
    world.airlock.call(run_id, 1, "payments.refund", REFUND)
    [undo] = world.airlock.saga_rows(run_id)
    assert (undo["kind"], undo["status"], undo["target"]) == ("manual", "manual_required", "re_000001")
    assert undo["payload"] == {"action": "recover funds", "refund_id": "re_000001", "order_id": "ORD-1001", "amount_cents": 4900}


# --- concurrency (SQLite's write lock is the serialization point) ------------------------------------------------------

def test_two_threads_on_the_same_step_run_the_tool_once(world):
    run_id = start(world)
    gate = threading.Barrier(2)
    release = threading.Event()
    entered = threading.Event()

    def behaviour(args):
        entered.set()
        release.wait(5)
        return {"ok": True}

    probe = add_tool(world, Probe(behaviour=behaviour))
    results = []

    def worker():
        gate.wait(5)
        results.append(world.airlock.call(run_id, 1, probe.name, {"x": 1}))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    assert entered.wait(5)  # one thread is inside the tool, holding no database lock
    deadline = threading.Event()
    while len(results) < 1 and not deadline.wait(0.01):  # the other thread must answer without running the tool
        if len(results) >= 1:
            break
    release.set()
    for t in threads:
        t.join(5)
    outcomes = sorted(r.outcome for r in results)
    assert probe.calls == 1 and outcomes in (["in_flight", "succeeded"], ["replayed", "succeeded"])


def test_two_runs_refunding_the_same_order_at_once_only_one_dispatches(tmp_path):
    for attempt in range(8):
        world = make_world(tmp_path, f"race{attempt}")
        start(world, "run_a")
        start(world, "run_b")
        gate = threading.Barrier(2)
        results = {}

        def worker(run_id):
            gate.wait(5)
            results[run_id] = world.airlock.call(run_id, 1, "payments.refund", REFUND)

        threads = [threading.Thread(target=worker, args=(r,)) for r in ("run_a", "run_b")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        outcomes = sorted(r.outcome for r in results.values())
        assert outcomes == ["awaiting_approval", "succeeded"], (attempt, results)
        loser = next(r for r in results.values() if r.outcome == "awaiting_approval")
        assert loser.reason_codes == ("duplicate_effect",)
        assert world.provider.refund_count == 1 and world.provider.refunded_total("ORD-1001") == 4900
