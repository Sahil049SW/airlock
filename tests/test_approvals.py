import json
import sqlite3
import threading

import pytest

from src.fakes import FREEZE_END, FREEZE_START, seed_app_db
from src.schema import connect

SMALL = {"order_id": "ORD-1002", "amount_cents": 1900, "reason": "late delivery"}
BIG = {"order_id": "ORD-1003", "amount_cents": 50000, "reason": "admin override"}
BASIC_SUBQUERY = {"environment": "prod", "params": {"p": "basic"},
                  "sql": "DELETE FROM users WHERE id IN (SELECT id FROM users WHERE plan = :p)"}


def start(world, run_id="run_a", cap=100000):
    return world.airlock.start_run("agent", "task", "trusted", "prod", cap, run_id=run_id)


def tainted_refund(world, args=SMALL, run_id="run_a"):
    """Read the ticket (taints the run), then propose a refund: returns the awaiting_approval CallResult."""
    start(world, run_id)
    world.airlock.call(run_id, 1, "tickets.read", {"ticket_id": "TCK-3001"})
    r = world.airlock.call(run_id, 2, "payments.refund", args)
    assert r.outcome == "awaiting_approval"
    return r


def approval_count(world):
    conn = sqlite3.connect(world.airlock_db)
    return conn.execute("SELECT COUNT(*) FROM approval_queue").fetchone()[0]


def test_pending_to_approved_to_executed(world):
    r = tainted_refund(world)
    a = world.airlock.get_approval(r.approval_id)
    assert (a["status"], a["reason_codes"], a["amount_cents"], a["approved_row_count"]) == ("pending", ["tainted_run"], 1900, None)
    assert a["expires_at"] == a["requested_at"] + 86400
    assert a["taint_sources"] == [{"step": 1, "tool": "tickets.read", "ref": "TCK-3001"}]

    approved = world.airlock.approve(r.approval_id, "lead@acme.io", "looks real")
    assert (approved["status"], approved["decided_by"], approved["decision_note"]) == ("approved", "lead@acme.io", "looks real")
    assert world.provider.refund_count == 0  # approving is not executing

    done = world.airlock.execute_approved(r.approval_id)
    assert done.outcome == "succeeded" and done.result["refund_id"] == "re_000001"
    assert world.provider.refunded_total("ORD-1002") == 1900
    a = world.airlock.get_approval(r.approval_id)
    assert a["status"] == "executed" and a["executed_at"] is not None
    ledger = [x for x in world.airlock.ledger("run_a") if x["step"] == 2][0]
    assert (ledger["status"], ledger["decision"], ledger["reason_codes"]) == ("succeeded", "allow", ["tainted_run"])
    assert approval_count(world) == 1  # execute_approved never creates a second approval
    again = world.airlock.call("run_a", 2, "payments.refund", SMALL)  # a retry of the step now replays
    assert again.outcome == "replayed"
    with pytest.raises(ValueError):
        world.airlock.execute_approved(r.approval_id)  # already executed


def test_reset_approval_cannot_replay_an_executed_action(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    assert world.airlock.execute_approved(r.approval_id).outcome == "succeeded"
    assert (world.provider.refund_count, world.provider.refunded_total("ORD-1002")) == (1, 1900)

    conn = connect(world.airlock_db)
    conn.execute("UPDATE approval_queue SET status = 'approved', executed_at = NULL WHERE approval_id = ?",
                 (r.approval_id,))
    conn.close()
    with pytest.raises(ValueError):
        world.airlock.execute_approved(r.approval_id)
    assert (world.provider.refund_count, world.provider.refunded_total("ORD-1002")) == (1, 1900)


def test_concurrent_execute_approved_dispatches_once(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    barrier = threading.Barrier(2)
    results, errors = [], []

    def worker():
        barrier.wait(5)
        try:
            results.append(world.airlock.execute_approved(r.approval_id))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(results) == 1 and results[0].outcome == "succeeded"
    assert len(errors) == 1 and isinstance(errors[0], ValueError), errors
    assert (world.provider.refund_count, world.provider.refunded_total("ORD-1002")) == (1, 1900)


def test_execute_requires_an_approved_approval(world):
    r = tainted_refund(world)
    with pytest.raises(ValueError, match="pending"):
        world.airlock.execute_approved(r.approval_id)
    with pytest.raises(ValueError):
        world.airlock.execute_approved(999)
    world.airlock.approve(r.approval_id, "lead")
    with pytest.raises(ValueError, match="approved"):
        world.airlock.approve(r.approval_id, "lead")  # only pending approvals can be decided


def test_reject_marks_the_ledger_rejected_and_the_step_stays_rejected(world):
    r = tainted_refund(world, BIG)
    rejected = world.airlock.reject(r.approval_id, "lead@acme.io", "prompt injection")
    assert (rejected["status"], rejected["decision_note"]) == ("rejected", "prompt injection")
    assert [x for x in world.airlock.ledger("run_a") if x["step"] == 2][0]["status"] == "rejected"
    assert world.airlock.call("run_a", 2, "payments.refund", BIG).outcome == "rejected"
    with pytest.raises(ValueError):
        world.airlock.execute_approved(r.approval_id)
    assert world.provider.refund_count == 0


def test_approval_expires_at_requested_at_plus_ttl(world):
    r = tainted_refund(world)
    world.clock.advance(86399)
    assert world.airlock.get_approval(r.approval_id)["status"] == "pending"
    world.clock.advance(1)  # now == expires_at
    expired = world.airlock.approve(r.approval_id, "lead")
    assert expired["status"] == "expired" and expired["decided_by"] is None
    assert [x for x in world.airlock.ledger("run_a") if x["step"] == 2][0]["status"] == "expired"
    assert world.airlock.call("run_a", 2, "payments.refund", SMALL).outcome == "expired"


def test_expire_approvals_sweeps_pending_and_approved_rows(world):
    r1 = tainted_refund(world, SMALL, "run_a")
    r2 = tainted_refund(world, {"order_id": "ORD-1001", "amount_cents": 100, "reason": "x"}, "run_b")
    world.airlock.approve(r2.approval_id, "lead")
    assert world.airlock.expire_approvals() == []
    world.clock.advance(86400)
    assert sorted(world.airlock.expire_approvals()) == sorted([r1.approval_id, r2.approval_id])
    assert world.airlock.expire_approvals() == []
    assert world.airlock.get_approval(r2.approval_id)["status"] == "expired"


def test_approved_but_expired_before_execution(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    world.clock.advance(86400)
    result = world.airlock.execute_approved(r.approval_id)
    assert result.outcome == "expired" and world.provider.refund_count == 0
    assert world.airlock.get_approval(r.approval_id)["status"] == "expired"


def test_args_hash_mismatch_aborts_execution(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    conn = connect(world.airlock_db)  # an attacker (or a bug) rewrites the ledger args after approval
    tampered = dict(SMALL, amount_cents=9000)
    conn.execute("UPDATE run_ledger SET args_json = ? WHERE step_key = ?", (json.dumps(tampered, sort_keys=True), r.step_key))
    conn.close()
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("args_hash_mismatch",))
    a = world.airlock.get_approval(r.approval_id)
    assert (a["status"], a["abort_codes"]) == ("aborted_stale", ["args_hash_mismatch"])
    assert world.provider.refund_count == 0


def test_scenario_3d_freeze_after_approval_makes_it_stale(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    world.airlock.freeze("prod", world.clock() - 10, world.clock() + 1000, "incident", "ops")
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("environment_frozen",))
    a = world.airlock.get_approval(r.approval_id)
    assert (a["status"], a["abort_codes"]) == ("aborted_stale", ["environment_frozen"])
    assert [x for x in world.airlock.ledger("run_a") if x["step"] == 2][0]["status"] == "rejected"
    assert world.provider.refund_count == 0


def test_a_new_approval_class_code_that_was_not_approved_aborts(world):
    r = tainted_refund(world)  # approved for tainted_run only
    world.airlock.approve(r.approval_id, "lead")
    # meanwhile another run refunds the same order and amount: now this one is a duplicate effect
    world.airlock.start_run("agent", "task", "trusted", "prod", 100000, run_id="run_other")
    assert world.airlock.call("run_other", 1, "payments.refund", SMALL).outcome == "succeeded"
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("duplicate_effect",))
    assert world.airlock.get_approval(r.approval_id)["abort_codes"] == ["duplicate_effect"]
    assert world.provider.refund_count == 1  # only the other run's refund


def test_an_already_approved_code_that_still_applies_does_not_abort(world):
    # the duplicate exists at approval time, the human waives it, and it is still there at execution
    twice = {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "damaged"}
    world.airlock.start_run("agent", "task", "trusted", "prod", 100000, run_id="run_a")
    world.airlock.call("run_a", 1, "payments.refund", twice)
    r = world.airlock.call("run_a", 2, "payments.refund", twice)
    assert r.reason_codes == ("duplicate_effect",)
    world.airlock.approve(r.approval_id, "lead", "customer really was charged twice")
    assert world.airlock.execute_approved(r.approval_id).outcome == "succeeded"
    assert world.provider.refunded_total("ORD-1001") == 9800


def test_run_closed_after_approval_aborts(world):
    r = tainted_refund(world)
    world.airlock.approve(r.approval_id, "lead")
    world.airlock.close_run("run_a")
    result = world.airlock.execute_approved(r.approval_id)
    assert result.reason_codes == ("run_closed",) and world.provider.refund_count == 0


def test_auto_budget_is_not_raised_when_executing_an_approved_call(world):
    # a 9900 refund auto-approves; the next 9900 exceeds the run budget, so it is held for a human...
    start(world)
    assert world.airlock.call("run_a", 1, "payments.refund", {"order_id": "ORD-1003", "amount_cents": 9900, "reason": "a"}).outcome == "succeeded"
    r = world.airlock.call("run_a", 2, "payments.refund", {"order_id": "ORD-1003", "amount_cents": 9800, "reason": "b"})
    assert r.reason_codes == ("auto_budget_exceeded",)
    world.airlock.approve(r.approval_id, "lead")
    # ...and executing it re-checks the budget as exceeded again, which must NOT abort: a human approved it.
    assert world.airlock.execute_approved(r.approval_id).outcome == "succeeded"


# --- blast radius (scenario 1d / 1e) -----------------------------------------------------------------------------

def test_blast_radius_escalates_with_the_row_count_the_human_saw(world):
    world.policy("sql.execute", sql_max_rows=1)
    start(world)
    r = world.airlock.call("run_a", 1, "sql.execute", BASIC_SUBQUERY)
    assert (r.outcome, r.reason_codes) == ("awaiting_approval", ("sql_blast_radius",))
    a = world.airlock.get_approval(r.approval_id)
    assert (a["approved_row_count"], a["reason_codes"], a["status"]) == (2, ["sql_blast_radius"], "pending")
    assert world.users() == 5
    row = [x for x in world.airlock.ledger("run_a") if x["step"] == 1][0]
    assert (row["decision"], row["status"], row["reason_codes"]) == ("approval", "awaiting_approval", ["sql_blast_radius"])
    assert world.airlock.call("run_a", 1, "sql.execute", BASIC_SUBQUERY).approval_id == r.approval_id


def test_approved_blast_radius_executes_for_the_row_count_that_was_approved(world):
    world.policy("sql.execute", sql_max_rows=1)
    start(world)
    r = world.airlock.call("run_a", 1, "sql.execute", BASIC_SUBQUERY)
    world.airlock.approve(r.approval_id, "lead")
    done = world.airlock.execute_approved(r.approval_id)
    assert done.outcome == "succeeded" and done.result == {"rowcount": 2} and world.users() == 3
    assert approval_count(world) == 1
    assert [u["status"] for u in world.airlock.saga_rows("run_a")] == ["registered"]


def test_scenario_1e_approved_row_count_is_binding(world):
    world.policy("sql.execute", sql_max_rows=1)
    start(world)
    r = world.airlock.call("run_a", 1, "sql.execute", BASIC_SUBQUERY)
    world.sql("INSERT INTO users (id, email, plan) VALUES (6, 'erin@acme.io', 'basic')")  # the table grew
    world.airlock.approve(r.approval_id, "lead")
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("sql_blast_radius",))
    a = world.airlock.get_approval(r.approval_id)
    assert (a["status"], a["abort_codes"]) == ("aborted_stale", ["sql_blast_radius"])
    assert world.users() == 6 and approval_count(world) == 1
    assert [x for x in world.airlock.ledger("run_a") if x["step"] == 1][0]["status"] == "rejected"


def test_unapproved_dispatch_time_code_aborts_without_a_second_approval(world):
    # approved only for tainted_run; at dispatch the statement turns out to exceed sql_max_rows
    world.policy("sql.execute", sql_max_rows=1)
    start(world)
    world.airlock.call("run_a", 1, "tickets.read", {"ticket_id": "TCK-3001"})
    r = world.airlock.call("run_a", 2, "sql.execute", BASIC_SUBQUERY)
    assert r.reason_codes == ("tainted_run",)
    world.airlock.approve(r.approval_id, "lead")
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("sql_blast_radius",))
    assert world.airlock.get_approval(r.approval_id)["abort_codes"] == ["sql_blast_radius"]
    assert world.users() == 5 and approval_count(world) == 1


def _proposed_sql_before_policy_change(world, tmp_path):
    start(world)
    world.airlock.call("run_a", 1, "tickets.read", {"ticket_id": "TCK-3001"})
    r = world.airlock.call("run_a", 2, "sql.execute", {
        "sql": "UPDATE users SET plan='hacked' WHERE id=1", "params": {}})
    assert r.outcome == "awaiting_approval" and r.reason_codes == ("tainted_run",)
    assert [x for x in world.airlock.ledger("run_a") if x["step"] == 2][0]["environment"] == "prod"
    world.airlock.approve(r.approval_id, "lead")
    staging = str(tmp_path / "staging.db")
    seed_app_db(staging)
    world.airlock.tools["sql.execute"].env_dbs["staging"] = staging
    world.policy("sql.execute", default_environment="staging")
    return r, staging


def test_execute_approved_checks_the_freeze_of_the_proposed_environment(world, tmp_path):
    r, staging = _proposed_sql_before_policy_change(world, tmp_path)
    world.airlock.freeze("prod", world.clock() - 10, world.clock() + 1000, "incident", "ops")
    result = world.airlock.execute_approved(r.approval_id)
    assert (result.outcome, result.reason_codes) == ("rejected", ("environment_frozen",))
    a = world.airlock.get_approval(r.approval_id)
    assert (a["status"], a["abort_codes"]) == ("aborted_stale", ["environment_frozen"])
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("basic",)]
    assert sqlite3.connect(staging).execute("SELECT plan FROM users WHERE id = 1").fetchone() == ("basic",)


def test_execute_approved_dispatches_to_the_proposed_environment_without_freeze(world, tmp_path):
    r, staging = _proposed_sql_before_policy_change(world, tmp_path)
    done = world.airlock.execute_approved(r.approval_id)
    assert done.outcome == "succeeded" and done.result == {"rowcount": 1}
    assert world.sql("SELECT plan FROM users WHERE id = 1") == [("hacked",)]
    assert sqlite3.connect(staging).execute("SELECT plan FROM users WHERE id = 1").fetchone() == ("basic",)


def test_a_denied_retry_at_the_same_step_does_not_make_the_approval_stale(world):
    r = tainted_refund(world)
    mismatch = world.airlock.call("run_a", 2, "payments.refund", dict(SMALL, amount_cents=5000))
    assert mismatch.outcome == "denied" and "step_args_mismatch" in mismatch.reason_codes
    world.airlock.approve(r.approval_id, "lead")
    assert world.airlock.execute_approved(r.approval_id).outcome == "succeeded"
