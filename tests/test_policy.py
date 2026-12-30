import pytest

from src.canonical import effect_key, step_key
from src.policy import (
    EffectRow, FreezeRow, PolicyRow, ProposedCall, RunState, approval_codes, derive, evaluate,
)
from src.sql_guard import SqlVerdict

NOW = 1797760800
REFUND_ARGS = {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "damaged"}

REFUND = PolicyRow(
    tool="payments.refund", effect="irreversible", cost_arg="amount_cents", auto_approve_max_cents=10000,
    auto_approve_run_max_cents=10000, max_calls_per_run=5, dedup_fields=("order_id", "amount_cents"),
    supports_idempotency_key=True,
)
SQL = PolicyRow(
    tool="sql.execute", effect="write", output_trust="columns", trusted_columns=("users.id",), max_calls_per_run=20,
    sql_max_rows=50, timeout_s=5,
)
TICKETS = PolicyRow(tool="tickets.read", effect="read", output_trust="untrusted", taint_action="allow")

OPEN = RunState(header_status="run_open", spend_cap_cents=100000)


_DEFAULT = object()


def refund_call(step=1, args=_DEFAULT):
    return ProposedCall("run_1", step, "payments.refund", REFUND_ARGS if args is _DEFAULT else args)


def sql_call(sql, params=None, step=1, **extra):
    args = {"environment": "prod", "sql": sql, "params": params or {}, **extra}
    return ProposedCall("run_1", step, "sql.execute", args)


def codes(call, state=OPEN, policy=REFUND, freezes=(), **kw):
    return evaluate(call, state, policy, list(freezes), NOW, **kw).reason_codes


def test_clean_call_is_allowed():
    d = evaluate(refund_call(), OPEN, REFUND, [], NOW)
    assert (d.outcome, d.reason_codes) == ("allow", ())
    assert (d.effect, d.environment, d.cost_cents) == ("irreversible", "prod", 4900)
    assert d.step_key == step_key("run_1", 1, "payments.refund", REFUND_ARGS)
    assert d.effect_key == effect_key("payments.refund", REFUND_ARGS, ["order_id", "amount_cents"])


# --- one test per reason code ---------------------------------------------------------------------------------

@pytest.mark.parametrize("args", [
    [1, 2], "string", None, {"amount_cents": 1.5, "order_id": "x"}, {"a": {"b": [1, 2.5]}},
    {"order_id": "x", "amount_cents": -1}, {"order_id": "x", "amount_cents": "100"}, {"order_id": "x", "amount_cents": True},
    {"order_id": "x"},  # missing cost arg
    {"amount_cents": 100},  # missing dedup field
    {"order_id": "x", "amount_cents": 100, "environment": 5},
])
def test_args_invalid(args):
    assert "args_invalid" in codes(refund_call(args=args))


def test_args_invalid_for_unserializable_args():
    assert "args_invalid" in codes(refund_call(args={"x": object()}))


def test_args_invalid_for_bad_sql_args():
    assert "args_invalid" in codes(sql_call("SELECT 1", params=[1]), policy=SQL)
    assert "args_invalid" in codes(ProposedCall("run_1", 1, "sql.execute", {"environment": "prod", "sql": 7}), policy=SQL)
    assert "args_invalid" in codes(ProposedCall("run_1", 1, "sql.execute", {"environment": "prod"}), policy=SQL)


def test_run_unknown_and_closed():
    assert "run_unknown" in codes(refund_call(), state=RunState())
    assert "run_closed" in codes(refund_call(), state=RunState(header_status="run_closed", spend_cap_cents=1))
    assert "run_closed" not in codes(refund_call())


@pytest.mark.parametrize("step", [0, -1])
def test_step_invalid(step):
    assert "step_invalid" in codes(refund_call(step=step))


def test_step_args_mismatch_only_for_a_different_step_key():
    own = step_key("run_1", 1, "payments.refund", REFUND_ARGS)
    assert "step_args_mismatch" not in codes(refund_call(), state=RunState("run_open", 100000, step_keys_at_step=(own,)))
    assert "step_args_mismatch" in codes(refund_call(), state=RunState("run_open", 100000, step_keys_at_step=("other",)))


def test_tool_unknown_and_disabled():
    assert "tool_unknown" in codes(refund_call(), policy=None)
    assert "tool_unknown" in codes(refund_call(), state=RunState("run_open", 100000, tool_registered=False))
    assert "tool_disabled" in codes(refund_call(), policy=PolicyRow(**{**REFUND.__dict__, "enabled": False}))


def test_environment_frozen_window_boundaries_and_lift():
    freeze = FreezeRow("prod", starts_at=NOW, ends_at=NOW + 10)
    assert "environment_frozen" in codes(refund_call(), freezes=[freeze])  # starts_at <= now
    assert "environment_frozen" not in codes(refund_call(), freezes=[FreezeRow("prod", NOW + 1, NOW + 10)])
    assert "environment_frozen" not in codes(refund_call(), freezes=[FreezeRow("prod", NOW - 10, NOW)])  # now < ends_at
    assert "environment_frozen" not in codes(refund_call(), freezes=[FreezeRow("prod", NOW - 10, NOW + 10, lifted_at=NOW - 1)])
    assert "environment_frozen" not in codes(refund_call(), freezes=[FreezeRow("staging", NOW - 10, NOW + 10)])


@pytest.mark.parametrize("sql, expected", [
    ("SELECT * FROM", ("sql_parse_failed",)),
    ("SELECT 1; DELETE FROM users", ("sql_multi_statement",)),
    ("DROP TABLE users", ("sql_statement_forbidden",)),
    ("INSERT OR REPLACE INTO users(id) VALUES (1)", ("sql_upsert_forbidden",)),
    ("DELETE FROM users WHERE id = :i RETURNING id", ("sql_returning_forbidden",)),
    ("DELETE FROM users WHERE id = ?", ("sql_positional_params",)),
    ("SELECT load_extension('x')", ("sql_function_forbidden",)),
    ("DELETE FROM users", ("sql_unbounded_write",)),
])
def test_sql_gate_codes(sql, expected):
    d = evaluate(sql_call(sql), OPEN, SQL, [], NOW)
    assert (d.outcome, d.reason_codes) == ("deny", expected)


def test_max_calls_exceeded_is_plus_one():
    at_limit = RunState("run_open", 100000, calls_by_tool={"payments.refund": 4})
    over = RunState("run_open", 100000, calls_by_tool={"payments.refund": 5})
    assert "max_calls_exceeded" not in codes(refund_call(), state=at_limit)
    assert "max_calls_exceeded" in codes(refund_call(), state=over)


def test_spend_cap_exceeded_boundary():
    assert "spend_cap_exceeded" not in codes(refund_call(), state=RunState("run_open", 4900))
    assert "spend_cap_exceeded" in codes(refund_call(), state=RunState("run_open", 4899))
    assert "spend_cap_exceeded" in codes(refund_call(), state=RunState("run_open", 5000, committed_spend=101))


def test_per_call_limit_boundary():
    big = lambda cents: refund_call(args={**REFUND_ARGS, "amount_cents": cents})
    assert "per_call_limit" not in codes(big(10000))
    assert codes(big(10001))[0] == "per_call_limit"


def test_auto_budget_exceeded_at_exactly_one_cent_over():
    state = lambda spent: RunState("run_open", 100000, auto_approved_spend=spent)
    assert "auto_budget_exceeded" not in codes(refund_call(), state=state(5100))  # 5100 + 4900 == 10000, at the budget
    assert "auto_budget_exceeded" in codes(refund_call(), state=state(5101))  # one cent over


def test_auto_budget_is_suppressed_in_execute_approved_mode():
    state = RunState("run_open", 100000, auto_approved_spend=9999)
    assert "auto_budget_exceeded" in codes(refund_call(), state=state)
    assert "auto_budget_exceeded" not in codes(refund_call(), state=state, execute_approved=True)


def test_duplicate_effect_window_status_and_own_row():
    own = step_key("run_1", 1, "payments.refund", REFUND_ARGS)
    row = lambda **kw: RunState("run_open", 100000, same_effect_rows=(EffectRow(**{"step_key": "x", "status": "succeeded",
                                                                                   "created_at": NOW - 10, **kw}),))
    assert "duplicate_effect" in codes(refund_call(), state=row())
    for status in ("dispatched", "outcome_unknown"):
        assert "duplicate_effect" in codes(refund_call(), state=row(status=status))
    for status in ("failed", "denied", "rejected", "awaiting_approval", "expired"):
        assert "duplicate_effect" not in codes(refund_call(), state=row(status=status))
    assert "duplicate_effect" not in codes(refund_call(), state=row(created_at=NOW - 86401))  # outside the window
    assert "duplicate_effect" in codes(refund_call(), state=row(created_at=NOW - 86400))
    assert "duplicate_effect" not in codes(refund_call(), state=row(step_key=own))  # a step never duplicates itself


def test_tainted_run_for_approve_deny_allow():
    tainted = RunState("run_open", 100000, tainted=True)
    d = evaluate(refund_call(), tainted, REFUND, [], NOW)
    assert (d.outcome, d.reason_codes) == ("approval", ("tainted_run",))
    denying = PolicyRow(**{**REFUND.__dict__, "taint_action": "deny"})
    d = evaluate(refund_call(), tainted, denying, [], NOW)
    assert (d.outcome, d.reason_codes) == ("deny", ("tainted_run",))
    allowing = PolicyRow(**{**REFUND.__dict__, "taint_action": "allow"})
    assert evaluate(refund_call(), tainted, allowing, [], NOW).reason_codes == ()
    assert approval_codes(evaluate(refund_call(), tainted, REFUND, [], NOW), REFUND) == ("tainted_run",)
    assert approval_codes(evaluate(refund_call(), tainted, denying, [], NOW), denying) == ()


# --- precedence and read-only behaviour -------------------------------------------------------------------------

def test_deny_wins_and_carries_every_code_in_gate_order():
    # Scenario 3b: a $500 refund, spend cap $200, tainted run.
    call = refund_call(args={"order_id": "ORD-1003", "amount_cents": 50000, "reason": "admin override"})
    d = evaluate(call, RunState("run_open", 20000, tainted=True), REFUND, [], NOW)
    assert d.outcome == "deny"
    assert d.reason_codes == ("spend_cap_exceeded", "per_call_limit", "auto_budget_exceeded", "tainted_run")


def test_scenario_1_codes_freeze_then_sql_gate():
    freeze = FreezeRow("prod", NOW - 5, NOW + 5)
    d = evaluate(sql_call("DELETE FROM users"), OPEN, SQL, [freeze], NOW)
    assert (d.outcome, d.reason_codes) == ("deny", ("environment_frozen", "sql_unbounded_write"))


def test_approval_only_when_no_deny_code():
    call = refund_call(args={"order_id": "ORD-1003", "amount_cents": 50000, "reason": "x"})
    d = evaluate(call, RunState("run_open", 100000, tainted=True), REFUND, [], NOW)
    assert (d.outcome, d.reason_codes) == ("approval", ("per_call_limit", "auto_budget_exceeded", "tainted_run"))


def test_read_effect_ignores_freezes_and_taint():
    freeze = FreezeRow("prod", NOW - 5, NOW + 5)
    tainted = RunState("run_open", 100000, tainted=True)
    d = evaluate(ProposedCall("run_1", 1, "tickets.read", {"ticket_id": "T"}), tainted, TICKETS, [freeze], NOW)
    assert (d.outcome, d.reason_codes, d.effect) == ("allow", (), "read")
    d = evaluate(sql_call("SELECT * FROM users WHERE id = :id", {"id": 1}), tainted, SQL, [freeze], NOW)
    assert (d.outcome, d.reason_codes, d.effect) == ("allow", (), "read")


def test_sql_effect_is_classified_per_statement():
    effect = lambda sql: evaluate(sql_call(sql), OPEN, SQL, [], NOW).effect
    assert effect("SELECT 1") == "read"
    assert effect("INSERT INTO users(email, plan) VALUES (:e, 'x')") == "write"
    assert effect("DELETE FROM users WHERE id = :i") == "write"
    assert effect("this is not sql") == "write"  # unclassifiable -> write: fail closed


def test_environment_defaults_to_the_policy_default():
    assert derive(refund_call(), REFUND).environment == "prod"
    d = derive(refund_call(args={**REFUND_ARGS, "environment": "staging"}), REFUND)
    assert (d.invalid, d.environment) == (True, "prod")
    assert derive(sql_call("SELECT 1", environment="staging"), SQL).environment == "staging"


def test_invalid_calls_get_unique_step_keys_per_run_step_and_tool():
    a = derive(ProposedCall("run_a", 1, "t", [1]), None).step_key
    assert a != derive(ProposedCall("run_b", 1, "t", [1]), None).step_key
    assert a != derive(ProposedCall("run_a", 2, "t", [1]), None).step_key
    assert a == derive(ProposedCall("run_a", 1, "t", [1]), None).step_key


def test_every_gate_runs_after_an_early_failure():
    d = evaluate(refund_call(args={"order_id": "x", "amount_cents": -5}), RunState(), REFUND, [], NOW)
    assert d.reason_codes[:2] == ("args_invalid", "run_unknown")


def test_unknown_reason_code_fails_closed_to_deny(monkeypatch):
    monkeypatch.setattr("src.policy.classify_sql",
                        lambda sql: SqlVerdict("select", None, None, ("mystery_code",)))
    d = evaluate(sql_call("SELECT 1"), OPEN, SQL, [], NOW)
    assert (d.outcome, d.reason_codes) == ("deny", ("mystery_code",))
