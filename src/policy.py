"""The decision pipeline (spec section 4). Pure: no I/O, no clock, no database.

The gateway reads the ledger and the freezes, builds a RunState, and calls `evaluate`. Every gate runs even after an
earlier one has failed; the codes are collected in gate order. Any deny-class code means DENIED, otherwise any
approval-class code means AWAITING_APPROVAL, otherwise ALLOW.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from src.canonical import args_hash as _args_hash
from src.canonical import canonical_json, effect_key as _effect_key, sha256_hex, step_key as _step_key
from src.sql_guard import SqlVerdict, classify_sql

DENY_CODES = frozenset({
    "args_invalid", "run_unknown", "run_closed", "step_invalid", "step_args_mismatch", "tool_unknown", "tool_disabled",
    "environment_frozen", "sql_parse_failed", "sql_multi_statement", "sql_statement_forbidden", "sql_upsert_forbidden",
    "sql_returning_forbidden", "sql_positional_params", "sql_function_forbidden", "sql_unbounded_write",
    "max_calls_exceeded", "spend_cap_exceeded",
})
APPROVAL_CODES = frozenset({"per_call_limit", "auto_budget_exceeded", "duplicate_effect", "sql_blast_radius"})
# tainted_run is approval-class or deny-class depending on the tool's taint_action.

LIVE_EFFECT_STATUSES = ("dispatched", "succeeded", "outcome_unknown")  # statuses that count as "the effect happened"


@dataclass(frozen=True)
class PolicyRow:
    tool: str
    effect: str
    enabled: bool = True
    output_trust: str = "trusted"
    trusted_columns: Tuple[str, ...] = ()
    default_environment: str = "prod"
    cost_arg: Optional[str] = None
    auto_approve_max_cents: Optional[int] = None
    auto_approve_run_max_cents: Optional[int] = None
    max_calls_per_run: Optional[int] = None
    dedup_fields: Tuple[str, ...] = ()
    dedup_window_s: int = 86400
    taint_action: str = "approve"
    supports_idempotency_key: bool = False
    timeout_s: float = 10.0
    sql_max_rows: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "PolicyRow":
        csv = lambda v: tuple(p.strip() for p in v.split(",") if p.strip()) if v else ()
        return cls(
            tool=row["tool"], effect=row["effect"], enabled=bool(row["enabled"]), output_trust=row["output_trust"],
            trusted_columns=csv(row["trusted_columns"]), default_environment=row["default_environment"],
            cost_arg=row["cost_arg"], auto_approve_max_cents=row["auto_approve_max_cents"],
            auto_approve_run_max_cents=row["auto_approve_run_max_cents"], max_calls_per_run=row["max_calls_per_run"],
            dedup_fields=csv(row["dedup_fields"]), dedup_window_s=row["dedup_window_s"],
            taint_action=row["taint_action"], supports_idempotency_key=bool(row["supports_idempotency_key"]),
            timeout_s=float(row["timeout_s"]), sql_max_rows=row["sql_max_rows"],
        )


@dataclass(frozen=True)
class FreezeRow:
    environment: str
    starts_at: int
    ends_at: int
    lifted_at: Optional[int] = None
    tool_glob: str = "*"  # matched by the gateway (SQLite GLOB) before evaluate is called


@dataclass(frozen=True)
class EffectRow:
    step_key: str
    status: str
    created_at: int


@dataclass(frozen=True)
class ProposedCall:
    run_id: str
    step: int
    tool: str
    args: Any


@dataclass(frozen=True)
class RunState:
    """Everything evaluate needs from the ledger, derived by the gateway (spec section 3 'Design note')."""

    header_status: Optional[str] = None  # None = no header row (run_unknown); 'run_open' | 'run_closed'
    spend_cap_cents: int = 0
    committed_spend: int = 0
    calls_by_tool: Mapping[str, int] = field(default_factory=dict)
    tainted: bool = False
    auto_approved_spend: int = 0  # for the proposed call's tool
    step_keys_at_step: Tuple[str, ...] = ()  # step_keys of ledger rows already at (run_id, step)
    same_effect_rows: Tuple[EffectRow, ...] = ()  # ledger rows sharing the call's effect_key
    tool_registered: bool = True


@dataclass(frozen=True)
class Derived:
    step_key: str
    canonical_args: Optional[str]
    args_hash: Optional[str]
    environment: str
    effect: str  # read | write | irreversible | none
    cost_cents: int
    effect_key: Optional[str]
    verdict: Optional[SqlVerdict]
    invalid: bool


@dataclass(frozen=True)
class Decision:
    outcome: str  # allow | deny | approval
    reason_codes: Tuple[str, ...]
    effect: str
    environment: str
    cost_cents: int
    effect_key: Optional[str]
    canonical_args: Optional[str]
    step_key: str
    verdict: Optional[SqlVerdict]
    args_hash: Optional[str] = None


def derive(call: ProposedCall, policy: Optional[PolicyRow]) -> Derived:
    """The derive phase: canonical args, step_key, environment, SQL verdict, effective effect, cost and effect_key."""
    env_fallback = policy.default_environment if policy else "unknown"
    canonical: Optional[str] = None
    invalid = False
    try:
        if not isinstance(call.args, dict):
            raise TypeError("args must be a JSON object")
        canonical = canonical_json(call.args)
    except (TypeError, ValueError):
        invalid = True
    if invalid:
        # Fallback key keeps run/step/tool so two unrelated invalid calls can never share a step_key.
        fallback = sha256_hex("\x1f".join([call.run_id, str(call.step), call.tool, repr(call.args)]))
        env = call.args.get("environment") if isinstance(call.args, dict) else None
        if policy is not None and call.tool != "sql.execute":
            env = None
        return Derived(fallback, None, None, env if isinstance(env, str) and env else env_fallback,
                       policy.effect if policy else "none", 0, None, None, True)

    args: dict = call.args
    key = _step_key(call.run_id, call.step, call.tool, args)
    environment = args.get("environment") or env_fallback
    effect = policy.effect if policy else "none"
    cost = 0
    ekey: Optional[str] = None
    verdict: Optional[SqlVerdict] = None
    bad = False

    if not isinstance(environment, str):
        bad, environment = True, env_fallback
    if policy and call.tool != "sql.execute":  # only sql.execute routes per environment
        environment = policy.default_environment
        if "environment" in args and args["environment"] != policy.default_environment:
            bad = True
    if policy and call.tool == "sql.execute":
        sql = args.get("sql")
        if not isinstance(sql, str) or not isinstance(args.get("params", {}), dict):
            bad = True
        else:
            verdict = classify_sql(sql)
            effect = "read" if verdict.kind == "select" else "write"  # unclassifiable (invalid) -> write: fail closed
    if policy and policy.cost_arg:
        value = args.get(policy.cost_arg)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            cost = value
        else:
            bad = True
    if policy and policy.dedup_fields:
        try:
            ekey = _effect_key(call.tool, args, policy.dedup_fields)
        except KeyError:
            bad = True
    return Derived(key, canonical, _args_hash(args), environment, effect, cost, ekey, verdict, bad)


def evaluate(
    call: ProposedCall,
    state: RunState,
    policy: Optional[PolicyRow],
    freezes: Sequence[FreezeRow],
    now: int,
    *,
    execute_approved: bool = False,
    derived: Optional[Derived] = None,
) -> Decision:
    """Run every gate and return the Decision. `execute_approved=True` switches auto_budget_exceeded off (a human
    has already approved this exact call)."""
    d = derived if derived is not None else derive(call, policy)
    codes: List[str] = []

    # G0
    if d.invalid:
        codes.append("args_invalid")

    # G1
    if state.header_status is None:
        codes.append("run_unknown")
    elif state.header_status == "run_closed":
        codes.append("run_closed")
    if not isinstance(call.step, int) or isinstance(call.step, bool) or call.step < 1:
        codes.append("step_invalid")
    if any(k != d.step_key for k in state.step_keys_at_step):
        codes.append("step_args_mismatch")

    # G2
    if policy is None or not state.tool_registered:
        codes.append("tool_unknown")
    elif not policy.enabled:
        codes.append("tool_disabled")

    # G3
    if d.effect not in ("read", "none") and any(
        f.environment == d.environment and f.starts_at <= now < f.ends_at and f.lifted_at is None for f in freezes
    ):
        codes.append("environment_frozen")

    # G4
    if d.verdict is not None:
        codes.extend(d.verdict.reasons)

    if policy is not None:
        # G5
        if policy.max_calls_per_run is not None and state.calls_by_tool.get(call.tool, 0) + 1 > policy.max_calls_per_run:
            codes.append("max_calls_exceeded")
        # G6
        if state.header_status is not None and state.committed_spend + d.cost_cents > state.spend_cap_cents:
            codes.append("spend_cap_exceeded")
        # G7
        if policy.auto_approve_max_cents is not None and d.cost_cents > policy.auto_approve_max_cents:
            codes.append("per_call_limit")
        if (
            not execute_approved
            and policy.auto_approve_run_max_cents is not None
            and state.auto_approved_spend + d.cost_cents > policy.auto_approve_run_max_cents
        ):
            codes.append("auto_budget_exceeded")
        # G8
        if d.effect_key is not None and any(
            r.step_key != d.step_key and r.status in LIVE_EFFECT_STATUSES and r.created_at >= now - policy.dedup_window_s
            for r in state.same_effect_rows
        ):
            codes.append("duplicate_effect")
        # G9
        if state.tainted and d.effect not in ("read", "none") and policy.taint_action != "allow":
            codes.append("tainted_run")

    tainted_denies = policy is not None and policy.taint_action == "deny"
    is_deny = lambda c: (c in DENY_CODES or (c == "tainted_run" and tainted_denies)
                         or (c not in APPROVAL_CODES and c != "tainted_run"))
    if any(is_deny(c) for c in codes):
        outcome = "deny"
    elif codes:
        outcome = "approval"
    else:
        outcome = "allow"
    return Decision(outcome, tuple(codes), d.effect, d.environment, d.cost_cents, d.effect_key, d.canonical_args,
                    d.step_key, d.verdict, d.args_hash)


def approval_codes(decision: Decision, policy: Optional[PolicyRow]) -> Tuple[str, ...]:
    """The approval-class codes of a decision (what a human is being asked to waive)."""
    return tuple(c for c in decision.reason_codes if c in APPROVAL_CODES or (c == "tainted_run" and policy is not None
                                                                           and policy.taint_action == "approve"))
