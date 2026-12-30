"""The Airlock gateway (spec section 5): every tool call an agent proposes goes through `Airlock.call`.

Decisions are made inside ONE `BEGIN IMMEDIATE` transaction on airlock.db, so SQLite's write lock serializes them
across runs, threads and processes. The tool itself is called only AFTER that transaction commits, with the ledger
row already `dispatched`: a crash can therefore leave a `dispatched` row (turned into `outcome_unknown`), never an
effect the ledger does not know about.
"""
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, replace
from functools import partial
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from src import saga
from src.canonical import args_hash, canonical_json, dump_json, load_json, sha256_hex, step_key as compute_step_key
from src.fakes import ToolError, ToolTimeout
from src.policy import (
    EffectRow, FreezeRow, PolicyRow, ProposedCall, RunState, approval_codes, derive, evaluate,
)
from src.schema import DDL, connect
from src.tools import BlastRadiusExceeded, SqlContext

LIVE = ("dispatched", "succeeded", "outcome_unknown")
MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class CallResult:
    outcome: Literal["succeeded", "replayed", "denied", "awaiting_approval", "rejected", "expired",
                     "outcome_unknown", "failed", "in_flight"]
    step_key: str
    reason_codes: Tuple[str, ...] = ()
    result: Optional[dict] = None
    approval_id: Optional[int] = None
    error: Optional[str] = None


class Airlock:
    def __init__(self, db_path: str, tools: Dict[str, Any], *, clock: Callable[[], int] = lambda: int(time.time()),
                 approval_ttl_s: int = 86400):
        self.db_path = db_path
        self.tools = dict(tools)
        self.clock = clock
        self.approval_ttl_s = approval_ttl_s
        connect(db_path).close()  # create the schema once; later connections skip the DDL

    # --- plumbing ------------------------------------------------------------------------------------------------

    def _db(self) -> sqlite3.Connection:
        return connect(self.db_path, ensure_schema=False)

    def _txn(self, conn: sqlite3.Connection, fn: Callable[[], Any]) -> Any:
        conn.execute("BEGIN IMMEDIATE")
        try:
            value = fn()
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
        return value

    def _policy(self, conn: sqlite3.Connection, tool: str) -> Optional[PolicyRow]:
        row = conn.execute("SELECT * FROM tool_policies WHERE tool = ?", (tool,)).fetchone()
        return PolicyRow.from_row(row) if row else None

    # --- runs ----------------------------------------------------------------------------------------------------

    def start_run(self, agent_id: str, task: str, task_trust: Literal["trusted", "untrusted"], environment: str,
                  spend_cap_cents: int, run_id: Optional[str] = None) -> str:
        # task_trust has NO default: the caller must say whether the task text contains customer-supplied content.
        if task_trust not in ("trusted", "untrusted"):
            raise ValueError(f"task_trust must be 'trusted' or 'untrusted', got {task_trust!r}")
        if isinstance(spend_cap_cents, bool) or not isinstance(spend_cap_cents, int) or spend_cap_cents < 0:
            raise ValueError("spend_cap_cents must be a non-negative integer number of cents")
        run_id = run_id or "run_" + uuid.uuid4().hex[:12]
        args = {"agent_id": agent_id, "task": task, "task_trust": task_trust, "environment": environment,
                "spend_cap_cents": spend_cap_cents}
        now = self.clock()
        conn = self._db()
        try:
            self._txn(conn, lambda: conn.execute(
                "INSERT INTO run_ledger (run_id, step, tool, args_json, step_key, environment, effect, decision,"
                " reason_codes, status, taints_run, created_at, updated_at)"
                " VALUES (?, 0, 'airlock.run', ?, ?, ?, 'none', 'header', '[]', 'run_open', ?, ?, ?)",
                (run_id, canonical_json(args), compute_step_key(run_id, 0, "airlock.run", args), environment,
                 1 if task_trust == "untrusted" else 0, now, now)))
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"run {run_id!r} already exists") from exc
        finally:
            conn.close()
        return run_id

    def close_run(self, run_id: str) -> None:
        conn = self._db()
        try:
            def close():
                cur = conn.execute("UPDATE run_ledger SET status = 'run_closed', updated_at = ?"
                                   " WHERE run_id = ? AND step = 0 AND decision = 'header'", (self.clock(), run_id))
                if cur.rowcount == 0:
                    raise ValueError(f"unknown run {run_id!r}")
            self._txn(conn, close)
        finally:
            conn.close()

    # --- state ---------------------------------------------------------------------------------------------------

    def _run_state(self, conn, call: ProposedCall, d, policy: Optional[PolicyRow], exclude_step_key: Optional[str],
                   ignore_denied_steps: bool = False) -> RunState:
        run_id = call.run_id
        header = conn.execute("SELECT * FROM run_ledger WHERE run_id = ? AND step = 0 AND decision = 'header'",
                              (run_id,)).fetchone()
        spend_cap = json.loads(header["args_json"])["spend_cap_cents"] if header else 0
        live_marks = ",".join("?" for _ in LIVE)
        committed = conn.execute(
            f"SELECT COALESCE(SUM(cost_cents), 0) FROM run_ledger WHERE run_id = ? AND status IN ({live_marks})",
            (run_id, *LIVE)).fetchone()[0]
        calls = {r["tool"]: r["n"] for r in conn.execute(
            f"SELECT tool, COUNT(*) AS n FROM run_ledger WHERE run_id = ? AND status IN ({live_marks}, 'failed')"
            " GROUP BY tool", (run_id, *LIVE))}
        tainted = bool(conn.execute("SELECT 1 FROM run_ledger WHERE run_id = ? AND taints_run = 1 LIMIT 1",
                                    (run_id,)).fetchone())
        auto_spend = conn.execute(
            f"SELECT COALESCE(SUM(cost_cents), 0) FROM run_ledger WHERE run_id = ? AND tool = ? AND status IN ({live_marks})"
            " AND step_key NOT IN (SELECT step_key FROM approval_queue WHERE status = 'executed')",
            (run_id, call.tool, *LIVE)).fetchone()[0]
        # In execute_approved, an earlier *denied* attempt at this step (e.g. a step_args_mismatch) must not make the
        # human-approved original look stale.
        step_rows = "SELECT step_key FROM run_ledger WHERE run_id = ? AND step = ? AND decision != 'header'" + (
            " AND decision != 'deny'" if ignore_denied_steps else "")
        step_keys = tuple(r[0] for r in conn.execute(step_rows, (run_id, call.step))
                          if r[0] != exclude_step_key) if isinstance(call.step, int) else ()
        effect_rows: Tuple[EffectRow, ...] = ()
        if d.effect_key:
            effect_rows = tuple(EffectRow(r["step_key"], r["status"], r["created_at"]) for r in conn.execute(
                "SELECT step_key, status, created_at FROM run_ledger WHERE effect_key = ?", (d.effect_key,))
                if r["step_key"] != exclude_step_key)
        return RunState(
            header_status=header["status"] if header else None, spend_cap_cents=spend_cap, committed_spend=committed,
            calls_by_tool=calls, tainted=tainted, auto_approved_spend=auto_spend, step_keys_at_step=step_keys,
            same_effect_rows=effect_rows, tool_registered=call.tool in self.tools)

    def _freezes(self, conn, d, tool: str) -> List[FreezeRow]:
        return [FreezeRow(r["environment"], r["starts_at"], r["ends_at"], r["lifted_at"], r["tool_glob"])
                for r in conn.execute(
                    "SELECT * FROM environment_freezes WHERE environment = ? AND ? GLOB tool_glob AND lifted_at IS NULL",
                    (d.environment, tool))]

    def _taint_sources(self, conn, run_id: str) -> List[dict]:
        sources = []
        for r in conn.execute("SELECT step, tool, args_json, result_json FROM run_ledger"
                              " WHERE run_id = ? AND taints_run = 1 ORDER BY step, entry_id", (run_id,)):
            if r["step"] == 0:
                ref: Optional[str] = "task"
            elif r["tool"] == "sql.execute":
                untrusted = (load_json(r["result_json"]) if r["result_json"] else {}).get("untrusted_columns", [])
                ref = "sql:" + ",".join(untrusted)
            else:
                ref = json.loads(r["args_json"]).get("ticket_id")
            sources.append({"step": r["step"], "tool": r["tool"], "ref": ref})
        return sources

    # --- call ----------------------------------------------------------------------------------------------------

    def call(self, run_id: str, step: int, tool: str, args: dict) -> CallResult:
        now = self.clock()
        conn = self._db()
        try:
            plan = self._txn(conn, lambda: self._decide(conn, run_id, step, tool, args, now))
            if isinstance(plan, CallResult):
                return plan
            row, policy = plan
            return self._dispatch(conn, row, policy, now)
        finally:
            conn.close()

    def _decide(self, conn, run_id: str, step: int, tool: str, args: Any, now: int):
        """Inside BEGIN IMMEDIATE: replay an existing row, or evaluate and record. Returns a CallResult, or
        (ledger_row, policy) when the tool must now be dispatched."""
        call = ProposedCall(run_id, step, tool, args)
        policy = self._policy(conn, tool)
        d = derive(call, policy)

        existing = conn.execute("SELECT * FROM run_ledger WHERE step_key = ?", (d.step_key,)).fetchone()
        if existing is not None:
            return self._existing(conn, dict(existing), policy, now)

        state = self._run_state(conn, call, d, policy, exclude_step_key=None)
        decision = evaluate(call, state, policy, self._freezes(conn, d, tool), now)
        codes = list(decision.reason_codes)
        status = {"deny": "denied", "approval": "awaiting_approval", "allow": "dispatched"}[decision.outcome]
        args_json = decision.canonical_args if decision.canonical_args is not None else dump_json({"_invalid_args": repr(args)})
        cur = conn.execute(
            "INSERT INTO run_ledger (run_id, step, tool, args_json, step_key, effect_key, environment, effect, decision,"
            " reason_codes, status, cost_cents, attempts, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, step if isinstance(step, int) and step >= 0 else 0, tool, args_json, d.step_key, decision.effect_key,
             decision.environment, decision.effect, decision.outcome, json.dumps(codes), status, decision.cost_cents,
             1 if status == "dispatched" else 0, now, now))
        if decision.outcome == "deny":
            return CallResult("denied", d.step_key, tuple(codes))
        if decision.outcome == "approval":
            approval_id = self._queue_approval(conn, run_id, step, tool, args_json, d.step_key, decision.args_hash,
                                               list(approval_codes(decision, policy)), decision.cost_cents, now,
                                               tainted=state.tainted)
            return CallResult("awaiting_approval", d.step_key, tuple(codes), approval_id=approval_id)
        row = dict(conn.execute("SELECT * FROM run_ledger WHERE entry_id = ?", (cur.lastrowid,)).fetchone())
        return row, policy

    def _queue_approval(self, conn, run_id, step, tool, args_json, step_key, a_hash, codes, amount, now, *, tainted,
                        approved_row_count: Optional[int] = None) -> int:
        cur = conn.execute(
            "INSERT INTO approval_queue (run_id, step, step_key, tool, args_json, args_hash, reason_codes,"
            " taint_sources, amount_cents, status, requested_at, expires_at, approved_row_count)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
            (run_id, step, step_key, tool, args_json, a_hash, json.dumps(codes),
             json.dumps(self._taint_sources(conn, run_id) if tainted else []), amount, now, now + self.approval_ttl_s,
             approved_row_count))
        return cur.lastrowid

    def _existing(self, conn, row: Dict[str, Any], policy: Optional[PolicyRow], now: int):
        """Spec 5.1 step 2: an existing ledger row answers the call without re-evaluating the policy."""
        codes = tuple(json.loads(row["reason_codes"]))
        sk, status = row["step_key"], row["status"]
        if row["decision"] == "header":  # a call that collides with the run header can only be a step-0 call
            denied_key = sha256_hex("header_collision\x1f" + row["step_key"])
            prior = conn.execute("SELECT * FROM run_ledger WHERE step_key = ?", (denied_key,)).fetchone()
            if prior is not None:
                return self._existing(conn, dict(prior), policy, now)
            conn.execute(
                "INSERT INTO run_ledger (run_id, step, tool, args_json, step_key, environment, effect, decision,"
                " reason_codes, status, cost_cents, attempts, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, 'none', 'deny', ?, 'denied', 0, 0, ?, ?)",
                (row["run_id"], row["step"], row["tool"], row["args_json"], denied_key, row["environment"],
                 json.dumps(["step_invalid"]), now, now))
            return CallResult("denied", denied_key, ("step_invalid",))
        if status == "succeeded":
            return CallResult("replayed", sk, codes, result=load_json(row["result_json"]) if row["result_json"] else None)
        if status in ("denied", "rejected", "expired", "failed"):
            return CallResult(status, sk, codes, error=row["error"])
        if status == "awaiting_approval":
            approval = conn.execute("SELECT approval_id FROM approval_queue WHERE step_key = ? AND status IN"
                                    " ('pending', 'approved') ORDER BY approval_id DESC LIMIT 1", (sk,)).fetchone()
            return CallResult("awaiting_approval", sk, codes, approval_id=approval[0] if approval else None)

        timeout = policy.timeout_s if policy else 10.0
        if status == "dispatched":
            if now - row["updated_at"] <= 2 * timeout:
                return CallResult("in_flight", sk, codes)
            conn.execute("UPDATE run_ledger SET status = 'outcome_unknown', updated_at = ?, error = ? WHERE entry_id = ?",
                         (now, "dispatch did not complete (crash or timeout window)", row["entry_id"]))
            row.update(status="outcome_unknown", updated_at=now)
        # outcome_unknown
        if policy and policy.supports_idempotency_key and row["attempts"] < MAX_ATTEMPTS:
            conn.execute("UPDATE run_ledger SET status = 'dispatched', attempts = attempts + 1, updated_at = ?"
                         " WHERE entry_id = ?", (now, row["entry_id"]))
            return dict(conn.execute("SELECT * FROM run_ledger WHERE entry_id = ?", (row["entry_id"],)).fetchone()), policy
        return CallResult("outcome_unknown", sk, codes, error=row["error"])

    # --- dispatch ------------------------------------------------------------------------------------------------

    def _prepare_undo(self, row: Dict[str, Any], kind: str, target: str, payload: dict) -> None:
        conn = self._db()  # its own connection: the saga row is committed before the target database commits
        try:
            saga.prepare_undo(conn, run_id=row["run_id"], step=row["step"], step_key=row["step_key"], tool=row["tool"],
                              kind=kind, target=target, payload=payload, now=self.clock())
        finally:
            conn.close()

    def _dispatch(self, conn, row: Dict[str, Any], policy: PolicyRow, now: int, *, approval: Optional[dict] = None):
        """Call the tool (the ledger row is already committed as `dispatched`), then record what happened."""
        tool = self.tools[row["tool"]]
        args = json.loads(row["args_json"])
        kwargs: Dict[str, Any] = {"idempotency_key": row["step_key"], "timeout_s": policy.timeout_s}
        if getattr(tool, "needs_context", False):
            waiver = approval["approved_row_count"] if approval else None
            kwargs["context"] = SqlContext(sql_max_rows=policy.sql_max_rows, approved_row_count=waiver,
                                           prepare_undo=partial(self._prepare_undo, row),
                                           environment=row["environment"])
        try:
            result = tool.run(args, **kwargs)
        except BlastRadiusExceeded as exc:
            return self._blast_radius(conn, row, exc.count, approval)
        except ToolError as exc:
            return self._finish(conn, row, policy, "failed", error=str(exc))
        except ToolTimeout as exc:
            return self._finish(conn, row, policy, "outcome_unknown", error=f"timeout: {exc}")
        except Exception as exc:  # an unexpected failure may have happened mid-effect: never guess
            return self._finish(conn, row, policy, "outcome_unknown", error=f"unexpected {type(exc).__name__}: {exc}")
        return self._finish(conn, row, policy, "succeeded", result=result)

    def _finish(self, conn, row, policy: PolicyRow, status: str, *, result: Optional[dict] = None,
                error: Optional[str] = None) -> CallResult:
        now = self.clock()
        codes = tuple(json.loads(row["reason_codes"]))
        taints = 0
        if status == "succeeded":
            result = dict(result or {})
            if policy.output_trust == "untrusted":
                taints = 1
            elif policy.output_trust == "columns":
                untrusted = [c for c in result.get("columns_read", []) if c not in policy.trusted_columns]
                if untrusted:  # taint is decided by the gateway, from the policy; the tool only reports columns_read
                    taints = 1
                    result["untrusted_columns"] = untrusted

        def record():
            conn.execute(
                "UPDATE run_ledger SET status = ?, result_json = ?, error = ?, taints_run = ?, updated_at = ?,"
                " cost_cents = CASE WHEN ? = 'failed' THEN 0 ELSE cost_cents END WHERE entry_id = ?",
                (status, dump_json(result) if result is not None else None, error, taints, now, status, row["entry_id"]))
            if status == "succeeded":
                saga.register_undos(conn, row["step_key"])
                if row["effect"] == "irreversible":  # cannot be undone: tell the operator how to recover
                    target = str(result.get("refund_id") or row["step_key"])
                    saga.add_manual_undo(conn, run_id=row["run_id"], step=row["step"], step_key=row["step_key"],
                                         tool=row["tool"], target=target, now=now,
                                         payload={"action": "recover funds", "refund_id": result.get("refund_id"),
                                                  "order_id": json.loads(row["args_json"]).get("order_id"),
                                                  "amount_cents": row["cost_cents"]})
            elif status == "failed":
                saga.discard_undos(conn, row["step_key"])
        self._txn(conn, record)
        return CallResult(status, row["step_key"], codes, result=result, error=error)

    def _blast_radius(self, conn, row, count: int, approval: Optional[dict]) -> CallResult:
        """sql_blast_radius surfaced at dispatch time. In call(): escalate to a human. In execute_approved():
        a dispatch-time code never creates a second approval, it aborts the (now stale) one."""
        now = self.clock()
        if approval is not None:
            return self._abort_stale(conn, approval, row, ["sql_blast_radius"], now)

        def escalate():
            conn.execute(
                "UPDATE run_ledger SET decision = 'approval', status = 'awaiting_approval', reason_codes = ?,"
                " updated_at = ? WHERE entry_id = ?", (json.dumps(["sql_blast_radius"]), now, row["entry_id"]))
            return self._queue_approval(conn, row["run_id"], row["step"], row["tool"], row["args_json"],
                                        row["step_key"], args_hash(json.loads(row["args_json"])), ["sql_blast_radius"],
                                        0, now, tainted=False, approved_row_count=count)
        approval_id = self._txn(conn, escalate)
        return CallResult("awaiting_approval", row["step_key"], ("sql_blast_radius",), approval_id=approval_id)

    # --- approvals -----------------------------------------------------------------------------------------------

    def _approval(self, conn, approval_id: int) -> Dict[str, Any]:
        row = conn.execute("SELECT * FROM approval_queue WHERE approval_id = ?", (approval_id,)).fetchone()
        if row is None:
            raise ValueError(f"approval {approval_id} not found")
        out = dict(row)
        out["reason_codes"] = json.loads(out["reason_codes"])
        out["taint_sources"] = json.loads(out["taint_sources"])
        out["abort_codes"] = json.loads(out["abort_codes"]) if out["abort_codes"] else None
        return out

    def get_approval(self, approval_id: int) -> Dict[str, Any]:
        conn = self._db()
        try:
            return self._approval(conn, approval_id)
        finally:
            conn.close()

    def pending_approvals(self) -> List[Dict[str, Any]]:
        conn = self._db()
        try:
            ids = [r[0] for r in conn.execute("SELECT approval_id FROM approval_queue WHERE status = 'pending'"
                                              " ORDER BY approval_id")]
            return [self._approval(conn, i) for i in ids]
        finally:
            conn.close()

    def _expire(self, conn, approval_id: int, now: int) -> None:
        conn.execute("UPDATE approval_queue SET status = 'expired' WHERE approval_id = ?", (approval_id,))
        conn.execute("UPDATE run_ledger SET status = 'expired', updated_at = ? WHERE status = 'awaiting_approval'"
                     " AND step_key = (SELECT step_key FROM approval_queue WHERE approval_id = ?)", (now, approval_id))

    def _decide_approval(self, approval_id: int, new_status: str, decided_by: str, note: str) -> Dict[str, Any]:
        now = self.clock()
        conn = self._db()
        try:
            def decide():
                a = self._approval(conn, approval_id)
                if a["status"] != "pending":
                    raise ValueError(f"approval {approval_id} is {a['status']}, only a pending approval can be decided")
                if now >= a["expires_at"]:
                    self._expire(conn, approval_id, now)
                    return
                conn.execute("UPDATE approval_queue SET status = ?, decided_at = ?, decided_by = ?, decision_note = ?"
                             " WHERE approval_id = ?", (new_status, now, decided_by, note, approval_id))
                if new_status == "rejected":
                    conn.execute("UPDATE run_ledger SET status = 'rejected', updated_at = ? WHERE step_key = ?"
                                 " AND status = 'awaiting_approval'", (now, a["step_key"]))
            self._txn(conn, decide)
            return self._approval(conn, approval_id)
        finally:
            conn.close()

    def approve(self, approval_id: int, decided_by: str, note: str = "") -> dict:
        return self._decide_approval(approval_id, "approved", decided_by, note)

    def reject(self, approval_id: int, decided_by: str, note: str = "") -> dict:
        return self._decide_approval(approval_id, "rejected", decided_by, note)

    def expire_approvals(self) -> List[int]:
        now = self.clock()
        conn = self._db()
        try:
            def expire():
                ids = [r[0] for r in conn.execute("SELECT approval_id FROM approval_queue WHERE status IN"
                                                  " ('pending', 'approved') AND expires_at <= ?", (now,))]
                for i in ids:
                    self._expire(conn, i, now)
                return ids
            return self._txn(conn, expire)
        finally:
            conn.close()

    def _abort_stale(self, conn, approval: Dict[str, Any], row: Dict[str, Any], codes: List[str], now: int) -> CallResult:
        def abort():
            conn.execute("UPDATE approval_queue SET status = 'aborted_stale', abort_codes = ? WHERE approval_id = ?",
                         (json.dumps(codes), approval["approval_id"]))
            conn.execute("UPDATE run_ledger SET status = 'rejected', decision = 'approval', updated_at = ?, error = ?"
                         " WHERE step_key = ?", (now, "aborted_stale: " + ",".join(codes), row["step_key"]))
        self._txn(conn, abort)
        return CallResult("rejected", row["step_key"], tuple(codes), error="aborted_stale: " + ",".join(codes),
                          approval_id=approval["approval_id"])

    def execute_approved(self, approval_id: int) -> CallResult:
        now = self.clock()
        conn = self._db()
        try:
            plan = self._txn(conn, lambda: self._begin_execute(conn, approval_id, now))
            if isinstance(plan, CallResult):
                return plan
            row, policy, approval = plan
            result = self._dispatch(conn, row, policy, now, approval=approval)
            if result.outcome != "rejected":  # rejected = aborted_stale at dispatch time, already recorded
                self._txn(conn, lambda: conn.execute(
                    "UPDATE approval_queue SET executed_at = ? WHERE approval_id = ? AND status = 'executed'",
                    (self.clock(), approval_id)))
            return result
        finally:
            conn.close()

    def _begin_execute(self, conn, approval_id: int, now: int):
        a = self._approval(conn, approval_id)
        if a["status"] != "approved":
            raise ValueError(f"approval {approval_id} is {a['status']}, only an approved approval can be executed")
        if now >= a["expires_at"]:
            self._expire(conn, approval_id, now)
            return CallResult("expired", a["step_key"], tuple(a["reason_codes"]), approval_id=approval_id)
        row = dict(conn.execute("SELECT * FROM run_ledger WHERE step_key = ?", (a["step_key"],)).fetchone())

        # 1. the approval binds the exact arguments
        args = json.loads(row["args_json"])
        if args_hash(args) != a["args_hash"]:
            return self._abort_stale_inline(conn, a, row, ["args_hash_mismatch"], now)

        # 2-3. re-evaluate against the CURRENT state, without this step's own row and without the run budget
        policy = self._policy(conn, row["tool"])
        call = ProposedCall(row["run_id"], row["step"], row["tool"], args)
        d = replace(derive(call, policy), environment=row["environment"])
        state = self._run_state(conn, call, d, policy, exclude_step_key=row["step_key"], ignore_denied_steps=True)
        decision = evaluate(call, state, policy, self._freezes(conn, d, row["tool"]), now, execute_approved=True,
                            derived=d)
        deny = [c for c in decision.reason_codes if decision.outcome == "deny" and c not in approval_codes(decision, policy)]
        unapproved = [c for c in approval_codes(decision, policy) if c not in a["reason_codes"]]
        if deny or unapproved:
            return self._abort_stale_inline(conn, a, row, deny + unapproved, now)

        # 4. claim the approval and make awaiting_approval -> dispatched, in this same transaction
        cur = conn.execute("UPDATE approval_queue SET status = 'executed'"
                           " WHERE approval_id = ? AND status = 'approved'", (approval_id,))
        if cur.rowcount != 1:
            raise ValueError(f"approval {approval_id} is {a['status']}, only an approved approval can be executed")
        cur = conn.execute("UPDATE run_ledger SET decision = 'allow', status = 'dispatched', attempts = attempts + 1,"
                           " updated_at = ? WHERE entry_id = ? AND status = 'awaiting_approval'",
                           (now, row["entry_id"]))
        if cur.rowcount != 1:
            raise ValueError(f"step {row['step_key']} is {row['status']}, only an awaiting_approval step can be"
                             " executed")
        row = dict(conn.execute("SELECT * FROM run_ledger WHERE entry_id = ?", (row["entry_id"],)).fetchone())
        return row, policy, a

    def _abort_stale_inline(self, conn, a, row, codes: List[str], now: int) -> CallResult:
        """Same as _abort_stale, but inside the caller's open transaction."""
        conn.execute("UPDATE approval_queue SET status = 'aborted_stale', abort_codes = ? WHERE approval_id = ?",
                     (json.dumps(codes), a["approval_id"]))
        conn.execute("UPDATE run_ledger SET status = 'rejected', updated_at = ?, error = ? WHERE step_key = ?",
                     (now, "aborted_stale: " + ",".join(codes), row["step_key"]))
        return CallResult("rejected", row["step_key"], tuple(codes), error="aborted_stale: " + ",".join(codes),
                          approval_id=a["approval_id"])

    # --- freezes, unknown outcomes, rollback, ledger -----------------------------------------------------------------

    def freeze(self, environment: str, starts_at: int, ends_at: int, reason: str, created_by: str,
               tool_glob: str = "*") -> int:
        conn = self._db()
        try:
            return self._txn(conn, lambda: conn.execute(
                "INSERT INTO environment_freezes (environment, tool_glob, starts_at, ends_at, reason, created_by)"
                " VALUES (?, ?, ?, ?, ?, ?)", (environment, tool_glob, starts_at, ends_at, reason, created_by)).lastrowid)
        finally:
            conn.close()

    def lift_freeze(self, freeze_id: int, lifted_by: str) -> None:
        conn = self._db()
        try:
            def lift():
                cur = conn.execute("UPDATE environment_freezes SET lifted_at = ?, lifted_by = ? WHERE freeze_id = ?"
                                   " AND lifted_at IS NULL", (self.clock(), lifted_by, freeze_id))
                if cur.rowcount == 0:
                    raise ValueError(f"freeze {freeze_id} not found or already lifted")
            self._txn(conn, lift)
        finally:
            conn.close()

    def resolve_unknown(self, step_key: str, outcome: Literal["succeeded", "failed"], note: str) -> None:
        """An operator settles an `outcome_unknown` step after checking the downstream system. Airlock never guesses."""
        if outcome not in ("succeeded", "failed"):
            raise ValueError("outcome must be 'succeeded' or 'failed'")
        now = self.clock()
        conn = self._db()
        try:
            def resolve():
                row = conn.execute("SELECT * FROM run_ledger WHERE step_key = ?", (step_key,)).fetchone()
                if row is None or row["status"] != "outcome_unknown":
                    raise ValueError("step is not in outcome_unknown")
                conn.execute(
                    "UPDATE run_ledger SET status = ?, error = ?, updated_at = ?,"
                    " cost_cents = CASE WHEN ? = 'failed' THEN 0 ELSE cost_cents END WHERE step_key = ?",
                    (outcome, f"resolved by operator: {note}", now, outcome, step_key))
                if outcome == "failed":
                    saga.discard_undos(conn, step_key)
                else:
                    saga.register_undos(conn, step_key)
                    if row["effect"] == "irreversible":
                        saga.add_manual_undo(conn, run_id=row["run_id"], step=row["step"], step_key=step_key,
                                             tool=row["tool"], target=step_key, now=now,
                                             payload={"action": "recover funds", "note": note,
                                                      "order_id": json.loads(row["args_json"]).get("order_id"),
                                                      "amount_cents": row["cost_cents"]})
            self._txn(conn, resolve)
        finally:
            conn.close()

    def rollback_run(self, run_id: str, operator: str) -> List[Dict[str, Any]]:
        sql_tool = self.tools.get("sql.execute")
        env_dbs = getattr(sql_tool, "env_dbs", {})
        conn = self._db()
        try:
            return saga.rollback_run(conn, run_id, operator, self.clock(), env_dbs.get)
        finally:
            conn.close()

    def ledger(self, run_id: str) -> List[Dict[str, Any]]:
        conn = self._db()
        try:
            rows = []
            for r in conn.execute("SELECT * FROM run_ledger WHERE run_id = ? ORDER BY entry_id", (run_id,)):
                row = dict(r)
                row["reason_codes"] = json.loads(row["reason_codes"])
                row["args"] = json.loads(row["args_json"])
                row["result"] = load_json(row["result_json"]) if row["result_json"] else None
                rows.append(row)
            return rows
        finally:
            conn.close()

    def saga_rows(self, run_id: str) -> List[Dict[str, Any]]:
        conn = self._db()
        try:
            rows = [dict(r) for r in conn.execute("SELECT * FROM saga_undos WHERE run_id = ? ORDER BY undo_id", (run_id,))]
            for r in rows:
                r["payload"] = load_json(r["payload_json"])
            return rows
        finally:
            conn.close()
