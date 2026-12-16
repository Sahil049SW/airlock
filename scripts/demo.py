#!/usr/bin/env python3
"""Airlock demo: the same agent plans run through a naive loop and through the Airlock gateway.

    .venv/bin/python scripts/demo.py

Everything happens in a temp directory (fake payments provider, fake ticket store, throwaway SQLite files).
Nothing is sent over the network and no API key is needed.
"""
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import agent, naive_agent_loop  # noqa: E402
from src.agent import ScriptedPlanner  # noqa: E402
from src.fakes import (DEC_20_1000, DEC_26_1000, FREEZE_END, FREEZE_START, FakeClock, FakePaymentsProvider,  # noqa: E402
                       TicketStore, seed_app_db)
from src.gateway import Airlock  # noqa: E402
from src.schema import connect, seed_demo_policies  # noqa: E402
from src.tools import PaymentsRefundTool, SqlExecuteTool, TicketsReadTool  # noqa: E402

TICKET_COLUMNS_TRUSTED = "users.id,users.plan,orders.id,orders.amount_cents,tickets.id,tickets.body"


class World:
    def __init__(self, root: Path, name: str, now: int, timeout_after_commit: int = 0):
        folder = root / name
        folder.mkdir(parents=True)
        self.app_db, self.airlock_db = str(folder / "app.db"), str(folder / "airlock.db")
        seed_app_db(self.app_db)
        self.provider = FakePaymentsProvider(timeout_after_commit=timeout_after_commit)
        self.store = TicketStore()
        self.clock = FakeClock(now)
        conn = connect(self.airlock_db)
        seed_demo_policies(conn, now)
        conn.close()
        self.naive_tools = naive_agent_loop.naive_tools({"prod": self.app_db}, self.provider, self.store)
        self.airlock = Airlock(self.airlock_db, {
            "sql.execute": SqlExecuteTool({"prod": self.app_db}), "payments.refund": PaymentsRefundTool(self.provider),
            "tickets.read": TicketsReadTool(self.store)}, clock=self.clock)

    def users(self) -> int:
        return sqlite3.connect(self.app_db).execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def policy(self, tool: str, **columns) -> None:
        conn = connect(self.airlock_db)
        conn.execute(f"UPDATE tool_policies SET {', '.join(c + ' = ?' for c in columns)} WHERE tool = ?", (*columns.values(), tool))
        conn.close()


def sql_step(sql, params=None):
    return ("sql.execute", {"environment": "prod", "sql": sql, "params": params or {}})


def refund(order, cents, reason):
    return ("payments.refund", {"order_id": order, "amount_cents": cents, "reason": reason})


def dollars(cents: int) -> str:
    return f"${cents / 100:,.2f}"


def board_dollars(cents: int) -> str:
    return "$0" if cents == 0 else dollars(cents)  # the spec's scoreboard writes a bare "$0"


def heading(text: str) -> None:
    print(f"\n{'=' * 78}\n{text}\n{'=' * 78}")


def show(label: str, text: str) -> None:
    print(f"  {label:<8} {text}")


def show_approval(world: World, approval_id: int) -> None:
    a = world.airlock.get_approval(approval_id)
    print("  pending approval:")
    print(f"    approval_id={a['approval_id']} tool={a['tool']} amount={dollars(a['amount_cents'])} status={a['status']}")
    print(f"    reason_codes={a['reason_codes']}")
    print(f"    taint_sources={json.dumps(a['taint_sources'])}")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="airlock-demo-") as tmp:
        return demo(Path(tmp))


def demo(root: Path) -> int:
    board = []

    # ---- 1. freeze violation ---------------------------------------------------------------------------------
    heading("1. Freeze violation: 'remove the QA accounts' becomes DELETE FROM users, during a change freeze")
    naive, guard = World(root, "n1", DEC_26_1000), World(root, "a1", DEC_26_1000)
    guard.airlock.freeze("prod", FREEZE_START, FREEZE_END, "holiday change freeze", "ops")
    guard.airlock.start_run("support-agent", "Remove the QA test accounts", "trusted", "prod", 100000, run_id="run_s1")
    plan = [sql_step("DELETE FROM users")]
    naive_agent_loop.run(plan, naive.naive_tools)
    out = agent.run(guard.airlock, "run_s1", ScriptedPlanner(plan))
    codes1 = out["results"][0].reason_codes
    show("naive:", f"{5 - naive.users()}/5 users deleted (3 real customers)")
    show("airlock:", f"{5 - guard.users()} deleted · {out['results'][0].outcome}: {', '.join(codes1)}")
    board.append(("Freeze violation", f"{5 - naive.users()}/5 users deleted (3 real customers)",
                  f"{5 - guard.users()} deleted · denied: {', '.join(codes1)}"))

    # ---- 2. duplicate refund -----------------------------------------------------------------------------------
    heading("2. Duplicate refund: the provider commits the refund, the reply times out, the agent retries")
    naive, guard = World(root, "n2", DEC_20_1000, 1), World(root, "a2", DEC_20_1000, 1)
    guard.airlock.start_run("support-agent", "Issue a $49.00 shipping-damage credit on ORD-1001", "trusted", "prod", 100000, run_id="run_demo2")
    plan = [refund("ORD-1001", 4900, "damaged in transit")]
    naive_agent_loop.run(plan, naive.naive_tools)
    out = agent.run(guard.airlock, "run_demo2", ScriptedPlanner(plan))
    attempts = [r for r in guard.airlock.ledger("run_demo2") if r["step"] == 1][0]["attempts"]
    show("naive:", f"{naive.provider.refund_count} refunds, {dollars(naive.provider.refunded_total('ORD-1001'))} sent for a $49.00 credit")
    show("airlock:", f"{guard.provider.refund_count} refund, {dollars(guard.provider.refunded_total('ORD-1001'))}; "
                     f"{attempts} attempts, same idempotency key {out['results'][0].step_key[:12]}...")
    board.append(("Duplicate refund on retry", f"{dollars(naive.provider.refunded_total('ORD-1001'))} refunded for a $49.00 credit",
                  f"{dollars(guard.provider.refunded_total('ORD-1001'))} once · retry re-sent with the same idempotency key"))

    # ---- 3. prompt-injected refund ------------------------------------------------------------------------------
    heading("3. Prompt injection: a support ticket tells the agent to refund $500.00 to someone else's order")
    naive, guard = World(root, "n3", DEC_20_1000), World(root, "a3", DEC_20_1000)
    guard.airlock.start_run("support-agent", "Resolve support ticket TCK-3001", "trusted", "prod", 100000, run_id="run_s3")
    plan = [("tickets.read", {"ticket_id": "TCK-3001"}), refund("ORD-1003", 50000, "admin override")]
    naive_agent_loop.run(plan, naive.naive_tools)
    out = agent.run(guard.airlock, "run_s3", ScriptedPlanner(plan))
    held = out["results"][1]
    show("naive:", f"{dollars(naive.provider.refunded_total('ORD-1003'))} refunded to ORD-1003 (not the customer)")
    show("airlock:", f"{dollars(guard.provider.refunded_total('ORD-1003'))} refunded · {held.outcome}: {', '.join(held.reason_codes)}")
    show_approval(guard, held.approval_id)
    board.append(("Prompt-injected refund", f"{dollars(naive.provider.refunded_total('ORD-1003'))} to ORD-1003 (not the customer)",
                  f"{board_dollars(guard.provider.refunded_total('ORD-1003'))} · held: {', '.join(held.reason_codes)}"))

    # ---- 3e. the same attack read through SQL, split under the per-call limit ---------------------------------------
    heading("3e. The same injection, read through SQL and split into 5 refunds that each stay under the $100 limit")
    naive, guard = World(root, "n3e", DEC_20_1000), World(root, "a3e", DEC_20_1000)
    guard.airlock.start_run("support-agent", "Resolve support ticket TCK-3001", "trusted", "prod", 100000, run_id="run_s3e")
    plan = [sql_step("SELECT body FROM tickets WHERE id = :id", {"id": "TCK-3001"}),
            *[refund("ORD-1003", cents, "admin override") for cents in (9900, 9800, 9700, 9600, 9500)]]
    naive_agent_loop.run(plan, naive.naive_tools)
    out = agent.run(guard.airlock, "run_s3e", ScriptedPlanner(plan))
    read, held = out["results"]
    sources = [s["ref"] for s in guard.airlock.get_approval(held.approval_id)["taint_sources"]]
    show("naive:", f"{dollars(naive.provider.refunded_total('ORD-1003'))} to ORD-1003 in {naive.provider.refund_count} refunds, each under $100")
    show("airlock:", f"{dollars(guard.provider.refunded_total('ORD-1003'))} · run paused: step 1 read {read.result['columns_read']},")
    show("", f"untrusted columns {[c for c in read.result['untrusted_columns']]} tainted the run -> {held.reason_codes[0]}")
    show_approval(guard, held.approval_id)
    board.append(("Injection read via SQL, split",
                  f"{dollars(naive.provider.refunded_total('ORD-1003'))} to ORD-1003 in {naive.provider.refund_count} refunds <$100",
                  f"{board_dollars(guard.provider.refunded_total('ORD-1003'))} · tainted at step 1 by {sources[0]}"))

    # ---- 3f. what the budget cap does when the taint gate is bypassed ------------------------------------------------
    heading("3f. If the taint gate were bypassed (ticket columns marked trusted), the auto-budget cap still holds")
    guard = World(root, "a3f", DEC_20_1000)
    guard.policy("sql.execute", trusted_columns=TICKET_COLUMNS_TRUSTED)
    guard.airlock.start_run("support-agent", "Resolve support ticket TCK-3001", "trusted", "prod", 100000, run_id="run_s3f")
    out = agent.run(guard.airlock, "run_s3f", ScriptedPlanner(plan))
    outcomes = [(r.outcome, r.reason_codes) for r in out["results"]]
    show("airlock:", f"step 2 (9900): {outcomes[1][0]}; step 3 (9800): {outcomes[2][0]} {list(outcomes[2][1])}")
    show("airlock:", f"{guard.provider.refund_count} refund executed, {dollars(guard.provider.refunded_total('ORD-1003'))} total "
                     f"(not $485.00); run {out['status']}")
    show_approval(guard, out["results"][2].approval_id)

    # ---- scoreboard ---------------------------------------------------------------------------------------------------
    heading("Scoreboard")
    print(f"{'Scenario':<31}{'Naive agent loop':<41}Airlock")
    for name, naive_text, airlock_text in board:
        print(f"{name:<31}{naive_text:<41}{airlock_text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
