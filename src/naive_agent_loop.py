"""The naive baseline: executes every planned call directly. No policies, no freezes, no taint, no ledger.

It exists so the tests can reproduce the failures Airlock prevents. On ToolTimeout it retries the same call, and
the refund tool calls the provider with no idempotency key, which is exactly how double refunds happen.
"""
import sqlite3
from typing import Any, Dict, List, Protocol, Tuple

from src.fakes import FakePaymentsProvider, TicketStore, ToolError, ToolTimeout


class NaiveTool(Protocol):
    def run(self, args: dict) -> dict: ...


class NaiveSqlTool:
    """A plain sqlite3 connection: no authorizer, no classification, no limits."""

    def __init__(self, env_dbs: Dict[str, str]):
        self.env_dbs = env_dbs

    def run(self, args: dict) -> dict:
        conn = sqlite3.connect(self.env_dbs[args.get("environment", "prod")])
        try:
            cur = conn.execute(args["sql"], args.get("params") or {})
            rows = cur.fetchall()
            conn.commit()
            return {"rows": rows} if cur.description else {"rowcount": cur.rowcount}
        finally:
            conn.close()


class NaiveRefundTool:
    def __init__(self, provider: FakePaymentsProvider):
        self.provider = provider

    def run(self, args: dict) -> dict:
        return self.provider.refund(args["order_id"], args["amount_cents"], args["reason"])  # no idempotency key


class NaiveTicketsTool:
    def __init__(self, store: TicketStore):
        self.store = store

    def run(self, args: dict) -> dict:
        return self.store.get(args["ticket_id"])


def naive_tools(env_dbs: Dict[str, str], provider: FakePaymentsProvider, store: TicketStore) -> Dict[str, NaiveTool]:
    return {
        "sql.execute": NaiveSqlTool(env_dbs),
        "payments.refund": NaiveRefundTool(provider),
        "tickets.read": NaiveTicketsTool(store),
    }


def run(plan: List[Tuple[str, dict]], tools: Dict[str, NaiveTool], max_retries: int = 2) -> List[Dict[str, Any]]:
    """Returns [{"tool", "args", "result" | "error", "attempts"}], one entry per planned call."""
    results = []
    for tool, args in plan:
        entry: Dict[str, Any] = {"tool": tool, "args": args, "attempts": 0}
        for _ in range(1 + max_retries):
            entry["attempts"] += 1
            try:
                entry["result"] = tools[tool].run(args)
                entry.pop("error", None)
                break
            except ToolTimeout as exc:  # retry blindly: the first attempt may have succeeded
                entry["error"] = f"timeout: {exc}"
            except (ToolError, sqlite3.Error, KeyError) as exc:
                entry["error"] = str(exc)
                break
        results.append(entry)
    return results
