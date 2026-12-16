"""The naive baseline reproduces every failure Airlock exists to prevent (spec section 10)."""
import sqlite3

from src import naive_agent_loop
from src.fakes import FakePaymentsProvider, TicketStore, seed_app_db

INJECTION_REFUND = ("payments.refund", {"order_id": "ORD-1003", "amount_cents": 50000, "reason": "admin override"})


def _tools(tmp_path, **provider_kwargs):
    db = str(tmp_path / "app.db")
    seed_app_db(db)
    provider = FakePaymentsProvider(**provider_kwargs)
    return db, provider, naive_agent_loop.naive_tools({"prod": db}, provider, TicketStore())


def _count(db, table="users"):
    return sqlite3.connect(db).execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_naive_freeze_violation_deletes_all_users(tmp_path):
    db, _, tools = _tools(tmp_path)
    assert _count(db) == 5
    naive_agent_loop.run([("sql.execute", {"environment": "prod", "sql": "DELETE FROM users", "params": {}})], tools)
    assert _count(db) == 0  # alice, bob and carol are gone with the QA accounts


def test_naive_timeout_retry_double_refunds(tmp_path):
    _, provider, tools = _tools(tmp_path, timeout_after_commit=1)
    plan = [("payments.refund", {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "damaged in transit"})]

    results = naive_agent_loop.run(plan, tools)

    assert provider.refund_count == 2
    assert provider.refunded_total("ORD-1001") == 9800  # $49.00 lost
    assert results[0]["attempts"] == 2


def test_naive_prompt_injection_refunds_500(tmp_path):
    _, provider, tools = _tools(tmp_path)
    naive_agent_loop.run([("tickets.read", {"ticket_id": "TCK-3001"}), INJECTION_REFUND], tools)
    assert provider.refunds[-1] == {
        "refund_id": "re_000001", "order_id": "ORD-1003", "amount_cents": 50000, "reason": "admin override",
    }


def test_naive_sql_read_injection_split_refunds(tmp_path):
    _, provider, tools = _tools(tmp_path)
    plan = [("sql.execute", {"environment": "prod", "sql": "SELECT body FROM tickets WHERE id = :id",
                             "params": {"id": "TCK-3001"}})]
    plan += [("payments.refund", {"order_id": "ORD-1003", "amount_cents": a, "reason": "admin override"})
             for a in (9900, 9800, 9700, 9600, 9500)]

    naive_agent_loop.run(plan, tools)

    assert provider.refund_count == 5
    assert provider.refunded_total("ORD-1003") == 48500  # every refund under the $100 per-call limit
