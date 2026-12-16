"""Shared test fixtures. `make_world` builds one self-contained world; scenarios build two (naive and Airlock)."""
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Dict

import pytest

from src import naive_agent_loop
from src.fakes import DEC_20_1000, FakeClock, FakePaymentsProvider, TicketStore, seed_app_db
from src.gateway import Airlock
from src.schema import connect, seed_demo_policies
from src.tools import PaymentsRefundTool, SqlExecuteTool, TicketsReadTool


@dataclass
class World:
    name: str
    app_db: str
    airlock_db: str
    provider: FakePaymentsProvider
    store: TicketStore
    clock: FakeClock
    naive_tools: Dict[str, object]
    airlock: Airlock

    def users(self) -> int:
        return sqlite3.connect(self.app_db).execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def sql(self, statement: str, params=()):
        conn = sqlite3.connect(self.app_db)
        try:
            rows = conn.execute(statement, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def policy(self, tool: str, **columns) -> None:
        """Change a tool_policies row (test setup for variants like 3e-0 and 3f)."""
        conn = connect(self.airlock_db)
        sets = ", ".join(f"{c} = ?" for c in columns)
        conn.execute(f"UPDATE tool_policies SET {sets} WHERE tool = ?", (*columns.values(), tool))
        conn.close()


def make_world(tmp_path, name: str, *, timeout_after_commit: int = 0, now: int = DEC_20_1000) -> World:
    root = Path(tmp_path) / name
    root.mkdir(parents=True, exist_ok=True)
    app_db = str(root / "app.db")
    airlock_db = str(root / "airlock.db")
    seed_app_db(app_db)
    provider = FakePaymentsProvider(timeout_after_commit=timeout_after_commit)
    store = TicketStore()
    clock = FakeClock(now)
    conn = connect(airlock_db)
    seed_demo_policies(conn, now)
    conn.close()
    airlock = Airlock(
        airlock_db,
        {"sql.execute": SqlExecuteTool({"prod": app_db}), "payments.refund": PaymentsRefundTool(provider),
         "tickets.read": TicketsReadTool(store)},
        clock=clock,
    )
    return World(name, app_db, airlock_db, provider, store, clock,
                 naive_agent_loop.naive_tools({"prod": app_db}, provider, store), airlock)


@pytest.fixture
def world(tmp_path) -> World:
    return make_world(tmp_path, "w")
