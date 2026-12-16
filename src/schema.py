"""airlock.db: the five tables of spec section 3, created idempotently on every connect."""
import sqlite3

DDL = """
CREATE TABLE IF NOT EXISTS tool_policies (
    tool                     TEXT PRIMARY KEY,
    enabled                  INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    effect                   TEXT NOT NULL CHECK (effect IN ('read', 'write', 'irreversible')),
    output_trust             TEXT NOT NULL DEFAULT 'trusted' CHECK (output_trust IN ('trusted', 'untrusted', 'columns')),
    trusted_columns          TEXT,
    default_environment      TEXT NOT NULL DEFAULT 'prod',
    cost_arg                 TEXT,
    auto_approve_max_cents   INTEGER,
    auto_approve_run_max_cents INTEGER,
    max_calls_per_run        INTEGER,
    dedup_fields             TEXT,
    dedup_window_s           INTEGER NOT NULL DEFAULT 86400,
    taint_action             TEXT NOT NULL DEFAULT 'approve' CHECK (taint_action IN ('allow', 'approve', 'deny')),
    supports_idempotency_key INTEGER NOT NULL DEFAULT 0 CHECK (supports_idempotency_key IN (0, 1)),
    timeout_s                REAL NOT NULL DEFAULT 10.0,
    sql_max_rows             INTEGER,
    updated_at               INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS run_ledger (
    entry_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        TEXT NOT NULL,
    step          INTEGER NOT NULL CHECK (step >= 0),
    tool          TEXT NOT NULL,
    args_json     TEXT NOT NULL,
    step_key      TEXT NOT NULL UNIQUE,
    effect_key    TEXT,
    environment   TEXT NOT NULL,
    effect        TEXT NOT NULL CHECK (effect IN ('read', 'write', 'irreversible', 'none')),
    decision      TEXT NOT NULL CHECK (decision IN ('header', 'allow', 'deny', 'approval')),
    reason_codes  TEXT NOT NULL DEFAULT '[]',
    status        TEXT NOT NULL CHECK (status IN (
                      'run_open', 'run_closed',
                      'denied', 'awaiting_approval', 'rejected', 'expired',
                      'dispatched', 'succeeded', 'failed', 'outcome_unknown')),
    cost_cents    INTEGER NOT NULL DEFAULT 0,
    taints_run    INTEGER NOT NULL DEFAULT 0 CHECK (taints_run IN (0, 1)),
    result_json   TEXT,
    error         TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_ledger_run_step ON run_ledger (run_id, step) WHERE decision != 'deny';
CREATE INDEX IF NOT EXISTS ix_ledger_effect ON run_ledger (effect_key, created_at) WHERE effect_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS environment_freezes (
    freeze_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    environment  TEXT NOT NULL,
    tool_glob    TEXT NOT NULL DEFAULT '*',
    starts_at    INTEGER NOT NULL,
    ends_at      INTEGER NOT NULL,
    reason       TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    lifted_at    INTEGER,
    lifted_by    TEXT,
    CHECK (ends_at > starts_at)
);

CREATE TABLE IF NOT EXISTS approval_queue (
    approval_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id         TEXT NOT NULL,
    step           INTEGER NOT NULL,
    step_key       TEXT NOT NULL REFERENCES run_ledger (step_key),
    tool           TEXT NOT NULL,
    args_json      TEXT NOT NULL,
    args_hash      TEXT NOT NULL,
    reason_codes   TEXT NOT NULL,
    taint_sources  TEXT NOT NULL DEFAULT '[]',
    amount_cents   INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
                       'pending', 'approved', 'rejected', 'expired', 'executed', 'aborted_stale')),
    requested_at   INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    decided_at     INTEGER,
    decided_by     TEXT,
    decision_note  TEXT,
    executed_at    INTEGER,
    abort_codes    TEXT,
    approved_row_count INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_approval_open ON approval_queue (step_key) WHERE status IN ('pending', 'approved');

CREATE TABLE IF NOT EXISTS saga_undos (
    undo_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        TEXT NOT NULL,
    step          INTEGER NOT NULL,
    step_key      TEXT NOT NULL REFERENCES run_ledger (step_key),
    tool          TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('sql_restore_rows', 'sql_delete_rows', 'manual')),
    target        TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'prepared' CHECK (status IN (
                      'prepared', 'registered', 'applied', 'failed', 'manual_required', 'discarded')),
    created_at    INTEGER NOT NULL,
    applied_at    INTEGER,
    error         TEXT
);
"""

TABLES = ("tool_policies", "run_ledger", "environment_freezes", "approval_queue", "saga_undos")


def connect(path: str, ensure_schema: bool = True) -> sqlite3.Connection:
    """Open airlock.db in autocommit mode (transactions are explicit BEGIN IMMEDIATE) and ensure the schema.
    `ensure_schema=False` skips the (idempotent) DDL for hot paths that already ran it once."""
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    if ensure_schema:
        conn.executescript(DDL)
    return conn


_POLICY_COLUMNS = (
    "tool", "effect", "output_trust", "trusted_columns", "cost_arg", "auto_approve_max_cents",
    "auto_approve_run_max_cents", "max_calls_per_run", "dedup_fields", "dedup_window_s", "taint_action",
    "supports_idempotency_key", "timeout_s", "sql_max_rows",
)

SEED_POLICIES = [
    ("sql.execute", "write", "columns", "users.id,users.plan,orders.id,orders.amount_cents", None, None, None, 20,
     None, 86400, "approve", 0, 5, 50),
    ("payments.refund", "irreversible", "trusted", None, "amount_cents", 10000, 10000, 5,
     "order_id,amount_cents", 86400, "approve", 1, 5, None),
    ("tickets.read", "read", "untrusted", None, None, None, None, 50, None, 86400, "allow", 0, 5, None),
]


def seed_demo_policies(conn: sqlite3.Connection, now: int) -> None:
    """The three policy rows of spec section 3.1 (idempotent: re-seeding resets them)."""
    columns = ", ".join(_POLICY_COLUMNS) + ", updated_at"
    marks = ", ".join("?" for _ in range(len(_POLICY_COLUMNS) + 1))
    for row in SEED_POLICIES:
        conn.execute(f"INSERT OR REPLACE INTO tool_policies ({columns}) VALUES ({marks})", (*row, now))
