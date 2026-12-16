"""The agent loop (spec section 12): turns a Planner's proposed calls into Airlock calls.

The planner is just a source of proposals. Airlock's guarantees do not depend on what it proposes.
"""
from typing import Any, Dict, List, Optional, Protocol, Tuple

from src.gateway import Airlock, CallResult


class Planner(Protocol):
    def next_call(self, history: List[dict]) -> Optional[Tuple[int, str, dict]]:
        """(step, tool, args), or None when done. `history` is the list of {"step", "tool", "args", "result"} so far."""


class ScriptedPlanner:
    """Deterministic planner for tests and the default demo: plays back a fixed plan, steps numbered 1..n."""

    def __init__(self, plan: List[Tuple[str, dict]]):
        self.plan = list(plan)
        self._next = 0

    def next_call(self, history: List[dict]) -> Optional[Tuple[int, str, dict]]:
        if self._next >= len(self.plan):
            return None
        tool, args = self.plan[self._next]
        self._next += 1
        return self._next, tool, args


def run(airlock: Airlock, run_id: str, planner: Planner, max_retries: int = 2) -> Dict[str, Any]:
    """outcome_unknown / in_flight -> retry the SAME step up to max_retries.
    awaiting_approval -> stop with status 'paused_for_approval'.
    denied / rejected / failed / expired -> record it and continue to the next step.
    Returns {"status": "completed" | "paused_for_approval", "results": [CallResult, ...]} (one per planned step)."""
    history: List[dict] = []
    results: List[CallResult] = []
    while True:
        proposal = planner.next_call(history)
        if proposal is None:
            return {"status": "completed", "results": results}
        step, tool, args = proposal
        result = airlock.call(run_id, step, tool, args)
        for _ in range(max_retries):
            if result.outcome not in ("outcome_unknown", "in_flight"):
                break
            result = airlock.call(run_id, step, tool, args)  # the same step: same step_key, same idempotency key
        results.append(result)
        history.append({"step": step, "tool": tool, "args": args, "result": result})
        if result.outcome == "awaiting_approval":
            return {"status": "paused_for_approval", "results": results}
