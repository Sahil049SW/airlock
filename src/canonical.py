"""Canonical JSON and the deterministic keys derived from it (spec section 2)."""
import hashlib
import json
from typing import Any, Iterable


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("floats are not allowed in args (money is integer cents)")
    if isinstance(value, dict):
        for k, v in value.items():
            _reject_floats(k)
            _reject_floats(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _reject_floats(v)


def canonical_json(value: Any) -> str:
    """Sorted keys, no whitespace, no ASCII escaping. A float anywhere raises ValueError; unserializable raises TypeError."""
    _reject_floats(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def step_key(run_id: str, step: int, tool: str, args: dict) -> str:
    return sha256_hex("\x1f".join([run_id, str(step), tool, canonical_json(args)]))


def effect_key(tool: str, args: dict, dedup_fields: Iterable[str]) -> str:
    """Not scoped to a run: the same effect in any run counts as a duplicate. KeyError if a field is missing."""
    return sha256_hex("\x1f".join([tool, canonical_json({f: args[f] for f in dedup_fields})]))


def args_hash(args: dict) -> str:
    return sha256_hex(canonical_json(args))
