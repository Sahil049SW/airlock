"""Canonical JSON and the deterministic keys derived from it (spec section 2)."""
import hashlib
import json
from typing import Any, Iterable


def _validate(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("floats are not allowed in args (money is integer cents)")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("strings must be valid UTF-8") from exc
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _validate(k)
            _validate(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _validate(v)


def canonical_json(value: Any) -> str:
    """Sorted keys, no whitespace, no ASCII escaping. A float anywhere raises ValueError; unserializable raises TypeError."""
    _validate(value)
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


def dump_json(value: Any) -> str:
    """Canonical-style JSON for tool *results* and saga payloads, which may legitimately hold floats and blobs
    (args may not: money is integer cents). bytes become {"__bytes__": "<hex>"}; see `load_json`."""

    def encode(obj: Any) -> Any:
        if isinstance(obj, (bytes, bytearray, memoryview)):
            return {"__bytes__": bytes(obj).hex()}
        raise TypeError(f"not JSON serializable: {type(obj).__name__}")

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=encode)


def load_json(text: str) -> Any:
    def decode(obj: dict) -> Any:
        return bytes.fromhex(obj["__bytes__"]) if set(obj) == {"__bytes__"} else obj

    return json.loads(text, object_hook=decode)
