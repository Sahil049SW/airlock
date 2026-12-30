import pytest

from src.canonical import args_hash, canonical_json, effect_key, sha256_hex, step_key

REFUND = {"order_id": "ORD-1001", "amount_cents": 4900, "reason": "damaged in transit"}


def test_canonical_json_sorts_keys_and_strips_whitespace():
    assert canonical_json({"b": 1, "a": [2, "x"]}) == '{"a":[2,"x"],"b":1}'
    assert canonical_json({"name": "café"}) == '{"name":"café"}'  # ensure_ascii=False


@pytest.mark.parametrize("bad", [{"x": 1.5}, {"x": [1, {"y": 2.0}]}, {"x": {"y": {"z": 0.1}}}])
def test_float_anywhere_is_rejected(bad):
    with pytest.raises(ValueError):
        canonical_json(bad)


@pytest.mark.parametrize("bad", [{1: "x"}, {"a": {2: "y"}}, {"x": chr(0xD800)}, {chr(0xD800): "x"}])
def test_non_string_keys_and_non_utf8_strings_are_rejected(bad):
    with pytest.raises(ValueError):
        canonical_json(bad)


def test_non_string_key_cannot_share_a_step_key_with_its_string_form():
    with pytest.raises(ValueError):
        step_key("run", 1, "t", {1: "x"})
    assert step_key("run", 1, "t", {"1": "x"})


def test_unserializable_raises_type_error():
    with pytest.raises(TypeError):
        canonical_json({"x": object()})


def test_exact_hashes_from_the_spec():
    assert step_key("run_demo2", 1, "payments.refund", REFUND) == (
        "50ad8ac51de7d4e5f16d8ecea865eb1c39f165268e069bf5531bba313d0201c6")
    assert step_key("run_demo2", 2, "payments.refund", REFUND) == (
        "d35156dffb26894a207505024c2aa1c6f1fac600e28a078e9467fe7dae9d65cf")
    assert effect_key("payments.refund", REFUND, ["order_id", "amount_cents"]) == (
        "cbc0dbcff05705e6f23f11a6feb75c28548a4ad9b56ec804205b67c240c21b93")
    assert args_hash(REFUND) == "eb690d6e0a50435a8d247cc570319bb7ab8da61b2d8c6caf99400a6cf76b4883"


def test_key_order_does_not_change_any_hash():
    shuffled = {"reason": "damaged in transit", "amount_cents": 4900, "order_id": "ORD-1001"}
    assert step_key("run_demo2", 1, "payments.refund", shuffled) == step_key("run_demo2", 1, "payments.refund", REFUND)
    assert args_hash(shuffled) == args_hash(REFUND)
    assert effect_key("payments.refund", shuffled, ["amount_cents", "order_id"]) == (
        effect_key("payments.refund", REFUND, ["order_id", "amount_cents"]))


def test_effect_key_is_not_scoped_to_a_run_and_ignores_non_dedup_fields():
    other_reason = dict(REFUND, reason="something else")
    assert effect_key("payments.refund", other_reason, ["order_id", "amount_cents"]) == (
        effect_key("payments.refund", REFUND, ["order_id", "amount_cents"]))
    with pytest.raises(KeyError):
        effect_key("payments.refund", {"order_id": "x"}, ["order_id", "amount_cents"])


def test_sha256_hex():
    assert sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
