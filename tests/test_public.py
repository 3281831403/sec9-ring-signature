"""Public smoke tests for the linkable ring signature."""

from __future__ import annotations

import pytest

from ringsig import (
    G,
    MIN_RING,
    ORDER,
    P,
    P_BYTES,
    STAGES,
    canonical_ring,
    key_image,
    parameters,
    public_key,
    ring_digest,
    sign,
    verify,
)

ONE = 11
TWO = 22
THREE = 33
FOUR = 44
NONCE = 777
MESSAGE = b"release the ledger"


def ring(secrets=(ONE, TWO, THREE)):
    return [public_key(secret) for secret in secrets]


def test_ring_floor_and_duplicates() -> None:
    with pytest.raises(ValueError):
        canonical_ring(ring()[:2])
    with pytest.raises(ValueError):
        canonical_ring(ring() + [public_key(ONE)])
    with pytest.raises(ValueError):
        canonical_ring(ring() + [0])
    with pytest.raises(ValueError):
        canonical_ring("ring")
    assert canonical_ring(ring()) == sorted(ring())
    assert parameters()["min_ring"] == MIN_RING == 3


def test_canonical_order_and_image_binding() -> None:
    values = canonical_ring(ring())
    signature = sign(TWO, list(reversed(values)), MESSAGE, NONCE)
    assert verify(values, MESSAGE, signature)["state"] == "verified"
    assert verify(list(reversed(values)), MESSAGE, signature)["state"] == "verified"
    assert ring_digest(values) == ring_digest(list(reversed(values)))
    other = canonical_ring([public_key(ONE), public_key(TWO), public_key(FOUR)])
    assert key_image(TWO, values) != key_image(TWO, other)
    assert key_image(TWO, values) != key_image(THREE, values)
    assert key_image(TWO, values) == key_image(TWO, values)


def test_shape_and_message_binding() -> None:
    values = canonical_ring(ring())
    signature = sign(TWO, values, MESSAGE, NONCE)
    fat = dict(signature)
    fat["z"] = tuple(signature["z"]) + (0,)
    verdict = verify(values, MESSAGE, fat)
    assert (verdict["stage"], verdict["reason"]) == ("ring", "bad_signature")
    assert verify(values, b"another message", signature)["reason"] == "bad_chain"
    assert verify(values, b"", signature)["reason"] == "bad_signature"
    thin = dict(signature)
    thin["z"] = tuple(signature["z"])[:-1]
    assert verify(values, MESSAGE, thin)["reason"] == "bad_signature"


def test_chain_and_digest() -> None:
    values = canonical_ring(ring())
    signature = sign(TWO, values, MESSAGE, NONCE)
    bent = dict(signature)
    bent["z"] = (signature["z"][0] + 1,) + tuple(signature["z"][1:])
    assert (verify(values, MESSAGE, bent)["stage"], verify(values, MESSAGE, bent)["reason"]) == (
        "chain",
        "bad_chain",
    )
    first = verify(values, MESSAGE, signature)
    second = verify(values, MESSAGE, sign(THREE, values, MESSAGE, NONCE))
    assert first["digest"] != second["digest"]
    assert first["digest"] == verify(values, MESSAGE, signature)["digest"]
    assert first["stages"] == STAGES and len(first["digest"]) == 32
    assert parameters()["p_bytes"] == P_BYTES == 128 and G == 2
    assert ORDER == P - 1


def test_link_memory_and_rollback() -> None:
    values = canonical_ring(ring())
    signature = sign(TWO, values, MESSAGE, NONCE)
    state = {}
    assert verify(values, MESSAGE, signature, state)["state"] == "verified"
    again = verify(values, MESSAGE, signature, state)
    assert (again["stage"], again["reason"]) == ("link", "linked")
    assert again["digest"] is None
    fresh = {}
    broken = dict(signature)
    broken["c"] = signature["c"] ^ 1
    assert verify(values, MESSAGE, broken, fresh)["reason"] == "bad_chain"
    assert fresh.get("seen", set()) == set()
    assert verify(values, MESSAGE, signature, fresh)["state"] == "verified"