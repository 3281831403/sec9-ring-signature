"""Linkable ring signature over a fixed prime group.

A ring signature proves that one member of a public key set signed, without
telling which one.  The verifier walks six ordered stages -- parse, ring, image,
chain, link, verdict -- and stops at the first refusal.

The ring is canonical: submissions are validated, repeated public values are
rejected, and the surviving members are sorted by numeric value; there must be
at least three of them.  Ring digests and challenges are computed on this
canonical order, so the same member set submitted in any order is the same
ring.  Signing builds a challenge chain that closes on itself; the verifier
replays the chain from the published challenge and insists that it lands back on
that same challenge.  Each signature carries a key image derived from the
signer secret and the ring digest, so one member's two signatures over the same
ring share an image while images across different rings differ.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid ring signature"

# 1024-bit MODP prime (RFC 3526 group 2 modulus), fixed for the fourth version.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
G = 2
ORDER = P - 1
P_BYTES = 128
MIN_RING = 3

STAGES = ["parse", "ring", "image", "chain", "link", "verdict"]


def parameters():
    """Group, widths and the ring floor."""
    return {
        "p": P,
        "g": G,
        "order": ORDER,
        "p_bytes": P_BYTES,
        "min_ring": MIN_RING,
        "stages": list(STAGES),
    }


def public_key(secret):
    """Public value for one member: ``G ** secret mod P``."""
    if not isinstance(secret, int) or isinstance(secret, bool):
        raise ValueError(ERROR)
    if not 1 <= secret < ORDER:
        raise ValueError(ERROR)
    return pow(G, secret, P)


def canonical_ring(ring):
    """Validate a ring submission and return its canonical order.

    The submission must be a list or tuple of at least ``MIN_RING`` distinct
    integer public values, each in ``[1, P)``.  The canonical order is numeric
    ascending.  The same set of public values submitted in any order
    canonicalizes to the same list.
    """
    if not isinstance(ring, (list, tuple)):
        raise ValueError(ERROR)
    values = []
    seen = set()
    for item in ring:
        if not isinstance(item, int) or isinstance(item, bool):
            raise ValueError(ERROR)
        if not 1 <= item < P:
            raise ValueError(ERROR)
        if item in seen:
            raise ValueError(ERROR)
        seen.add(item)
        values.append(item)
    if len(values) < MIN_RING:
        raise ValueError(ERROR)
    return sorted(values)


def ring_digest(ring):
    """SHA-256 over the canonical, fixed-width encoding of the ring."""
    values = canonical_ring(ring)
    blob = b"|".join(value.to_bytes(P_BYTES, "big") for value in values)
    return hashlib.sha256(blob).digest()


def _image_exponent(ring):
    """Scalar derived from the canonical ring digest.

    It mixes the ring identity into every key image of the ring so that the
    same secret yields a different image on different rings.
    """
    digest = ring_digest(ring)
    return int.from_bytes(digest, "big") % ORDER


def key_image(secret, ring):
    """Key image ``G ** (secret * H(ring_digest)) mod P``."""
    if not isinstance(secret, int) or isinstance(secret, bool):
        raise ValueError(ERROR)
    if not 1 <= secret < ORDER:
        raise ValueError(ERROR)
    exponent = (secret * _image_exponent(ring)) % ORDER
    return pow(G, exponent, P)


def _challenge(message, ring, commitment):
    """Challenge over the message, the canonical ring digest and a commitment."""
    blob = (
        b"c|"
        + bytes(message)
        + b"|"
        + ring_digest(ring)
        + b"|"
        + commitment.to_bytes(P_BYTES, "big")
    )
    return int.from_bytes(hashlib.sha256(blob).digest(), "big") % ORDER


def _stream(index, nonce, count):
    """Deterministic filler response for a non signing member."""
    blob = hashlib.shake_128(
        b"z|"
        + index.to_bytes(2, "big")
        + b"|"
        + nonce.to_bytes(P_BYTES, "big")
    ).digest(2 * count)
    return int.from_bytes(blob, "big") % ORDER


def sign(secret, ring, message, nonce):
    """Build a linkable ring signature by the member whose key is in the ring."""
    values = canonical_ring(ring)
    owner = public_key(secret)
    if owner not in values:
        raise ValueError(ERROR)
    if not isinstance(message, (bytes, bytearray)) or not message:
        raise ValueError(ERROR)
    if not isinstance(nonce, int) or isinstance(nonce, bool):
        raise ValueError(ERROR)
    if not 1 <= nonce < ORDER:
        raise ValueError(ERROR)

    index = values.index(owner)
    count = len(values)
    responses = [0] * count
    challenges = [0] * count

    # The signer starts the cycle with their own commitment G ** nonce.
    commitment = pow(G, nonce, P)
    for step in range(1, count):
        position = (index + step) % count
        challenges[position] = _challenge(message, values, commitment)
        responses[position] = _stream(position, nonce, 8)
        commitment = (
            pow(G, responses[position], P)
            * pow(values[position], challenges[position], P)
        ) % P

    # The challenge closing the cycle is the signer's own challenge; the
    # signer's response is solved so that its reconstructed commitment is the
    # initial G ** nonce and the chain closes.
    closing = _challenge(message, values, commitment)
    responses[index] = (nonce - closing * secret) % ORDER
    challenges[index] = closing

    return {
        "c": challenges[0],
        "z": tuple(responses),
        "image": key_image(secret, values),
    }


def _verdict_digest(image, message, values):
    """Digest binding the key image, the message and the ring digest."""
    return hashlib.sha256(
        image.to_bytes(P_BYTES, "big")
        + bytes(message)
        + ring_digest(values)
    ).digest()


def verify(ring, message, signature, state=None):
    """Accept or reject through the six ordered stages.

    A refusal returns the stage it stopped at together with the stages walked
    so far (including the refusing stage), an empty digest and no link-state
    occupancy.  ``state`` is a dict with a ``"seen"`` set of used key images;
    when omitted the verification is stateless.
    """
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "image": None,
        "digest": None,
    }

    # Stage 1 -- parse: envelope shape and scalar field types.
    if not isinstance(signature, dict):
        result["reason"] = "bad_signature"
        return result
    challenge = signature.get("c")
    responses = signature.get("z")
    image = signature.get("image")
    if not isinstance(challenge, int) or isinstance(challenge, bool):
        result["reason"] = "bad_signature"
        return result
    if not isinstance(image, int) or isinstance(image, bool):
        result["reason"] = "bad_signature"
        return result
    if not isinstance(responses, (list, tuple)) or not responses:
        result["reason"] = "bad_signature"
        return result
    if not isinstance(message, (bytes, bytearray)) or not message:
        result["reason"] = "bad_signature"
        return result

    # Stage 2 -- ring: canonicalize and require the response tuple width to
    # equal the ring length exactly (one extra or one missing response rejects).
    result["stage"] = "ring"
    try:
        values = canonical_ring(ring)
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "bad_ring"
        return result
    if len(responses) != len(values):
        result["stages"] = stages[:2]
        result["reason"] = "bad_signature"
        return result

    # Stage 3 -- key image: must be a well-formed value in the group range.
    result["stage"] = "image"
    result["image"] = image
    if not 1 <= image < P:
        result["stages"] = stages[:3]
        result["reason"] = "bad_image"
        return result

    # Stage 4 -- chain: replay from the published challenge, recomputing each
    # commitment and the next challenge.  The cycle must return to the very
    # challenge we started from.
    result["stage"] = "chain"
    current = challenge
    for index in range(len(values)):
        response = responses[index]
        if not isinstance(response, int) or isinstance(response, bool):
            result["stages"] = stages[:4]
            result["reason"] = "bad_signature"
            return result
        if not 0 <= response < ORDER:
            result["stages"] = stages[:4]
            result["reason"] = "bad_signature"
            return result
        commitment = (
            pow(G, response, P) * pow(values[index], current, P)
        ) % P
        current = _challenge(message, values, commitment)
    if current != challenge:
        result["stages"] = stages[:4]
        result["reason"] = "bad_chain"
        return result

    # Stage 5 -- link: only now may the image touch the used set.  A repeated
    # image is a duplicate signature and yields an empty digest.
    result["stage"] = "link"
    seen = state.setdefault("seen", set()) if state is not None else None
    if seen is not None and image in seen:
        result["stages"] = stages[:5]
        result["reason"] = "linked"
        return result
    if seen is not None:
        seen.add(image)

    # Stage 6 -- verdict: fully accepted; emit the binding digest.
    result["state"] = "verified"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["digest"] = _verdict_digest(image, message, values)
    return result
