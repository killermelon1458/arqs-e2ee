"""TEST-ONLY ORACLE. NOT LIBRARY CODE. NEVER SHIP. NOT CONSTANT TIME.

RFC 7748 Section 5 X25519 Montgomery ladder in pure Python, used only to
classify X25519 public-key / HPKE `enc` vectors against PROTOCOL_V1.md s5.1.
The V1 predicate (`v1_x25519_ok`) is written from the normative text.
"""

from __future__ import annotations

p = 2**255 - 19
A24 = 121665
A_MONT = 486662


def decode_u_masked(u: bytes) -> int:
    """RFC 7748 decodeUCoordinate: masks bit 255 and does not reduce (caller reduces)."""
    b = bytearray(u)
    b[31] &= 0x7F
    return int.from_bytes(bytes(b), "little")


def clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def ladder(k: int, u: int) -> int:
    x1 = u % p
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % p
        AA = A * A % p
        Bv = (x2 - z2) % p
        BB = Bv * Bv % p
        E = (AA - BB) % p
        C = (x3 + z3) % p
        D = (x3 - z3) % p
        DA = D * A % p
        CB = C * Bv % p
        x3 = (DA + CB) ** 2 % p
        z3 = x1 * ((DA - CB) ** 2) % p
        x2 = AA * BB % p
        z2 = E * (AA + A24 * E) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return x2 * pow(z2, p - 2, p) % p


def x25519(k: bytes, u: bytes) -> bytes:
    return int.to_bytes(ladder(clamp(k), decode_u_masked(u)), 32, "little")


# Fixed, documented test-only scalars used for the low-order (all-zero) test.
TEST_SCALARS = [bytes([i]) * 32 for i in (0x11, 0x5A, 0xA5, 0xFE)]


def zero_output_for_all_test_scalars(u: bytes) -> bool:
    return all(x25519(k, u) == b"\x00" * 32 for k in TEST_SCALARS)


def zero_output_for_any_test_scalar(u: bytes) -> bool:
    return any(x25519(k, u) == b"\x00" * 32 for k in TEST_SCALARS)


def legendre(a: int) -> int:
    r = pow(a % p, (p - 1) // 2, p)
    return -1 if r == p - 1 else r


def on_curve(u: int) -> bool:
    """True if u is the u-coordinate of a point on Curve25519 (else twist), u canonical."""
    rhs = (u * u * u + A_MONT * u * u + u) % p
    return rhs == 0 or legendre(rhs) == 1


def v1_x25519_ok(u: bytes) -> tuple[bool, list[str]]:
    """PROTOCOL_V1 s5.1 X25519 predicate for identity keys and HPKE enc."""
    reasons = []
    if len(u) != 32:
        return False, ["wrong_length"]
    if u[31] & 0x80:
        reasons.append("bit255_set")
    val = int.from_bytes(u, "little") & ((1 << 255) - 1)
    if val >= p:
        reasons.append("u_not_below_p")
    if zero_output_for_any_test_scalar(u):
        reasons.append("low_order")
    return (not reasons), reasons
