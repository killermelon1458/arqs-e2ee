"""TEST-ONLY ORACLE. NOT LIBRARY CODE. NEVER SHIP. NOT CONSTANT TIME.

Pure-Python Ed25519 arithmetic used *only* offline to classify test vectors
against the ARQS E2EE V1 acceptance predicate (PROTOCOL_V1.md s5.1). It is
adapted from the illustrative reference code in RFC 8032 Section 6 (which the
RFC itself states is "not intended for production"), with these documented
changes:

  * recover_x reduces x2 modulo p before the `x2 == 0` test. The RFC text
    computes `x2 = (y*y-1) * modp_inv(d*y*y+1)` without reduction, so for
    y = p-1 (the order-2 point (0,-1)) with sign bit 1 it does NOT detect
    x = 0 and returns x = p instead of rejecting. (Recorded as an
    informational finding: the RFC code is unsafe as a canonicality oracle.)
  * Predicates for small order ([8]P == O), full order ([L]P == O), lax
    (y mod p) decoding, and the cofactored equation are added for
    classification and diagnostics.

The V1 predicate itself is implemented in `v1_verify` / `v1_public_key_ok`
directly from the normative text, so classification is derived from the
specification, not from any provider's behaviour.
"""

from __future__ import annotations

import hashlib

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # group order ("q" in RFC 8032)


def _inv(x: int) -> int:
    return pow(x, p - 2, p)


d = (-121665 * _inv(121666)) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)
IDENT = (0, 1, 1, 0)


def sha512(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def sha512_modL(b: bytes) -> int:
    return int.from_bytes(sha512(b), "little") % L


def point_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def point_neg(P):
    return ((-P[0]) % p, P[1], P[2], (-P[3]) % p)


def point_mul(s: int, P):
    Q = IDENT
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q) -> bool:
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % p != 0:
        return False
    return True


def is_identity(P) -> bool:
    return point_equal(P, IDENT)


def recover_x(y: int, sign: int):
    """Strict: returns None if y >= p, no x exists, or sign=1 with x=0."""
    if y >= p:
        return None
    x2 = (y * y - 1) * _inv(d * y * y + 1) % p   # reduced (deviation from RFC text)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_gy = 4 * _inv(5) % p
_gx = recover_x(_gy, 0)
B = (_gx, _gy, 1, _gx * _gy % p)


def compress(P) -> bytes:
    zi = _inv(P[2])
    x = P[0] * zi % p
    y = P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decode_info(s: bytes) -> dict:
    """Classify a 32-byte point encoding (strict and lax)."""
    assert len(s) == 32
    raw = int.from_bytes(s, "little")
    sign = raw >> 255
    y = raw & ((1 << 255) - 1)
    info = {"y_canonical": y < p, "sign": sign}
    strict_x = recover_x(y, sign) if y < p else None
    # lax: reduce y mod p, and allow sign=1 with x=0 (treated as x=0)
    yl = y % p
    xl = recover_x(yl, sign)
    if xl is None:
        x0 = recover_x(yl, 0)
        if x0 == 0:
            xl = 0
            info["sign_bit_with_x_zero"] = True
    info["strict_point"] = None if strict_x is None else (strict_x, y, 1, strict_x * y % p)
    info["lax_point"] = None if xl is None else (xl, yl, 1, xl * yl % p)
    info["on_curve"] = xl is not None
    P = info["lax_point"]
    if P is not None:
        info["small_order"] = is_identity(point_mul(8, P))
        info["prime_order_component_zero"] = is_identity(point_mul(L, P))  # P in prime-order subgroup
        info["mixed_order"] = (not info["small_order"]) and (not info["prime_order_component_zero"])
        info["canonical_reencoding"] = compress(P) == s
    return info


def secret_expand(seed: bytes):
    h = sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_from_seed(seed: bytes) -> bytes:
    a, _ = secret_expand(seed)
    return compress(point_mul(a, B))


def challenge(R_bytes: bytes, A_bytes: bytes, msg: bytes) -> int:
    return sha512_modL(R_bytes + A_bytes + msg)


def v1_public_key_ok(A_bytes: bytes) -> tuple[bool, list[str]]:
    """V1 s5.1 Ed25519 public-key predicate (identity acceptance)."""
    reasons = []
    if len(A_bytes) != 32:
        return False, ["A_wrong_length"]
    i = decode_info(A_bytes)
    if not i["y_canonical"]:
        reasons.append("A_y_noncanonical")
    if i["strict_point"] is None:
        if i["y_canonical"]:
            reasons.append("A_sign_bit_x_zero" if i.get("sign_bit_with_x_zero") else "A_not_on_curve")
        elif not i["on_curve"]:
            reasons.append("A_not_on_curve")
    if i.get("small_order"):
        reasons.append("A_small_order")
    return (not reasons), reasons


def v1_verify(A_bytes: bytes, msg: bytes, sig: bytes) -> tuple[bool, list[str], dict]:
    """V1 s5.1 signature predicate. Returns (accept, reasons, diagnostics)."""
    reasons: list[str] = []
    diag: dict = {}
    if len(A_bytes) != 32:
        return False, ["A_wrong_length"], diag
    if len(sig) != 64:
        return False, ["signature_wrong_length"], diag
    ok_a, ra = v1_public_key_ok(A_bytes)
    reasons += ra
    R_bytes, S_bytes = sig[:32], sig[32:]
    ri = decode_info(R_bytes)
    if not ri["y_canonical"]:
        reasons.append("R_y_noncanonical")
    if ri["strict_point"] is None:
        if ri["y_canonical"]:
            reasons.append("R_sign_bit_x_zero" if ri.get("sign_bit_with_x_zero") else "R_not_on_curve")
        elif not ri["on_curve"]:
            reasons.append("R_not_on_curve")
    if ri.get("small_order"):
        reasons.append("R_small_order")
    S = int.from_bytes(S_bytes, "little")
    if S >= L:
        reasons.append("S_not_reduced")
    ai = decode_info(A_bytes)
    diag["A_mixed_order"] = bool(ai.get("mixed_order"))
    diag["R_mixed_order"] = bool(ri.get("mixed_order"))
    diag["A_small_order"] = bool(ai.get("small_order"))
    diag["R_small_order"] = bool(ri.get("small_order"))
    # Equations evaluated over lax-decoded points (diagnostic: what a lax verifier would compute)
    if ai["lax_point"] is not None and ri["lax_point"] is not None:
        k = challenge(R_bytes, A_bytes, msg)
        A, R = ai["lax_point"], ri["lax_point"]
        sB = point_mul(S, B)  # S used unreduced, as a lax verifier would
        rhs = point_add(R, point_mul(k, A))
        diag["cofactorless_eq"] = point_equal(sB, rhs)
        diag["cofactored_eq"] = point_equal(point_mul(8, sB), point_mul(8, rhs))
        # with S reduced mod L (verifiers that reduce S)
        sBr = point_mul(S % L, B)
        diag["cofactorless_eq_S_mod_L"] = point_equal(sBr, rhs)
    else:
        diag["cofactorless_eq"] = None
        diag["cofactored_eq"] = None
    if not reasons:
        # All encodings strict-valid here; the V1 equation is the cofactorless one.
        if not diag["cofactorless_eq"]:
            reasons.append("cofactorless_equation_fails")
    return (not reasons), reasons, diag


def sign_with_scalar(a: int, A_bytes: bytes, r: int, msg: bytes, R_bytes: bytes | None = None) -> bytes:
    """Construct R||S for given secret scalar a, nonce r (TEST-ONLY crafting).

    If R_bytes is supplied it is used verbatim as the R encoding in the
    challenge (for crafting noncanonical-R or small-order-R cases).
    """
    if R_bytes is None:
        R_bytes = compress(point_mul(r, B))
    k = challenge(R_bytes, A_bytes, msg)
    S = (r + k * a) % L
    return R_bytes + int.to_bytes(S, 32, "little")


def small_order_points():
    """All 8 points of the 8-torsion subgroup, computed (not hard-coded)."""
    # (0,-1) has order 2; (sqrt(-1), 0) has order 4; find an order-8 point T
    # by solving: x-coordinate of order-8 points satisfies [2]T = (sqrt(-1),0)
    # Search via torsion of a cofactor multiple: T = [L]P for a point P with
    # nontrivial order-8 component.  Using y=2.. scan for a point whose [L]
    # multiple has order exactly 8.
    for y in range(2, 1000):
        x = recover_x(y, 0)
        if x is None:
            continue
        P = (x, y, 1, x * y % p)
        T = point_mul(L, P)
        if not is_identity(point_mul(4, T)):
            pts = [IDENT]
            Q = T
            while not is_identity(Q):
                pts.append(Q)
                Q = point_add(Q, T)
            assert len(pts) == 8
            return pts
    raise RuntimeError("no order-8 point found")
