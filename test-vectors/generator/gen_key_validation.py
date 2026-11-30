#!/usr/bin/env python3
"""Generate test-vectors/v1/key-validation.json (TEST TOOLING ONLY).

    .venv/bin/python -I test-vectors/generator/gen_key_validation.py

Every `expected` value is computed from the PROTOCOL_V1.md s5.1 predicate as
implemented in the test-only oracles (vecgen/oracle_*.py), never typed in by
hand. Provider observations (OpenSSL via pyca/cryptography, libsodium via
PyNaCl) are recorded separately as informative data and are NOT used to derive
expected results. Crafted signatures use the oracle's arithmetic with fixed,
public, test-only scalars.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519 as c_ed, x25519 as c_x  # noqa: E402
import nacl.bindings  # noqa: E402
import nacl.exceptions  # noqa: E402

from vecgen import oracle_ed25519 as oe, oracle_x25519 as ox  # noqa: E402
from vecgen.common import TEST_ONLY_NOTICE, TV_DIR, hx, seed, tool_versions, write_json  # noqa: E402

p = ox.p
L = oe.L
EXT = os.path.join(TV_DIR, "external")


def u_bytes(u: int, high_bit: bool = False) -> bytes:
    b = bytearray(u.to_bytes(32, "little"))
    if high_bit:
        b[31] |= 0x80
    return bytes(b)


# ---------------------------------------------------------------- providers (informative)

def prov_x25519(u: bytes) -> str:
    k = c_x.X25519PrivateKey.from_private_bytes(ox.TEST_SCALARS[1])
    try:
        out = k.exchange(c_x.X25519PublicKey.from_public_bytes(u))
    except ValueError:
        return "error"
    return "shared:" + out.hex()


def prov_ed_openssl(A: bytes, m: bytes, sig: bytes) -> str:
    try:
        c_ed.Ed25519PublicKey.from_public_bytes(A).verify(sig, m)
        return "accept"
    except InvalidSignature:
        return "reject"
    except ValueError:
        return "reject(key-load)"


def prov_ed_sodium(A: bytes, m: bytes, sig: bytes) -> str:
    try:
        nacl.bindings.crypto_sign_open(sig + m, A)
        return "accept"
    except nacl.exceptions.BadSignatureError:
        return "reject"
    except Exception as e:  # noqa: BLE001
        return "reject(%s)" % type(e).__name__


def prov_ed_pk_openssl(A: bytes) -> str:
    try:
        c_ed.Ed25519PublicKey.from_public_bytes(A)
        return "loads"
    except ValueError:
        return "error"


# ---------------------------------------------------------------- X25519

def x25519_cases():
    cases = []
    used = {}

    def add(cid, u, desc, refs=None):
        ok, reasons = ox.v1_x25519_ok(u)
        val = int.from_bytes(u, "little") & ((1 << 255) - 1)
        cases.append({
            "id": cid,
            "public": hx(u),
            "description": desc,
            "expected": "accept" if ok else "reject",
            "reasons": reasons,
            "properties": {
                "bit255_set": bool(u[31] & 0x80),
                "u_ge_p": val >= p,
                "low_order_after_rfc7748_decoding": ox.zero_output_for_all_test_scalars(u),
                "on_curve": ox.on_curve(val % p),
            },
            "provider_observations": {"cryptography_openssl_exchange": prov_x25519(u)},
            "references": refs or [],
        })
        used[hx(u)] = cid

    # Canonical low-order set, computed from the Edwards 8-torsion (curve) and
    # the twist 4-torsion (u = p-1); see SCHEMA.md / spec findings for proof sketch.
    lo = set()
    for P in oe.small_order_points():
        zi = pow(P[2], p - 2, p)
        y = P[1] * zi % p
        if y == 1:
            continue  # neutral element maps to the point at infinity (not encodable)
        lo.add((1 + y) * pow((1 - y) % p, p - 2, p) % p)
    lo.add(p - 1)
    lo = sorted(lo)
    assert len(lo) == 5
    names = {0: "u=0 (order 2)", 1: "u=1 (order 4, curve)", p - 1: "u=p-1 (order 4, twist)"}
    for i, u in enumerate(lo):
        add("x25519-low-order-canonical-%d" % i, u_bytes(u), "canonical low-order: " + names.get(u, "order-8 point"))
    # noncanonical (u >= p) encodings with bit 255 clear: all 19 values p..2^255-1
    for j in range(19):
        u = p + j
        what = {0: "noncanonical encoding of u=0 (low order)", 1: "noncanonical encoding of u=1 (low order)",
                9: "noncanonical encoding of the base point u=9"}.get(j, "noncanonical u = p+%d" % j)
        add("x25519-noncanonical-p-plus-%d" % j, u_bytes(u), what)
    # bit-255-set variants of low-order (canonical + noncanonical) encodings
    for i, u in enumerate(lo):
        add("x25519-low-order-canonical-%d-bit255" % i, u_bytes(u, True), "bit 255 set on canonical low-order encoding")
    for j in (0, 1):
        add("x25519-noncanonical-p-plus-%d-bit255" % j, u_bytes(p + j, True), "bit 255 set on noncanonical low-order encoding")
    # valid points and their bit-255 variants
    base = u_bytes(9)
    add("x25519-base-point", base, "base point u=9 (valid, accept)")
    add("x25519-base-point-bit255", u_bytes(9, True), "base point with bit 255 set (masking providers would accept)")
    sk = seed("key-validation x25519 valid key")
    pub = c_x.X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()
    add("x25519-valid-generated", pub, "valid public key from test-only seed")
    pubh = bytearray(pub)
    pubh[31] |= 0x80
    add("x25519-valid-generated-bit255", bytes(pubh), "valid public key with bit 255 set")
    # a canonical twist point that is not low-order: smallest u >= 2 on the twist
    u = 2
    while ox.on_curve(u):
        u += 1
    add("x25519-twist-point-u%d" % u, u_bytes(u), "canonical point on the quadratic twist, not low order (V1: no curve-membership restriction)")
    add("x25519-all-ones-bit255", b"\xff" * 32, "all bytes 0xff (bit 255 set and u >= p after masking)")

    # Wycheproof cross-reference: classify every distinct public key in the vendored file
    with open(os.path.join(EXT, "wycheproof", "x25519_test.json")) as f:
        w = json.load(f)
    wy = []
    for g in w["testGroups"]:
        for t in g["tests"]:
            pubw = bytes.fromhex(t["public"])
            if len(pubw) != 32:
                ok, reasons = False, ["wrong_length"]
            else:
                ok, reasons = ox.v1_x25519_ok(pubw)
            exp = "accept" if ok else "reject"
            entry = {"tcId": t["tcId"], "public": t["public"], "wycheproof_result": t["result"],
                     "flags": t.get("flags", []), "v1_expected": exp, "v1_reasons": reasons}
            if hx(pubw) in used:
                entry["same_as"] = used[hx(pubw)]
                for c in cases:
                    if c["id"] == used[hx(pubw)] and ("wycheproof/x25519_test.json#tcId=%d" % t["tcId"]) not in c["references"]:
                        c["references"].append("wycheproof/x25519_test.json#tcId=%d" % t["tcId"])
            # Wycheproof "valid" with all-zero shared secret does not occur; a nonzero shared
            # secret with V1 reject means the V1 encoding policy is stricter than RFC 7748.
            entry["v1_stricter_than_wycheproof"] = (exp == "reject" and t["result"] in ("valid", "acceptable"))
            wy.append(entry)
    return cases, wy


# ---------------------------------------------------------------- Ed25519

def scalar_from_label(label: str) -> int:
    return int.from_bytes(oe.sha512(seed(label)), "little") % L


def ed_cases():
    pk_cases, sig_cases = [], []
    small = oe.small_order_points()
    small_enc = [oe.compress(P) for P in small]
    assert len(set(small_enc)) == 8

    # ---- noncanonical encodings of small-order points (computed by enumeration)
    nonc_small = []
    for yr in (0, 1):  # y >= p: y = p + yr, reduces to y = yr
        for sign in (0, 1):
            nonc_small.append(((p + yr) | (sign << 255)).to_bytes(32, "little"))
    for y in (1, p - 1):  # x = 0 points with sign bit 1
        nonc_small.append((y | (1 << 255)).to_bytes(32, "little"))
    for e in nonc_small:
        i = oe.decode_info(e)
        assert i["lax_point"] is not None and i["small_order"], e.hex()
    # noncanonical (y >= p) encodings of non-small-order points; and invalid (no x) y values
    nonc_large, not_on_curve = [], []
    for yr in range(2, 19):
        for sign in (0, 1):
            e = ((p + yr) | (sign << 255)).to_bytes(32, "little")
            i = oe.decode_info(e)
            if i["lax_point"] is None:
                not_on_curve.append(e)
            else:
                nonc_large.append(e)
    # a canonical y with no valid x
    y = 2
    while oe.recover_x(y, 0) is not None:
        y += 1
    canon_not_on_curve = y.to_bytes(32, "little")

    def pk_add(cid, A, desc, refs=None):
        ok, reasons = oe.v1_public_key_ok(A)
        i = oe.decode_info(A)
        pk_cases.append({
            "id": cid, "public": hx(A), "description": desc,
            "expected": "accept" if ok else "reject", "reasons": reasons,
            "properties": {"y_canonical": i["y_canonical"], "decodes_lax": i["lax_point"] is not None,
                           "small_order": bool(i.get("small_order")), "mixed_order": bool(i.get("mixed_order"))},
            "provider_observations": {"cryptography_openssl_load": prov_ed_pk_openssl(A)},
            "references": refs or [],
        })

    for n, e in enumerate(small_enc):
        pk_add("ed25519-pk-small-order-canonical-%d" % n, e, "canonical encoding of small-order point")
    for n, e in enumerate(nonc_small):
        pk_add("ed25519-pk-small-order-noncanonical-%d" % n, e, "noncanonical encoding of small-order point")
    for n, e in enumerate(nonc_large):
        pk_add("ed25519-pk-noncanonical-y-ge-p-%d" % n, e, "y >= p encoding of a non-small-order point")
    for n, e in enumerate(not_on_curve):
        pk_add("ed25519-pk-y-ge-p-not-on-curve-%d" % n, e, "y >= p, no valid x even after reduction")
    pk_add("ed25519-pk-not-on-curve", canon_not_on_curve, "canonical y with no valid x")

    # ---- keys for crafting
    seed_A = seed("key-validation ed25519 signer")
    a, prefix = oe.secret_expand(seed_A)
    A = oe.public_from_seed(seed_A)
    pk_add("ed25519-pk-valid", A, "valid prime-order public key from test-only seed")
    T8 = small[1] if not oe.is_identity(oe.point_mul(4, small[1])) else next(P for P in small if not oe.is_identity(oe.point_mul(4, P)))
    Aeff = oe.point_mul(a, oe.B)
    A_mixed_pt = oe.point_add(Aeff, T8)
    A_mixed = oe.compress(A_mixed_pt)
    pk_add("ed25519-pk-mixed-order", A_mixed, "mixed-order A = [a]B + T8 (V1 does not exclude mixed order)")

    def sig_add(cid, Ab, m, sig, desc, refs=None, distinguishes=None):
        ok, reasons, diag = oe.v1_verify(Ab, m, sig)
        sig_cases.append({
            "id": cid, "public": hx(Ab), "message": hx(m), "signature": hx(sig), "description": desc,
            "expected": "accept" if ok else "reject", "reasons": reasons,
            "diagnostics": {k: diag.get(k) for k in ("cofactorless_eq", "cofactored_eq", "cofactorless_eq_S_mod_L",
                                                      "A_small_order", "R_small_order", "A_mixed_order", "R_mixed_order")},
            "distinguishes": distinguishes or [],
            "provider_observations": {"cryptography_openssl": prov_ed_openssl(Ab, m, sig),
                                      "pynacl_libsodium": prov_ed_sodium(Ab, m, sig)},
            "references": refs or [],
        })

    msg = b"arqs-e2ee-v1 key-validation test message"
    good = c_ed.Ed25519PrivateKey.from_private_bytes(seed_A).sign(msg)
    assert oe.sign_with_scalar(a, A, oe.sha512_modL(prefix + msg), msg) == good
    sig_add("ed25519-sig-valid", A, msg, good, "valid RFC 8032 signature")
    S = int.from_bytes(good[32:], "little")
    sig_add("ed25519-sig-S-plus-L", A, msg, good[:32] + (S + L).to_bytes(32, "little"),
            "S+L malleated copy of a valid signature", distinguishes=["S < L check"])
    k15 = max(k for k in range(1, 16) if S + k * L < 2**256)
    sig_add("ed25519-sig-S-plus-%dL" % k15, A, msg, good[:32] + (S + k15 * L).to_bytes(32, "little"),
            "S + %d*L (largest multiple fitting 256 bits)" % k15, distinguishes=["S < L check (full 256-bit S)"])
    sig_add("ed25519-sig-S-eq-L", A, msg, good[:32] + L.to_bytes(32, "little"), "S = L exactly")
    sig_add("ed25519-sig-wrong-message", A, msg + b"!", good, "valid signature over a different message")

    # small-order R (all 8 canonical + 6 noncanonical encodings), S = k*a:
    # cofactored equation holds for every torsion R; cofactorless only for R = identity encodings.
    for n, Rb in enumerate(small_enc + nonc_small):
        kind = "canonical" if n < 8 else "noncanonical"
        sig = oe.sign_with_scalar(a, A, 0, msg, R_bytes=Rb)
        sig_add("ed25519-sig-small-order-R-%s-%d" % (kind, n if n < 8 else n - 8), A, msg, sig,
                "R is a %s encoding of a small-order point, S = k*a" % kind,
                distinguishes=["small-order R rejection", "cofactored vs cofactorless"])

    # small-order A (8 canonical + 6 noncanonical): S = r, grind message so that [k]T = O
    def grind(pred, label):
        for c in range(10000):
            m = b"arqs-e2ee-v1 grind " + label.encode() + b" %d" % c
            if pred(m):
                return m
        raise RuntimeError("grind failed")

    r0 = scalar_from_label("key-validation nonce r0")
    R0 = oe.compress(oe.point_mul(r0, oe.B))
    for n, Ab in enumerate(small_enc + nonc_small):
        kind = "canonical" if n < 8 else "noncanonical"
        Tpt = oe.decode_info(Ab)["lax_point"]
        m = grind(lambda mm: oe.is_identity(oe.point_mul(oe.challenge(R0, Ab, mm), Tpt)), "smallA%d" % n)
        sig = R0 + r0.to_bytes(32, "little")
        sig_add("ed25519-sig-small-order-A-%s-%d" % (kind, n if n < 8 else n - 8), Ab, m, sig,
                "A is a %s encoding of a small-order point; R=[r]B, S=r; message ground so [k]A = O "
                "(cofactorless equation holds for a lax verifier)" % kind,
                distinguishes=["small-order A rejection"])

    # mixed-order A: k = 0 mod 8 (cofactorless holds -> V1 accept) and k != 0 mod 8 (cofactored only)
    ok_m = grind(lambda mm: oe.is_identity(oe.point_mul(oe.challenge(R0, A_mixed, mm), T8)), "mixedA-k0")
    sig_add("ed25519-sig-mixed-order-A-cofactorless-valid", A_mixed, ok_m,
            oe.sign_with_scalar(a, A_mixed, r0, ok_m, R_bytes=R0),
            "mixed-order A, [k]T = O so the cofactorless equation holds: V1 must ACCEPT",
            distinguishes=["mixed-order A must not be rejected", "cofactorless"])
    bad_m = grind(lambda mm: not oe.is_identity(oe.point_mul(oe.challenge(R0, A_mixed, mm), T8)), "mixedA-k1")
    sig_add("ed25519-sig-mixed-order-A-cofactored-only", A_mixed, bad_m,
            oe.sign_with_scalar(a, A_mixed, r0, bad_m, R_bytes=R0),
            "mixed-order A, [k]T != O: only the cofactored equation holds: V1 must REJECT",
            distinguishes=["cofactored vs cofactorless"])
    # mixed-order R with prime-order A: cofactored only
    R_mixed = oe.compress(oe.point_add(oe.point_mul(r0, oe.B), T8))
    sig_add("ed25519-sig-mixed-order-R-cofactored-only", A, msg,
            oe.sign_with_scalar(a, A, r0, msg, R_bytes=R_mixed),
            "R = [r]B + T8, S = r + k*a: cofactored equation only: V1 must REJECT",
            distinguishes=["cofactored vs cofactorless"])

    # mixed-order R and mixed-order A whose torsion parts cancel: cofactorless holds -> accept
    def cancel_pred(mm):
        k = oe.challenge(R_mixed, A_mixed, mm)
        return oe.is_identity(oe.point_add(T8, oe.point_mul(k, T8)))

    mm = grind(cancel_pred, "mixedAR")
    sig_add("ed25519-sig-mixed-order-A-and-R-cancel", A_mixed, mm,
            oe.sign_with_scalar(a, A_mixed, r0, mm, R_bytes=R_mixed),
            "mixed-order A and R with T_R + [k]T_A = O: cofactorless holds: V1 must ACCEPT",
            distinguishes=["mixed-order R/A must not be rejected"])

    # noncanonical, but otherwise-valid-for-a-lax-verifier, encodings of a valid A:
    # not possible (unknown discrete log of y-reduced points) - record decode-only cases.
    for n, e in enumerate(nonc_large[:2]):
        sig_add("ed25519-sig-noncanonical-R-large-order-%d" % n, A, msg, e + good[32:],
                "R is a y >= p encoding of a non-small-order point (decode check only; equation also fails)")
        sig_add("ed25519-sig-noncanonical-A-large-order-%d" % n, e, msg, good,
                "A is a y >= p encoding of a non-small-order point (decode check only)")
    sig_add("ed25519-sig-R-not-on-curve", A, msg, canon_not_on_curve + good[32:], "R not a curve point")
    sig_add("ed25519-sig-A-not-on-curve", canon_not_on_curve, msg, good, "A not a curve point")
    # trivial all-small case (speccheck case 0 analogue built from our own small-order set)
    sig_add("ed25519-sig-A-identity-R-identity-S-zero", small_enc[0], msg, small_enc[0] + b"\x00" * 32,
            "A = R = identity, S = 0: holds under every equation; V1 rejects small order")

    # ---- cross-reference: ed25519-speccheck cases.json
    with open(os.path.join(EXT, "ed25519-speccheck", "cases.json")) as f:
        spec = json.load(f)
    sc = []
    for n, t in enumerate(spec):
        Ab, m, sig = bytes.fromhex(t["pub_key"]), bytes.fromhex(t["message"]), bytes.fromhex(t["signature"])
        ok, reasons, diag = oe.v1_verify(Ab, m, sig)
        sc.append({"case": n, "public": t["pub_key"], "message": t["message"], "signature": t["signature"],
                   "v1_expected": "accept" if ok else "reject", "v1_reasons": reasons,
                   "diagnostics": {k: diag.get(k) for k in ("cofactorless_eq", "cofactored_eq", "A_small_order",
                                                             "R_small_order", "A_mixed_order", "R_mixed_order")},
                   "provider_observations": {"cryptography_openssl": prov_ed_openssl(Ab, m, sig),
                                             "pynacl_libsodium": prov_ed_sodium(Ab, m, sig)}})
    # ---- cross-reference: Wycheproof ed25519_test.json
    with open(os.path.join(EXT, "wycheproof", "ed25519_test.json")) as f:
        w = json.load(f)
    wy = []
    for g in w["testGroups"]:
        pkh = g["publicKey"]["pk"]
        Ab = bytes.fromhex(pkh)
        for t in g["tests"]:
            m, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
            if len(sig) != 64:
                ok, reasons = False, ["signature_wrong_length"]
            else:
                ok, reasons, _ = oe.v1_verify(Ab, m, sig)
            exp = "accept" if ok else "reject"
            wy.append({"tcId": t["tcId"], "public": pkh, "wycheproof_result": t["result"], "flags": t.get("flags", []),
                       "v1_expected": exp, "v1_reasons": reasons,
                       "agrees_with_wycheproof": (exp == "accept") == (t["result"] == "valid") if t["result"] != "acceptable" else None})
    return pk_cases, sig_cases, sc, wy


def main() -> int:
    xc, xwy = x25519_cases()
    pk, sig, sc, ewy = ed_cases()
    doc = {
        "schema": "arqs-e2ee-v1/key-validation/1",
        "notice": TEST_ONLY_NOTICE,
        "spec": "PROTOCOL_V1.md Revision 2, s5.1 (X25519 and Ed25519 strict validation)",
        "derivation": ("expected values computed by test-only oracles in test-vectors/generator/vecgen/ "
                       "(RFC 7748 ladder; RFC 8032 s6-derived Edwards arithmetic with documented fixes) "
                       "implementing the s5.1 predicate; provider_observations are informative only"),
        "generator": {"command": ".venv/bin/python -I test-vectors/generator/gen_key_validation.py",
                      "versions": tool_versions()},
        "applies_to": {
            "x25519_public": "identity x25519_public on pairing import AND HPKE enc on receive (s5.1, s8.1)",
            "ed25519_public": "identity ed25519_public on pairing import (s5.1)",
            "ed25519_signature": "every COSE_Sign1 signature verification: (A, Sig_structure bytes, R||S); here "
                                 "'message' is the exact signed byte string",
        },
        "x25519_public": xc,
        "ed25519_public": pk,
        "ed25519_signature": sig,
        "cross_reference": {
            "wycheproof_x25519": xwy,
            "ed25519_speccheck": sc,
            "wycheproof_ed25519": ewy,
        },
    }
    # Summary counts for convenience
    def cnt(lst, key="expected"):
        return {"total": len(lst), "accept": sum(1 for c in lst if c[key] == "accept"),
                "reject": sum(1 for c in lst if c[key] == "reject")}
    doc["counts"] = {"x25519_public": cnt(xc), "ed25519_public": cnt(pk), "ed25519_signature": cnt(sig),
                     "wycheproof_x25519": cnt(xwy, "v1_expected"), "ed25519_speccheck": cnt(sc, "v1_expected"),
                     "wycheproof_ed25519": cnt(ewy, "v1_expected")}
    write_json("key-validation.json", doc)
    print(json.dumps(doc["counts"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
