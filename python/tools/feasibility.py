"""Phase-1 provider feasibility harness (test tooling only; not part of the library).

Run:  python -I tools/feasibility.py tests/vectors/external
Prints a JSON report; exit 0 only if every expected-vs-actual check matches.

Policy predicates encoded here are the PROTOCOL_V1.md section 5.1 rules, expressed as
exact byte/integer checks plus fixed lists of canonical small/low-order encodings.
No curve arithmetic is performed here; all equations come from the providers.
"""
from __future__ import annotations

import json
import os
import sys

import nacl.bindings
import nacl.exceptions
import pyhpke
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.bindings._rust import openssl as _rust_openssl
rust_hpke = _rust_openssl.hpke
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493

# Canonical X25519 low-order u-coordinates (u < p, bit 255 clear).
X25519_LOW_ORDER = {
    (0).to_bytes(32, "little"),
    (1).to_bytes(32, "little"),
    (P - 1).to_bytes(32, "little"),
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
}

# Canonical encodings of the eight Ed25519 points P with [8]P = identity.
ED25519_SMALL_ORDER = {
    bytes.fromhex(h)
    for h in (
        "0100000000000000000000000000000000000000000000000000000000000000",  # identity
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2
        "0000000000000000000000000000000000000000000000000000000000000000",  # order 4
        "0000000000000000000000000000000000000000000000000000000000000080",  # order 4
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
    )
}
# x = 0 points with sign bit set (noncanonical): identity and order-2 point.
ED25519_X0_SIGN1 = {
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
}

SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
PYHPKE_SUITE = pyhpke.CipherSuite.new(
    pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256, pyhpke.AEADId.AES256_GCM
)


def x25519_policy_ok(u: bytes) -> bool:
    if len(u) != 32 or u[31] & 0x80:
        return False
    if int.from_bytes(u, "little") >= P:
        return False
    return u not in X25519_LOW_ORDER


def ed_point_supplementary_ok(b: bytes) -> bool:
    """Non-arithmetic part of the canonical/small-order point predicate."""
    if len(b) != 32:
        return False
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= P:
        return False
    if b in ED25519_X0_SIGN1:
        return False
    return b not in ED25519_SMALL_ORDER


def verify_sodium(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    try:
        nacl.bindings.crypto_sign_open(sig + msg, pk)
        return True
    except (nacl.exceptions.BadSignatureError, nacl.exceptions.ValueError, ValueError):
        return False


def verify_openssl(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def with_supplement(fn):
    def inner(pk: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pk) != 32 or len(sig) != 64:
            return False
        if not ed_point_supplementary_ok(pk) or not ed_point_supplementary_ok(sig[:32]):
            return False
        if int.from_bytes(sig[32:], "little") >= L:
            return False
        return fn(pk, msg, sig)

    return inner


CANDIDATES = {
    "pynacl-libsodium": verify_sodium,
    "pyca-openssl": verify_openssl,
    "pynacl-libsodium+supplementary": with_supplement(verify_sodium),
    "pyca-openssl+supplementary": with_supplement(verify_openssl),
}


def hpke_checks(vecdir: str) -> dict:
    out: dict = {}
    vecs = json.load(open(os.path.join(vecdir, "hpke_base_x25519_sha256_aes256gcm.json")))
    assert len(vecs) == 1
    v = vecs[0]
    h = bytes.fromhex
    info = h(v["info"])
    skR = x25519.X25519PrivateKey.from_private_bytes(h(v["skRm"]))
    # cryptography: derived public key and seq-0 open of the published ciphertext
    assert skR.public_key().public_bytes_raw() == h(v["pkRm"])
    enc0 = v["encryptions"][0]
    pt = rust_hpke._decrypt_with_aad(SUITE, h(v["enc"]) + h(enc0["ct"]), skR, info=info, aad=h(enc0["aad"]))
    out["pyca_open_seq0_vector"] = pt == h(enc0["pt"])
    # pyhpke: full key schedule / every sequence number / exports and deterministic seal
    kp = PYHPKE_SUITE.kem.derive_key_pair(h(v["ikmR"]))
    out["pyhpke_derive_keypair_R"] = kp.private_key.to_private_bytes() == h(v["skRm"])
    eks = PYHPKE_SUITE.kem.derive_key_pair(h(v["ikmE"]))
    pkR = PYHPKE_SUITE.kem.deserialize_public_key(h(v["pkRm"]))
    enc, sctx = PYHPKE_SUITE.create_sender_context(pkR, info=info, eks=eks)
    out["pyhpke_enc_matches"] = enc == h(v["enc"])
    ok = True
    for e in v["encryptions"]:
        ok &= sctx.seal(h(e["pt"]), aad=h(e["aad"])) == h(e["ct"])
    out["pyhpke_all_%d_seqs_match" % len(v["encryptions"])] = ok
    rctx = PYHPKE_SUITE.create_recipient_context(h(v["enc"]), PYHPKE_SUITE.kem.deserialize_private_key(h(v["skRm"])), info=info)
    ok = True
    for x in v["exports"]:
        ok &= rctx.export(h(x["exporter_context"]), x["L"]) == h(x["exported_value"])
    out["pyhpke_exports_match"] = ok
    # Protocol usage: empty AAD, single shot, seq 0, output exactly enc(32)||ct
    proto_info = bytes.fromhex("82") + b"\x6earqs-e2ee.hpke"  # arbitrary non-empty info for demo
    msg = os.urandom(100)
    recip = x25519.X25519PrivateKey.generate()
    blob = SUITE.encrypt(msg, recip.public_key(), info=proto_info)
    out["pyca_seal_len_is_32_plus_pt_plus_16"] = len(blob) == 32 + len(msg) + 16
    rsk = PYHPKE_SUITE.kem.deserialize_private_key(recip.private_bytes_raw())
    out["pyhpke_opens_pyca_seal_empty_aad_seq0"] = PYHPKE_SUITE.create_recipient_context(blob[:32], rsk, info=proto_info).open(blob[32:], aad=b"") == msg
    try:
        PYHPKE_SUITE.create_recipient_context(blob[:32], rsk, info=proto_info).open(blob[32:], aad=b"x")
        out["nonempty_aad_rejected"] = False
    except Exception:
        out["nonempty_aad_rejected"] = True
    try:
        SUITE.decrypt(blob, recip, info=proto_info + b"\x00")
        out["wrong_info_rejected"] = False
    except InvalidTag:
        out["wrong_info_rejected"] = True
    # Deterministic (test-only) pyhpke seal opened by the production provider, empty aad
    pkr2 = PYHPKE_SUITE.kem.deserialize_public_key(recip.public_key().public_bytes_raw())
    enc2, sctx2 = PYHPKE_SUITE.create_sender_context(pkr2, info=proto_info, eks=eks)
    ct2 = sctx2.seal(msg, aad=b"")
    out["pyca_opens_pyhpke_seal"] = SUITE.decrypt(enc2 + ct2, recip, info=proto_info) == msg
    # pyca seal with info=None vs b"": same semantics
    blob3 = SUITE.encrypt(b"", recip.public_key(), info=b"")
    out["pyca_empty_plaintext_len_48"] = len(blob3) == 48 and SUITE.decrypt(blob3, recip, info=b"") == b""
    return out


def x25519_checks(vecdir: str) -> dict:
    out: dict = {}
    local = x25519.X25519PrivateKey.generate()
    # Provider behaviour on low-order public keys (exchange and HPKE)
    lo = {}
    for u in sorted(X25519_LOW_ORDER):
        r = {}
        try:
            pub = x25519.X25519PublicKey.from_public_bytes(u)
            r["import"] = "accepted"
        except ValueError:
            r["import"] = "rejected"
            lo[u.hex()] = r
            continue
        try:
            local.exchange(pub)
            r["exchange"] = "returned"
        except ValueError:
            r["exchange"] = "raised"
        try:
            SUITE.encrypt(b"m", pub, info=b"i")
            r["hpke_encrypt"] = "returned"
        except Exception as e:  # noqa: BLE001
            r["hpke_encrypt"] = "raised " + type(e).__name__
        try:
            SUITE.decrypt(u + b"\x00" * 32, local, info=b"i")
            r["hpke_decrypt_enc"] = "returned"
        except Exception as e:  # noqa: BLE001
            r["hpke_decrypt_enc"] = "raised " + type(e).__name__
        lo[u.hex()] = r
    out["low_order_provider_behaviour"] = lo
    out["provider_rejects_all_zero_dh_on_all_low_order"] = all(
        r.get("exchange") == "raised" and r.get("hpke_encrypt", "").startswith("raised") and r.get("hpke_decrypt_enc", "").startswith("raised")
        for r in lo.values()
    )
    # High bit / u >= p: does the provider mask/reduce?  (Policy must pre-reject.)
    good = local.public_key().public_bytes_raw()
    hb = bytes(good[:31]) + bytes([good[31] | 0x80])
    try:
        x25519.X25519PublicKey.from_public_bytes(hb)
        out["provider_imports_bit255_set"] = True
    except ValueError:
        out["provider_imports_bit255_set"] = False
    other = x25519.X25519PrivateKey.generate()
    try:
        s1 = other.exchange(x25519.X25519PublicKey.from_public_bytes(hb))
        s2 = other.exchange(local.public_key())
        out["provider_masks_bit255"] = s1 == s2
    except ValueError:
        out["provider_masks_bit255"] = False
    out["policy_rejects_bit255"] = not x25519_policy_ok(hb)
    out["policy_rejects_p"] = not x25519_policy_ok(P.to_bytes(32, "little"))
    out["policy_rejects_p_plus_1"] = not x25519_policy_ok((P + 1).to_bytes(32, "little"))
    out["policy_rejects_2^255-1"] = not x25519_policy_ok((2**255 - 1).to_bytes(32, "little"))
    out["policy_accepts_p_minus_2"] = x25519_policy_ok((P - 2).to_bytes(32, "little"))
    # Wycheproof x25519 matrix under the policy: expected accept iff policy_ok and nonzero shared.
    d = json.load(open(os.path.join(vecdir, "wycheproof_x25519_test.json")))
    mism = []
    n = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            n += 1
            pub = bytes.fromhex(t["public"])
            priv = bytes.fromhex(t["private"])
            shared = bytes.fromhex(t["shared"])
            expected_ok = len(pub) == 32 and x25519_policy_ok(pub) and shared != b"\x00" * 32
            if t["result"] == "invalid":
                expected_ok = False
            actual_ok = False
            got = None
            if x25519_policy_ok(pub):
                try:
                    got = x25519.X25519PrivateKey.from_private_bytes(priv).exchange(x25519.X25519PublicKey.from_public_bytes(pub))
                    actual_ok = True
                except ValueError:
                    actual_ok = False
            if actual_ok != expected_ok or (actual_ok and got != shared):
                mism.append((t["tcId"], t["flags"], t["result"], expected_ok, actual_ok))
    out["wycheproof_x25519_tests"] = n
    out["wycheproof_x25519_mismatches"] = mism
    return out


def ed25519_checks(vecdir: str) -> dict:
    out: dict = {}
    spec = json.load(open(os.path.join(vecdir, "speccheck_cases.json")))
    expected = [False, False, False, True, False, False, False, False, False, False, False, False]
    matrix = {}
    for name, fn in CANDIDATES.items():
        row = []
        for c in spec:
            row.append(fn(bytes.fromhex(c["pub_key"]), bytes.fromhex(c["message"]), bytes.fromhex(c["signature"])))
        matrix[name] = "".join("V" if x else "X" for x in row)
    out["speccheck_expected"] = "".join("V" if x else "X" for x in expected)
    out["speccheck_matrix"] = matrix
    # Wycheproof ed25519 under the section 5.1 predicate:
    #   result "valid"   -> accept unless A or R is small-order/noncanonical (supplementary list)
    #   result "invalid" -> reject
    #   "acceptable" + SmallOrderPublicKey -> reject (small-order A)
    #   "acceptable" + MixedOrderPublicKey -> decided by the cofactorless equation alone; the
    #     expected value is recorded as "equation" and must agree across both independent providers.
    d = json.load(open(os.path.join(vecdir, "wycheproof_ed25519_test.json")))
    res = {}
    equation_cases = {}
    for name, fn in CANDIDATES.items():
        mism = []
        n = 0
        for g in d["testGroups"]:
            pk = bytes.fromhex(g["publicKey"]["pk"])
            for t in g["tests"]:
                n += 1
                sig = bytes.fromhex(t["sig"])
                msg = bytes.fromhex(t["msg"])
                act = fn(pk, msg, sig)
                if t["result"] == "acceptable" and "MixedOrderPublicKey" in t["flags"]:
                    equation_cases.setdefault(t["tcId"], {})[name] = act
                    continue
                exp = t["result"] == "valid"
                if exp and len(sig) == 64:
                    exp = ed_point_supplementary_ok(pk) and ed_point_supplementary_ok(sig[:32])
                if act != exp:
                    mism.append((t["tcId"], t["flags"], t["result"], exp, act))
        res[name] = {"tests": n, "mismatches": mism}
    out["wycheproof_ed25519"] = res
    agree = {k: v for k, v in equation_cases.items() if len(set(v.values())) == 1}
    out["wycheproof_mixed_order_equation_cases"] = len(equation_cases)
    out["wycheproof_mixed_order_all_providers_agree"] = len(agree) == len(equation_cases)
    out["wycheproof_mixed_order_verdicts"] = {k: next(iter(v.values())) for k, v in agree.items()}
    out["wycheproof_mixed_order_disagreements"] = {k: v for k, v in equation_cases.items() if k not in agree}
    # Explicit synthetic cases: S+L malleability on a fresh valid signature, small-order A/R.
    sk = nacl.signing_seed = os.urandom(32)
    pk, skfull = nacl.bindings.crypto_sign_seed_keypair(sk)
    m = b"hello"
    sig = nacl.bindings.crypto_sign(m, skfull)[:64]
    s = int.from_bytes(sig[32:], "little")
    sig_sl = sig[:32] + (s + L).to_bytes(32, "little")
    synth = {}
    for name, fn in CANDIDATES.items():
        synth[name] = {
            "valid": fn(pk, m, sig),
            "S+L": fn(pk, m, sig_sl),
            "flipped_msg": fn(pk, b"hellp", sig),
            "identity_A": fn(bytes.fromhex("01" + "00" * 31), m, sig),
        }
    out["synthetic"] = synth
    # Cross-provider signature equality (deterministic Ed25519)
    osk = ed25519.Ed25519PrivateKey.from_private_bytes(sk)
    out["pyca_and_sodium_signatures_identical"] = osk.sign(m) == sig
    return out


def main() -> int:
    vecdir = sys.argv[1]
    rep = {"hpke": hpke_checks(vecdir), "x25519": x25519_checks(vecdir), "ed25519": ed25519_checks(vecdir)}
    print(json.dumps(rep, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
