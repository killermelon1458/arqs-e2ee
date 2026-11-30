"""Published primitive vectors: RFC 9180, RFC 8032, Wycheproof, ed25519-speccheck."""
import json
import os

import pyhpke
import pytest
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519

from arqs_e2ee import crypto
from conftest import VEC

SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def load(name):
    with open(os.path.join(VEC, name)) as f:
        return json.load(f)


def test_rfc9180_base_x25519_sha256_aes256gcm_vector():
    (v,) = load("hpke_base_x25519_sha256_aes256gcm.json")
    assert (v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"]) == (0, 0x20, 1, 2)
    h = bytes.fromhex
    sk = x25519.X25519PrivateKey.from_private_bytes(h(v["skRm"]))
    assert sk.public_key().public_bytes_raw() == h(v["pkRm"])
    e0 = v["encryptions"][0]
    # production provider, seq 0 (vector AAD is non-empty, so the private test hook is used)
    pt = rust_openssl.hpke._decrypt_with_aad(SUITE, h(v["enc"]) + h(e0["ct"]), sk, info=h(v["info"]), aad=h(e0["aad"]))
    assert pt == h(e0["pt"])
    # independent key schedule (pyhpke): every sequence number and export
    s = pyhpke.CipherSuite.new(pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256, pyhpke.AEADId.AES256_GCM)
    eks = s.kem.derive_key_pair(h(v["ikmE"]))
    assert eks.private_key.to_private_bytes() == h(v["skEm"])
    enc, ctx = s.create_sender_context(s.kem.deserialize_public_key(h(v["pkRm"])), info=h(v["info"]), eks=eks)
    assert enc == h(v["enc"])
    for e in v["encryptions"]:
        assert ctx.seal(h(e["pt"]), aad=h(e["aad"])) == h(e["ct"])


def test_library_seal_is_enc_concat_ct_with_empty_aad_and_info_binding():
    sk = crypto.KemPrivateKey.generate()
    info = b"\x82\x6earqs-e2ee.hpke"
    out = crypto.hpke_seal(sk.public, info, b"m" * 50)
    assert len(out) == 32 + 50 + 16
    s = pyhpke.CipherSuite.new(pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256, pyhpke.AEADId.AES256_GCM)
    rctx = s.create_recipient_context(out[:32], s.kem.deserialize_private_key(sk.raw_bytes()), info=info)
    assert rctx.open(out[32:], aad=b"") == b"m" * 50
    assert crypto.hpke_open(sk, info, out) == b"m" * 50
    with pytest.raises(Exception):
        crypto.hpke_open(sk, info + b"x", out)
    # fresh ephemeral per encryption
    assert crypto.hpke_seal(sk.public, info, b"x")[:32] != crypto.hpke_seal(sk.public, info, b"x")[:32]


@pytest.mark.parametrize("v", load("rfc8032_7_1_ed25519.json")["vectors"], ids=lambda v: v["name"])
def test_rfc8032_ed25519(v):
    h = bytes.fromhex
    k = crypto.SigningKey(h(v["secret_key"]))
    assert k.public == h(v["public_key"])
    assert k.sign(h(v["message"])) == h(v["signature"])
    assert crypto.ed25519_verify(h(v["public_key"]), h(v["message"]), h(v["signature"]))
    bad = bytearray(h(v["signature"]))
    bad[0] ^= 1
    assert not crypto.ed25519_verify(h(v["public_key"]), h(v["message"]), bytes(bad))


def _wy_ed():
    d = load("wycheproof_ed25519_test.json")
    for g in d["testGroups"]:
        for t in g["tests"]:
            yield g["publicKey"]["pk"], t


@pytest.mark.parametrize("pk,t", list(_wy_ed()), ids=lambda x: str(x["tcId"]) if isinstance(x, dict) else "")
def test_wycheproof_ed25519(pk, t):
    pk = bytes.fromhex(pk)
    sig, msg = bytes.fromhex(t["sig"]), bytes.fromhex(t["msg"])
    got = crypto.ed25519_verify(pk, msg, sig)
    if t["result"] == "invalid" or "SmallOrderPublicKey" in t["flags"]:
        assert not got
    elif "MixedOrderPublicKey" in t["flags"]:
        # Not excluded by section 5.1; decided by the cofactorless equation. Both independent
        # providers (libsodium, OpenSSL) accept these (docs/feasibility/python.md).
        assert got
    else:
        assert got == (crypto.ed25519_point_ok(pk) and crypto.ed25519_point_ok(sig[:32]))


def test_speccheck_matrix():
    cases = load("speccheck_cases.json")
    got = "".join("V" if crypto.ed25519_verify(bytes.fromhex(c["pub_key"]), bytes.fromhex(c["message"]),
                                               bytes.fromhex(c["signature"])) else "X" for c in cases)
    assert got == "XXXVXXXXXXXX"


def test_wycheproof_x25519_under_policy():
    d = load("wycheproof_x25519_test.json")
    n = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            pub, priv, shared = (bytes.fromhex(t[k]) for k in ("public", "private", "shared"))
            ok = crypto.x25519_public_ok(pub)
            if ok:
                try:
                    got = x25519.X25519PrivateKey.from_private_bytes(priv).exchange(x25519.X25519PublicKey.from_public_bytes(pub))
                except ValueError:
                    got = None
            else:
                got = None
            expect_ok = t["result"] != "invalid" and len(pub) == 32 and not (pub[31] & 0x80) \
                and int.from_bytes(pub, "little") < crypto.P and shared != bytes(32)
            assert (got is not None) == expect_ok, t["tcId"]
            if got is not None:
                assert got == shared
            n += 1
    assert n == 518
