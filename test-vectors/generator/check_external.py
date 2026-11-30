#!/usr/bin/env python3
"""Run the vendored published vectors against the generator's primitive providers
and the test-only oracles (TEST TOOLING ONLY).

    .venv/bin/python -I test-vectors/generator/check_external.py

Exits nonzero on any failure. Prints a JSON summary.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hpke as c_hpke  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519 as c_ed, x25519 as c_x  # noqa: E402
import nacl.signing  # noqa: E402
import nacl.exceptions  # noqa: E402
from pyhpke import AEADId, CipherSuite, KDFId, KEMId  # noqa: E402

from vecgen import oracle_ed25519 as oe, oracle_x25519 as ox  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT = os.path.join(ROOT, "external")
H = bytes.fromhex


def check_rfc8032(summary):
    with open(os.path.join(EXT, "derived", "rfc8032_ed25519_section7_1.json")) as f:
        vecs = json.load(f)["vectors"]
    n = 0
    for v in vecs:
        sk, pk, m, sig = H(v["secret_key"]), H(v["public_key"]), H(v["message"]), H(v["signature"])
        assert oe.public_from_seed(sk) == pk, v["name"]
        a, prefix = oe.secret_expand(sk)
        r = oe.sha512_modL(prefix + m)
        assert oe.sign_with_scalar(a, pk, r, m) == sig, v["name"]
        ok, reasons, _ = oe.v1_verify(pk, m, sig)
        assert ok, (v["name"], reasons)
        key = c_ed.Ed25519PrivateKey.from_private_bytes(sk)
        assert key.public_key().public_bytes_raw() == pk
        assert key.sign(m) == sig
        key.public_key().verify(sig, m)
        nacl.signing.VerifyKey(pk).verify(m, sig)
        assert nacl.signing.SigningKey(sk).sign(m).signature == sig
        n += 1
    summary["rfc8032_section7_1"] = {"vectors": n, "oracle": "pass", "cryptography": "pass", "pynacl": "pass"}


def check_sign_input(summary):
    path = os.path.join(EXT, "rfc8032", "sign.input")
    n = 0
    with open(path) as f:
        for line in f:
            x = line.split(":")
            sk = H(x[0][:64])
            pk = H(x[1])
            m = H(x[2])
            sig = H(x[3][:128])
            assert H(x[3])[64:] == m
            key = c_ed.Ed25519PrivateKey.from_private_bytes(sk)
            assert key.public_key().public_bytes_raw() == pk
            assert key.sign(m) == sig
            key.public_key().verify(sig, m)
            ok, reasons, _ = oe.v1_verify(pk, m, sig)
            assert ok, reasons
            n += 1
    summary["ed25519_sign_input"] = {"vectors": n, "cryptography": "pass(all)", "oracle_v1_predicate": "pass(all)"}


def check_rfc7748(summary):
    # Wycheproof "valid" X25519 cases exercise the oracle ladder and the provider.
    with open(os.path.join(EXT, "wycheproof", "x25519_test.json")) as f:
        w = json.load(f)
    n = agree = 0
    for g in w["testGroups"]:
        for t in g["tests"]:
            if t["result"] != "valid":
                continue
            out = ox.x25519(H(t["private"]), H(t["public"]))
            assert out.hex() == t["shared"], t["tcId"]
            n += 1
            prov = c_x.X25519PrivateKey.from_private_bytes(H(t["private"]))
            try:
                s = prov.exchange(c_x.X25519PublicKey.from_public_bytes(H(t["public"])))
                agree += s.hex() == t["shared"]
            except ValueError:
                pass
    summary["wycheproof_x25519_valid_cases"] = {"vectors": n, "oracle_ladder": "pass", "cryptography_agree": agree}


def check_hpke(summary):
    with open(os.path.join(EXT, "derived", "hpke_base_x25519_hkdfsha256_aes256gcm.json")) as f:
        vecs = json.load(f)["vectors"]
    suite = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)
    csuite = c_hpke.Suite(c_hpke.KEM.X25519, c_hpke.KDF.HKDF_SHA256, c_hpke.AEAD.AES_256_GCM)
    n_enc = 0
    for v in vecs:
        ekp = suite.kem.derive_key_pair(H(v["ikmE"]))
        rkp = suite.kem.derive_key_pair(H(v["ikmR"]))
        assert ekp.public_key.to_public_bytes().hex() == v["pkEm"]
        assert rkp.public_key.to_public_bytes().hex() == v["pkRm"]
        enc, sender = suite.create_sender_context(rkp.public_key, H(v["info"]), eks=ekp)
        assert enc.hex() == v["enc"]
        recipient = suite.create_recipient_context(enc, rkp.private_key, H(v["info"]))
        for e in v["encryptions"]:
            ct = sender.seal(H(e["pt"]), H(e["aad"]))
            assert ct.hex() == e["ct"], e
            assert recipient.open(H(e["ct"]), H(e["aad"])).hex() == e["pt"]
            n_enc += 1
        # cryptography single-shot API (seq 0, empty AAD only): check the seq-0 entry if its aad is empty
        e0 = v["encryptions"][0]
        sk = c_x.X25519PrivateKey.from_private_bytes(H(v["skRm"]))
        if e0["aad"] == "":
            pt = csuite.decrypt(H(v["enc"]) + H(e0["ct"]), sk, info=H(v["info"]))
            assert pt.hex() == e0["pt"]
            cr = "pass(seq0, empty aad)"
        else:
            # seq-0 vector uses non-empty AAD; cryptography's API has no AAD parameter.
            cr = "not-applicable(seq0 aad non-empty; API has no aad)"
    summary["rfc9180_base_0020_0001_0002"] = {"vectors": len(vecs), "encryptions": n_enc, "pyhpke": "pass", "cryptography_hpke": cr}


def main():
    summary = {}
    check_rfc8032(summary)
    check_hpke(summary)
    check_rfc7748(summary)
    check_sign_input(summary)
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
