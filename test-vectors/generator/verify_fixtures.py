#!/usr/bin/env python3
"""Validate test-vectors/v1/*.json against fixtures.schema.json and re-derive the
valid set independently of the generator's encoder (TEST TOOLING ONLY).

    .venv/bin/python -I test-vectors/generator/verify_fixtures.py

Re-derivation uses cbor2 (decode + canonical re-encode check), pyca/cryptography
Ed25519 verification and pyca/cryptography (OpenSSL) HPKE decryption - a
different HPKE implementation from the pyhpke used to seal.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys

import cbor2
import jsonschema
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

V1 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "v1")
H = bytes.fromhex
sha = lambda b: hashlib.sha256(b).digest()  # noqa: E731
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
checks = 0


def ok(cond, msg):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(msg)


def c2(v) -> bytes:
    return cbor2.dumps(v, canonical=True)


def strict_loads(b: bytes):
    v = cbor2.loads(b, allow_indefinite=False, allow_duplicate_keys=False)
    return v


def check_signed(s: dict, signer_pub: bytes, label: str):
    full = H(s["signed_bytes"])
    tagged = strict_loads(full)
    ok(isinstance(tagged, cbor2.CBORTag) and tagged.tag == 18, label + " tag 18")
    prot, unprot, payload, sig = tagged.value
    ok(prot == H("a10132") and dict(unprot) == {} and payload == H(s["payload_cbor"]) and sig == H(s["signature"]), label + " parts")
    ss = c2(["Signature1", prot, b"", payload])
    ok(ss == H(s["sig_structure"]), label + " sig_structure")
    ed25519.Ed25519PublicKey.from_public_bytes(signer_pub).verify(sig, ss)
    ok(True, label + " signature")
    ok(sha(full) == H(s["sha256"]), label + " sha256")
    if "text" in s:
        t = s["text"]
        ok(t.startswith("e2ee1:") and "=" not in t, label + " text prefix")
        b = t[6:]
        dec = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
        ok(dec == full and base64.urlsafe_b64encode(dec).decode().rstrip("=") == b, label + " text roundtrip")
    return strict_loads(payload)


def main() -> int:
    with open(os.path.join(V1, "fixtures.schema.json")) as f:
        schema = json.load(f)
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    docs = {}
    for fn in sorted(os.listdir(V1)):
        if fn.endswith(".json") and fn != "fixtures.schema.json":
            with open(os.path.join(V1, fn)) as f:
                docs[fn] = json.load(f)
            errs = sorted(validator.iter_errors(docs[fn]), key=lambda e: list(e.path))
            ok(not errs, "%s schema: %s" % (fn, [(list(e.path), e.message[:200]) for e in errs[:5]]))
    v = docs["valid.json"]
    ids = v["identities"]
    for name, i in ids.items():
        ident = [1, H(i["x25519_public"]), H(i["ed25519_public"])]
        ok(c2(ident) == H(i["identity_cbor"]), name + " identity cbor")
        hin = c2(["arqs-e2ee.identity", 1, ident])
        ok(hin == H(i["identity_hash_input"]) and sha(hin) == H(i["identity_id"]), name + " identity id")
        ok(x25519.X25519PrivateKey.from_private_bytes(H(i["x25519_private"])).public_key().public_bytes_raw() == H(i["x25519_public"]), name + " x key")
        ok(ed25519.Ed25519PrivateKey.from_private_bytes(H(i["ed25519_private_seed"])).public_key().public_bytes_raw() == H(i["ed25519_public"]), name + " ed key")
    A, B = ids["A"], ids["B"]
    inv = check_signed(v["invitation"], H(A["ed25519_public"]), "invitation")
    ok(inv == ["arqs-e2ee.invitation", 1, H(v["invitation"]["invitation_id"]), v["context"],
               [1, H(A["x25519_public"]), H(A["ed25519_public"])], ["hpke-ed25519.v1"]], "invitation content")
    ih = sha(H(v["invitation"]["signed_bytes"]))
    ok(ih == H(v["invitation"]["invitation_hash"]), "invitation hash")
    resp = check_signed(v["response"], H(B["ed25519_public"]), "response")
    ok(resp == ["arqs-e2ee.response", 1, H(v["invitation"]["invitation_id"]), ih, v["context"],
                [1, H(B["x25519_public"]), H(B["ed25519_public"])], "hpke-ed25519.v1"], "response content")
    rh = sha(H(v["response"]["signed_bytes"]))
    rin = c2(["arqs-e2ee.relationship", 1, ih, rh])
    ok(rin == H(v["relationship"]["hash_input"]) and sha(rin) == H(v["relationship"]["relationship_id"]), "relationship id")
    allmsgs = v["messages"] + list(v["extra_messages"].values())
    for m in allmsgs:
        snd, rcv = ids[m["sender"]], ids[m["recipient"]]
        inner = check_signed(m["signed_message"], H(snd["ed25519_public"]), m["label"])
        ok(inner == ["arqs-e2ee.message", 1, "hpke-ed25519.v1", v["context"], H(m["relationship_id"]), H(snd["identity_id"]),
                     H(rcv["identity_id"]), H(m["message_id"]), H(m["application_payload"])], m["label"] + " inner")
        hdr = [1, "hpke-ed25519.v1", H(rcv["identity_id"])]
        ok(c2(hdr) == H(m["outer_header_cbor"]), m["label"] + " header")
        info = c2(["arqs-e2ee.hpke", hdr])
        ok(info == H(m["hpke_info"]), m["label"] + " info")
        env = strict_loads(H(m["envelope"]))
        ok(c2(env) == H(m["envelope"]) and env[0] == hdr and env[1] == H(m["enc"]) + H(m["ct"]) == H(m["enc_and_ct"]), m["label"] + " envelope")
        pt = SUITE.decrypt(env[1], x25519.X25519PrivateKey.from_private_bytes(H(rcv["x25519_private"])), info=info)
        ok(pt == H(m["signed_message"]["signed_bytes"]), m["label"] + " hpke open (OpenSSL)")
        ok(sha(H(m["inner_message_cbor"])) == H(m["replay_digest"]) and m["inner_message_cbor"] == m["signed_message"]["payload_cbor"], m["label"] + " digest")
        rk = m["replay_key"]
        ok(rk == {"local_identity_id": rcv["identity_id"], "relationship_id": m["relationship_id"],
                  "sender_identity_id": snd["identity_id"], "message_id": m["message_id"]}, m["label"] + " replay key")
    # negatives: unique ids, plaintext consistency where the provider can open
    seen = set()
    for fn in ("negative-artifacts.json", "negative-text.json", "negative-envelopes.json"):
        for c in docs[fn]["cases"]:
            ok(c["id"] not in seen, "duplicate id " + c["id"])
            seen.add(c["id"])
            if c["operation"] == "open-envelope" and "hpke_plaintext_hex" in c:
                rcv = ids[c["receiver"]]
                try:
                    env = strict_loads(H(c["input_hex"]))
                    pt = SUITE.decrypt(env[1], x25519.X25519PrivateKey.from_private_bytes(H(rcv["x25519_private"])),
                                       info=c2(["arqs-e2ee.hpke", env[0]]))
                    c["_opened"] = pt == H(c["hpke_plaintext_hex"])
                except Exception:
                    c["_opened"] = False
    env_cases = docs["negative-envelopes.json"]["cases"]
    opened = [c["id"] for c in env_cases if c.get("_opened")]
    ok(any(c["id"] == "env-enc-high-bit" for c in env_cases if c.get("_opened")), "high-bit enc hazard reproduced")
    print(json.dumps({"files": sorted(docs), "checks": checks, "case_ids": len(seen),
                      "envelopes_openable_by_openssl_with_receiver_key": len(opened)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
