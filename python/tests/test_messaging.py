"""Section 7/8 envelopes, key checks, outcome classification, revocation, secrecy hygiene."""
import pickle

import pytest

from arqs_e2ee import Category, E2EE, E2EEError, InMemoryTestStore, Limits, Outcome, crypto, wire
from arqs_e2ee.api import VerifiedMessage
from arqs_e2ee.cbor import EMPTY_MAP, Tag, encode
from conftest import CTX, pair


def craft(snd, rcp, rel, *, payload=b"p", mid=b"\x01" * 16, ctx=CTX, sender=None, recipient=None, key=None,
          to=None, info=None):
    inner = wire.message_payload(ctx, rel, sender or snd.identity_id, recipient or rcp.identity_id, mid, payload)
    signed = wire.sign1(inner, key or snd._sig)
    to = to or rcp
    enc_ct = crypto.hpke_seal(to._ident.x25519_public, info or wire.hpke_info(to.identity_id), signed)
    return wire.encode_envelope(to.identity_id, enc_ct)


def outcome(eng, env):
    r = eng.open(env)
    if r.verified is not None:
        a = eng.accept_verified(r.verified)
        return a.outcome, a.category
    return r.outcome, r.category


@pytest.mark.parametrize("payload", [b"", b"\x00\xff" * 100, bytes(range(256)), b"x" * 4096])
def test_roundtrip_payloads(paired, payload):
    a, b, rel = paired
    s = a.seal(rel, payload)
    v = b.open(s.envelope).verified
    assert v.payload == payload and v.message_id == s.message_id and v.sender_identity_id == a.identity_id
    assert v.content_digest == crypto.sha256(wire.parse_sign1(s.signed_message, max_payload=10**6)[0])
    assert b.accept_verified(v).outcome is Outcome.ACCEPTED


def test_maximum_payload_and_limits(mk):
    lim = Limits(max_payload=1024)
    a, b = mk(limits=lim), mk(limits=Limits(max_payload=1000))
    rel = pair(a, b)
    s = a.seal(rel, b"m" * 1024)
    assert len(s.envelope) <= lim.max_envelope
    with pytest.raises(E2EEError) as ei:
        a.seal(rel, b"m" * 1025)
    assert ei.value.category == Category.PAYLOAD_TOO_LARGE
    r = b.open(s.envelope)  # receiver policy smaller than sender's
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.PAYLOAD_TOO_LARGE)
    big = E2EE.initialize(InMemoryTestStore(), CTX, clock=a._clock, limits=Limits(max_payload=1 << 20))
    rel2 = pair(big, a)
    s2 = big.seal(rel2, bytes(1 << 20))  # default 1 MiB maximum
    assert a.open(s2.envelope).category == Category.PAYLOAD_TOO_LARGE
    huge = wire.encode_envelope(a.identity_id, bytes(lim.max_envelope))
    assert a.open(huge).category == Category.PAYLOAD_TOO_LARGE


def test_tampering_header_info_enc_ct_tag(paired):
    a, b, rel = paired
    env = a.seal(rel, b"hello").envelope
    e = wire.parse_envelope(env, max_envelope=10**6)
    cases = {
        "header-version": encode([[2, wire.PROFILE, b.identity_id], e.enc_ct]),
        "header-profile": encode([[1, "hpke-ed25519.v2", b.identity_id], e.enc_ct]),
        "header-recipient": encode([[1, wire.PROFILE, a.identity_id], e.enc_ct]),
    }
    for i in (0, 31, 32, 40, len(e.enc_ct) - 1):
        m = bytearray(e.enc_ct)
        m[i] ^= 0x04
        cases[f"flip-{i}"] = wire.encode_envelope(b.identity_id, bytes(m))
    for name, x in cases.items():
        o, c = outcome(b, x)
        assert o is Outcome.PERMANENT_REJECT, name
    assert outcome(b, cases["header-version"])[1] == Category.UNSUPPORTED_VERSION
    assert outcome(b, cases["header-profile"])[1] == Category.UNSUPPORTED_PROFILE
    assert outcome(b, cases["header-recipient"])[1] == Category.WRONG_RECIPIENT
    # altered info (sender bound a different header into info)
    bad_info = craft(a, b, rel, info=encode([wire.D_HPKE, [1, wire.PROFILE, a.identity_id]]))
    assert outcome(b, bad_info) == (Outcome.PERMANENT_REJECT, Category.DECRYPTION_FAILED)
    assert outcome(b, env)[0] is Outcome.ACCEPTED


def test_enc_key_checks(paired):
    a, b, rel = paired
    env = a.seal(rel, b"x").envelope
    ec = wire.parse_envelope(env, max_envelope=10**6).enc_ct
    for u in sorted(crypto.X25519_LOW_ORDER) + [crypto.P.to_bytes(32, "little"), (crypto.P + 5).to_bytes(32, "little"),
                                                  bytes(ec[:31]) + bytes([ec[31] | 0x80])]:
        assert outcome(b, wire.encode_envelope(b.identity_id, u + ec[32:])) == (Outcome.PERMANENT_REJECT,
                                                                                  Category.INVALID_KEY)


def test_all_zero_dh_rejected_by_provider_paths():
    k = crypto.KemPrivateKey.generate()
    for u in crypto.X25519_LOW_ORDER:
        with pytest.raises(E2EEError):
            crypto.hpke_seal(u, b"i", b"m")
        with pytest.raises(E2EEError):
            crypto.hpke_open(k, b"i", u + bytes(32))
    # Bypassing the pre-check: the provider itself refuses an all-zero DH result.
    from cryptography.hazmat.primitives import hpke
    from cryptography.hazmat.primitives.asymmetric import x25519
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    for u in crypto.X25519_LOW_ORDER:
        with pytest.raises(ValueError):
            suite.encrypt(b"m", x25519.X25519PublicKey.from_public_bytes(u), info=b"i")


def test_valid_hpke_from_unknown_signer_and_key_substitution(paired, mk):
    a, b, rel = paired
    c = mk()
    # C knows B's public key and the relationship id, claims to be A but signs with C's key
    env = craft(a, b, rel, key=c._sig)
    assert outcome(b, env) == (Outcome.PERMANENT_REJECT, Category.INVALID_SIGNATURE)
    # C as sender identity on A's relationship
    env2 = craft(a, b, rel, sender=c.identity_id, key=c._sig)
    assert outcome(b, env2) == (Outcome.PERMANENT_REJECT, Category.SENDER_MISMATCH)


def test_wrong_recipient_relationship_context(paired, mk):
    a, b, rel = paired
    assert outcome(b, craft(a, b, rel, recipient=a.identity_id)) == (Outcome.PERMANENT_REJECT, Category.WRONG_RECIPIENT)
    assert outcome(b, craft(a, b, b"\x33" * 32)) == (Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)
    assert outcome(b, craft(a, b, rel, ctx="org.example.other")) == (Outcome.PERMANENT_REJECT, Category.CONTEXT_MISMATCH)


def test_signed_plaintext_reencrypted_to_wrong_recipient(paired, mk):
    a, b, rel = paired
    c = mk()
    rel_bc = pair(b, c)
    s = a.seal(rel, b"for b only")
    # malicious b forwards a's signed message to c in a fresh HPKE envelope
    fwd = wire.encode_envelope(c.identity_id, crypto.hpke_seal(c._ident.x25519_public, wire.hpke_info(c.identity_id),
                                                               s.signed_message))
    assert outcome(c, fwd) == (Outcome.PERMANENT_REJECT, Category.WRONG_RECIPIENT)
    del rel_bc


def test_cose_variants_rejected(paired):
    a, b, rel = paired
    inner = wire.message_payload(CTX, rel, a.identity_id, b.identity_id, b"\x02" * 16, b"x")
    sig = a._sig.sign(wire.sig_structure(inner))
    s = int.from_bytes(sig[32:], "little")
    variants = {
        "alg-8": encode(Tag(18, [bytes.fromhex("a10127"), EMPTY_MAP, inner,
                                 a._sig.sign(encode(["Signature1", bytes.fromhex("a10127"), b"", inner]))])),
        "untagged": encode([wire.PROTECTED, EMPTY_MAP, inner, sig]),
        "tag-17": encode(Tag(17, [wire.PROTECTED, EMPTY_MAP, inner, sig])),
        "unprotected": encode(Tag(18, [wire.PROTECTED, {1: -19}, inner, sig])),
        "S+L": encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner, sig[:32] + (s + crypto.L).to_bytes(32, "little")])),
        "sig-63": encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner, sig[:63]])),
        "detached": b"\xd2\x84" + encode(wire.PROTECTED) + b"\xa0\xf6" + encode(sig),
        "trailing": encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner, sig])) + b"\x00",
        "protected-duplicate-key": encode(Tag(18, [bytes.fromhex("a201320132"), EMPTY_MAP, inner,
                                                   a._sig.sign(encode(["Signature1", bytes.fromhex("a201320132"), b"",
                                                                       inner]))])),
        "protected-noncanonical-int": encode(Tag(18, [bytes.fromhex("a1013812"), EMPTY_MAP, inner, sig])),
        "unprotected-duplicate-keys": b"\xd2\x84" + encode(wire.PROTECTED) + bytes.fromhex("a201010101")
        + encode(inner) + encode(sig),
    }
    for name, signed in variants.items():
        env = wire.encode_envelope(b.identity_id, crypto.hpke_seal(b._ident.x25519_public, wire.hpke_info(b.identity_id),
                                                                   signed))
        assert outcome(b, env)[0] is Outcome.PERMANENT_REJECT, name


def test_open_has_no_side_effects_and_verified_is_immutable(paired):
    a, b, rel = paired
    s = a.seal(rel, b"secret-payload")
    conn = b._store._connection()
    before = conn.execute("SELECT COUNT(*) FROM replay").fetchone()
    v = b.open(s.envelope).verified
    v2 = b.open(s.envelope).verified
    assert conn.execute("SELECT COUNT(*) FROM replay").fetchone() == before
    with pytest.raises(AttributeError):
        v.message_id = b"\x00" * 16
    with pytest.raises(AttributeError):
        v._payload = b"forged"
    with pytest.raises(TypeError):
        VerifiedMessage(object(), local_identity_id=b"", relationship_id=b"", sender_identity_id=b"",
                        recipient_identity_id=b"", message_id=b"", context="", content_digest=b"", payload=b"",
                        signed=b"")
    with pytest.raises(TypeError):
        pickle.dumps(v)
    assert "secret-payload" not in repr(v) and b"secret-payload".hex() not in repr(v)
    with pytest.raises(E2EEError):
        b.accept_verified(object())
    assert b.accept_verified(v).outcome is Outcome.ACCEPTED
    assert b.accept_verified(v2).outcome is Outcome.DUPLICATE


def test_no_secrets_in_repr_or_errors(paired):
    a, b, rel = paired
    secrets = [a._kem.raw_bytes(), a._sig.seed_bytes()]
    texts = [repr(a), repr(a._kem), repr(a._sig), repr(a._store), str(a.public_identity())]
    try:
        pickle.dumps(a._sig)
    except TypeError as e:
        texts.append(str(e))
    for env in [b"\x00", a.seal(rel, b"plain-secret").envelope[:-1]]:
        texts.append(repr(b.open(env)))
    for t in texts:
        for s in secrets:
            assert s.hex() not in t and repr(s) not in t
        assert "plain-secret" not in t


def test_revocation_semantics(paired, mk):
    a, b, rel = paired
    s1 = a.seal(rel, b"one")
    s2 = a.seal(rel, b"two")
    v1 = b.open(s1.envelope).verified
    b.revoke_relationship(rel)  # concurrent with open: pending verified object must not be accepted
    assert b.accept_verified(v1).outcome is Outcome.PERMANENT_REJECT
    assert outcome(b, s2.envelope) == (Outcome.PERMANENT_REJECT, Category.PEER_REVOKED)
    with pytest.raises(E2EEError) as ei:
        b.seal(rel, b"x")
    assert ei.value.category == Category.PEER_REVOKED
    # re-pair: new relationship id; old messages remain rejected
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)  # b's old relationship is already revoked
    new = a.complete_pairing(resp, b.identity_id, rel).relationship_id  # a explicitly replaces
    assert new != rel
    assert outcome(b, s1.envelope)[1] == Category.PEER_REVOKED
    s3 = a.seal(new, b"three")
    assert outcome(b, s3.envelope)[0] is Outcome.ACCEPTED


def test_reencrypt_same_message(paired):
    a, b, rel = paired
    s = a.seal(rel, b"retry me")
    s2 = a.reencrypt(rel, s.signed_message)
    assert s2.envelope != s.envelope and s2.message_id == s.message_id
    assert outcome(b, s.envelope)[0] is Outcome.ACCEPTED
    assert outcome(b, s2.envelope)[0] is Outcome.DUPLICATE
    other = b.seal(rel, b"not mine")
    with pytest.raises(E2EEError):
        a.reencrypt(rel, other.signed_message)
