"""Source of test-vectors/v1/state-transitions.json (shared Kotlin/Python state-transition scenarios).

Usage: python3 -I test-vectors/generator/state_transitions.py test-vectors/v1/state-transitions.json

The scenarios are authored here from the cited PROTOCOL_V1.md sections; they contain no key material
(each run generates fresh identities). Runners: kotlin StateTransitionFixturesTest,
python tests/test_state_transitions.py. Format: test-vectors/v1/SCHEMA.md.
"""
import json, sys
H = 3_600_000; D = 24 * H
KR = ["KEY_REUSE", "PAIRING_CONFLICT"]
def ok(**k): return k
def err(*cats): return {"ok": False, "category": list(cats)}
S = []
def sc(id, desc, refs, actors, steps, config=None):
    d = {"id": id, "description": desc, "spec_refs": refs, "actors": actors}
    if config: d["config"] = config
    d["steps"] = steps
    S.append(d)

# ---------------- relationship replacement (K-07) ----------------
sc("replace-initiator-different-identity",
   "Initiator A explicitly replaces its relationship with B by a newly paired, different identity B2; the old relationship becomes a terminal tombstone; the retry is idempotent and does not revive it.",
   ["s6.4"], ["A", "B", "B2"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "old"},
    {"op": "seal", "actor": "B", "rel": "old", "as": "m_old"},
    {"op": "receive", "actor": "A", "message": "m_old", "expect": {"outcome": "ACCEPTED"}},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "accept", "actor": "B2", "invitation": "i2", "as": "r2", "rel": "new"},
    {"op": "complete", "actor": "A", "response": "r2", "rel": "new", "replace": "old"},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "REVOKED", "new": "ACTIVE"}, "active_count": 1}},
    {"op": "seal", "actor": "A", "rel": "old", "expect": err("PEER_REVOKED")},
    {"op": "receive", "actor": "A", "message": "m_old", "expect": {"outcome": "PERMANENT_REJECT", "category": ["PEER_REVOKED"]}},
    {"op": "seal", "actor": "B", "rel": "old", "as": "m_old2"},
    {"op": "receive", "actor": "A", "message": "m_old2", "expect": {"outcome": "PERMANENT_REJECT", "category": ["PEER_REVOKED"]}},
    {"op": "seal", "actor": "B2", "rel": "new", "as": "m_new"},
    {"op": "receive", "actor": "A", "message": "m_new", "expect": {"outcome": "ACCEPTED"}},
    {"op": "receive", "actor": "A", "message": "m_new", "expect": {"outcome": "DUPLICATE"}},
    {"op": "complete", "actor": "A", "response": "r2", "rel": "new", "replace": "old"},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "REVOKED", "new": "ACTIVE"}, "active_count": 1}},
   ])
sc("replace-responder-different-identity",
   "Responder B replaces its relationship with A by a relationship with a different initiator identity A2 at local completion (accepting the invitation); this is irreversible even if A2 never completes.",
   ["s6.4"], ["A", "B", "A2"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "old"},
    {"op": "invite", "actor": "A2", "as": "i"},
    {"op": "accept", "actor": "B", "invitation": "i", "as": "r", "rel": "new", "replace": "old"},
    {"op": "relationships", "actor": "B", "expect": {"states": {"old": "REVOKED", "new": "ACTIVE"}, "active_count": 1}},
    {"op": "seal", "actor": "A", "rel": "old", "as": "m_old"},
    {"op": "receive", "actor": "B", "message": "m_old", "expect": {"outcome": "PERMANENT_REJECT", "category": ["PEER_REVOKED"]}},
    {"op": "complete", "actor": "A2", "response": "r", "rel": "new"},
    {"op": "seal", "actor": "A2", "rel": "new", "as": "m"},
    {"op": "receive", "actor": "B", "message": "m", "expect": {"outcome": "ACCEPTED"}},
   ])
sc("replacement-never-inferred",
   "Pairing a different identity without an explicit designation never revokes an existing relationship.",
   ["s6.4"], ["A", "B", "B2"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "old"},
    {"op": "pair", "initiator": "A", "responder": "B2", "as": "new"},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "ACTIVE", "new": "ACTIVE"}, "active_count": 2}},
   ])
sc("replacement-designation-must-be-active",
   "A designation naming an unknown, revoked or already replaced relationship is rejected without any state change; two replacements racing for one relationship: the second is stale.",
   ["s6.4"], ["A", "B", "C", "B2", "B3"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "old"},
    {"op": "pair", "initiator": "A", "responder": "C", "as": "other"},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "accept", "actor": "B2", "invitation": "i2", "as": "r2", "rel": "new2"},
    {"op": "invite", "actor": "A", "as": "i3"},
    {"op": "accept", "actor": "B3", "invitation": "i3", "as": "r3", "rel": "new3"},
    {"op": "complete", "actor": "A", "response": "r2", "replace": "#unknown", "expect": err("APPROVAL_MISMATCH", "STATE_CHANGED")},
    {"op": "revoke", "actor": "A", "rel": "other"},
    {"op": "complete", "actor": "A", "response": "r2", "replace": "other", "expect": err("APPROVAL_MISMATCH", "STATE_CHANGED")},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "ACTIVE", "other": "REVOKED"}, "active_count": 1}},
    {"op": "invitation", "actor": "A", "invitation": "i2", "expect": {"state": "PENDING"}},
    {"op": "complete", "actor": "A", "response": "r2", "rel": "new2", "replace": "old"},
    {"op": "complete", "actor": "A", "response": "r3", "replace": "old", "expect": err("APPROVAL_MISMATCH", "STATE_CHANGED")},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "REVOKED", "new2": "ACTIVE"}, "active_count": 1}},
   ])
sc("replacement-failed-completion-keeps-old",
   "A replacement whose local completion fails (expired invitation, key reuse) does not revoke the designated relationship.",
   ["s6.4", "s6.1"], ["A", "B", "B2", "X"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "old"},
    {"op": "invite", "actor": "A", "as": "i2", "lifetime_ms": 60000},
    {"op": "accept", "actor": "B2", "invitation": "i2", "as": "r2"},
    {"op": "advance", "ms": 60000},
    {"op": "complete", "actor": "A", "response": "r2", "replace": "old", "expect": err("PAIRING_EXPIRED")},
    {"op": "invite", "actor": "A", "as": "i3"},
    {"op": "craft-response", "invitation": "i3", "signing_key_of": "B", "encryption_key_of": "X", "as": "bad_sig"},
    {"op": "complete", "actor": "A", "response": "bad_sig", "replace": "old", "expect": err(*KR)},
    {"op": "invite", "actor": "A", "as": "i4"},
    {"op": "craft-response", "invitation": "i4", "signing_key_of": "X", "encryption_key_of": "B", "as": "bad_enc"},
    {"op": "complete", "actor": "A", "response": "bad_enc", "replace": "old", "expect": err(*KR)},
    {"op": "relationships", "actor": "A", "expect": {"states": {"old": "ACTIVE"}, "active_count": 1}},
    {"op": "seal", "actor": "B", "rel": "old", "as": "m"},
    {"op": "receive", "actor": "A", "message": "m", "expect": {"outcome": "ACCEPTED"}},
   ])

# ---------------- key reuse (§6.4, KR-R8, cross-type) ----------------
sc("key-reuse-active-peer-keys",
   "A new identity may not reuse either public key of an ACTIVE peer, compared across key types.",
   ["s6.4"], ["A", {"name": "B", "require": "ed25519-public-valid-as-x25519"}, "X"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "ab"},
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "craft-response", "invitation": "i1", "signing_key_of": "X", "encryption_key_of": "B", "as": "r_enc"},
    {"op": "complete", "actor": "A", "response": "r_enc", "expect": err(*KR)},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "craft-response", "invitation": "i2", "signing_key_of": "B", "encryption_key_of": "X", "as": "r_sig"},
    {"op": "complete", "actor": "A", "response": "r_sig", "expect": err(*KR)},
    {"op": "invite", "actor": "A", "as": "i3"},
    {"op": "craft-response", "invitation": "i3", "signing_key_of": "X", "encryption_key_of": "B", "key_type": "ed25519", "as": "r_cross"},
    {"op": "complete", "actor": "A", "response": "r_cross", "expect": err(*KR)},
    {"op": "relationships", "actor": "A", "expect": {"states": {"ab": "ACTIVE"}, "active_count": 1}},
   ])
sc("key-reuse-revoked-peer",
   "After the peer is revoked its encryption key no longer blocks (no permanent poisoning) but its signing key stays reserved in any state.",
   ["s6.4"], ["A", "B", "X", "Y"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "ab"},
    {"op": "revoke", "actor": "A", "rel": "ab"},
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "craft-response", "invitation": "i1", "signing_key_of": "B", "encryption_key_of": "X", "as": "r_sig"},
    {"op": "complete", "actor": "A", "response": "r_sig", "expect": err(*KR)},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "craft-response", "invitation": "i2", "signing_key_of": "Y", "encryption_key_of": "B", "as": "r_enc", "rel": "yb"},
    {"op": "complete", "actor": "A", "response": "r_enc", "rel": "yb"},
    {"op": "relationships", "actor": "A", "expect": {"states": {"ab": "REVOKED", "yb": "ACTIVE"}, "active_count": 1}},
   ])
sc("key-reuse-local-keys",
   "A peer identity using either of the local identity's public keys is rejected.",
   ["s6.1", "s6.4"], ["A", "X"], [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "craft-response", "invitation": "i1", "signing_key_of": "X", "encryption_key_of": "A", "as": "r1"},
    {"op": "complete", "actor": "A", "response": "r1", "expect": err("KEY_REUSE", "PAIRING_CONFLICT", "SELF_PAIRING")},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "craft-response", "invitation": "i2", "signing_key_of": "A", "encryption_key_of": "X", "as": "r2"},
    {"op": "complete", "actor": "A", "response": "r2", "expect": err("KEY_REUSE", "PAIRING_CONFLICT", "SELF_PAIRING")},
    {"op": "relationships", "actor": "A", "expect": {"active_count": 0}},
   ])
sc("same-identity-repairing",
   "Re-pairing the same peer identity is never key reuse: after revocation on both sides, and by explicit replacement of its own relationship.",
   ["s6.4"], ["A", "B"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "r1"},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "accept", "actor": "B", "invitation": "i2", "as": "resp2", "rel": "r2", "replace": "r1"},
    {"op": "complete", "actor": "A", "response": "resp2", "rel": "r2", "replace": "r1"},
    {"op": "revoke", "actor": "A", "rel": "r2"},
    {"op": "revoke", "actor": "B", "rel": "r2"},
    {"op": "pair", "initiator": "A", "responder": "B", "as": "r3"},
    {"op": "relationships", "actor": "A", "expect": {"states": {"r1": "REVOKED", "r2": "REVOKED", "r3": "ACTIVE"}, "active_count": 1}},
   ])

# ---------------- pairing races ----------------
sc("pairing-races-and-retries",
   "Competing responses to one invitation: the first completion consumes it; a second, different response is rejected; retrying the winning completion is idempotent; a responder already ACTIVE with the initiator cannot accept again without explicit replacement; a cancelled or expired invitation cannot complete.",
   ["s6.1", "s6.4"], ["A", "B", "C", "D", "E"], [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "accept", "actor": "B", "invitation": "i1", "as": "rb", "rel": "ab"},
    {"op": "accept", "actor": "C", "invitation": "i1", "as": "rc", "rel": "ac"},
    {"op": "complete", "actor": "A", "response": "rb", "rel": "ab"},
    {"op": "complete", "actor": "A", "response": "rc", "expect": err("PAIRING_ALREADY_USED", "PAIRING_CONFLICT")},
    {"op": "complete", "actor": "A", "response": "rb", "rel": "ab"},
    {"op": "invitation", "actor": "A", "invitation": "i1", "expect": {"state": "CONSUMED"}},
    {"op": "relationships", "actor": "A", "expect": {"states": {"ab": "ACTIVE"}, "active_count": 1}},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "accept", "actor": "C", "invitation": "i2", "as": "rc_dup", "expect": err("PAIRING_CONFLICT", "APPROVAL_MISMATCH")},
    {"op": "accept", "actor": "D", "invitation": "i2", "as": "rc2"},
    {"op": "cancel", "actor": "A", "invitation": "i2"},
    {"op": "complete", "actor": "A", "response": "rc2", "expect": err("PAIRING_CANCELLED")},
    {"op": "invite", "actor": "A", "as": "i3", "lifetime_ms": 60000},
    {"op": "accept", "actor": "E", "invitation": "i3", "as": "rc3"},
    {"op": "advance", "ms": 60000},
    {"op": "complete", "actor": "A", "response": "rc3", "expect": err("PAIRING_EXPIRED")},
    {"op": "invitation", "actor": "A", "invitation": "i3", "expect": {"state": "EXPIRED"}},
   ])

# ---------------- clock rollback (§6.1) ----------------
sc("clock-rollback-cancels-pending",
   "A wall clock below the high-water mark blocks invitation operations and retires PENDING invitations as CANCELLED (no independent evidence of expiry) until explicit acknowledgment.",
   ["s6.1"], ["A", "B"], [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "accept", "actor": "B", "invitation": "i1", "as": "r1"},
    {"op": "wall", "ms": -1000, "actors": ["A"]},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "invitation", "actor": "A", "invitation": "i1", "expect": {"state": "CANCELLED"}},
    {"op": "complete", "actor": "A", "response": "r1", "expect": err("CLOCK_UNRELIABLE", "PAIRING_CANCELLED")},
    {"op": "wall", "ms": 5000, "actors": ["A"]},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "clock-ack", "actor": "A"},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "invitation", "actor": "A", "invitation": "i2", "expect": {"state": "PENDING"}},
   ])
sc("clock-rollback-monotonic-expiry",
   "On clock failure a PENDING invitation is EXPIRED only when same-domain monotonic time shows expiry.",
   ["s6.1"], ["A"], [
    {"op": "invite", "actor": "A", "as": "i1", "lifetime_ms": 60000},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "mono", "ms": 60000},
    {"op": "wall", "ms": -1000},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "invitation", "actor": "A", "invitation": "i1", "expect": {"state": "EXPIRED"}},
    {"op": "invitation", "actor": "A", "invitation": "i2", "expect": {"state": "CANCELLED"}},
   ])
sc("clock-rollback-across-restart",
   "Monotonic readings from a different boot domain are never evidence: after a restart, a rollback cancels the invitation.",
   ["s6.1"], ["A"], [
    {"op": "invite", "actor": "A", "as": "i1", "lifetime_ms": 60000},
    {"op": "restart", "actor": "A", "domain": "boot-2"},
    {"op": "mono", "ms": 600000},
    {"op": "wall", "ms": -1000},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "invitation", "actor": "A", "invitation": "i1", "expect": {"state": "CANCELLED"}},
   ])
sc("clock-unreliable-report",
   "A clock reported unreliable blocks invitation operations; acknowledgment starts a new epoch.",
   ["s6.1"], ["A"], [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "clock-unreliable", "actor": "A"},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "invitation", "actor": "A", "invitation": "i1", "expect": {"state": "CANCELLED"}},
    {"op": "clock-ack", "actor": "A"},
    {"op": "invite", "actor": "A", "as": "i2"},
   ])

# ---------------- deferral retention (§8.2, §8.2.1) ----------------
early = [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "accept", "actor": "B", "invitation": "i1", "as": "r1", "rel": "ab"},
    {"op": "seal", "actor": "B", "rel": "ab", "as": "m1"},
    {"op": "receive", "actor": "A", "message": "m1", "defer": True, "expect": {"outcome": "PAIRING_DEFERRED", "stored": "new"}},
]
done = early + [{"op": "complete", "actor": "A", "response": "r1", "rel": "ab"},
                {"op": "deferred", "actor": "A", "expect": {"count": 1}}]
sc("deferral-retained-through-completion",
   "An early message is deferred, deduplicated, kept after its invitation is CONSUMED and accepted once by reprocessing.",
   ["s8.2", "s8.2.1", "s9"], ["A", "B"], early + [
    {"op": "receive", "actor": "A", "message": "m1", "defer": True, "expect": {"outcome": "PAIRING_DEFERRED", "stored": "existing"}},
    {"op": "complete", "actor": "A", "response": "r1", "rel": "ab"},
    {"op": "deferred", "actor": "A", "expect": {"count": 1}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": ["ACCEPTED"]}},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "receive", "actor": "A", "message": "m1", "expect": {"outcome": "DUPLICATE"}},
   ])
sc("deferral-early-removal-on-cancel",
   "An entry none of whose invitations is PENDING or CONSUMED is removed early (rule 3).",
   ["s8.2"], ["A", "B"], early + [
    {"op": "cancel", "actor": "A", "invitation": "i1"},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "receive", "actor": "A", "message": "m1", "defer": True, "expect": {"outcome": "PERMANENT_REJECT", "category": ["UNKNOWN_PEER"]}},
   ])
sc("deferral-unrelated-invitation-does-not-keep-entry",
   "An unknown sender's entry is rejected by complete revalidation once its own invitation is consumed, even while a later unrelated invitation is pending (rule 5); a new receipt is a new period (rule 6).",
   ["s8.2"], ["A", "B", "M"], [
    {"op": "invite", "actor": "A", "as": "i1"},
    {"op": "accept", "actor": "B", "invitation": "i1", "as": "r1", "rel": "ab"},
    {"op": "forge-message", "from": "M", "to": "A", "as": "spoof"},
    {"op": "receive", "actor": "A", "message": "spoof", "defer": True, "expect": {"outcome": "PAIRING_DEFERRED", "stored": "new"}},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "complete", "actor": "A", "response": "r1", "rel": "ab"},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": ["PERMANENT_REJECT"]}},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "receive", "actor": "A", "message": "spoof", "defer": True, "expect": {"outcome": "PAIRING_DEFERRED", "stored": "new"}},
   ])
sc("deferral-duplicates-do-not-extend",
   "Duplicate deliveries and later invitations never extend the holding period; the terminal marker blocks a new period while the original invitation is pending.",
   ["s8.2"], ["A", "B"], early + [
    {"op": "advance", "ms": 1800000},
    {"op": "receive", "actor": "A", "message": "m1", "defer": True, "expect": {"outcome": "PAIRING_DEFERRED", "stored": "existing"}},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "advance", "ms": 1800000},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "receive", "actor": "A", "message": "m1", "defer": True, "expect": {"outcome": "PERMANENT_REJECT", "category": ["PAIRING_EXPIRED", "UNKNOWN_PEER"]}},
   ], config={"A": {"deferral_residence_ms": 3600000}})
sc("deferral-clock-unreliable-forward-jump",
   "PR4-07: after a forward jump reported unreliable, the wall deadline is ignored and the early message is still accepted (rule 7).",
   ["s8.2"], ["A", "B"], done + [
    {"op": "wall", "ms": 3 * D, "actors": ["A"]},
    {"op": "clock-unreliable", "actor": "A"},
    {"op": "mono", "ms": D - 1, "actors": ["A"]},
    {"op": "deferred", "actor": "A", "expect": {"count": 1}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": ["ACCEPTED"]}},
   ])
sc("deferral-clock-reliable-forward-jump",
   "A reliable wall clock reaching the deadline ends the entry (either reliable clock is sufficient).",
   ["s8.2"], ["A", "B"], done + [
    {"op": "wall", "ms": D, "actors": ["A"]},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": []}},
   ])
sc("deferral-clock-backward-correction",
   "KR4-02: an entry first received under a wrong-ahead wall clock ends by same-domain monotonic time after the correction (rule 7).",
   ["s8.2", "s6.1"], ["A", "B"], [{"op": "wall", "ms": 365 * D, "actors": ["A"]}] + done + [
    {"op": "wall", "ms": -365 * D, "actors": ["A"]},
    {"op": "invite", "actor": "A", "expect": err("CLOCK_UNRELIABLE")},
    {"op": "mono", "ms": D - 1, "actors": ["A"]},
    {"op": "deferred", "actor": "A", "expect": {"count": 1}},
    {"op": "mono", "ms": 1, "actors": ["A"]},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": []}},
   ])
sc("deferral-restart-reliable-wall",
   "After a restart the old monotonic anchor is not comparable; a usable wall clock governs and the entry is still reprocessed.",
   ["s8.2"], ["A", "B"], done + [
    {"op": "restart", "actor": "A", "domain": "boot-2"},
    {"op": "advance", "ms": 12 * H},
    {"op": "deferred", "actor": "A", "expect": {"count": 1}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": ["ACCEPTED"]}},
   ])
sc("deferral-restart-wall-deadline",
   "After a restart with a usable wall clock the entry ends at its wall deadline.",
   ["s8.2"], ["A", "B"], done + [
    {"op": "advance", "ms": 12 * H},
    {"op": "restart", "actor": "A", "domain": "boot-2"},
    {"op": "advance", "ms": 12 * H - 1},
    {"op": "deferred", "actor": "A", "expect": {"count": 1}},
    {"op": "advance", "ms": 1},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
   ])
sc("deferral-restart-unreliable-discards",
   "After a restart with an unusable wall clock there is no evidence of the remaining lifetime: the entry is discarded (bounded recovery).",
   ["s8.2"], ["A", "B"], done + [
    {"op": "restart", "actor": "A", "domain": "boot-2"},
    {"op": "clock-unreliable", "actor": "A"},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "reprocess", "actor": "A", "expect": {"outcomes": []}},
   ])
sc("deferral-restart-wall-below-first-receipt-discards",
   "After a restart, a wall clock below the entry's first receipt is not usable for it: the entry is discarded.",
   ["s8.2"], ["A", "B"], done + [
    {"op": "restart", "actor": "A", "domain": "boot-2"},
    {"op": "wall", "ms": -60000, "actors": ["A"]},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
   ])

# ---------------- revocation ----------------
sc("revocation-terminal",
   "Revocation is terminal and local: no sealing, no acceptance of old or new traffic, repeated revoke is a no-op, and an envelope for the tombstoned relationship is never deferred.",
   ["s6.4", "s8.2.1", "s9"], ["A", "B", "C"], [
    {"op": "pair", "initiator": "A", "responder": "B", "as": "ab"},
    {"op": "seal", "actor": "B", "rel": "ab", "as": "m1"},
    {"op": "receive", "actor": "A", "message": "m1", "expect": {"outcome": "ACCEPTED"}},
    {"op": "revoke", "actor": "A", "rel": "ab"},
    {"op": "revoke", "actor": "A", "rel": "ab"},
    {"op": "receive", "actor": "A", "message": "m1", "expect": {"outcome": "PERMANENT_REJECT", "category": ["PEER_REVOKED"]}},
    {"op": "seal", "actor": "A", "rel": "ab", "expect": err("PEER_REVOKED")},
    {"op": "invite", "actor": "A", "as": "i2"},
    {"op": "accept", "actor": "C", "invitation": "i2", "as": "rc"},
    {"op": "seal", "actor": "B", "rel": "ab", "as": "m2"},
    {"op": "receive", "actor": "A", "message": "m2", "defer": True, "expect": {"outcome": "PERMANENT_REJECT", "category": ["PEER_REVOKED"]}},
    {"op": "deferred", "actor": "A", "expect": {"count": 0}},
    {"op": "relationships", "actor": "A", "expect": {"states": {"ab": "REVOKED"}, "active_count": 0}},
   ])

doc = {
  "schema": "arqs-e2ee-v1/state-transitions/1",
  "notice": "Shared state-transition scenarios. Identities, keys and ciphertexts are generated fresh by each run; this file holds no key material. Expectations are derived from the cited sections of PROTOCOL_V1.md, not from either implementation.",
  "spec": "docs/PROTOCOL_V1.md Draft Revision 5",
  "conventions": {
    "clock": "Every actor has its own test clock, all starting at wall 1800000000000 ms, monotonic domain 'boot-1' at 1000000000 ns, reliable. Clock steps apply to the listed actors (default: all).",
    "defaults": "Invitation lifetime and deferral residence 24 h unless config overrides deferral_residence_ms per actor.",
    "categories": "Error category names are illustrative (section 8.2); 'category' lists the accepted names. Outcomes, success/failure and resulting states are compared exactly.",
    "actors": "An actor is a fresh identity in its own store. An object {name, require} constrains generation: 'ed25519-public-valid-as-x25519' regenerates until the Ed25519 public key also passes X25519 validation (section 5.1), for cross-type key-reuse checks.",
    "aliases": "Invitation, response, relationship and message aliases are scenario-scoped. '#unknown' is a relationship ID that was never established (32 zero bytes)."
  },
  "scenarios": S,
}
json.dump(doc, open(sys.argv[1], "w"), indent=1)
print(len(S), "scenarios", sum(len(s["steps"]) for s in S), "steps")
