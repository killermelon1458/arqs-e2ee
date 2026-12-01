"""Independent Rev 4 review (docs/reviews/REV4_REVIEW_PYTHON.md): regression / proof-of-concept tests.

Every test here asserts the behaviour the reviewer expects from PROTOCOL_V1.md Draft Revision 4 (or,
where marked, from the Kotlin production implementation). Tests marked ``xfail(strict=True)`` FAIL on
the code reviewed (commit 6e31ae7) and document a finding; once the finding is fixed they XPASS and
the strict marker turns that into a failure so the marker gets removed.
"""
import pytest

from arqs_e2ee import Category, Limits, Outcome, wire
from arqs_e2ee.text import decode_artifact
from conftest import T0, pair


def inv_id(text):
    return wire.parse_pairing_artifact(decode_artifact(text)).invitation_id


def setup(mk, limits=None):
    """b initiates (one PENDING invitation), c answers; c already holds the ACTIVE relationship."""
    b, c = mk(limits=limits), mk()
    inv = b.create_invitation()
    resp = c.accept_invitation(inv, b.identity_id)
    rel = c.list_peers()[0].relationship_id
    return b, c, inv, resp, rel


def complete_inside_open_window(b, c, resp):
    """Simulate a pairing completion that commits between ``_open``'s read-only relationship lookup
    and ``_pre_deferral``'s write transaction (another thread or process sharing the store)."""
    orig = b._pre_deferral
    fired = []

    def hooked(envelope, inner):
        if not fired:
            fired.append(True)
            b.complete_pairing(resp, c.identity_id)
        return orig(envelope, inner)

    b._pre_deferral = hooked
    return fired


# --- PR4-01: lookup/admission race loses an authenticated early message ---------------------------

@pytest.mark.xfail(strict=True, reason="PR4-01: relationship lookup is outside the admission write transaction")
def test_pr4_01_open_racing_pairing_completion_is_not_permanently_rejected(mk):
    b, c, _inv, resp, rel = setup(mk)
    env = c.seal(rel, b"hello").envelope
    fired = complete_inside_open_window(b, c, resp)
    r = b.open(env)
    assert fired
    # The relationship exists and is ACTIVE when the deferral decision is taken; Kotlin (single
    # transaction) returns VERIFIED. Python returns PERMANENT_REJECT/UNKNOWN_PEER: the carrier discards it.
    assert r.outcome is not Outcome.PERMANENT_REJECT, r


@pytest.mark.xfail(strict=True, reason="PR4-01: reprocess turns a stale 'unknown' into rule-5 PERMANENT_REJECT")
def test_pr4_01_reprocess_racing_pairing_completion_keeps_custody(mk):
    b, c, _inv, resp, rel = setup(mk)
    env = c.seal(rel, b"early").envelope
    assert b.defer(env, b.open(env)).newly_stored
    complete_inside_open_window(b, c, resp)
    items = b.reprocess_deferred()
    assert len(items) == 1
    # Rule 2: an entry whose invitation became CONSUMED MUST be kept until it has been reprocessed;
    # a reprocess that consulted a stale relationship lookup is not a complete reprocess.
    ok = items[0].result.verified is not None or len(b.deferred_entries()) == 1
    assert ok, (items[0].result, b.deferred_entries())


# --- PR4-02: terminal markers keep the rejected ciphertext and its byte size ------------------------

@pytest.mark.xfail(strict=True, reason="PR4-02: terminal marker keeps ciphertext (Kotlin nulls it)")
def test_pr4_02_terminal_marker_drops_ciphertext(mk, clock):
    b, c, _inv, _resp, rel = setup(mk, Limits(deferral_residence_ms=5000))
    b.create_invitation()  # keeps the marker alive (associated, still PENDING)
    env = c.seal(rel, b"x").envelope
    assert b.defer(env, b.open(env)).newly_stored
    clock.advance(5000)
    assert b.open(env).outcome is Outcome.PERMANENT_REJECT  # deadline passed: terminal marker
    conn = b._store._connection()
    ((terminal, ct, size),) = conn.execute("SELECT terminal, ciphertext, size FROM deferred").fetchall()
    assert terminal == 1
    # Rev 4 section 8.2 rule 5: PERMANENT_REJECT removes the ciphertext (a terminal marker may remain).
    assert ct is None and size == 0


@pytest.mark.xfail(strict=True, reason="PR4-02: marker bytes still count against deferral_max_bytes")
def test_pr4_02_marker_does_not_hold_byte_quota(mk, clock):
    b, c, _inv, _resp, rel = setup(mk, Limits(deferral_residence_ms=5000, deferral_max_bytes=600))
    b.create_invitation()
    env = c.seal(rel, b"x").envelope
    assert b.defer(env, b.open(env)).newly_stored
    clock.advance(5000)
    assert b.open(env).outcome is Outcome.PERMANENT_REJECT  # now a terminal marker
    env2 = c.seal(rel, b"y").envelope  # same size class; fits only if the marker holds no bytes
    assert len(env) + len(env2) > 600 >= len(env2)
    r = b.open(env2)
    assert r.outcome is Outcome.PAIRING_DEFERRED, r  # Kotlin: marker size 0, entry admitted


# --- PR4-03: redelivery of an entry with no own PENDING invitation ----------------------------------

@pytest.mark.xfail(strict=True, reason="PR4-03: later invitation extends eligibility of an existing entry")
def test_pr4_03_existing_entry_not_deferred_under_unrelated_invitation(mk):
    b, c, inv_a, resp_a, _rel = setup(mk)
    f = mk()  # an unknown sender who answered b's public invitation; b never completes with f
    f.accept_invitation(inv_a, b.identity_id)
    spoof = f.seal(f.list_peers()[0].relationship_id, b"spoof").envelope
    assert b.defer(spoof, b.open(spoof)).newly_stored  # associated with {inv_a} only
    unrelated = b.create_invitation()  # J, created after first receipt: not associated
    b.complete_pairing(resp_a, c.identity_id)  # inv_a CONSUMED; entry kept until reprocess (rule 2)
    r = b.open(spoof)  # carrier redelivery before any reprocess
    # Section 8.2: later invitations do not extend an entry's eligibility; PAIRING_DEFERRED requires an
    # eligible PENDING invitation. Kotlin: NOT_DEFERRABLE -> PERMANENT_REJECT/UNKNOWN_PEER.
    assert r.outcome is not Outcome.PAIRING_DEFERRED, (r.outcome, inv_id(unrelated) in r.eligible_invitation_ids)


# --- PR4-04: acknowledge_clock_correction cancels unaffected invitations -----------------------------

@pytest.mark.xfail(strict=True, reason="PR4-04: Python retires PENDING invitations even when nothing was affected")
def test_pr4_04_ack_without_clock_failure_keeps_pending(mk):
    a = mk()
    inv = a.create_invitation()
    assert a.acknowledge_clock_correction() == 0  # Kotlin: not affected -> retires nothing
    assert {i.invitation_id: i.state for i in a.list_invitations()}[inv_id(inv)] == "PENDING"


# --- PR4-05: idempotent retry of a replacement drops the replaced id ---------------------------------

@pytest.mark.xfail(strict=True, reason="PR4-05: retry result omits replaced_relationship_id")
def test_pr4_05_replacement_retry_returns_committed_result(mk):
    a, b, b2 = mk(), mk(), mk()
    old = pair(a, b)
    resp = b2.accept_invitation(a.create_invitation(), a.identity_id)
    first = a.complete_pairing(resp, b2.identity_id, old)
    assert first.replaced_relationship_id == old
    again = a.complete_pairing(resp, b2.identity_id, old)
    assert again == first  # section 6.4 replacement rule 4: "returns the committed result"


# --- PR4-06: rule-3 early removal is lazy ------------------------------------------------------------

@pytest.mark.xfail(strict=True, reason="PR4-06: cancelling the last associated invitation leaves live ciphertext")
def test_pr4_06_cancel_removes_unassociated_ciphertext(mk):
    b, c, inv, _resp, rel = setup(mk)
    env = c.seal(rel, b"x").envelope
    assert b.defer(env, b.open(env)).newly_stored
    b.cancel_invitation(inv_id(inv))
    # Rev 4 section 8.2 rule 3: no associated invitation PENDING or CONSUMED -> rejected and removed.
    rows = b._store._connection().execute("SELECT terminal, ciphertext FROM deferred").fetchall()
    assert all(ct is None for _t, ct in rows), [(t, ct is not None) for t, ct in rows]
    assert b.deferred_entries() == []


# --- PR4-07 (characterization, spec question): known-unreliable clock vs rule-2 retention -----------

def test_pr4_07_reported_unreliable_forward_clock_drops_rule2_entry_before_reprocess(mk, clock):
    """Documents CURRENT behaviour (also Kotlin's by inspection): after the application reports the
    clock unreliable because it jumped forward, the rule-2 entry (invitation CONSUMED, never
    reprocessed) is dropped by the deadline test evaluated with that unreliable clock, so the early
    message from the newly paired peer is never surfaced. See review PR4-07."""
    b, c, _inv, resp, rel = setup(mk)
    env = c.seal(rel, b"early").envelope
    assert b.defer(env, b.open(env)).newly_stored
    b.complete_pairing(resp, c.identity_id)
    clock.advance(3 * 86_400_000, monotonic=False)
    b.report_clock_unreliable()
    assert b.reprocess_deferred() == []
    assert b.deferred_entries() == []


# --- Passing regression checks for reviewed Rev 4 behaviour -----------------------------------------

def test_rule6_marker_blocks_new_period_while_own_invitation_pending(mk, clock):
    b, c, _inv, _resp, rel = setup(mk, Limits(deferral_residence_ms=5000))
    keep = b.create_invitation()
    env = c.seal(rel, b"x").envelope
    assert b.defer(env, b.open(env)).newly_stored
    clock.advance(5000)
    r = b.open(env)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.PAIRING_EXPIRED)
    clock.advance(1000)
    assert b.open(env).category is Category.PAIRING_EXPIRED  # marker: no new period, no extension
    del keep


def test_clock_failure_never_marks_expired_across_boot_domains(mk, clock):
    a = mk()
    a.create_invitation(lifetime_ms=100)
    clock.reboot("boot-2")
    clock.advance_monotonic(10_000)
    clock.set(T0 - 1)
    with pytest.raises(Exception):
        a.create_invitation()
    assert [(i.state, i.reason) for i in a.list_invitations()] == [("CANCELLED", "clock-rollback")]


def test_key_reuse_scoped_to_current_local_identity(mk):
    """Records retired by an identity reset are not consulted (section 6.4)."""
    from arqs_e2ee import crypto
    from test_replacement import crafted_response
    a, b = mk(), mk()
    pair(a, b)
    a.reset_identity()
    pid, text = crafted_response(a, crypto.KemPrivateKey.generate().public, b._sig)
    assert a.complete_pairing(text, pid).peer_identity_id == pid
