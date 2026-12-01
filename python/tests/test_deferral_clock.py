"""Section 8.2 rule 7 (Draft Revision 5, KR4-02 / PR4-07): the deferral clock.

An entry's residence ends when same-domain monotonic time shows its original holding period has
elapsed, or when a usable wall clock reaches its deadline; an unusable wall clock is ignored;
monotonic readings are never compared across domains (restarts); with neither kind of evidence the
entry is discarded at once. Mirrors kotlin DeferralClockTest.
"""
import sqlite3

import pytest

from arqs_e2ee import E2EE, Category, E2EEError, Limits, Outcome
from conftest import open_sqlite

DAY = 86_400_000
R = Limits().deferral_residence_ms


class Custody:
    def __init__(self, mk, clock, complete=True, limits=None, store=None):
        self.clock = clock
        self.a = mk(store=store, limits=limits)
        self.b = mk()
        resp = self.b.accept_invitation(self.a.create_invitation(), self.a.identity_id)
        rel = self.b.list_peers()[0].relationship_id
        self.env = self.b.seal(rel, b"early").envelope
        assert self.a.defer(self.env, self.a.open(self.env)).newly_stored
        if complete:
            self.a.complete_pairing(resp, self.b.identity_id)

    def row(self):
        return self.a._store._connection().execute(
            "SELECT first_receipt_ms, deadline_ms, mono_domain, mono_receipt_ns FROM deferred").fetchone()

    def live(self):
        self.a.sweep_deferred()
        return [e for e in self.a.deferred_entries() if not e[1]]

    def accepted_on_reprocess(self):
        (item,) = self.a.reprocess_deferred()
        assert item.result.verified is not None
        assert self.a.accept_verified(item.result.verified).outcome is Outcome.ACCEPTED
        assert self.a.release_deferred(item.digest)
        assert self.a.deferred_entries() == []

    def ended(self):
        assert self.live() == []
        assert self.a.reprocess_deferred() == [], "an ended entry is never re-opened"
        assert self.a.deferred_entries() == []

    def restart(self, domain):
        if domain is None:
            self.clock._domain = None
        else:
            self.clock.reboot(domain)
        self.a = E2EE.load(self.a._store, clock=self.clock, limits=self.a.limits)


def test_anchor_recorded_at_first_receipt(mk, clock):
    c = Custody(mk, clock)
    first, deadline, dom, ns = c.row()
    assert (dom, ns) == clock.monotonic()
    assert deadline == first + R


def test_reliable_forward_jump_ends_at_wall_deadline(mk, clock):
    c = Custody(mk, clock)
    clock.advance(R - 1, monotonic=False)
    assert len(c.live()) == 1
    clock.advance(1, monotonic=False)
    c.ended()


def test_unreliable_forward_jump_is_ignored_and_monotonic_time_governs(mk, clock):
    c = Custody(mk, clock)
    clock.advance(10 * R, monotonic=False)
    c.a.report_clock_unreliable()
    clock.advance_monotonic(R - 1)
    assert len(c.live()) == 1
    c.accepted_on_reprocess()  # the early message is not lost (PR4-07)


def test_unreliable_clock_still_ends_by_monotonic_evidence(mk, clock):
    c = Custody(mk, clock)
    c.a.report_clock_unreliable()
    clock.advance_monotonic(R)
    c.ended()


def test_backward_correction_ends_by_monotonic_time(mk, clock):
    """KR4-02: a wall clock wrong-ahead at receipt, then corrected, no longer keeps the entry beyond R."""
    clock.advance(365 * DAY, monotonic=False)
    c = Custody(mk, clock)
    clock.advance(-365 * DAY, monotonic=False)
    with pytest.raises(E2EEError) as ei:
        c.a.create_invitation()
    assert ei.value.category is Category.CLOCK_UNRELIABLE
    clock.advance_monotonic(R - 1)
    assert len(c.live()) == 1  # the unusable wall deadline is ignored, not applied
    clock.advance_monotonic(1)
    c.ended()


def test_corrected_clock_after_acknowledgment_uses_monotonic_time_below_first_receipt(mk, clock):
    clock.advance(30 * DAY, monotonic=False)
    c = Custody(mk, clock)
    clock.advance(-30 * DAY, monotonic=False)
    c.a.acknowledge_clock_correction()
    clock.advance_monotonic(R // 2)
    assert len(c.live()) == 1
    clock.advance_monotonic(R // 2)
    c.ended()


def test_restart_with_reliable_wall_clock_uses_wall_deadline(mk, clock):
    c = Custody(mk, clock)
    clock.advance(R // 2)
    c.restart("boot-2")
    clock.advance(R // 2 - 1)
    assert len(c.live()) == 1
    clock.advance(1)
    c.ended()


def test_restart_with_reliable_wall_clock_keeps_entry_for_reprocess(mk, clock):
    c = Custody(mk, clock)
    c.restart("boot-2")
    clock.advance(R // 2)
    c.accepted_on_reprocess()


def test_restart_with_unreliable_wall_clock_discards(mk, clock):
    c = Custody(mk, clock)
    c.restart("boot-2")
    c.a.report_clock_unreliable()
    c.ended()


def test_restart_with_wall_clock_below_first_receipt_discards(mk, clock):
    c = Custody(mk, clock)
    c.restart(None)  # no monotonic clock after restart
    clock.advance(-60_000, monotonic=False)
    c.ended()


def test_entry_without_anchor_ends_when_wall_clock_is_unusable(mk, clock):
    c = Custody(mk, clock)
    with c.a._store.transaction() as t:
        t.x("UPDATE deferred SET mono_domain=NULL, mono_receipt_ns=NULL")  # as migrated from schema 1
    assert len(c.live()) == 1  # usable wall clock: governed by the wall deadline
    c.a.report_clock_unreliable()
    c.ended()


def test_duplicate_deliveries_do_not_extend_the_holding_period(mk, clock):
    r = 3_600_000  # shorter than the 24 h invitation lifetime, so the invitation stays PENDING
    c = Custody(mk, clock, complete=False, limits=Limits(deferral_residence_ms=r))
    first = c.row()
    clock.advance(r // 2)
    assert not c.a.defer(c.env, c.a.open(c.env)).newly_stored
    assert c.row() == first
    c.a.create_invitation()  # an unrelated later invitation does not extend it either
    clock.advance(r // 2)
    assert c.live() == []
    # the marker stays while the original invitation is pending: no new period, no reactivation
    assert c.a.open(c.env).outcome is Outcome.PERMANENT_REJECT


def test_temporary_processing_failure_keeps_custody_until_original_period_ends(mk, clock, monkeypatch):
    c = Custody(mk, clock)
    c.a.report_clock_unreliable()  # and the wall clock is meanwhile reported unreliable
    clock.advance_monotonic(R // 2)
    orig = E2EE._open

    def busy(self, env):
        raise E2EEError(Category.STORAGE_FAILURE, "temporarily unavailable")

    monkeypatch.setattr(E2EE, "_open", busy)
    (item,) = c.a.reprocess_deferred()
    assert item.result.outcome is Outcome.TRANSIENT
    monkeypatch.setattr(E2EE, "_open", orig)
    assert len(c.live()) == 1
    clock.advance_monotonic(R // 2)  # retries never extend the original period
    c.ended()


def test_pending_dependent_entry_still_ends_on_clock_uncertainty(mk, clock):
    c = Custody(mk, clock, complete=False)
    c.a.report_clock_unreliable()
    assert c.live() == []


def test_schema_1_store_is_migrated_without_anchor(tmp_path, clock):
    path = str(tmp_path / "s.sqlite3")
    e = E2EE.initialize(open_sqlite(path, create=True), "org.example.test", clock=clock)
    e._store.close() if hasattr(e._store, "close") else None
    conn = sqlite3.connect(path)
    conn.executescript("""
        DROP TABLE deferred;
        CREATE TABLE deferred (
          lid BLOB NOT NULL, digest BLOB NOT NULL, ciphertext BLOB, size INTEGER NOT NULL,
          first_receipt_ms INTEGER NOT NULL, deadline_ms INTEGER NOT NULL,
          invitation_ids BLOB NOT NULL, terminal INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (lid, digest));
        UPDATE meta SET v=CAST('1' AS BLOB) WHERE k='schema_version';
    """)
    conn.execute("INSERT INTO deferred VALUES (?,?,?,?,?,?,?,0)",
                 (e.identity_id, b"\x01" * 32, b"x", 1, 5, 6, b"\x02" * 32))
    conn.commit()
    conn.close()
    store = open_sqlite(path)
    conn = store._connection()
    assert conn.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0] == b"2"
    assert conn.execute("SELECT deadline_ms, mono_domain, mono_receipt_ns FROM deferred").fetchone() == (6, None, None)
