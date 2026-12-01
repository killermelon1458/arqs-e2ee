# Draft Revision 4: independent review of the Python implementation

AI-assisted adversarial review, fresh context. **This is not a professional audit or a proof of correctness.**

- Scope: `git diff 298b1b9..HEAD` (commits 477986b and 6e31ae7, Draft Revision 4). Focus: `python/arqs_e2ee` (mainly `api.py`, `store.py`, `text.py`, `vectors.py`), the Rev 4 fixtures/generator changes, and Kotlin↔Python consistency for the Rev 4 rules (`E2ee.kt`, `DeferredEnvelopes.kt`). Another reviewer covers the spec text and Kotlin in depth.
- Reviewed against: user-approved Rev 4 decisions KR-R8, SPEC-18, SPEC-06b, PY-F06b, §8.2 deferral bookkeeping rules 1–6, and K-07.
- PoC/regression tests: `python/tests/test_rev4_review.py`. Tests that show a finding are `xfail(strict=True)`. They fail on the reviewed code, and the strict marker makes them fail the suite once the finding is fixed, so the marker then has to be removed.
- How it was run: from the worktree's `python/` directory, with `PYTHONPATH=.` and the main checkout's venv interpreter. The imported module path was checked and points at the worktree.
  - `pytest tests`: **1341 passed, 8 xfailed**. The 8 xfails are the PoCs below. The existing suite has no failures.
  - `pytest tests/test_rev4_review.py --runxfail`: each PoC fails at its intended assertion (output checked by hand).
- No production code was changed.

## Findings

### CONFIRMED (demonstrated by an executable test on the reviewed code)

| ID | Sev. | Class | Title | Evidence | Recommended fix (within constraints) |
|---|---|---|---|---|---|
| PR4-01 | medium | implementation / cross-impl-divergence | Relationship lookup runs outside the deferral-admission write transaction. When it races with pairing completion, a legitimate early message is permanently rejected. In `reprocess_deferred` this breaks §8.2 rules 2 and 5: the entry is deleted without a valid complete reprocess. | `api.py` `_open` (~l.822–826): relationship read in a `write=False` transaction. `_pre_deferral` → `_admission_in_txn` (~l.846, l.869–877): a new write transaction that never re-checks the relationship. If `complete_pairing` commits in between, the admission sees the invitation CONSUMED and no PENDING one. Result: PERMANENT_REJECT/UNKNOWN_PEER, or, in reprocess, rule-5 rejection, a terminal marker, and deletion by `_gc_deferred`. Kotlin does lookup and admission in one `txRaw` (`E2ee.kt` open, ~l.560) and returns VERIFIED. PoCs (the interleaving is simulated with a hook at the exact window): `test_pr4_01_open_racing_pairing_completion_is_not_permanently_rejected`, `test_pr4_01_reprocess_racing_pairing_completion_keeps_custody`. **Both FAIL on current code** (`PERMANENT_REJECT`; custody list `[]`). `E2EE` is documented as thread-safe and the store is shared across processes, so this window exists in supported deployments. | Do the relationship lookup inside the same write transaction as admission. For example, `_admission_in_txn` re-reads `relationship` by `inner.relationship_id`; if it now exists, abort the deferral path and re-run the known-relationship branch of `_open` (bounded retry), or return TRANSIENT so the caller reopens. No wire or crypto change. |
| PR4-02 | low | implementation / cross-impl-divergence | Terminal deferral markers keep the full rejected ciphertext and its byte size. | `api.py` `_gc_deferred`, `_expire_deferrals_for_clock_failure`, `reprocess_deferred` only `SET terminal=1`; `ciphertext` and `size` are kept. Spec §8.2 rule 5: "PERMANENT_REJECT removes the ciphertext (a terminal marker may remain)". Kotlin `DeferralRecord.asTerminalMarker()` sets ciphertext `null` and size 0. Effects: (1) unverified rejected ciphertext stays at rest until the last associated invitation ends; (2) marker bytes count against `deferral_max_bytes`, so Python rejects (LIMIT_EXCEEDED) an input that Kotlin admits. PoCs: `test_pr4_02_terminal_marker_drops_ciphertext`, `test_pr4_02_marker_does_not_hold_byte_quota`. **Both FAIL.** | When marking terminal, also `SET ciphertext=NULL, size=0`. In `_admission_in_txn`, check `terminal` before the collision comparison: a digest match on a marker is rejected as PAIRING_EXPIRED, as in Kotlin. Optionally keep only the digest. |
| PR4-03 | low | cross-impl-divergence (normative wording) | A redelivered ciphertext whose live entry has no **own** PENDING invitation (kept under rule 2) is reported PAIRING_DEFERRED because of an **unrelated** later invitation. | `_admission_in_txn` returns `pending, True` for any existing live entry and reports *current* pending IDs as `eligible_invitation_ids`. §8.2 says "later invitations do not extend its eligibility", and the outcome table requires "an eligible locally PENDING … invitation" for PAIRING_DEFERRED. Kotlin `admit`: existing entry with no own pending gives NOT_DEFERRABLE, i.e. PERMANENT_REJECT/UNKNOWN_PEER, and ALREADY_STORED reports the entry's *original* eligibility. There is no custody loss or trust impact: `reprocess_deferred` still applies rule 5 correctly. PoC: `test_pr4_03_existing_entry_not_deferred_under_unrelated_invitation`. **FAILS** (Python returns PAIRING_DEFERRED with the unrelated invitation listed as eligible). | For an existing live entry, intersect current pending IDs with the entry's stored `invitation_ids`. If the intersection is empty, reject (UNKNOWN_PEER) without deleting the entry, so it is still reprocessed under rule 2. Return the stored association as the eligible set. |
| PR4-04 | low | cross-impl-divergence | `acknowledge_clock_correction` cancels every PENDING invitation even when no clock failure occurred. It also never records EXPIRED on monotonic evidence. | `api.py` ~l.452–458: unconditional `UPDATE … CANCELLED, 'clock-epoch'`. Kotlin `acknowledgeClockCorrection` retires only when `awaitingAcknowledgment \|\| now < highWater`, and then uses the PY-F06b monotonic rule (EXPIRED/CANCELLED). §6.1 says "retiring every *affected* pending invitation" and, in the next sentence, "retires any remaining PENDING invitation". Both readings are possible, so this is a divergence, not a proven spec violation. PoC: `test_pr4_04_ack_without_clock_failure_keeps_pending`. **FAILS** (Python retires 1, Kotlin would retire 0). | Align with Kotlin: retire only when unreliable/rolled back, through `_retire_pending_for_clock_failure(t, mono, "clock-epoch")`. Or ask the spec owner to settle the wording and align Kotlin instead. |
| PR4-05 | info | implementation | An idempotent retry of a committed replacement completion returns `replaced_relationship_id=None`. | `complete_pairing` CONSUMED branch returns `PairingResult(rel_id, rel[1])`. K-07 rule 4: "A retry of an already committed completion returns the committed result." An app that crashed after commit and retries loses the replaced ID it needs for transport cleanup. No security effect: nothing is reactivated or re-revoked. Kotlin `CompletedPairing` has no replaced field, so this is not a cross-impl conflict. PoC: `test_pr4_05_replacement_retry_returns_committed_result`. **FAILS.** | Look up a relationship with `reason='replaced'` revoked in the same completion (e.g. persist `replaced_relationship_id` on the invitation row, a local schema-only change) and return it on retry. Or document that the retry result omits it. |
| PR4-06 | low | implementation (both impls lazy) | §8.2 rule 3 early removal happens only on the next admission or reprocess. Cancelling (or expiring) the last associated invitation leaves the ciphertext in custody, and `deferred_entries()` still lists it as live. | `cancel_invitation` / `_sweep_expired` do not call `_gc_deferred`. `deferred_entries()` is read-only. Python has no public sweep, unlike Kotlin's `DeferredEnvelopes.sweep()`; only `reprocess_deferred` or a new receipt triggers GC. Kotlin `cancelInvitation` does not sweep either, but its `entries()` does. PoC: `test_pr4_06_cancel_removes_unassociated_ciphertext`. **FAILS** (`[(0, True)]`). | Call `_gc_deferred(t, now)` in `cancel_invitation`, `_sweep_expired` callers and `list_invitations`, or add a public `sweep_deferred()`. In both cases, also null the ciphertext (PR4-02). |
| PR4-07 | info | normative-spec (question; affects both impls) | After the application reports the clock unreliable because it jumped **forward**, rule-2 entries (invitation CONSUMED, never reprocessed) are dropped by a deadline test that uses that unreliable clock. The early message from the newly paired peer is lost before any reprocess. | Python `_gc_deferred` (`now >= deadline`) runs first in `reprocess_deferred`. Kotlin `sweepInTx` (`custodyNeeded → now >= deadline`) behaves the same by inspection (not executed). §8.2 says rule-2 entries "end only at their deadline or after a complete reprocess" but does not say which clock decides the deadline once the wall clock is declared unreliable. Characterization test (passes and documents the current behaviour): `test_pr4_07_reported_unreliable_forward_clock_drops_rule2_entry_before_reprocess`. | Spec owner decision. Either state that the wall-clock deadline still applies (current behaviour; conservative, availability cost only), or allow a complete reprocess of rule-2 entries before the deadline sweep while the clock is flagged unreliable. Applications already get no delivery guarantee (sender outbox, §8.2), so the severity is low either way. |

### PLAUSIBLE (reasoned from code, not executed)

| ID | Sev. | Class | Title | Evidence | Recommended fix |
|---|---|---|---|---|---|
| PR4-08 | medium | implementation (Kotlin) / cross-impl-divergence | Kotlin `DeferredEnvelopes.reprocess` has an analogous TOCTOU window. `engine.open(bytes)` returns PAIRING_DEFERRED (own invitation still PENDING in that transaction). The rule-5 `ownPending` check then runs in a **separate** transaction. If `completePairing` for that own invitation commits in between, `ownPending` is false and the entry becomes a PERMANENT_REJECT terminal marker, then the final sweep deletes it, although the relationship now exists. | `DeferredEnvelopes.kt` reprocess (~l.158–178). Python does not have this particular window: it intersects `eligible_invitation_ids` computed inside open's admission transaction. It has PR4-01 instead. Not executed: Kotlin is out of my run scope. | Evaluate own-pending in the same transaction as the deferral decision. For example, have `admit`/`open` return the intersection with the entry's stored association. Or, when `ownPending` is false, re-open once before rejecting: if the relationship now resolves, the result is no longer PAIRING_DEFERRED. |
| PR4-09 | low | test-gap | There are no shared cross-implementation fixtures for the Rev 4 **state** rules: KR-R8 (ACTIVE-only encryption-key block, cross-type), K-07 replacement (different identity, stale designation, retry), PY-F06b (EXPIRED only with same-domain monotonic evidence), and §8.2 rules 1–6. Each implementation tests them only in its own unit tests, so divergences such as PR4-02/03/04 are not caught by the interop harness. `env-predefer-R-not-on-curve` is a single-step fixture: no `sequences.json` case checks that the post-pairing §8.1 rerun rejects it (INVALID_SIGNATURE). The whitespace boundary fixtures use only spaces (128+128 accept, 257 leading reject); there is no split 129+128 reject or HT/CR/LF-only boundary. | `test-vectors/v1/sequences.json` has 11 cases, none for these rules. Generator: `test-vectors/generator/gen_fixtures.py` `text_negatives`, `envelope_negatives`. | Add sequence fixtures (state-machine steps with expected outcomes and persisted states) for the Rev 4 rules, plus a `seq-deferred-then-paired` variant with an off-curve R. Add split/HT/CR/LF whitespace boundary cases. |

## Areas reviewed with no finding

- **KR-R8 SQL predicate** (`_check_key_reuse`):
  - Scoped by `lid`, so records retired by `reset_identity` are not consulted. Covered by `test_key_reuse_scoped_to_current_local_identity`, which passes.
  - Excludes the same `peer_identity_id`. Since `identity_id = SHA-256(CBOR[… x, ed])`, one identity has one key pair, so the row-level `state='ACTIVE'` check equals the per-identity "has an ACTIVE relationship" check.
  - Cross-type (`IN (x, ed)` against both columns).
  - Signing key reserved in any state; encryption key blocks only against ACTIVE.
  - Local keys are rejected by `_check_not_self`, including cross-type.
  - Same-identity re-pairing still works.
  - No permanent encryption-key poisoning: a squatter's tombstone stops blocking once the squatter is revoked. A squatter with an ACTIVE relationship blocks the owner until revoked, which matches the spec.
  - The check runs inside the completing `BEGIN IMMEDIATE` transaction on both the initiator and responder paths. The schema has no uniqueness constraint on peer keys (only `one_active_per_peer` on identity), as §6.4 requires.
  - Matches Kotlin `keyReuse`.
- **K-07** (`_resolve_replacement`, `complete_pairing`, `accept_invitation`):
  - Designation is explicit and never inferred.
  - The target must be ACTIVE and belong to `lid`; a stale target is rejected.
  - An existing ACTIVE same-peer relationship must be the designated one.
  - The quota accounts for the replaced relationship.
  - Revoke and insert happen in one transaction, after all checks. Validation, expiry and clock failures either roll back or, via `_Deferred`, commit only the invitation/clock state, never the revocation. The existing fault-injection tests cover crashes before commit.
  - A retry does not reactivate or re-revoke anything (PR4-05 covers only the missing ID).
  - No replay or deferral state is transferred: replay is keyed by relationship ID.
  - Category names differ from Kotlin (APPROVAL_MISMATCH vs STATE_CHANGED), as before Rev 4.
- **PY-F06b** (`_clock_gate`, `_retire_pending_for_clock_failure`, `report_clock_unreliable`):
  - The high-water mark is no longer used as expiry evidence.
  - EXPIRED is recorded only with same-domain monotonic evidence. A domain of `None`, a missing monotonic clock, or a reboot gives CANCELLED (`test_clock_failure_never_marks_expired_across_boot_domains` passes).
  - Time is sampled under the write lock.
  - The rollback path commits through `_Deferred`.
  - The receive path compares against the mark without advancing it.
  - Python integers have no overflow in `lifetime*1e6`; Kotlin saturates with `multiplyExact`.
  - `time.monotonic_ns` (CLOCK_MONOTONIC) excludes suspend time. That under-estimates elapsed time, which errs toward CANCELLED, the safe direction.
- **§8.2 rules 1, 2, 4, 5, 6** apart from the findings above:
  - The deadline is fixed at first receipt and never extended by retries, reprocessing or new invitations.
  - CONSUMED-associated entries are exempt from `now < first` and from clock-failure expiry.
  - TRANSIENT and IDENTITY_UNAVAILABLE reprocess results keep the entry.
  - The rule-5 own-invitation intersection is correct when there is no race.
  - A terminal marker blocks a new period while an associated invitation is pending (`test_rule6_marker_blocks_new_period_while_own_invitation_pending` passes).
  - Quotas count markers.
- **SPEC-06b** (`text.py`): trims exactly `b" \t\r\n"`, applies the three bounds in order, and accepts bytes and str inputs the same way. Equivalent to Kotlin `ArtifactText.decode`, since ASCII-only input makes character and byte counts equal.
- **SPEC-18**:
  - The fixture `env-predefer-R-not-on-curve` (y = 2) is generated with `R_not_on_curve` excluded from `key_independent`.
  - Python's `ed25519_signature_encoding_ok` does not decode points, so the input is deferred, and the existing `test_canonical_R_not_on_curve_is_deferred_then_rejected` passes.
  - The cddl-instances index entries are consistent.
- **Fixture runner** (`vectors.py`): the new accepted-bytes check for `if_accept_bytes_hex` is correct. Accept cases now carry empty category hints.

## Notes on honesty and limits

- PR4-01's interleaving is simulated deterministically by hooking `E2EE._pre_deferral`. The hook sits exactly at the point between the two transactions that a concurrent thread or process can use. A free-running multi-thread reproduction was not attempted.
- Kotlin statements are based on code inspection only. No Kotlin or Gradle tests were run in this review.

## Branch / commit

- Branch: `worktree-agent-a45e694971c71c3a7` (local only, not pushed).
- Commit: see the hand-off message. It contains this report and `python/tests/test_rev4_review.py`.
