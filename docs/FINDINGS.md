# Findings log

Required by IMPLEMENTATION_PLAN.md ("Audit resolution and baseline tracking"). Each entry
records severity, evidence, classification (implementation vs. normative specification),
affected requirements, resolution or accepted limitation, and affected revision.
Normative changes require user approval before being applied to PROTOCOL_V1.md.

This file is the consolidated index (updated 2026-12-01 for Draft Revision 5). Detailed entries with
evidence remain in the per-workstream files, which this table points to:
[spec](findings/spec.md) (`SPEC-nn`), [kotlin](findings/kotlin.md) (`K-nn`),
[python](findings/python.md) (`PY-Fnn`). Where a per-workstream file shows an older status, this table
is current.

Severity: critical / high / medium / low / info.
Class: **implementation** (provider or code hazard; spec is fine) / **normative** (wire-observable or
security-relevant spec issue) / **editorial** (spec wording; no security or interop behaviour change) /
**tooling** (CLI contract, validators, fixtures).
Status: **resolved** / **accepted-limitation** / **approved-and-applied-rev3** / **approved-and-applied-rev4** / **approved-and-applied-rev5** / **awaiting-approval** / **open**.
"Resolved (editorial, Rev 3)" means the wording was applied in Draft Revision 3 because both
implementations' documented decisions already agree.

## Approved and applied in Draft Revision 4 (2026-11-30)

The user reviewed [PENDING_DECISIONS.md](PENDING_DECISIONS.md) and authorized these resolutions. No wire
format, identifier, algorithm or pairing step changed. Rationale and examples: PENDING_DECISIONS.md;
normative text: PROTOCOL_V1.md Revision 4 changelog.

| ID | Resolution (as authorized) | Kotlin | Python | Evidence |
|---|---|---|---|---|
| KR-R8 (K-26) | §6.4: local keys and a known peer's signing key (any state) stay rejected; a known peer's encryption key blocks only while that peer is ACTIVE; a key once associated only with REVOKED relationships may be paired explicitly. "Reuse" is byte equality with either key of the other identity (cross-type included) | `E2ee.keyReuse` changed; now also compares across key types | `_check_key_reuse` changed (already compared across types) | Kotlin `ReviewFindingsTest.r8_*` (3, replacing the "current behaviour" test); Python `test_kr_r8_*` (3) |
| SPEC-18 (K-18, PY-F25) | §8.2.1 item 7: curve-point decodability of R is not a pre-deferral check; such input is deferred and rejected by the full §8.1 rerun | no change (already) | no change (already) | new corpus case `env-predefer-R-not-on-curve` (PAIRING_DEFERRED); Kotlin `PreDeferralTest.undecodableCanonicalR…`, Python `test_canonical_R_not_on_curve_is_deferred_then_rejected` |
| SPEC-06 part b | §4.3/§10: MUST trim exactly ASCII SP, HT, CR, LF within the existing bounds | no change (already) | no change (already) | `text-exterior-whitespace`, `text-exterior-whitespace-256` and `py-text-exterior-whitespace` now required `accept` with byte check; both verifiers now check `if_accept_bytes_hex` on `accept` |
| PY-F06 part b | §6.1: on clock failure, EXPIRED only with reliable independent (monotonic, same domain) evidence; otherwise CANCELLED (clock failure); the high-water mark is not evidence | no change (already) | `_retire_pending_for_clock_failure` replaces the "expires ≤ mark → EXPIRED" rule, also for `report_clock_unreliable` | Python `test_rollback_records_expired_only_with_monotonic_evidence`, `test_report_clock_unreliable_uses_monotonic_evidence` (both fail on the Rev 3 code) |
| PY-F08 (1)–(3) | §8.2 bookkeeping rules 1–5: keep entries tied to CONSUMED invitations until complete reprocessing or deadline; deadline = first receipt + residence, never extended; TRANSIENT keeps ciphertext; still-unverifiable entry with no own PENDING invitation rejected at once after complete revalidation; clock uncertainty expires only entries depending on a PENDING invitation | explicit own-invitation check in `DeferredEnvelopes.reprocess` (defence in depth; see correction below); doc comment corrected | clock failure and backwards clock no longer mark entries awaiting reprocess terminal (`_expire_deferrals_for_clock_failure`, `_gc_deferred`) | Kotlin `RevocationDeferralTest` (+3); Python `test_replay_deferral.py` (+4); Python clock-rollback test fails on the Rev 3 code |

### Second authorization (2026-11-30, after review of commit 477986b)

| ID | Resolution (as authorized) | Kotlin | Python | Evidence |
|---|---|---|---|---|
| K-07 (PY-F29) | §6.4 "Explicit relationship replacement": an explicitly designated ACTIVE relationship may be replaced by a newly paired, *different* identity; never inferred from names/transport/unauthenticated metadata; full pairing; atomic revoke-and-create at local completion; failure leaves the old relationship ACTIVE; terminal tombstone; no transfer of replay/trust/security state; continuity is an application concern | no change (already; API doc added) | no change (already; API doc added) | Kotlin `ReplacementTest` (8), Python `test_replacement.py` (11): initiator/responder replacement, no inference, stale/unknown/revoked designation, storage-fault rollback at both roles, rejected completion (expiry, key reuse) leaves old ACTIVE, replaced peer keys, same-identity re-pairing. All pass on the Revision 4 code |
| Rev 4 cross-type key reuse | Approved, provided same-identity re-pairing works and no permanent encryption-key poisoning is reintroduced. §6.4 now says re-pairing the same identity is never key reuse | covered | covered | `ReplacementTest.sameIdentityRepairingUnaffectedByCrossTypeChecks`, `replacedPeerKeysAfterReplacement`; Python equivalents; KR-R8 tests |
| Rev 4 re-deferral | Previously rejected ciphertext, received anew after its terminal marker ended, may start a new deferral period under a later PENDING invitation; retries never extend deadlines; all §8.2.1 checks and quotas apply. Stated as §8.2 rule 6 | no change (already) | no change (already) | Kotlin `RevocationDeferralTest.newReceiptAfterRejectionIsNewPeriodBoundedByQuota`, Python `test_new_receipt_after_rejection_is_new_period_bounded_by_quota` |

**Correction to the handoff (PY-F08 case 3).** PENDING_DECISIONS.md said Kotlin kept a still-unverifiable
entry until its deadline. That was taken from a Kotlin doc comment and is wrong: Kotlin's `open()` admission
check already returned PERMANENT_REJECT for an existing entry with no own PENDING invitation, so reprocessing
rejected it (the new regression test passes on the Rev 3 code). The actual divergence found while codifying
the rules was the opposite direction: on a detected clock rollback Python marked *every* deferred entry
terminal, including entries tied to a CONSUMED invitation awaiting reprocess; Kotlin kept them. Python now
follows the approved retention rule.

## Approved and applied in Draft Revision 5 (2026-12-01)

Third authorization: V1 scope freeze, KR4-02 / PR4-07 resolution and shared fixtures. No wire format,
identifier, algorithm or pairing step changed.

| ID | Resolution (as authorized) | Kotlin | Python | Evidence |
|---|---|---|---|---|
| KR4-02 / PR4-07 | §8.2 rule 7 (deferral clock): a monotonic anchor is recorded at first receipt; residence ends on same-domain monotonic evidence that the original holding period elapsed, or a usable wall clock (reported reliable, no unacknowledged clock failure, not below the high-water mark or the first receipt) reaching the deadline; an unusable wall clock is ignored; readings from different domains (restarts) are never compared; with neither kind of evidence the entry is discarded (bounded recovery); retries, duplicates, reprocessing and other invitations never change the anchor or deadline; ended entries never reactivate. Residual limitation documented: a wall clock reported reliable but wrong at first receipt, with the anchor lost to a restart, can keep the entry until its wall deadline (bounded by quota and rule 3) | `DeferredEnvelopes.residenceEnded`; `DeferralRecord` gains `monotonicDomain`/`monotonicReceiptNanos`; Android SQLite schema 2 → 3 (`ALTER TABLE`, existing rows without anchor); test-store codec format 2 | `_residence_ended`, `_deferral_time`; SQLite schema 1 → 2 (existing rows without anchor) | `DeferralClockTest` (14), `Rev4ReviewTest.kr4_02_*` (now asserts the fix), `SqliteStoreJvmTest.migratesV2DeferralTableWithoutAnchor`; `test_deferral_clock.py` (15), `test_pr4_07_*` (now asserts the fix); shared scenarios `deferral-clock-*`, `deferral-restart-*` |
| PR4-09 | Shared Kotlin–Python state-transition fixtures | `StateTransitionFixturesTest` | `test_state_transitions.py` | `test-vectors/v1/state-transitions.json`: 26 scenarios, 263 steps (replacement, key reuse, pairing races, clock rollback, deferral retention and clock, revocation); both implementations pass all |
| Scope | Library/application boundary and V1 feature freeze | — | — | [SCOPE.md](SCOPE.md); PROTOCOL_V1 §1 status, Rev 5 changelog |

While writing the shared scenarios, one scenario initially expected a responder that already had an ACTIVE
relationship with the initiator to accept a second invitation without designation; both implementations
correctly rejected it (one ACTIVE relationship per peer; explicit replacement required) and the scenario
was corrected. The only cross-implementation difference observed is category naming for a stale or
invalid replacement designation (Kotlin `STATE_CHANGED`, Python `APPROVAL_MISMATCH`); both reject with no
state change. Category names are illustrative (§8.2); the scenarios accept either name.

No finding awaits user approval.

## Adversarial review of Draft Revision 4 (2026-11-30, AI-assisted, not an audit)

Two fresh-context reviews of `298b1b9..6e31ae7`: spec + Kotlin ([report](reviews/REV4_REVIEW_KOTLIN_SPEC.md),
PoC tests `review/Rev4ReviewTest.kt`) and Python + cross-implementation consistency
([report](reviews/REV4_REVIEW_PYTHON.md), PoC tests `python/tests/test_rev4_review.py`). No critical or
high finding. No bypass of the Rev 4 key-reuse, replacement or clock rules was found.

| ID | Sev | Class | Finding | Resolution | Evidence |
|---|---|---|---|---|---|
| PR4-01 | medium | implementation (Python) | Relationship lookup outside the deferral write transaction: a pairing completion committing in between made `open` PERMANENT_REJECT a legitimate early message, and `reprocess_deferred` delete it (violates §8.2 rules 2/5) | fixed: lookup re-checked under the write lock (`_pre_deferral`); reprocess decides and records in one transaction, re-opening once if the relationship appeared | `test_pr4_01_*` (2) failed before, pass now |
| PR4-08 | medium (was plausible) | implementation (Kotlin) | Same class in `DeferredEnvelopes.reprocess`: rule-5 decision in a separate transaction after `open()` | fixed: one decision transaction re-reads the entry, retries `open` once if the relationship now exists (`E2ee.innerRelationshipId`) | `RevocationDeferralTest.pairingCompletedDuringReprocessDoesNotLoseEarlyMessage` failed before, passes now |
| KR4-04 | info | implementation (Kotlin) | Reprocess wrote the terminal marker from a stale snapshot (could overwrite a concurrent new period) | fixed with PR4-08 (entry must be unchanged; otherwise skipped) | code; same test class |
| PR4-02 | low | implementation (Python) | Terminal markers kept the rejected ciphertext and its byte quota | fixed: `_mark_terminal` clears ciphertext and size (as Kotlin); markers checked before digest-collision comparison | `test_pr4_02_*` (2) |
| PR4-03 | low | divergence (Python) | Redelivery of a live entry reported PAIRING_DEFERRED under an unrelated later invitation | fixed: eligibility of an existing entry is limited to its own invitations (as Kotlin) | `test_pr4_03_*` |
| PR4-04 | low | divergence (Python) | `acknowledge_clock_correction` cancelled PENDING invitations without any clock failure | fixed: retires only when a failure is flagged or the clock is still below the mark, by the PY-F06b rule (as Kotlin); CLI test expectation updated | `test_pr4_04_*`, `test_cli_acknowledge_clock` |
| KR4-01 | low | implementation (Kotlin) | `listInvitations()` recorded EXPIRED from a wall clock reported unreliable | fixed: clock gate first; expiry refresh only with a reliable clock | `Rev4ReviewTest.kr4_01_*` failed before, passes now |
| PR4-05 | info | implementation (Python) | Retry of a committed replacement returns no `replaced_relationship_id` | resolved by documentation: §6.4 rule 4 now says a retry returns the committed relationship; API doc | `test_pr4_05_*` (asserts documented behaviour) |
| PR4-06 | low | implementation (both) | §8.2 rule 3 early removal ran lazily | Python: applied on `cancel_invitation`, new `sweep_deferred()`; spec: removal no later than the next admission/reprocess/sweep, SHOULD at the transition (Kotlin: lazy via `sweep()`/admission/reprocess, conforming) | `test_pr4_06_*` |
| KR4-03 | low | editorial (spec) | §8.2 rule 3 vs rule 4 and the clock sentence conflicted | clarified: rule 3 takes precedence; rule 4 subject to rule 3; clock sentence refers to rule-2 entries (both implementations already behaved this way) | `Rev4ReviewTest.kr4_03_*` |
| KR4-05 | info | editorial (spec) | Responder-side replacement is irreversible if the initiator never completes | stated in §6.4 rule 7; approval warning SHOULD say so | `Rev4ReviewTest.kr4_05_*` |
| KR4-06 | info | editorial (spec) | Rule 1 unclear whether metadata may suggest a replacement candidate | stated: metadata may only present candidates; the exact old relationship is confirmed with its fingerprint | spec |
| KR4-02, PR4-07 | low / info | normative (spec) | Which clock bounds rule-2 entries when the wall clock is wrong | **approved-and-applied-rev5** (§8.2 rule 7, table above) | `Rev4ReviewTest.kr4_02_*`, `test_pr4_07_*` (now assert the fix) |
| KR4-07 | info | implementation (both, pre-existing) | Deferral deadline saturates at the maximum time value for huge configured residence times | accepted limitation: the residence time is local configuration; deployments use finite values (default 24 h). Not changed | code reading |
| KR4-08 | info (plausible) | implementation (Kotlin) | Receive-path clock retirement does not bump the pairing conflict point (snapshot-isolation stores) | accepted limitation: a racing PENDING invitation cannot complete while acknowledgment is awaited and is retired by the next gated operation | code reading |
| PR4-09 | low | test gap | No shared cross-implementation sequence fixtures for the Rev 4 state rules (KR-R8, K-07, PY-F06b, §8.2 rules 1–6) | **resolved (Rev 5)**: `test-vectors/v1/state-transitions.json`, run by both implementations | `StateTransitionFixturesTest`, `test_state_transitions.py` |

Error-category names still differ between the implementations (Kotlin KEY_REUSE / STATE_CHANGED vs Python
PAIRING_CONFLICT / APPROVAL_MISMATCH); categories are illustrative (§8.2), outcomes are normative.

## Adversarial review round 1 (2026-11-30, AI-assisted, not an audit)

Fresh-context reviews of the spec+Kotlin (branch `review/kotlin`, 76fbe77) and Python (`review/python`, 883f9b1).
No critical/high finding. All implementation findings fixed with regression tests: Kotlin KR-R1..R7 → K-19..K-27;
Python PYR-F1..F8 plus cross-checks R5/R6/R7 → PY-F31..F41. Notable: PYR-F1 (medium, remotely triggerable false
clock-rollback from clock sampled outside the write lock), KR-R7 (custody copy deleted on TRANSIENT reprocess),
KR-R1/R2 (store isolation contract too weak; now serializable or first-committer-wins + conflict rows), KR-R5 / R5
(receive path no longer advances the invitation clock mark — permitted by Rev 3, no spec change). KR-R8 was normative;
resolved in Draft Revision 4 (above).

## Adversarial review round 2 — Android adapter (2026-11-30, AI-assisted, not an audit)

Fresh-context review of `kotlin/e2ee-android` (branch `review/android`, 6814eba). No critical/high. Fixed with
regression tests (AND-14..AND-21): AR-01 (medium) Room-shared mode — a caught nested DAO failure silently rolled back
the outer transaction while `acceptVerified` reported ACCEPTED; now detected by a commit-token row → TRANSIENT.
AR-03/AR-04 (medium) Keystore alias pruning could delete another identity's or a not-yet-committed key; replaced by a
store-owned key registry (PENDING/ACTIVE/RETIRED). AR-02 reset-notification journal now append-only and written in the
reset transaction. AR-05 (plausible) transient Keystore failures no longer reported as permanent KEY_MISSING on the
first observation. AR-06/07/08 low. No core changes.

## Consolidated table

| ID | Sev | Class | Status | Summary | Detail |
|---|---|---|---|---|---|
| SPEC-01 | high | implementation | resolved | OpenSSL Ed25519 verify accepts small-order A/R and noncanonical A; not a §5.1 verifier alone (both implementations add prechecks / libsodium: K-03, PY-F03) | [spec](findings/spec.md#spec-01--openssl-backed-ed25519-is-not-a-51-verifier-high-i) |
| SPEC-02 | medium | normative | approved-and-applied-rev3 | Distinct ARQS ACK statuses were a relay classification oracle; now uniform `received` | [spec](findings/spec.md#spec-02--arqs-ack-statuses-are-a-remote-classification-oracle-medium-n) |
| SPEC-03 | medium | normative | approved-and-applied-rev3 | Pre-deferral checks underspecified; now §8.2.1 (key-independent signature checks, tombstone by relationship ID) | [spec](findings/spec.md#spec-03--pre-deferral-checks-underspecified-medium-n) |
| SPEC-04 | medium | implementation | resolved | OpenSSL HPKE decrypts high-bit `enc`; explicit `enc` checks required (K-01, PY-F02) | [spec](findings/spec.md#spec-04--openssl-hpke-accepts-high-bit-enc-medium-i) |
| SPEC-05 | low | normative | approved-and-applied-rev3 | Receive-side payload limit applies to the inner `application_payload` (§8.1, §8.2.1, §10) | [spec](findings/spec.md#spec-05--receive-side-application-payload-limit-implicit-low-n) |
| SPEC-06 | low | editorial + normative | resolved (part a editorial, Rev 3); approved-and-applied-rev4 (part b) | Bound wording (§4.3/§10); MUST trim exactly SP/HT/CR/LF (Rev 4) | [spec](findings/spec.md#spec-06--exterior-whitespace-in-artifact-text-low-n) |
| SPEC-07 | low | editorial | resolved (editorial, Rev 3); refined by KR-R8 (Rev 4) | "Known peer identities" include tombstoned peers; inspect MAY report, accept MUST enforce (§6.4) | [spec](findings/spec.md#spec-07--key-reuse-and-local-state-checks-low-n) |
| SPEC-08 | low | editorial | resolved (editorial, Rev 3) | Invite/complete blocked until clock acknowledgment; inspection does not touch the mark (§6.1) | [spec](findings/spec.md#spec-08--clock-rollback-recovery-details-low-n-ed) |
| SPEC-09 | low | editorial | resolved (editorial, Rev 3) | Informative note: deferral quota exhaustible under attack (§8.2) | [spec](findings/spec.md#spec-09--deferral-quota-exhaustion-low-n-ed) |
| SPEC-10 | low | tooling | resolved | INTEROP_CLI gaps, resolved by INTEROP_CLI contract revision 2 | [spec](findings/spec.md#spec-10--interop_cli-gaps-low-t-lead-owned-document) |
| SPEC-11 | info | tooling | resolved | Appendix A CDDL machine-validated (Ruby cddl reference; cddl-rs defects) | [spec](findings/spec.md#spec-11--cddl-machine-validation-info-t) |
| SPEC-12 | info | editorial | resolved | §4.3/§10 size arithmetic verified consistent | [spec](findings/spec.md#spec-12--size-arithmetic-info) |
| SPEC-13 | info | implementation | resolved | RFC 8032 §6 reference code mis-handles sign bit with x = 0 for y = p−1; generator oracle reduces first | [spec](findings/spec.md#spec-13--rfc-8032-6-reference-code-canonicality-bug-info-i) |
| SPEC-14 | info | editorial | resolved (editorial, Rev 3) | RFC 9180 text lacks the V1 suite vector; plan now cites CFRG companion vectors | [spec](findings/spec.md#spec-14--rfc-9180-vector-coverage-info) |
| SPEC-15 | info | implementation | resolved | Wycheproof `acceptable` does not map to V1; use `key-validation.json` | [spec](findings/spec.md#spec-15--wycheproof-result-mapping-info-i) |
| SPEC-16 | info | normative | accepted-limitation | Non-committing AES-GCM; neutralised by outer recipient check + inner binding | [spec](findings/spec.md#spec-16--non-committing-aead-info-accepted-limitation) |
| SPEC-17 | info | implementation | resolved | Low-order X25519 / small-order Ed25519 encoding sets enumerated (14 each) | [spec](findings/spec.md#spec-17--low-order--small-order-enumeration-info) |
| SPEC-18 | low | normative | approved-and-applied-rev4 | R curve-point decodability is not a pre-deferral check (§8.2.1 item 7); fixture `env-predefer-R-not-on-curve` | [spec](findings/spec.md#spec-18--r-decodability-before-deferral-low-n-resolved-rev-4) |
| K-01 | high | implementation | resolved | Tink/BC X25519 mask bit 255 and reduce u ≥ p; exact prevalidation | [kotlin](findings/kotlin.md#k-01--x25519-maskingreduction-by-providers-high-impl) |
| K-02 | high | implementation | resolved | BouncyCastle Ed25519 verify is cofactored; not used for verification | [kotlin](findings/kotlin.md#k-02--bouncycastle-ed25519-is-cofactored-high-impl) |
| K-03 | medium | implementation | resolved | Tink Ed25519 accepts small-order A/R; exact prechecks | [kotlin](findings/kotlin.md#k-03--tink-ed25519-accepts-small-order-points-medium-impl) |
| K-04 | medium | implementation | open | Tink provider path differs JVM vs Android (Conscrypt); Android run pending | [kotlin](findings/kotlin.md#k-04--platform-dependent-provider-paths-in-tink-medium-impl) |
| K-05 | low | editorial | resolved (editorial, Rev 3) | Exterior-whitespace bound wording (SPEC-06 part a; Kotlin and Python agree) | [kotlin](findings/kotlin.md#k-05--exterior-whitespace-bound-low-spec) |
| K-06 | low | editorial | resolved (editorial, Rev 3) | State between rollback detection and acknowledgment (same as SPEC-08) | [kotlin](findings/kotlin.md#k-06--state-between-clock-rollback-detection-and-acknowledgment-low-spec) |
| K-07 | low | normative | approved-and-applied-rev4 | Replacement may name a relationship with a different peer identity (explicit designation only) | [kotlin](findings/kotlin.md#k-07--replacement-target-low-spec) |
| K-08 | low | editorial | resolved (editorial, Rev 3) | `open` may persist EXPIRED / clock state, never replay or application state (§9) | [kotlin](findings/kotlin.md#k-08--mutations-performed-by-open-low-spec) |
| K-09 | low | normative | approved-and-applied-rev3 | Tombstone match by inner relationship ID only (part of SPEC-03) | [kotlin](findings/kotlin.md#k-09--tombstone-match-for-deferral-low-spec) |
| K-10 | low | tooling | resolved | INTEROP_CLI outputs/exit codes; resolved by contract revision 2 | [kotlin](findings/kotlin.md#k-10--interop-cli-details-low-project-tooling) |
| K-11 | low | tooling | open | Kotlin fixtures use provisional `kotlin-1` format; shared format is `test-vectors/v1/SCHEMA.md` (INTEROP_CLI rev 2); migration pending | [kotlin](findings/kotlin.md#k-11--fixture-format-low-project-tooling) |
| K-12 | medium | implementation | accepted-limitation | Arbitrary local-state rollback detection not implemented (no V1 promise); Android not executed | [kotlin](findings/kotlin.md#k-12--limitations-medium-impl) |
| K-26 (KR-R8) | medium | normative | approved-and-applied-rev4 | Encryption-key squatting by a later-revoked peer blocked the key's owner; now only ACTIVE peers' encryption keys block; signing keys stay reserved | [kotlin](findings/kotlin.md#k-26--x25519-key-squatting-blocks-future-pairing-kr-r8-medium-spec--resolved-rev-4) |
| PY-F01 | info | implementation | resolved | pyca/cryptography native HPKE meets the exact suite | [python](findings/python.md#py-f01--native-hpke-in-pycacryptography-info-impl-resolved) |
| PY-F02 | medium | implementation | resolved | pyca X25519 import masks bit 255; pre-checks | [python](findings/python.md#py-f02--x25519-bit-255-masking-medium-impl-resolved) |
| PY-F03 | medium | implementation | resolved | OpenSSL Ed25519 not strict enough; libsodium + supplementary checks | [python](findings/python.md#py-f03--openssl-ed25519-not-strict-enough-medium-impl-resolved) |
| PY-F04 | medium | implementation | resolved | libsodium pk→curve25519 rejects mixed-order keys; not used as validity check | [python](findings/python.md#py-f04--libsodium-pkcurve25519-subgroup-check-medium-impl-resolved) |
| PY-F05 | low | editorial | resolved (editorial, Rev 3) | Decodability of pairing-identity A established by self-signature verification (§5.1) | [python](findings/python.md#py-f05--decodability-of-a-at-pairing-time-low-spec-decided) |
| PY-F06 | medium | editorial + normative | resolved; approved-and-applied-rev4 (part b) | Clock rollback recovery: (a) blocking until ack applied editorially, (c) consistent with §8.2/§9; (b) EXPIRED only with independent monotonic evidence, else CANCELLED (Kotlin's rule; Python changed) | [python](findings/python.md#py-f06--clock-rollback-recovery-medium-spec-decided-review-requested) |
| PY-F07 | low | implementation | resolved | Additional local error categories; categories implementation-defined, outcome normative | [python](findings/python.md#py-f07--local-error-categories-low-spec-decided) |
| PY-F08 | medium | normative | approved-and-applied-rev4 | Deferral bookkeeping codified as §8.2 rules 1–5 (CONSUMED retention, fixed deadline, TRANSIENT retention, prompt rejection, clock rollback keeps entries awaiting reprocess) | [python](findings/python.md#py-f08--deferral-bookkeeping-corner-cases-medium-spec-decided-review-requested) |
| PY-F09 | low | implementation | resolved | Exact retries re-check approval; `--replace` ignored on retry (no wire effect) | [python](findings/python.md#py-f09--exact-retries-low-spec-decided) |
| PY-F10 | low | tooling | resolved | pycddl/cddl-rs defects; reference validation done with Ruby cddl (SPEC-11) | [python](findings/python.md#py-f10--cddl-machine-validation-low-tool-open-gate) |
| PY-F11 | low | implementation | resolved | `initialize` over orphaned trust state now STATE_CORRUPT | [python](findings/python.md#py-f11--orphaned-state-on-initialize-low-impl-resolved) |
| PY-F12 | low | editorial | resolved (editorial, Rev 3) | Exterior-whitespace total (SPEC-06 part a) | [python](findings/python.md#py-f12--exterior-whitespace-bound-low-spec-decided) |
| PY-F13 | low | editorial | resolved (editorial, Rev 3) | Revoking a REVOKED relationship is a no-op (§6.4 table; INTEROP_CLI rev 2) | [python](findings/python.md#py-f13--revoking-a-revoked-relationship-low-spec-decided) |
| PY-F14 | info | editorial | resolved | Send-side message-ID collision detection belongs to the application outbox; no spec change | [python](findings/python.md#py-f14--message-id-collision-on-send-info-spec-decided) |
| PY-F15 | low | implementation | resolved | MESSAGE_ID_CONFLICT diagnostic is a counter; no unverified data stored | [python](findings/python.md#py-f15--conflict-diagnostic-low-spec-decided) |
| PY-F16 | low | editorial | resolved (editorial, Rev 3) | `inspect` scope; INTEROP_CLI rev 2 and §6.4 (inspect MAY report, accept MUST enforce) | [python](findings/python.md#py-f16--inspect-scope-low-spec-decided) |
| PY-F17 | info | tooling | resolved | INTEROP_CLI details; resolved by contract revision 2 | [python](findings/python.md#py-f17--interop-cli-details-info-tool-open--lead-to-reconcile) |
| PY-F18 | low | implementation | accepted-limitation | CPython cannot zeroize keys; plaintext-key store only by explicit choice | [python](findings/python.md#py-f18--key-material-at-rest-and-in-memory-low-impl-accepted-limitation) |
| PY-F19 | low | editorial | resolved (editorial, Rev 3); refined by KR-R8 (Rev 4) | Key-reuse scope includes tombstones of the current identity (same as SPEC-07) | [python](findings/python.md#py-f19--key-reuse-scope-low-spec-decided) |
| PY-F20 | info | implementation | accepted-limitation | Collision index not exercisable with deterministic signers; modelled in test | [python](findings/python.md#py-f20--collision-index-test-limitation-info-impl) |
| PY-F21 | info | implementation | open | Only CPython 3.12.3 executed; 3.10/3.11/3.13 untested | [python](findings/python.md#py-f21--runtime-coverage-info-impl-open) |
| PY-F22 | low | implementation | resolved | Monotonic evidence scoped to boot domain; disabled under the test clock (INTEROP_CLI rev 2) | [python](findings/python.md#py-f22--monotonic-evidence-low-spec-decided) |

## Revision 3 decisions and evidence

### Applied, user-approved (normative)

- **SPEC-02 → ARQS_INTEGRATION.md "Receiver disposition and custody", PROTOCOL_V1 §2, §8.2.** Every
  completed custody disposition of an E2EE packet is acknowledged `received`; TRANSIENT without durable
  local custody stays unacknowledged; ACK = release of server custody only; classification local;
  residual side channels documented. `handled`, `invalid`, `unsupported`, `rejected` (and `failed`) are no
  longer used because, with public pairing artifacts, a relay could probe relationship and invitation
  state through them. All statuses already remove the queued packet in ARQS v0.1.9, so no server
  change is needed.
- **SPEC-03 / K-09 / SPEC-05 → PROTOCOL_V1 §8.1, §8.2, new §8.2.1, §10.** Explicit ten-item pre-deferral
  validation; failing any item is PERMANENT_REJECT; only unverified ciphertext and custody metadata are
  retained; a complete §8.1 rerun is required after pairing.
- **Decision: "matching revoked relationship" = inner relationship ID equals a tombstoned relationship
  ID; the sender ID is not used to reject.** Rationale: the inner sender identity ID is unauthenticated
  before a trusted key exists, so rejecting on it gives no security against an attacker (who can choose
  any sender ID) while blocking a legitimate case: a previously revoked peer that re-pairs produces a
  new relationship ID, and its early messages must remain deferrable like any other. Matching the
  relationship ID is sound because relationship IDs are transcript hashes that a new pairing never
  reproduces, and a tombstoned ID must never be accepted again (§6.4). Kotlin already implements this
  reading (K-09). Fixtures: `env-predefer-revoked-relationship-id` (PERMANENT_REJECT) and
  `env-predefer-revoked-sender-fresh-relationship` (PAIRING_DEFERRED).

### Applied, editorial (both implementations' documented decisions agree)

| Item | Kotlin evidence | Python evidence | Rev 3 text |
|---|---|---|---|
| SPEC-06 part a, K-05, PY-F12 | `ArtifactText.decode`: trims SP/HT/CR/LF; rejects raw > 5,724, trimmed whitespace > 256, text > 5,468 | `text.decode_artifact`: same set (`_WS`), total leading+trailing ≤ 256, same bounds | §4.3, §10 |
| SPEC-08, K-06, PY-F06(a) | `awaitingAcknowledgment` blocks create/complete; ack retires PENDING, new epoch at now | persistent `unreliable` flag; same ack semantics; INTEROP_CLI rev 2 `acknowledge-clock` | §6.1 |
| K-08 (and PY-F06(c)) | `open` persists newly observed EXPIRED and clock state for unknown relationships | `open` path "persisting EXPIRED / rollback effects" (`api.py`) | §9 |
| PY-F13 | `revokeRelationship` returns false, no change; CLI succeeds | idempotent success | §6.4 table |
| SPEC-07, PY-F19, PY-F16 | `keyReuse` over all relationship records (ACTIVE and REVOKED); reset removes old state; `inspect` does not reject self-pairing | all relationship records of the current identity; retired identities not consulted; `inspect` does not enforce self-pairing | §6.4 |
| PY-F05 | A decodability checked by Tink during verification | established by mandatory libsodium self-signature verification | §5.1 |
| SPEC-09 | n/a (informative) | n/a | §8.2 note |
| SPEC-14 | n/a | n/a | IMPLEMENTATION_PLAN vectors paragraph |

### Pending decisions

SPEC-18, SPEC-06 part b, PY-F06 part b, PY-F08, KR-R8 and K-07 were resolved in Draft Revision 4
(see the tables near the top). KR4-02 / PR4-07 (deadline clock for entries awaiting reprocess), from the Rev 4 review, was resolved in Draft Revision 5 (§8.2 rule 7). No decision is pending.

## Revision 4 corpus

`test-vectors/v1/` regenerated for Draft Revision 4 with the pinned generator environment (output for
unchanged cases is byte-identical; the generator reproduced the committed Revision 3 corpus exactly before
the change): envelope cases 105 → 106 (`env-predefer-R-not-on-curve`, PAIRING_DEFERRED), CDDL instances
294 → 296; `text-exterior-whitespace` and `text-exterior-whitespace-256` changed from implementation-defined
to `accept` with the required decoded bytes; `spec` metadata now "PROTOCOL_V1.md Draft Revision 4".
`verify_fixtures.py`: 415 checks, 17 unknown-relationship cases re-derived from §8.2.1, 0 failures.
`generated/kotlin` and `generated/python` regenerated (revision label; Python's exterior-whitespace case is
now `accept`).

## Revision 3 corpus

`test-vectors/v1/` regenerated for Draft Revision 3 (procedure in `test-vectors/generator/README.md`):
envelope cases 95 → 105 (`env-predefer-*`), text cases 27 → 28 (`text-exterior-whitespace-257` now
`reject`; `text-exterior-whitespace-256` added), CDDL instances 274 → 294. Artifact cases (124),
sequences (11) and `key-validation.json` are unchanged in content.
