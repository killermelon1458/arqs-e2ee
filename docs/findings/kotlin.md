# Kotlin/JVM workstream findings

Format per IMPLEMENTATION_PLAN.md "Audit resolution and baseline tracking". IDs `K-nn`.
Class: **impl** = implementation/provider issue handled in code; **spec** = normative-spec
ambiguity/defect needing lead/user review (PROTOCOL_V1.md is not edited by this workstream).
Spec revision affected: V1 draft revision 2 unless stated.

| ID | Sev | Class | Summary | Status |
|---|---|---|---|---|
| K-01 | high | impl | Tink and BC X25519 silently mask bit 255 and reduce u ≥ p | resolved (exact prevalidation) |
| K-02 | high | impl | BouncyCastle 1.87 Ed25519 verify is cofactored | resolved (not used for verification) |
| K-03 | medium | impl | Tink Ed25519 verify accepts small-order A/R | resolved (exact prechecks) |
| K-04 | medium | impl | Tink provider selection differs JVM vs Android (Conscrypt) | resolved for Ed25519; HPKE covered by prevalidation; JVM run with Conscrypt done (K-16); on-device run pending |
| K-05 | low | spec | §4.3 exterior-whitespace bound wording ambiguous | open (Kotlin enforces the stricter reading) |
| K-06 | low | spec | §6.1 behaviour between rollback detection and acknowledgment unspecified | open (Kotlin blocks create/complete until acknowledged) |
| K-07 | low | spec | §6.4 replacement: may the named old relationship belong to a different peer identity? | open (Kotlin: yes, any ACTIVE relationship) |
| K-08 | low | spec | `open` may persist invitation EXPIRED / clock state (§6.1) while §9 forbids acceptance mutation | open (clarify wording) |
| K-09 | low | spec | PAIRING_DEFERRED tombstone check keyed by relationship ID only | resolved (draft Rev 3 §8.2.1 item 8) |
| K-10 | low | spec | INTEROP_CLI.md leaves several outputs/exit codes unspecified | resolved (INTEROP_CLI rev 2; Kotlin CLI conforms) |
| K-11 | low | spec | Fixture format not yet shared; Kotlin uses provisional `arqs-e2ee-fixtures/kotlin-1` | resolved (SCHEMA.md adopted; kotlin-1 format removed) |
| K-12 | medium | impl | Detected local-state rollback not implemented; Android not executed | accepted-limitation (V1 makes no rollback promise) / pending phase |
| K-13 | medium | impl | Ed25519 identity-key import did not itself check that A decodes (x exists) | resolved (provider decoder probe) |
| K-14 | low | corpus | 7 `complete-pairing` cases need local state but lack `rejected_by` | open (corpus fix proposed) |
| K-15 | low | corpus | `hpke_sk_e` representation (raw vs clamped DeriveKeyPair output) not stated in SCHEMA.md | open (doc fix proposed) |
| K-16 | medium | impl | Conscrypt for OpenJDK has no XDH: Tink's Conscrypt X25519 path cannot run on the JVM | accepted (JVM evidence recorded; on-device check required) |
| K-17 | low | impl | Public API/behaviour changes this phase (enc category, clock acknowledgment result, deferral capacity in `open`) | documented |
| K-18 | low | spec | Pre-deferral R decodability (SPEC-18) | follows draft (not checked before deferral) |

## Entries

### K-01 — X25519 masking/reduction by providers (high, impl)
**Evidence:** `ProviderFeasibilityTest.x25519ProviderBehaviourMatrix` (docs/feasibility/kotlin.md §3):
Tink `subtle.X25519` and BC return the same shared secret for u=9 and u=9|2^255, and for u=p+9 and u=9.
**Affected:** PROTOCOL_V1.md §5.1 (X25519), §8.1 step 1 (`enc`).
**Resolution:** `X25519Policy.isAcceptable` (exact length/bit-255/u<p/canonical low-order list) runs
before every provider use of a peer X25519 key or `enc`. No masking or reduction anywhere.

### K-02 — BouncyCastle Ed25519 is cofactored (high, impl)
**Evidence:** speccheck cases 4 and 5 accepted by `org.bouncycastle.math.ec.rfc8032.Ed25519.verify`
1.87 even with prechecks; the §5.1 policy (cofactorless) rejects them.
**Resolution:** BC is test-only. Verification uses Tink pure-Java `subtle.Ed25519Verify`.

### K-03 — Tink Ed25519 accepts small-order points (medium, impl)
**Evidence:** speccheck 0–2 and Wycheproof tc152–159 accepted by Tink without prechecks.
**Resolution:** `Ed25519Policy.precheck` (canonical y, x=0 sign bit, 8 canonical small-order
encodings, S < L). With it: 0 mismatches on 12 speccheck + 210 Wycheproof cases.

### K-04 — Platform-dependent provider paths in Tink (medium, impl)
**Evidence:** Tink source 1.24.0: `Ed25519Verify.create` and `X25519HpkeKem` prefer Conscrypt when
installed (always on Android), pure Java otherwise.
**Resolution:** Ed25519 pinned to `new Ed25519Verify(pk)` (always pure Java). HPKE accepted-input set
is fixed by prevalidation; primitive correctness on Android must be re-run in the e2ee-android phase.

### K-05 — exterior whitespace bound (low, spec)
**Evidence:** §4.3 "after bounding the raw input to 5,724 bytes (at most 256 bytes of exterior
whitespace)"; §10 "5,468 ASCII bytes excluding optionally trimmed exterior whitespace". It is unclear
whether a short artifact with, say, 300 whitespace bytes (raw < 5,724) must be accepted.
**Affected:** §4.3, §10. **Kotlin:** rejects if raw > 5,724 chars, OR trimmed whitespace > 256, OR
trimmed text > 5,468 (`ArtifactText.decode`). **Proposal:** state the three checks explicitly so the
Python implementation makes the same accept/reject decision.

### K-06 — state between clock-rollback detection and acknowledgment (low, spec)
**Evidence:** §6.1 says pending invitations are invalidated on rollback and that "after explicit local
acknowledgment of a corrected clock, a new high-water epoch may be established … then a new
invitation may be issued", but not whether creating an invitation before acknowledgment is forbidden.
**Kotlin:** persists `awaitingAcknowledgment`; `createInvitation`/`completePairing` fail with
CLOCK_UNRELIABLE until `acknowledgeClockCorrection()`, which retires remaining PENDING invitations
and starts epoch+1 at the current time. Also treats `isWallClockReliable()==false` as rollback.
**Proposal:** make "no invitation operation until acknowledgment" normative (or say it is optional).

### K-07 — replacement target (low, spec)
**Evidence:** §6.4 requires replacement approval naming "the exact old relationship" but not that it
must be with the same peer identity. Identity replacement (peer reinstall → new keys → new identity
ID) needs to name a relationship with a *different* peer ID.
**Kotlin:** any ACTIVE relationship may be named; if an ACTIVE relationship with the same peer
identity exists it must be the one named, otherwise PAIRING_CONFLICT (none named) / STATE_CHANGED
(other or stale one named). **Proposal:** confirm in §6.4.

### K-08 — mutations performed by `open` (low, spec)
**Evidence:** §9 "`open` … MUST NOT permanently mutate replay records or apply application data";
§6.1 "Evaluate expiry on every pending-state use and persist EXPIRED at first observation"; §8.2
deferral eligibility needs "PENDING, unexpired" invitations.
**Kotlin:** for an unknown relationship, `open` evaluates the clock (high-water update or rollback
handling) and persists newly observed EXPIRED invitations; it never touches replay or application
state. **Proposal:** add a sentence allowing this explicitly.

### K-09 — tombstone match for deferral (low, spec) — resolved by draft Rev 3 §8.2.1 item 8
**Evidence:** §8.2 "PAIRING_DEFERRED may be reported only if … no revoked tombstone matches". The only
unauthenticated key available is the inner relationship ID (the sender ID is unverified).
**Kotlin:** a relationship-ID match on a REVOKED record yields PERMANENT_REJECT/PEER_REVOKED; sender
identity IDs of revoked peers are not used. **Proposal:** state "matches the inner relationship ID".

### K-10 — interop CLI details (low, project tooling)
Unspecified in INTEROP_CLI.md and chosen by Kotlin (see `kotlin/e2ee-cli/README.md`): output of
`cancel-invitation`/`revoke`; enum spelling of `peers.state/role`; exit code for TRANSIENT `open`
(1) and PAIRING_DEFERRED (2); IDs printed for DUPLICATE and MESSAGE_ID_CONFLICT; whether `inspect`
rejects self-pairing (Kotlin: no); that the CLI does not take custody of deferred envelopes; whether
`verify-vectors` needs `--store`. Proposed: the lead fixes these in INTEROP_CLI.md.

### K-11 — fixture format (low, project tooling)
Kotlin publishes `kotlin/e2ee-cli/fixtures/v1/kotlin-core.json` in provisional format
`arqs-e2ee-fixtures/kotlin-1` (documented in `kotlin/e2ee-cli/README.md`), reproducible from
`Fixtures.generate()` (Tink 1.24.0 deterministic Ed25519, BouncyCastle 1.87 deterministic HPKE from
fixed `ikmE`). `verify-vectors` passes 89 checks (46 positive derivation checks + 43 negative vectors); the
production engine opens all fixture envelopes and rejects all negatives
(`FixtureAndVectorTest`). Lead to choose the shared `test-vectors/v1/` schema.

### K-12 — limitations (medium, impl)
Detection of arbitrary malicious local-state rollback is not implemented (V1 explicitly does not
promise it); corrupt state files, swapped identity records and confirmed key loss are detected
(IDENTITY_UNAVAILABLE, never key regeneration). Android (Conscrypt HPKE path, minSdk 26, R8) and the
Keystore adapter are not yet executed (later `e2ee-android` phase).

### K-13 — Ed25519 A decodability at identity import (medium, impl)
**Evidence:** `Ed25519Policy.isAcceptablePoint` (phase 2a) checked length, y < p, the x = 0 sign
bit and the 8 small-order encodings but left "a valid x exists" to the provider at verification
time. Pairing artifacts were still rejected (their self-signature can never verify under an
undecodable A), but the §5.1 identity-key predicate itself would accept
`key-validation.json#ed25519-pk-not-on-curve` (identified by review against the corpus before the
first corpus run; not separately executed in the old state).
**Resolution:** `Ed25519Policy.decodesByProvider` asks Tink's pure-Java RFC 8032 decoder (the same
code that decodes A in every verification; `internal.Ed25519.verify` decodes its key argument and
throws iff no x exists) — no curve arithmetic in this library. Used for A at import and for A and R
in full verification. `KeyValidationCorpusTest` checks all 51 public-key entries through the
predicate and through `inspectBytes` (reject entries fail with INVALID_KEY before the signature).
Tink internal API pinned at 1.24.0; a Tink upgrade must rerun the corpus.

### K-14 — corpus: local-state response cases without `rejected_by` (low, corpus)
**Evidence:** SCHEMA.md: without `expected.rejected_by` "the input must also fail strict
inspection". INTEROP_CLI rev 2: `inspect` performs strict parsing, signature and context checks;
"self-pairing, key-reuse and local-state checks are enforced by accept/complete". These
`negative-artifacts.json` cases (`operation: complete-pairing`, `stage: pairing`) are well-formed,
correctly signed responses whose defect is only detectable against A's pending invitation or local
keys, yet have no `rejected_by`: `resp-wrong-invitation-hash`, `resp-wrong-invitation-id`,
`resp-hash-of-text`, `resp-hash-of-payload`, `resp-hash-of-untagged`, `resp-self-pairing`,
`resp-reuses-initiator-x25519`. (`inv-self-pairing` and the `*-equals-receiver` invitation cases do
carry `rejected_by: ["accept-invitation"]`, so the corpus is internally inconsistent.) Kotlin's
`complete` rejects all seven (normative `expected.result` matches); only the read-only inspection
side check differs.
**Kotlin:** verify-vectors reports these as `notes`, not failures, for `stage: pairing` only; every
other stage still fails if inspection accepts. A related verifier bug was fixed: the side check now
requires the artifact kind of the operation (`resp-is-the-invitation` is a valid *invitation*, so
kind-agnostic inspection accepted it).
**Proposal:** add `rejected_by: ["complete-pairing"]` to the seven cases.

### K-15 — `hpke_sk_e` representation (low, corpus documentation)
**Evidence:** The first corpus run failed 8 `valid.json` checks: BouncyCastle 1.87
`HPKE.serializePrivateKey(deriveKeyPair(ikmE).private)` returns the *clamped* scalar, the corpus holds
the raw RFC 9180 §7.1.3 DeriveKeyPair output (as in the RFC 9180 Appendix A vectors), e.g.
`f1fb…696f` vs `f0fb…696f`. Both denote the same X25519 key; `enc`, `ct` and pkE matched.
**Kotlin:** test tooling now computes the raw LabeledExpand output itself (HMAC-SHA256, test-only)
and cross-checks pkE against BouncyCastle; all 972 spec checks pass. **Proposal:** SCHEMA.md should
say "`hpke_sk_e` = raw DeriveKeyPair `sk` (unclamped)".

### K-16 — Conscrypt X25519 path on the JVM (medium, impl)
**Evidence:** `ConscryptProviderPathTest` (test-only `org.conscrypt:conscrypt-openjdk-uber:2.5.2`,
installed as JCA provider #1 as on Android): Tink's `ConscryptUtil.providerOrNull()` finds
Conscrypt, but `X25519Conscrypt.create()` fails with
`NoSuchAlgorithmException: no such algorithm: XDH for provider Conscrypt`, so Tink's
`X25519HpkeKem` falls back to pure-Java X25519. AES-GCM does come from Conscrypt. With this
configuration the full spec corpus (972 checks, including all X25519 low-order/non-canonical `enc`
envelopes and all key-validation entries) and the Kotlin corpus pass.
**Consequence:** the Conscrypt XDH code path (what Android runs) cannot be exercised on the JVM;
our `enc`/identity prevalidation is provider-independent (K-01), but primitive correctness and
all-zero-DH rejection on Conscrypt must be checked on-device (e2ee-android instrumented tests running
the same `SchemaVectors` corpus).

### K-17 — API/behaviour changes in this phase (low, impl)
No change to the `SecurityStore`/`StoreTransaction`/`KeyProtector` interfaces or records.
* `E2ee.acknowledgeClockCorrection()` now returns `Int` (invitations retired by the call) instead of
  `Unit` (source-compatible for Kotlin/Java callers that ignore it; binary change for Java). It
  retires PENDING invitations only if a rollback was detected and not yet acknowledged or the clock
  is still below the high-water mark; previously it retired every PENDING invitation.
* `open` returns category INVALID_KEY (was DECRYPTION_FAILED) when `enc` fails §5.1, so prevalidation
  is distinguishable from AEAD failure (outcome unchanged: PERMANENT_REJECT).
* `open` applies the draft Rev 3 §8.2.1 rule: signature-encoding checks before deferral, and
  deferral capacity (count/bytes/markers via `DeferredEnvelopes`) — exhausted quota → LIMIT_EXCEEDED,
  terminal marker or entry whose invitations all ended → UNKNOWN_PEER. `open` may therefore sweep
  expired deferral records (in addition to K-08's invitation/clock writes).
* New `WireCodec.isAcceptableEd25519SignatureEncoding`; `isAcceptableEd25519Point` now includes
  decodability (K-13).

### K-18 — pre-deferral R decodability (low, spec; FINDINGS SPEC-18)
Draft Rev 3 §8.2.1 item 7 lists byte/integer checks of R only. Kotlin follows the draft: a canonical,
non-small-order R that does not decode is PAIRING_DEFERRED and is rejected (INVALID_SIGNATURE) by the
full rerun after pairing (`PreDeferralTest.undecodableCanonicalRAndWrongSignatureAreDeferredThenRejectedByFullRerun`).
If SPEC-18 is approved the other way, `Ed25519Policy.isAcceptableSignatureEncoding` needs only a
`decodesByProvider(R)` call (provider decoder, no curve math).

