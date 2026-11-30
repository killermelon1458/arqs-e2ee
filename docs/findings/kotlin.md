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
| K-04 | medium | impl | Tink provider selection differs JVM vs Android (Conscrypt) | resolved for Ed25519; HPKE covered by prevalidation; Android run pending |
| K-05 | low | spec | §4.3 exterior-whitespace bound wording ambiguous | open (Kotlin enforces the stricter reading) |
| K-06 | low | spec | §6.1 behaviour between rollback detection and acknowledgment unspecified | open (Kotlin blocks create/complete until acknowledged) |
| K-07 | low | spec | §6.4 replacement: may the named old relationship belong to a different peer identity? | open (Kotlin: yes, any ACTIVE relationship) |
| K-08 | low | spec | `open` may persist invitation EXPIRED / clock state (§6.1) while §9 forbids acceptance mutation | open (clarify wording) |
| K-09 | low | spec | PAIRING_DEFERRED tombstone check keyed by relationship ID only | open (clarify) |
| K-10 | low | spec | INTEROP_CLI.md leaves several outputs/exit codes unspecified | open (lead to reconcile; Kotlin choices in kotlin/e2ee-cli/README.md) |
| K-11 | low | spec | Fixture format not yet shared; Kotlin uses provisional `arqs-e2ee-fixtures/kotlin-1` | open (lead to reconcile) |
| K-12 | medium | impl | Detected local-state rollback not implemented; Android not executed | accepted-limitation (V1 makes no rollback promise) / pending phase |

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

### K-09 — tombstone match for deferral (low, spec)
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
