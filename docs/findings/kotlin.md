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
