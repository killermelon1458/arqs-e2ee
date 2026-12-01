# Findings — independent Python workstream (`ws/python`)

Phase 1 (PY-F01..F22): clean-room implementation from PROTOCOL_V1.md / IMPLEMENTATION_PLAN.md /
ARQS_INTEGRATION.md / INTEROP_CLI.md (V1 Revision 2) only; no Kotlin code, `spec/` worktree or other
branch was read. Phase 2 (PY-F23+, after merge into main): the shared corpus `test-vectors/v1`,
INTEROP_CLI revision 2 and the Rev 3 draft §8.2.1 were consumed; kotlin/ was read but not ported.
Severity: critical / high / medium / low / info. Class: **spec** = normative-spec ambiguity or
defect; **impl** = implementation/provider matter; **tool** = tooling. Status: open (needs lead /
spec review), decided (routine non-normative decision taken and documented), resolved.

No critical or high finding. No wire-format deviation was introduced.

| ID | Sev | Class | Summary | Status |
|---|---|---|---|---|
| PY-F01 | info | impl | pyca/cryptography ≥ 47 ships native RFC 9180 HPKE meeting the exact suite; output is exactly `enc||ct`, AAD empty | resolved |
| PY-F02 | medium | impl | pyca X25519 import silently masks bit 255 (and would reduce u ≥ p) | resolved (pre-checks) |
| PY-F03 | medium | impl | pyca/OpenSSL Ed25519 verify does not meet §5.1 (accepts small-order A/R, noncanonical A) | resolved (libsodium + supplementary checks) |
| PY-F04 | medium | impl | libsodium `crypto_sign_ed25519_pk_to_curve25519` rejects mixed-order keys — unusable as a §5.1 validity check | resolved (not used) |
| PY-F05 | low | spec | §5.1 "x must exist" for a pairing identity's A cannot be checked without a provider decode | superseded by PY-F24 |
| PY-F06 | medium | spec | Clock-rollback recovery semantics underspecified | resolved ((a),(c) Rev 3 editorial; (b) Rev 4, code changed) |
| PY-F07 | low | spec | Categories for self-pairing, approval mismatch, clock failure etc. not in the suggested list | decided |
| PY-F08 | medium | spec | Deferral GC vs CONSUMED invitations; deadline vs invitation expiry | resolved (Rev 4 §8.2 rules 1–5; clock-failure handling changed) |
| PY-F09 | low | spec | Responder/initiator exact retry: re-approval and `--replace` on retry | decided |
| PY-F10 | low | tool | No working CDDL validator available; pycddl/cddl-rs defects | open (gate) |
| PY-F11 | low | impl | `initialize` could create an identity over orphaned trust state (found by test) | resolved |
| PY-F12 | low | spec | §4.3 exterior-whitespace bound: total vs per side | decided |
| PY-F13 | low | spec | Revoke of an already-REVOKED relationship | decided |
| PY-F14 | info | spec | "Locally detected" message-ID collision on send is undetectable without a sent-ID ledger | decided |
| PY-F15 | low | spec | MESSAGE_ID_CONFLICT "record diagnostic" | decided |
| PY-F16 | low | spec | Does `inspect` enforce context equality / self-pairing? | decided |
| PY-F17 | info | tool | INTEROP_CLI details left open (error JSON, deferral custody in `open`, `--store` position, empty dir) | resolved (INTEROP_CLI rev 2, see PY-F27) |
| PY-F18 | low | impl | Private-key memory cannot be zeroized in CPython; SQLite keys unprotected without a protector | accepted limitation |
| PY-F19 | low | spec | Key-reuse check scope ("distinct known peer identities") | decided |
| PY-F20 | info | impl | Responder collision index cannot be exercised with real artifacts using deterministic signers | accepted (test models it) |
| PY-F21 | info | impl | Python 3.10/3.11/3.13 untested; hypothesis 6.170.15 needs ≥ 3.11 | open |
| PY-F22 | low | spec | Monotonic evidence and test clock | decided |
| PY-F23 | low | corpus | 7 `complete-pairing` cases with `stage: pairing` lack `rejected_by`, although strict inspection cannot detect them | open (corpus fix proposed) |
| PY-F24 | medium | impl | Identity import did not check Ed25519 A decodability on its own (relied on self-signature); corpus entry `ed25519-pk-not-on-curve` exposed it | resolved |
| PY-F25 | low | spec | Pre-deferral: canonical R that does not decode (SPEC-18) | resolved (Rev 4: not a pre-deferral check; no code change) |
| PY-F26 | info | tool | verify-vectors' strict-inspection check must be operation-aware (artifact kind) | resolved |
| PY-F27 | info | impl | INTEROP_CLI rev 2 conformance changes (cancel non-idempotent, no custody in `open`, exit codes, relocatable stores) | resolved |
| PY-F28 | low | impl | Rev 3 §8.2.1 pre-deferral implementation; `open` checks capacity, `defer` passes rejections through | resolved |
| PY-F29 | low | spec | K-07: replacement may name an ACTIVE relationship with a different peer identity | approved and applied, Rev 4 (no code change) |
| PY-F30 | info | tool | Cross-tool checks of `generated/python`; harness name collision; Kotlin verify-vectors not yet SCHEMA-based | info |

## Entries

### PY-F01 — native HPKE in pyca/cryptography (info, impl, resolved)
Evidence: `docs/feasibility/python.md` §1; `tests/test_standards.py::test_rfc9180_*`,
`test_library_seal_is_enc_concat_ct_with_empty_aad_and_info_binding`. The published RFC 9180 vector
(mode 0, 0x0020/0x0001/0x0002) opens with the production provider at seq 0; pyhpke reproduces all
257 sequences and exports. The public API exposes `info` (maps to RFC 9180 `info`) and no AAD
parameter (empty AAD), which is exactly the profile. No deterministic-ephemeral hook exists in
production; fixtures use pyhpke in tooling only. Affected: §3, §8.

### PY-F02 — X25519 bit-255 masking (medium, impl, resolved)
Evidence: feasibility output `provider_imports_bit255_set: true`, `provider_masks_bit255: true`.
A provider-only implementation would accept a noncanonical identity key/`enc` that §5.1 requires
rejecting. Resolution: exact byte/integer pre-checks (`crypto.x25519_public_ok`) on identity keys
and on HPKE `enc` before any provider call, plus the fixed five canonical low-order encodings;
provider all-zero rejection verified for exchange, HPKE encap and decap. Wycheproof x25519 518/518
as expected. Note for the JVM side: check whether its provider masks too. Affected: §5.1, §8.1.

### PY-F03 — OpenSSL Ed25519 not strict enough (medium, impl, resolved)
Evidence: speccheck matrix `VVVVXXXXXXXV` vs expected `XXXVXXXXXXXX`; Wycheproof tc 152–159
(small-order A) accepted. Resolution: PyNaCl/libsodium 1.0.20 `crypto_sign_open` (matches exactly
by itself) plus supplementary non-arithmetic checks (canonical y < p, x=0 sign-bit encodings,
eight canonical small-order encodings, S < L) for defence in depth. Affected: §5.1.

### PY-F04 — libsodium pk→curve25519 subgroup check (medium, impl, resolved)
Evidence: `crypto_sign_ed25519_pk_to_curve25519` rejected all 22 Wycheproof MixedOrderPublicKey
keys (and the 8 small-order ones). §5.1 says the predicate "does not otherwise exclude mixed-order
points". Using that function as an identity validity check would silently diverge. Not used.
Cross-implementation hazard worth noting in the plan. Affected: §5.1.

### PY-F05 — decodability of A at pairing time (low, spec, decided)
§5.1 requires "a valid x must exist" for A "before trusting a pairing identity". Without curve
arithmetic, decodability is only observable through a provider operation. Decision: identity
parsing applies the exact byte checks; decodability (and the full predicate) is established by the
mandatory self-signature verification with libsodium, which every invitation/response undergoes
before any trust. Proposed spec note: "self-signature verification under §5.1 satisfies the A
decoding requirement for pairing identities."

### PY-F06 — clock rollback recovery (medium, spec, decided; review requested)
§6.1 leaves open: (a) whether, after a detected rollback, the identity remains blocked until an
explicit acknowledgment even when wall time later passes the mark; (b) how to classify a pending
invitation whose expiry is ≤ the high-water mark at rollback time; (c) whether non-pairing
operations (open/deferral) must evaluate the gate. Decisions: (a) a persistent `unreliable` flag
blocks invitation creation/completion (CLOCK_UNRELIABLE) until `acknowledge_clock_correction()`,
which retires any remaining PENDING (CANCELLED/clock-epoch) and starts a new epoch at the current
time; (b) EXPIRED if `expires_ms ≤ high_water` (expiry already provable), else CANCELLED with
reason `clock-rollback`; (c) yes — the unknown-relationship path of `open` and `defer` evaluate the
gate, so rollback also expires deferrals (§8.2 "expire affected deferrals rather than extending
them"). Also `report_clock_unreliable()` for application-detected unreliability. Tests:
`test_clock_rollback_before_observed_expiry_and_recovery`, `test_high_water_survives_restart`,
`test_deferral_clock_rollback_expires`, CLI `test_cli_test_clock_expiry_and_cancel`.
Proposed resolution: state (a)–(c) explicitly in §6.1.

**Resolution of (b) (Draft Revision 4, user-approved 2026-11-30): Kotlin's rule.** The high-water mark
may itself be a bogus future time, so it is not evidence of expiry. On clock failure (detected rollback
or `report_clock_unreliable()`) a PENDING invitation is EXPIRED only if monotonic time in the same boot
domain proves its lifetime elapsed; otherwise CANCELLED with the clock-failure reason
(`_retire_pending_for_clock_failure`). Regression tests `test_rollback_records_expired_only_with_monotonic_evidence`
and `test_report_clock_unreliable_uses_monotonic_evidence` fail on the Revision 3 code.

### PY-F07 — local error categories (low, spec, decided)
Added categories beyond the suggested list: INVALID_ENCODING, INVALID_KEY, SENDER_MISMATCH,
PAIRING_CANCELLED, UNKNOWN_INVITATION, APPROVAL_MISMATCH, CLOCK_UNRELIABLE, LIMIT_EXCEEDED,
IDENTITY_EXISTS, NOT_INITIALIZED, STATE_CORRUPT, KEY_UNAVAILABLE, INVALID_ARGUMENT. Self-pairing,
local-key reuse and cross-peer key reuse map to PAIRING_CONFLICT. Outcome mapping
(`errors.outcome_for`): STORAGE_FAILURE/KEY_UNAVAILABLE → TRANSIENT; IDENTITY_UNAVAILABLE/
STATE_CORRUPT/NOT_INITIALIZED → IDENTITY_UNAVAILABLE; everything else → PERMANENT_REJECT. The
plan says categories are implementation-defined; the cross-language harness should compare
`outcome` only (as INTEROP_CLI already states).

### PY-F08 — deferral bookkeeping corner cases (medium, spec, decided; review requested)
(1) "Retain terminal deferral markers … until its last pending invitation ends" combined with
"On pairing completion reprocess from the start before dropping entries for consumed
invitations": the first implementation dropped a live entry as soon as its only invitation became
CONSUMED, i.e. before reprocessing (caught by `test_pairing_deferral_then_completion`). Decision:
entries associated with a CONSUMED invitation are retained (until their residence deadline) until
`reprocess_deferred()` handles them; entries whose associated invitations are all
CANCELLED/EXPIRED are dropped (rejected); terminal markers are dropped once none of their
invitations is PENDING. (2) The spec does not say whether the deferral deadline is capped by the
associated invitations' expiry; decision: deadline = first receipt + residence, and the entry is
dropped as soon as no associated invitation is pending/consumed ("shortened when no eligible
pending invitation remains"). (3) An entry that is still unverifiable after reprocessing, and has
no remaining pending associated invitation, is rejected. (4) A hash match with different bytes is
rejected (collision-safe; cannot store). Proposed resolution: add (1)–(3) to §8.2.

**Resolution (Draft Revision 4, user-approved 2026-11-30).** (1)–(3) codified as §8.2 deferral
bookkeeping rules 1–5. Codifying them exposed one Python divergence: on a detected clock rollback
(`_clock_gate`, `report_clock_unreliable`) and when the clock went below an entry's first receipt
(`_gc_deferred`), Python marked *every* deferred entry terminal, including entries tied to a CONSUMED
invitation awaiting reprocess, contradicting rule 2. Now only entries that depend on a PENDING invitation
are expired (`_expire_deferrals_for_clock_failure`), as Kotlin already did. Tests (`test_replay_deferral.py`):
`test_clock_rollback_keeps_entries_awaiting_reprocess` (fails on the Revision 3 code),
`test_still_unverifiable_after_reprocess_rejected_despite_unrelated_invitation`,
`test_entry_kept_while_own_invitation_pending_with_original_deadline`,
`test_transient_reprocess_preserves_ciphertext_until_deadline`.

### PY-F09 — exact retries (low, spec, decided)
Responder table: "Exact invitation retried with user action and relationship ACTIVE → return exact
stored response". Decision: the retry still requires the approval ID to equal the initiator
identity (models "with user action"); a `replace` argument on retry is ignored (no state change).
Initiator CONSUMED + exact response + ACTIVE → idempotent result (approval also re-checked).

### PY-F10 — CDDL machine validation (low, tool, open gate)
Appendix A requires machine validation before freeze. Only pycddl 0.6.4 (cddl-rs 0.9.5) was
available (no Ruby `cddl` tool installed). Defects observed: lexer rejects the empty literal `h''`
(valid per RFC 8610 ABNF); a byte-string literal value (`protected = h'a10132'`) panics the
validator; `.cbor` is applied to the wrong array element; `.regexp` is evaluated as an unanchored
search (RFC 8610 specifies implicitly anchored XSD regexps; `"-bad"` and 129-char contexts were
accepted). `tools/cddl_check.py` runs a documented degraded mode (substitutes `bstr .size 0`,
`bstr .size 3`, plain `bstr` for `.cbor`, anchored regexp; embedded payloads validated against
their own entry points): 43/43 checks pass (all entry points on generated fixtures plus structural
negatives). The grammar parsed after the `h''` substitution. Full validation with the reference
Ruby tool remains outstanding. Not a spec defect.

### PY-F11 — orphaned state on initialize (low, impl, resolved)
`E2EE.initialize` originally refused only when an identity row existed; with the identity row
deleted but trust state present it would create a fresh identity (§11.1: missing/corrupt state is
not permission to generate keys). Fixed: initialize and load both report STATE_CORRUPT when any
security state exists without an identity. Test: `test_corruption_never_regenerates`.

### PY-F12 — exterior whitespace bound (low, spec, decided)
§4.3 "at most 256 bytes of exterior whitespace" — decided as the total of leading + trailing
whitespace, with the raw input bounded to 5,724 bytes before any processing, then the trimmed
text to 5,468. Test: `test_text_size_limits`.

### PY-F13 — revoking a revoked relationship (low, spec, decided)
The relationship table rejects "retry, replay or any reactivation attempt" on REVOKED. A second
explicit revoke is not a reactivation; decision: idempotent success with no state change. Unknown
relationship → UNKNOWN_PEER.

### PY-F14 — message-ID collision on send (info, spec, decided)
§5.2 "Handle a locally detected random-ID collision by generating a new ID before publication".
The core keeps no outbox (§11.1), so it has no record of previously sent IDs; detection is the
application's (outbox) responsibility. 128-bit IDs from `os.urandom`. Documented in README.

### PY-F15 — conflict diagnostic (low, spec, decided)
§9 "MESSAGE_ID_CONFLICT; reject and record diagnostic": a per-relationship counter
(`replay_conflict`) is incremented in the same transaction; no payload or unverified data stored.

### PY-F16 — inspect scope (low, spec, decided)
`inspect` = strict parse + §5.1 key checks + self-signature + exact context equality (§6.1 says B
checks context equality); self-pairing and approval are enforced by accept/complete. Inspect is
read-only (test compares full store dumps before/after).

### PY-F17 — interop CLI details (info, tool, open — lead to reconcile)
Decisions: `--store` accepted before or after the subcommand; `init` accepts a missing or empty
directory, builds the store in a sibling temp dir and renames atomically; a `TEST-ONLY-INSECURE`
marker plus `state.sqlite3`. Non-`open`/`inspect` protocol rejections print
`{"outcome":…,"category":…}` and exit 2; storage/corruption/usage → exit 1 with a message on
stderr. `open` on PAIRING_DEFERRED records bounded custody (so quota exhaustion can turn the
printed outcome into PERMANENT_REJECT) and a later `open` of the same file after pairing accepts
it and releases custody. `open` omits ID fields when not authenticated; `category` is `null` for
ACCEPTED/DUPLICATE. `verify-vectors` reads the Python fixture format (python/README.md).
`ARQS_E2EE_TEST_NOW_EPOCH_MS` provides wall time only (no monotonic evidence).

### PY-F18 — key material at rest and in memory (low, impl, accepted limitation)
CPython cannot reliably zeroize `bytes`; private keys live in provider objects/bytes during use.
Mitigations: redacted `repr`, pickling blocked, no secrets in exceptions/logs (tested). The SQLite
store requires an explicitly chosen `KeyProtector`; `InsecurePlaintextKeys` stores keys
UNPROTECTED (recorded in the DB; reopening with another protector is refused).
`AesGcmKeyProtector` wraps keys with AES-256-GCM under an application-supplied wrapping key
(fresh nonce, record label as AAD); the key-source integration (OS keyring/HSM) is the
application's.

### PY-F19 — key-reuse scope (low, spec, decided)
"Reject reuse of either key across distinct known peer identities": checked against every
relationship record (ACTIVE or REVOKED tombstone) of the current local identity, and against both
local public keys (also cross-type). Records of retired identities (after reset) are not consulted.

### PY-F20 — collision-index test limitation (info, impl)
With deterministic Ed25519 signers, two distinct valid artifacts with identical
(initiator, context, invitation_id) cannot be produced without a randomized-nonce signer. The test
models the case by rewriting a stored invitation hash; the code path is exercised.

### PY-F21 — runtime coverage (info, impl, open)
Only CPython 3.12.3 on Linux x86_64 executed. `requires-python >= 3.10` (pyhpke/pytest floor) is
untested on 3.10/3.11/3.13; hypothesis 6.170.15 requires ≥ 3.11 (test-only).

### PY-F22 — monotonic evidence (low, spec, decided)
Monotonic domain = Linux `boot_id`; values compared only within the same domain; elapsed ≥
lifetime is sufficient for expiry. `CLOCK_MONOTONIC` excludes suspend time, so it can only make
expiry later than wall time, never earlier (wall time still governs).

### PY-F23 — corpus: missing `rejected_by` on local-state completion cases (low, corpus, open)
SCHEMA.md: without `expected.rejected_by` "the input must also fail strict inspection". Seven
`negative-artifacts.json` `complete-pairing` cases with `stage: "pairing"` have no `rejected_by`:
`resp-wrong-invitation-hash`, `resp-wrong-invitation-id`, `resp-hash-of-text`, `resp-hash-of-payload`,
`resp-hash-of-untagged`, `resp-self-pairing`, `resp-reuses-initiator-x25519`. Each is a well-formed,
validly self-signed response in the right context; only the initiator's local state (pending
invitation hash, own keys) reveals the defect, and INTEROP_CLI rev 2 says `inspect` MAY (not must)
report self-pairing/key reuse. The analogous `accept-invitation` cases (`inv-self-pairing`,
`inv-id-*-equals-receiver`) do carry `rejected_by: ["accept-invitation"]`. Python's `complete`
rejects all seven (normative `result` matches). Verifier handling: for `stage: pairing` cases without
`rejected_by`, an accepting strict inspection is reported in `notes`, not as a failure (the normative
`result` is still enforced; the inspection requirement stays enforced for every other stage).
Proposed fix: add `"rejected_by": ["complete-pairing"]` to those seven cases.

### PY-F24 — Ed25519 A decodability at identity import (medium, impl, resolved)
Evidence: running `test-vectors/v1/key-validation.json` through the identity-import path
(`wire.Identity.validate`) failed exactly one entry, `ed25519-pk-not-on-curve` (canonical y, not small
order, no x): the phase-1 predicate was byte-only (PY-F05) and relied on the mandatory self-signature
verification (libsodium decodes A) to reject such keys. Artifacts were therefore never accepted with
such a key (every artifact corpus case passed before the fix), but the import predicate itself was
weaker than §5.1. Fix: `crypto.ed25519_decodes` uses libsodium `crypto_core_ed25519_add(A, B)`, which
decodes with `ge25519_frombytes` + on-curve check and — unlike `crypto_core_ed25519_is_valid_point`
and `crypto_sign_ed25519_pk_to_curve25519` (PY-F04) — imposes no prime-order-subgroup restriction, so
mixed-order keys stay accepted. `check_ed25519_public` = byte checks AND decoding. Import fails if
the libsodium build lacks `crypto_core_ed25519`. Verified: all 51 ed25519_public, 44 signature,
518 Wycheproof x25519, 210 Wycheproof ed25519 and 12 speccheck entries (`tests/test_key_validation.py`).

### PY-F25 — canonical but undecodable R before deferral (low, spec, decided)
§8.2.1 item 7 lists byte/integer checks for R (y < p, sign bit with x = 0, small order). Whether a
canonical R with no valid x must also be rejected before deferral was SPEC-18, resolved in Draft
Revision 4: it is not a pre-deferral check (corpus `env-predefer-R-not-on-curve`).
Python briefly rejected it (decoding needs no sender key), then followed the lead's instruction and
the draft: `crypto.ed25519_signature_encoding_ok` checks length, S < L, canonical y, x=0 sign bit and
the small-order encodings only; such input is PAIRING_DEFERRED and rejected (INVALID_SIGNATURE) by
the full §8.1 rerun after pairing (`tests/test_predeferral.py::test_canonical_R_not_on_curve_is_deferred_then_rejected`,
generated case `pd-sig-R-not-on-curve`). Changing this later is a one-line switch to
`ed25519_public_ok(R)`.

### PY-F26 — operation-aware strict inspection in verify-vectors (info, tool, resolved)
First run of the new verifier against the spec corpus: 1 failure, `resp-is-the-invitation:inspect-rejects`
(the valid invitation offered to `complete-pairing`). `E2EE.inspect_artifact` is kind-agnostic (the
CLI `inspect` reports `kind`), so the verifier now treats a wrong artifact kind for the operation as a
failed strict inspection. Verifier bug, not an engine or corpus defect (`complete` always rejected it).

### PY-F27 — INTEROP_CLI revision 2 conformance (info, impl, resolved)
`--store` before (or after) the subcommand; `verify-vectors` needs no store and emits
`{"passed","failed","files","skipped","failures"}` (+ informative `category_hint_mismatches`, `notes`),
exit 0 iff failed = 0 and ≥ 1 recognised file, else 2 (1 for a non-directory). `open`: no custody
(the CLI no longer calls `defer`/`release_deferred`), exit 0/2/1 per outcome table, `category` null for
ACCEPTED/DUPLICATE, IDs iff verified under the pinned key. `cancel-invitation` of a non-PENDING
invitation now fails (exit 2, `PAIRING_CANCELLED` / `PAIRING_EXPIRED` / `PAIRING_ALREADY_USED`); this
changed the library too (`E2EE.cancel_invitation` was idempotent for CANCELLED). New
`acknowledge-clock` → `{"ok":true,"retired_invitations":N}` (`acknowledge_clock_correction()` now returns
N). Non-`open` TRANSIENT failures exit 1. Stores: every opened `SqliteStore` is closed before exit, so
SQLite checkpoints and removes `-wal`/`-shm`; the directory holds only `TEST-ONLY-INSECURE` and
`state.sqlite3`, contains no absolute paths, and a copy is an independent equivalent store (tested).
Categories: structural envelope/inner-message failures are now `INVALID_ARTIFACT` (suggested name)
instead of the local `INVALID_ENCODING` (remaining category-hint differences in the corpus run: 5,
all multiply-invalid or local names, e.g. SENDER_MISMATCH, UNKNOWN_INVITATION).

### PY-F28 — Rev 3 pre-deferral rule (low, impl, resolved)
`E2EE.open` now runs, for an inner relationship ID with no relationship record (ACTIVE or tombstone):
key-independent signature checks (64 bytes, S < L, R canonical, R not small order) and then, in one
store transaction, the eligible-invitation evaluation (clock gate, expiry sweep) and deferral
capacity (count/bytes including markers, or this exact ciphertext already in live custody; a terminal
marker for it → PAIRING_EXPIRED). Earlier steps already covered size/canonical envelope, version/
profile/recipient, strict `enc` + HPKE, canonical COSE/inner message, context/recipient/profile,
ID lengths and payload limit. A relationship-ID match with a REVOKED record is PEER_REVOKED; the inner
sender ID is never used to reject. Phase-1 gaps closed: S/R checks were only done at verification
(i.e. never for unknown relationships) and capacity only in `defer`. `defer()` re-checks atomically
and now returns an unverified non-deferred `OpenResult` unchanged instead of raising. `open` may
garbage-collect expired deferral entries (a security-state mutation alongside the §6.1 expiry
persistence already noted in K-08). `reprocess_deferred()` reruns full `open`. Tests:
`tests/test_predeferral.py` (25), spec corpus `env-predefer-*` (10) and generated `pd-*` cases.

### PY-F29 — K-07 replacement target (low, spec, decided)
Python's `_resolve_replacement` (unchanged since phase 1) has the same semantics as Kotlin: the
`replace` argument may name any ACTIVE relationship of the local identity, including one with a
different peer identity (identity replacement after a peer reinstall changes the identity ID). If an
ACTIVE relationship with the same peer identity exists it must be exactly the one named; otherwise
APPROVAL_MISMATCH (Kotlin: STATE_CHANGED). With no `replace` and an ACTIVE same-peer relationship →
PAIRING_CONFLICT. Naming a REVOKED/unknown relationship → APPROVAL_MISMATCH. The named relationship is
revoked atomically with the new one's creation. Proposed: confirm in §6.4.
**Resolution (Rev 4, user-approved 2026-11-30):** confirmed in §6.4 "Explicit relationship replacement".
No code change; regression tests `tests/test_replacement.py` (11).

### PY-F30 — cross-tool observations (info, tool)
(1) `test-vectors/generator/verify_fixtures.py` (spec's independent cbor2/OpenSSL re-derivation and JSON
Schema validation), run via import with `V1` pointed at a copy of `generated/python` plus
`fixtures.schema.json`: all 178 schema/re-derivation checks pass; its final assertion
(`env-enc-high-bit` hazard reproduced) is specific to the spec corpus and not applicable.
(2) `interop/harness.py` with identical `--a-name`/`--b-name` aborts (`FileExistsError`, per-direction
work dirs collide); use distinct names. (3) Kotlin CLI (`installDist --offline`, 2026-11-30): the
Kotlin↔Python harness passes 39/40; the one failure is Kotlin's own `verify-vectors`, which still reads
its provisional `arqs-e2ee-fixtures/kotlin-1` format (K-11). (4) A same-length `sed -i` edit within
the same second left a stale `__pycache__` .pyc (CPython mtime+size validation) during development;
re-runs were done after clearing caches.

## Adversarial review fixes (review/python 883f9b1, AI-assisted, findings PYR-F1..F8)

Regression tests: `python/tests/test_review_regressions.py` (the 9 review tests, renamed from
`test_review_adversarial.py`, plus 17 added) and `python/tests/_review_mp.py` (multi-process
helpers / stand-alone repro). All 23 non-guard tests fail on the pre-fix code.

### PY-F31 — PYR-F1: clock sampled outside the write lock (medium, impl, resolved)
Wall/monotonic time was sampled before `BEGIN IMMEDIATE` and compared with the high-water mark
after the lock, so concurrent operations committing out of order looked like a clock rollback
(all PENDING invitations CANCELLED, deferrals terminal, invite/complete blocked), remotely
triggerable with §8.2.1-passing unknown-relationship envelopes processed concurrently; a stale
sample could also let `complete_pairing` use a time older than another transaction's. Fix: every
write path samples via `E2EE._now_locked(t)` inside the transaction after the lock is held
(initialize, reset, acknowledge, create/cancel/list/complete invitation, accept_invitation,
deferral admission, defer, reprocess_deferred and its GC); the `create_invitation` expiry
overflow check moved inside too. Tests: the two review tests (threads with a preempting real
clock; 8 threads of attacker envelopes with SystemClock), a 4-process real-clock test mixing
receive-path admissions and invitation creation, a 6-thread pairing/invitation/open test, a spy
clock asserting the write lock is held at every sample, and the in-transaction overflow check.

### PY-F32 — PYR-F2: defer() trusted the caller's OpenResult (medium, impl, resolved)
`defer` admitted any envelope paired with a PAIRING_DEFERRED result, unbound to the bytes. Fix:
`defer(envelope, result=None)` reruns decryption, strict parsing, context/recipient and
signature-encoding checks from the bytes, then in ONE write transaction looks up the relationship
(REVOKED → PERMANENT_REJECT/PEER_REVOKED; ACTIVE → TRANSIENT, nothing stored, reopen), runs the
shared admission (`_admission_in_txn`: clock compare, expiry sweep, eligible invitations, GC,
dedup/terminal marker, capacity) and inserts. `result` is only a hint (verified → INVALID_ARGUMENT;
unverified non-deferred → passed through, nothing stored, as in PY-F28). Associated invitations are
now all PENDING invitations at admission (previously the intersection with the caller's set).

### PY-F33 — PYR-F3: bytes-like envelopes classified PERMANENT_REJECT (low, impl, resolved)
`open(bytearray)` returned PERMANENT_REJECT, making a carrier ACK and drop a valid message. Fix:
`open`/`defer` accept bytes/bytearray/memoryview (size bound on `nbytes` before copying); other
types raise `TypeError` instead of producing an outcome.

### PY-F34 — PYR-F4: write_inbox could end the acceptance transaction (medium, impl, resolved)
A callback issuing COMMIT (or `executescript`, which commits implicitly) committed its inbox row
without the replay row and released the lock, so a concurrent acceptance of the same message also
wrote the inbox. Fix: the replay row is inserted before the callback; the callback runs inside
SAVEPOINT `arqs_e2ee_inbox` with an SQLite authorizer that denies every transaction-control
statement and any operation on the library savepoint; afterwards the savepoint is RELEASEd and
`in_transaction` is asserted before COMMIT. Any violation → rollback, `AcceptResult(TRANSIENT,
STORAGE_FAILURE)`; an ordinary callback exception still rolls back and propagates. Contract
documented in `accept_verified` and README. Review tests F4/F4b adjusted only for the result
choice (TRANSIENT instead of an exception; F4b pre-creates its inbox table because executescript
is now refused); the at-most-once property is still asserted, plus a variants test (COMMIT, END,
ROLLBACK, BEGIN, RELEASE/ROLLBACK TO library savepoint, `conn.commit()`; own savepoints allowed).

### PY-F35 — PYR-F5: store files created 0644 (low, impl, resolved)
Fix: `SqliteStore(create=True)` pre-creates the database with `O_EXCL|O_NOFOLLOW`, mode 0600
(SQLite gives `-wal`/`-shm` the database's mode). On POSIX, opening refuses (INVALID_ARGUMENT) if
the database, `-wal` or `-shm` has any group/other permission bit. Decision: refuse rather than
warn or silently chmod. `test_durability::test_not_a_database_is_corrupt` now chmods its junk file
to 0600 so it still reaches the corruption check.

### PY-F36 — PYR-F6: retired private key survived reset in -wal / free pages (low, impl, resolved)
Fix: `PRAGMA secure_delete=ON` on every connection (store, application, in-memory) and
`PRAGMA wal_checkpoint(TRUNCATE)` after `reset_identity` commits (best effort: a concurrent reader
can delay truncation). Tests: old plaintext seed (InsecurePlaintextKeys) and old wrapped key blobs
(AesGcmKeyProtector) absent from every store file after reset. Filesystem free blocks, backups and
snapshots remain out of scope.

### PY-F37 — PYR-F7: InnerMessage repr exposed unverified plaintext (low, impl, resolved)
`wire.InnerMessage` byte fields `signed_bytes`, `payload_bytes`, `signature`,
`application_payload` are `field(repr=False)`.

### PY-F38 — PYR-F8: wrong wrapping key indistinguishable from tampering (low, impl, resolved)
Fix: `meta.key_check` = `KeyProtector.protect(constant, b"arqs-e2ee/key-check/v1")`, written by
`initialize` (and by `reset_identity` if missing). `load` verifies it first: failure → KEY_UNAVAILABLE
(TRANSIENT); if it passes, an identity-key unwrap failure stays STATE_CORRUPT. Stores without the
row (created before this change) keep the old behaviour until the next reset. Existing
`test_key_protector_selection_and_aes_gcm` now expects KEY_UNAVAILABLE for the wrong key.

### PY-F39 — lead R5: receive path advanced the clock mark (medium, impl, resolved)
Unauthenticated input (deferral admission in `open`/`defer`) advanced the high-water mark, so a
briefly-ahead clock plus any unknown-relationship envelope could ratchet the mark into the future
and block invite/complete. Fix: `_clock_gate(..., advance=False)` on the receive path: it still
compares (a time below the mark is a rollback, handled as before) but never advances; invitation
operations advance it. Spec Rev 3 already permits this. Tests: mark unchanged after open+defer
with a +1 h clock, invitations unaffected after correction; rollback below the mark still detected.

### PY-F40 — lead R7 / R6 (info, impl, checked)
R7: `reprocess_deferred` only retires an entry on PERMANENT_REJECT; TRANSIENT (and
IDENTITY_UNAVAILABLE) leave it untouched, and the GC does not depend on the outcome. Regression test
injects TRANSIENT on both the unknown-relationship (admission) and known-relationship paths and
checks the custody entries are unchanged, then reprocesses successfully. R6: `VerifiedMessage`
(slots, no `__dict__`, setattr/delattr refused, mint-token constructor, not picklable/copyable,
bytes fields) keeps a regression test; `object.__setattr__` on slots remains possible in CPython
(in-process code is trusted).

### PY-F41 — verification after the fixes (info)
2026-11-30: `pytest` 1316 passed (35-128 s depending on load; regression file 3 extra runs, all pass); `verify-vectors` spec corpus 1823/0, generated/python 384/0,
generated/kotlin 385/0; `gen_fixtures.py` output byte-identical (no diff); harness Python↔Python
40/40 and Kotlin↔Python 40/40 (Kotlin CLI `installDist --offline`; the PY-F30 verify-vectors
failure no longer occurs).
