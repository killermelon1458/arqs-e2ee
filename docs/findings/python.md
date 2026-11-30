# Findings — independent Python workstream (`ws/python`)

Clean-room implementation from PROTOCOL_V1.md / IMPLEMENTATION_PLAN.md / ARQS_INTEGRATION.md /
INTEROP_CLI.md (V1 Revision 2) only. No Kotlin code, `spec/` worktree or other branch was read.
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
| PY-F05 | low | spec | §5.1 "x must exist" for a pairing identity's A cannot be checked without a provider decode | decided |
| PY-F06 | medium | spec | Clock-rollback recovery semantics underspecified | decided, review requested |
| PY-F07 | low | spec | Categories for self-pairing, approval mismatch, clock failure etc. not in the suggested list | decided |
| PY-F08 | medium | spec | Deferral GC vs CONSUMED invitations; deadline vs invitation expiry | decided, review requested |
| PY-F09 | low | spec | Responder/initiator exact retry: re-approval and `--replace` on retry | decided |
| PY-F10 | low | tool | No working CDDL validator available; pycddl/cddl-rs defects | open (gate) |
| PY-F11 | low | impl | `initialize` could create an identity over orphaned trust state (found by test) | resolved |
| PY-F12 | low | spec | §4.3 exterior-whitespace bound: total vs per side | decided |
| PY-F13 | low | spec | Revoke of an already-REVOKED relationship | decided |
| PY-F14 | info | spec | "Locally detected" message-ID collision on send is undetectable without a sent-ID ledger | decided |
| PY-F15 | low | spec | MESSAGE_ID_CONFLICT "record diagnostic" | decided |
| PY-F16 | low | spec | Does `inspect` enforce context equality / self-pairing? | decided |
| PY-F17 | info | tool | INTEROP_CLI details left open (error JSON, deferral custody in `open`, `--store` position, empty dir) | open (lead reconcile) |
| PY-F18 | low | impl | Private-key memory cannot be zeroized in CPython; SQLite keys unprotected without a protector | accepted limitation |
| PY-F19 | low | spec | Key-reuse check scope ("distinct known peer identities") | decided |
| PY-F20 | info | impl | Responder collision index cannot be exercised with real artifacts using deterministic signers | accepted (test models it) |
| PY-F21 | info | impl | Python 3.10/3.11/3.13 untested; hypothesis 6.170.15 needs ≥ 3.11 | open |
| PY-F22 | low | spec | Monotonic evidence and test clock | decided |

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
