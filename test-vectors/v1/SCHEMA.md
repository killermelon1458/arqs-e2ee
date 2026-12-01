# ARQS E2EE V1 fixture format (`test-vectors/v1/`)

> **ALL PRIVATE KEYS, SEEDS AND HPKE EPHEMERAL SECRETS IN THESE FILES ARE PUBLIC,
> TEST-ONLY VALUES** derived from fixed labels (`SHA-256("arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:" || label)`).
> Never load them outside tests. Deterministic ephemeral keys exist only in the
> generator; production APIs must not expose them.

Machine-readable schema: [`fixtures.schema.json`](fixtures.schema.json) (JSON Schema
2020-12). Generator: `test-vectors/generator/` (see its README). Specification:
`docs/PROTOCOL_V1.md` Draft Revision 5 (no wire change from Revision 2; `key-validation.json` still cites
Revision 2 §5.1, which is unchanged); `sN` in `spec_refs` means §N (`s8.2.1` = §8.2.1), `AppA/AppB` the appendices.
The schema identifier `arqs-e2ee-v1/fixtures/1` and every field name are unchanged.

## Conventions

- All binary values are **lowercase hex** without separators; `""` is the empty byte string.
- `*_cbor`, `signed_bytes`, `envelope`, `input_hex` hold exact wire bytes. Implementations
  must compare bytes, never re-encoded values.
- Every top-level document has `schema`, `notice` (the test-only warning), `spec` and
  `generator` (`command`, pinned tool `versions`).
- Identity roles: `A` initiator, `B` responder and default receiver, `C` third party,
  `M` unrelated signer that is never trusted. All share context `org.arqs.e2ee.test-vectors`.

## Files

| File | Content |
|---|---|
| `valid.json` | One complete valid set (below). |
| `negative-artifacts.json` | `cases` for `accept-invitation` (receiver B) and `complete-pairing` (receiver A). |
| `negative-text.json` | `cases` for `decode-artifact-text`; `base_artifact` names the valid artifact the text cases derive from. |
| `negative-envelopes.json` | `cases` for `open-envelope` (receiver B unless stated). Includes three positive references and size-boundary cases. Cases `env-predefer-*` (Revision 3) exercise the §8.2.1 pre-deferral validation for an unknown relationship ID while an invitation is pending: key-independent signature encoding (S ≥ L, small-order R, noncanonical R, sign bit with x = 0) → PERMANENT_REJECT; a well-encoded but wrong signature, or a canonical R that is not a curve point (Revision 4, SPEC-18) → PAIRING_DEFERRED; relationship ID equal to a tombstone → PERMANENT_REJECT; a revoked peer's sender ID with a fresh relationship ID → PAIRING_DEFERRED; inner payload over / at `receiver_limits.max_payload_bytes` → PERMANENT_REJECT / PAIRING_DEFERRED. |
| `sequences.json` | Multi-step stateful cases (replay, conflicts, retries, revocation). |
| `state-transitions.json` | Shared Revision 5 state-transition scenarios (replacement, key reuse, pairing races, clock rollback, deferral retention and clock, revocation) run by both implementations; see below. |
| `key-validation.json` | Profile-specific X25519 / Ed25519 acceptance corpus (§5.1) with Wycheproof/speccheck cross-reference. |
| `cddl-instances/` | Raw CBOR files + `index.json` (entry point, `expect_valid`) used by `spec/cddl/validate.py`. |

## `valid.json`

| Field | Meaning |
|---|---|
| `identities.<X>` | `x25519_private`, `ed25519_private_seed` (RFC 8032 32-byte seed), raw public keys, `identity_cbor` = C([1, x, ed]), `identity_hash_input` = C(["arqs-e2ee.identity", 1, identity]), `identity_id` = SHA-256 of it. |
| `invitation` | A's invitation: `invitation_id`, `payload_cbor` (typed array), `protected` (`a10132`), `unprotected` (`a0`), `external_aad` (`""`), `sig_structure`, `signature` (R‖S), `signed_bytes` (complete tagged COSE_Sign1, starts `d284`), `sha256`, `text` (`e2ee1:`…), `invitation_hash`. |
| `response` | B's response to it (same fields) plus `invitation_hash`, `response_hash`. |
| `relationship` | `hash_input` = C(["arqs-e2ee.relationship", 1, invitation_hash, response_hash]), `relationship_id`. |
| `relationship_2` | C invites, B responds (used by `B-two-relationships`). |
| `pending_invitations.B/C` | Invitations owned by B / C that are PENDING in the `*-pending` states. |
| `extra_artifacts.response_from_C` | A valid competing response from C to A's invitation. |
| `messages[]` | `m1` A→B, `m2` B→A (bytes 00..ff), `m3` A→B empty payload. |
| `extra_messages` | `m1_reencrypted` (same signed bytes, new HPKE ephemeral), `m1_conflict` (same message ID, other content), `m4_c_to_b_same_id`, `m5_64_bytes`, `m6_65_bytes`. |
| `framing_checks` | The non-cryptographic framing examples from IMPLEMENTATION_PLAN.md. |
| `states` | Prose definition of every named receiver state used by cases. |

Message fields: `relationship_id`, `message_id` (16 bytes), `application_payload`,
`inner_message_cbor` (= COSE payload = replay-digest input), `signed_message` (signed-object
fields as above), `outer_header_cbor`, `hpke_info` = C(["arqs-e2ee.hpke", outer_header]),
`hpke_aad` (`""`), `hpke_suite` (0/0x20/1/2), `hpke_ikm_e` (RFC 9180 DeriveKeyPair input),
`hpke_sk_e` (the raw 32-byte `sk` output of RFC 9180 DeriveKeyPair, **before** RFC 7748 clamping; a provider that serialises the clamped scalar yields a different but equivalent value — K-15)/`hpke_pk_e`, `enc`, `ct` (ciphertext‖tag), `enc_and_ct`, `envelope`
(= C([outer_header, enc‖ct])), `envelope_sha256`, `replay_key` (local identity, relationship,
sender, message ID) and `replay_digest`.

Decrypting `envelope` with the recipient's `x25519_private`, `info` and empty AAD yields
`signed_message.signed_bytes`. A deterministic-ephemeral HPKE implementation must reproduce
`enc` and `ct` from `hpke_ikm_e`; a randomized provider (e.g. Tink) checks decryption only.

## Case objects (`negative-*.json`)

| Field | Meaning |
|---|---|
| `id` | Stable identifier. |
| `operation` | `decode-artifact-text` (text → artifact bytes), `accept-invitation` (responder import + approval of the embedded identity), `complete-pairing` (initiator completion against `valid.invitation`), `open-envelope` (open + transactional acceptance). |
| `receiver`, `state` | Which identity processes the input and its precondition (see `valid.states`). |
| `input_hex` / `input_text` | Exact input. |
| `receiver_limits` | Optional local policy override, e.g. `{"max_payload_bytes": 64}` (envelope bound becomes 64 + 1,024). |
| `expected` | Either `{"outcome": ACCEPTED/DUPLICATE/PERMANENT_REJECT/PAIRING_DEFERRED/…}` (open-envelope; **normative**, §8.2) or `{"result": "reject"/"accept"/"implementation-defined"}`. |
| `expected.category_hint` | Suggested local category names (IMPLEMENTATION_PLAN). **Informative only**; precise category for multiply-invalid input is implementation-defined. |
| `expected.stage` | Earliest layer at which the defect is detectable (`text`, `size`, `structure`, `outer`, `hpke`, `inner`, `identity`, `crypto`, `signature`, `context`, `pairing`, `trust`). Informative. |
| `expected.rejected_by` | When present, only these operations are required to reject (e.g. context/self-pairing checks need local state, so a read-only `inspect` may succeed). Otherwise the input must also fail strict inspection. |
| `expected.allowed`, `if_accept_bytes_hex` | For `implementation-defined` results: permitted results. `if_accept_bytes_hex`: for `accept` or an accepted `implementation-defined` result, the required decoded artifact. Revision 4 has no `implementation-defined` text cases (exterior trimming is mandatory). |
| `defects`, `spec_refs`, `notes` | Labels, sections, rationale. |
| `signature_valid` | `true`: the signature verifies over the transmitted protected+payload bytes (the defect is elsewhere); `false`: it does not under V1 (it may under a lax verifier, see notes); `null`: no signature present/applicable. |
| `outer_cbor_canonical` | Whether the outermost CBOR item (artifact or envelope) round-trips under deterministic encoding. Defects inside the embedded payload/protected/plaintext bytes are not reflected here. |
| `hpke_plaintext_hex` | For envelopes: the plaintext that was sealed (debugging aid; for crafted low-order/high-bit `enc` cases it is what a *non-conformant* receiver would obtain). |
| `cddl`, `cddl_plaintext` | CDDL entry point, structural expectation and instance file. |

`accept` for `accept-invitation` means strict validation passes and approval of the
embedded identity ID proceeds. For `complete-pairing` the initiator approves the
response's responder identity ID. `inv-edge-mixed-order-A-valid` is a deliberate
**positive** edge case (mixed-order Ed25519 keys are not excluded by §5.1).

## Sequences (`sequences.json`)

`{id, state, description, steps[], spec_refs}`; each step has `operation`
(`open-envelope`, `accept-invitation`, `complete-pairing`, `revoke`), `receiver`,
`input_ref` (a JSON path into `valid.json`, e.g. `valid.messages[0].envelope`),
optional `approve` (path to the identity ID being approved) and `expected`.
Steps run in order against one persistent store initialised to `state`.

## State transitions (`state-transitions.json`)

Schema `arqs-e2ee-v1/state-transitions/1`. Unlike the other files it holds **no wire bytes or key
material**: actors are fresh identities created by each run, so the scenarios test state rules, not
encodings. Source: `test-vectors/generator/state_transitions.py`; runners: Kotlin
`StateTransitionFixturesTest`, Python `tests/test_state_transitions.py`.

`scenarios[]`: `{id, description, spec_refs, actors, config?, steps[]}`. `actors` are names or
`{name, require}`; `config.<actor>.deferral_residence_ms` overrides the 24 h default. Each step has
`op` and an optional `expect` (default: the operation succeeds). Expectations: `ok: false` with
`category` (accepted names, since category names are illustrative per §8.2), `outcome`, `stored`
(`new`/`existing` custody), `outcomes` (reprocess results, compared as a sorted list), `count`
(live deferral entries after a sweep), `states` (relationship alias → state), `active_count`, `state`
(invitation state).

| `op` | Parameters | Meaning |
|---|---|---|
| `invite` | `actor`, `as`, `lifetime_ms?` | create an invitation |
| `accept` | `actor`, `invitation`, `as` (response), `rel?`, `replace?` | responder accepts, approving the inviter (optionally replacing a relationship) |
| `complete` | `actor`, `response`, `rel?`, `replace?` | initiator completes, approving the identity in the response |
| `pair` | `initiator`, `responder`, `as` | invite + accept + complete |
| `craft-response` | `invitation`, `signing_key_of`, `encryption_key_of`, `key_type?` (`ed25519` uses that actor's Ed25519 public key as the X25519 key), `as` | validly self-signed response with chosen keys (key-reuse tests) |
| `forge-message` | `from`, `to`, `as` | validly encrypted and signed message for a never-established relationship ID |
| `seal` / `receive` | `actor`, `rel`/`message`, `as?`, `defer?` | seal; open + transactional acceptance, or custody of a deferred result |
| `reprocess` / `deferred` | `actor` | reprocess custody (verified entries accepted and released) / count live entries |
| `revoke`, `cancel`, `relationships`, `invitation` | `actor`, alias | state changes and queries |
| `clock-unreliable`, `clock-ack` | `actor` | report the wall clock unreliable / acknowledge the correction |
| `advance`, `wall`, `mono` | `ms`, `actors?` | move wall + monotonic, wall only, or monotonic only |
| `restart` | `actor`, `domain` (string or null) | new monotonic domain (reset), engine reloaded from its store |

## `key-validation.json`

Arrays `x25519_public`, `ed25519_public`, `ed25519_signature`, each entry with `id`,
`public` (and `message`, `signature` for signatures), `expected` (`accept`/`reject` under
§5.1), `reasons` (every violated rule), `properties`/`diagnostics` (decoding,
small/mixed order, cofactorless and cofactored equation results), `distinguishes`,
`references` (Wycheproof tcIds) and `provider_observations` (what pyca/cryptography/OpenSSL
and PyNaCl/libsodium did — informative, never used to derive `expected`).
`applies_to` states where each predicate is applied (identity import, HPKE `enc`,
every signature verification). `cross_reference` classifies every Wycheproof
x25519/ed25519 test and every ed25519-speccheck case under §5.1.
Expected values are computed by the test-only oracles in `test-vectors/generator/vecgen/`
from the §5.1 predicate (see `derivation`).

## Verifying

```sh
.venv/bin/python -I test-vectors/generator/verify_fixtures.py   # schema + independent re-derivation
python3 -I spec/cddl/validate.py                                 # CDDL instances, two tools
```
