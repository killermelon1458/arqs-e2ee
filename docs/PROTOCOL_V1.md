# ARQS E2EE Convention V1

**Document:** `PROTOCOL_V1.md`  
**Status:** Draft Revision 5 of the official project implementation baseline (supersedes revisions 2–4 once accepted); V1 feature scope frozen (see [SCOPE.md](SCOPE.md)); wire freeze and production release pending validation  
**Convention version:** 1  
**Encryption profile:** `hpke-ed25519.v1`  
**Revision:** 5 (draft; validation-refined)  
**Date:** 2026-12-01

### Revision 5 changelog (draft)

Revision 5 changes no wire format, derivation, cryptographic input, identifier, algorithm or pairing step. It applies the user-approved resolution (2026-12-01) of the last open Revision 4 review finding and records the V1 scope freeze.

| Change | Sections | Finding(s) | Kind |
|---|---|---|---|
| Deferral clock: each deferred entry records a monotonic anchor at first receipt; its residence ends on same-domain monotonic evidence or a usable wall clock reaching the deadline; an unusable wall clock is ignored; monotonic readings are never compared across restarts; with neither kind of evidence the entry is discarded (bounded recovery); ended entries never reactivate | §8.2 rules 1, 2, 4, 7; §8.2.1; §11.1 | KR4-02, PR4-07 | normative, user-approved (local bookkeeping only) |
| V1 feature scope frozen; library/application boundary stated | §1.1, [SCOPE.md](SCOPE.md) | — | editorial |

### Revision 4 changelog (draft)

Revision 4 changes no wire format, derivation, cryptographic input, identifier, algorithm or pairing step. It applies user-approved resolutions (2026-11-30) of findings left open in Revision 3; plain-language rationale in [PENDING_DECISIONS.md](PENDING_DECISIONS.md).

| Change | Sections | Finding(s) | Kind |
|---|---|---|---|
| Cross-peer key reuse: a known peer's signing key stays reserved in any relationship state; a known peer's encryption key blocks only while that peer has an ACTIVE relationship (a revoked squatter no longer blocks the key's owner); local keys always rejected | §6.4 | KR-R8 (K-26) | normative, user-approved |
| Curve-point decodability of R is not a pre-deferral check; it is decided by full verification after pairing | §8.2.1 | SPEC-18 (K-18, PY-F25) | normative, user-approved |
| Exterior-whitespace trimming of exactly ASCII SP, HT, CR, LF is mandatory (was MAY) | §4.3, §10 | SPEC-06 part b | normative, user-approved |
| On clock failure a PENDING invitation is recorded EXPIRED only when reliable evidence independent of the unreliable clock (and of the high-water mark) establishes expiry; otherwise CANCELLED with a clock-failure reason | §6.1, §6.4 | PY-F06 part b | normative, user-approved |
| Deferral bookkeeping: entries tied to a CONSUMED invitation are kept until complete reprocessing or their deadline; the deadline is first receipt + residence and is never extended; TRANSIENT reprocessing keeps the ciphertext; an entry still unverifiable after complete revalidation with no own PENDING invitation is rejected at once; clock uncertainty expires only deferrals that depend on a PENDING invitation | §8.2 | PY-F08 (1)–(3) | normative, user-approved |
| Explicit relationship replacement may designate a relationship with a different peer identity (device replacement, reinstall, identity loss); explicit designation only, full pairing, atomic revoke-and-create at local completion, failure leaves the old relationship ACTIVE, no transfer of security state | §6.4 | K-07 (PY-F29) | normative, user-approved |
| A new receipt of previously rejected ciphertext, after its terminal marker ends, may start a new deferral period under a later PENDING invitation; retries never extend deadlines; quotas apply | §8.2 rule 6 | Rev 4 review | normative, user-approved (states existing behaviour) |
| Cross-peer key reuse compares across key types (either key of the new identity against either key of a known identity) | §6.4 | Rev 4 review | normative, user-approved |
| Appendix A prose: floating-point and bignum encodings of integer fields are invalid under §4.1 even where a CDDL tool would match them (grammar unchanged) | Appendix A | SPEC-11 | editorial |
| Review clarifications (both implementations agree after fixes): candidate-only use of metadata in replacement designation; responder-side replacement irreversibility; retry result; rule 3 precedence and timing; rule 4 subject to rule 3; rule-5 decision against one committed state | §6.4, §8.2 | KR4-03, KR4-05, KR4-06, PR4-01, PR4-05, PR4-06 | editorial |

### Revision 3 changelog (draft)

Revision 3 changes no wire format, derivation, cryptographic input or identifier. Finding IDs refer to [FINDINGS.md](FINDINGS.md).

| Change | Sections | Finding(s) | Kind |
|---|---|---|---|
| Explicit pre-deferral validation sequence; failing any check is PERMANENT_REJECT; key-independent Ed25519 encoding checks before deferral; "matching revoked relationship" means inner relationship ID equals a tombstoned relationship ID (sender ID is not used); only unverified ciphertext and custody metadata retained; full §8.1 rerun after pairing | §8.1, §8.2, §8.2.1 | SPEC-03, K-09 | normative, user-approved |
| Receive-side application-payload limit applies to the inner `application_payload` (PERMANENT_REJECT), for known and unknown relationships | §8.1, §8.2.1, §10 | SPEC-05 | normative, user-approved |
| Carrier acknowledgements are not a classification channel; cross-reference to the uniform ARQS `received` ACK and residual side channels | §2, §8.2 | SPEC-02 | normative, user-approved (detail in ARQS_INTEGRATION.md) |
| Exterior-whitespace bound stated as three explicit checks | §4.3, §10 | SPEC-06, K-05, PY-F12 | editorial (both implementations agree) |
| Self-signature verification establishes decodability of a pairing identity's Ed25519 key | §5.1 | PY-F05 | editorial (both implementations agree) |
| Invitation create/complete blocked between detected rollback and explicit acknowledgment; inspection never advances the high-water mark | §6.1 | SPEC-08, K-06, PY-F06(a) | editorial (both implementations agree) |
| Key-reuse scope includes revoked (tombstoned) peers of the current identity; inspection MAY report, acceptance MUST enforce local-state checks; repeated revoke is a no-op | §6.4 | SPEC-07, PY-F19, PY-F16, PY-F13 | editorial (both implementations agree) |
| `open` MAY persist invitation expiry and clock state; never replay or application state | §9 | K-08 | editorial (both implementations agree) |
| Informative note: deferral quota exhaustion under attack | §8.2 | SPEC-09 | editorial (informative) |

## 1. Purpose and scope

This specification defines a transport-independent, authenticated, asynchronous end-to-end encryption (E2EE) convention for arbitrary binary payloads. Its first implementation will be a reusable Kotlin/JVM library consumed directly by Pumping Tracker. Other intended consumers include private messaging, server notifications, and Java applications such as Minecraft mods. A separate Python implementation will validate interoperability and provide a reusable Python library.

The protocol is the contract. No implementation language, provider-specific keyset, application database, central key directory, network connection, or ARQS server is required to implement the wire protocol. ARQS is one optional carrier, not a cryptographic authority. Other encryption conventions remain valid choices for ARQS clients.

The keywords MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT and MAY have the meanings of [BCP 14](https://www.rfc-editor.org/info/bcp14) when written in uppercase. Wire and state-machine requirements below are normative unless marked informative. The normative core is this document. [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) governs the reference project and platform adapters, not independent wire implementations. [ARQS_INTEGRATION.md](ARQS_INTEGRATION.md) is normative only for the optional ARQS carrier. Section 12 defines conformance.

### 1.1 Requirements and non-goals

V1 provides explicit offline trust establishment by exchanging two public artifacts, authenticated recipient-specific encrypted envelopes, independent decryption of unordered messages, persistent replay detection, local revocation, application and relationship isolation, and versioned profiles. It supports one local identity per application security context and multiple pairwise relationships. The default is one identity per installation; an application requiring multiple contexts MUST provision separate identities and stores. There is no dependence on an online peer at send time.

V1 does not provide group encryption, shared multi-device identities, private-key migration, automatic key rotation, public key discovery, anonymous communication, traffic padding, forward secrecy against later recipient key compromise, post-compromise recovery, post-quantum security, or deniable authentication. Ratcheting and one-scan pairing with an authenticated return channel are deferred profiles/workflows. V1 does not implement QR rendering, camera access, transport, delivery queues, compression, file segmentation, or business logic.

## 2. Threat model and guarantees

Assume a hostile transport, including a server capable of observing, duplicating, delaying, deleting, reordering, modifying and injecting packets. Assume endpoint private keys, cryptographic providers, random generators, local trust state and acceptance state remain uncompromised. The external pairing channel must authenticate the origin and integrity of both public artifacts to their intended users. Confidentiality of the pairing artifacts is not required for message confidentiality.

| Property | Intended V1 guarantee |
|---|---|
| Payload confidentiality | Only the intended recipient and sender-side application can access the original plaintext, assuming uncompromised endpoints and keys. |
| Integrity and sender authentication | The recipient verifies a signature under a locally pinned sender key and validates all signed context before accepting plaintext. |
| Recipient and context binding | A message signed for one recipient, application or relationship is not valid in another. |
| Replay resistance | A previously durably accepted message cannot be accepted again within the same intact relationship state. |
| Asynchronous operation | No dependency on the delivery order or success of earlier envelopes. |
| Availability, freshness and ordering | Not guaranteed. An unseen delayed message may still be valid. |
| Metadata privacy | Not guaranteed. Recipient fingerprints, timing, length, transport addresses and traffic patterns may be visible and linkable. Carrier acknowledgements MUST NOT encode the receiver's classification of an input (§8.2); timing, retry and receipt side channels remain (see the optional [ARQS mapping](ARQS_INTEGRATION.md)). |
| Initial key authenticity | Depends on the external trust channel; self-signatures do not establish a human identity. |
| Key compromise | Recorded ciphertext addressed to a later-compromised recipient key may be decrypted; a compromised signing key can enable impersonation. |
| Endpoint compromise | Not protected; plaintext, live keys and local data may be accessible. |
| Deniability | Not provided: a recipient can disclose a signed plaintext to another party. |

An observer cannot make a captured signed message new by changing a transport ID. However, the protocol does not prevent a trusted sender from signing a fresh message carrying the same business operation. Applications MUST implement any required operation-level idempotency, freshness, authorization and ordering separately. Encryption does not guarantee exactly-once external side effects or protect decrypted history at rest.

These are design guarantees, conditional on correct implementation and state management, not the results of a security audit or formal proof. Applications requiring staleness limits SHOULD put an authenticated expiry or freshness challenge inside their application payload; a replay ledger cannot reject a previously unseen delayed message solely because of its age. Local data-at-rest protection is separate.

## 3. Cryptographic profile

| Component | Required value |
|---|---|
| Profile name | `hpke-ed25519.v1` (case-sensitive ASCII) |
| HPKE | RFC 9180 Base mode `0x00` |
| KEM | DHKEM(X25519, HKDF-SHA256), `0x0020` |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | AES-256-GCM, `0x0002` |
| HPKE context | Fresh context, exactly one Seal/Open at sequence number zero |
| HPKE `aad` | Empty byte string |
| HPKE `info` | Exact deterministic CBOR value defined in §8 |
| Signing | Pure Ed25519, RFC 8032; not Ed25519ph or Ed25519ctx |
| COSE algorithm | Ed25519 `-19` (RFC 9864); no polymorphic `-8` fallback |
| Hash | SHA-256, raw 32-byte output |
| Randomness | Cryptographically secure RNG supplied by platform/provider |
| Encoding | Deterministic CBOR, RFC 8949 §4.2.1; COSE_Sign1, RFC 9052 |

Generate independent encryption and signing key pairs; do not derive one from the other. Use maintained cryptographic providers for HPKE, Ed25519, hash and random generation. Never implement curve arithmetic, AES, HPKE key scheduling or signature primitives in application code. HPKE manages its nonce and derived keys; there is no application-supplied nonce or separate transmitted IV. No pre-shared secret is used in this profile.

The wire protocol is provider-independent. No provider-specific key IDs, output prefixes, keyset encodings or signature wrappers are permitted. Provider compatibility MUST be established against the exact wire and validation requirements before claiming conformance.

## 4. Binary and text encoding

### 4.1 Notation and canonical form

`C(x)` denotes the exact deterministic CBOR encoding of value `x`; `H(b)` denotes SHA-256 of bytes `b`. Quoted literals in arrays are CBOR text strings, not byte strings. `bstr(n)` is a byte string of exactly n bytes, `bstr` is a variable-length byte string, `tstr` is a text string, `uint` is a nonnegative integer. `||` means byte concatenation. CBOR notation in this document is descriptive, not a JSON wire format. Appendix A gives the normative CDDL structural grammar; prose adds canonical encoding, resource, cryptographic and state constraints. Appendix B defines every derivation input. Both must be satisfied.

All protocol objects use definite-length CBOR, shortest integer and length encodings and RFC 8949 core deterministic map ordering. All arrays have exactly their specified length. Maps are allowed only where specified (the COSE headers); reject duplicate keys, unexpected keys, tags other than the required COSE tag, floating-point values, indefinite lengths, invalid UTF-8, trailing bytes and noncanonical encodings. No implicit conversion, Unicode normalization or coercion is allowed. Application payload bytes are opaque and are not recursively parsed as CBOR by this library. Reject unsupported versions and object types rather than guessing. A bounded strict parser and deterministic re-encoding check MAY be used; the check is not a replacement for allocation and nesting limits.

The application context is a case-sensitive ASCII string of 1–128 bytes matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`. The consuming application chooses a stable identifier, preferably reverse-domain style; no central namespace registry is required. Comparisons use exact bytes. The context is not an authorization role or secret. Exactly one immutable context is configured per local identity and security store; every pairing and message MUST match it byte for byte. Use independent key pairs for separate contexts, even within one application.

### 4.2 Signed objects: COSE_Sign1

Every signed invitation, response and message uses exactly this tagged structure:

```text
18([protected, {}, payload, signature])
protected = h'a10132'       # C({1: -19})
payload   = C(typed_object) # embedded bstr, never detached
signature = bstr(64)
```

Here `18(...)` means CBOR tag 18, encoded as `d2`. The protected header is a byte string containing the indicated three CBOR bytes. The unprotected map MUST be empty. No additional COSE headers, countersignatures, detached payloads or algorithm alternatives are permitted in V1. The signature input is the RFC 9052 Sig_structure:

```text
C(["Signature1", protected, h'', payload])
```

`h''` is an empty byte string (external AAD). Sign and verify these exact bytes using pure Ed25519. The typed payload contains the protocol-specific domain literal and version; the verifier MUST validate them in addition to verifying the signature. Use the actual protected and payload bytes received after validating canonical encoding; do not reconstruct a different semantic object for signature verification. A trusted signing key is selected using the rules for the particular object, never an unauthenticated key supplied by a message.

### 4.3 Public artifact text

Invitation and response text representation:

```text
e2ee1:<unpadded Base64URL of complete tagged COSE_Sign1 bytes>
```

The prefix is literal and case-sensitive. Its `1` versions the portable artifact text wrapper, not the identity, COSE or encryption profile. Both invitation and response use this wrapper. Use the RFC 4648 URL-safe alphabet, no `=` padding, no internal whitespace and canonical zero unused bits. Decode strictly and verify re-encoding matches. On import the library MUST trim leading and trailing ASCII space (0x20), tab (0x09), CR (0x0D) and LF (0x0A), and nothing else, and MUST NOT silently correct anything inside the string (Revision 4; previously MAY). It applies three checks, in order: reject raw input longer than 5,724 bytes before any other processing; reject if the leading plus trailing whitespace removed totals more than 256 bytes (even when the raw input is within 5,724 bytes); and reject trimmed text longer than 5,468 bytes (§10). Any other character, including other Unicode whitespace, VT, FF or a byte-order mark, is never trimmed. QR, copy/paste, local files and external messaging are presentation mechanisms outside the wire protocol. The decoded artifact limit applies before parsing; reject excessively long text before decoding.

## 5. Identities and identifiers

### 5.1 Public identity

The public identity is a CBOR array, embedded directly in pairing objects:

```text
identity = [1, x25519_public, ed25519_public]
x25519_public = bstr(32)
ed25519_public = bstr(32)
identity_id = H(C(["arqs-e2ee.identity", 1, identity]))
```

Both keys use raw public-key encodings from RFC 7748 and RFC 8032 respectively, not DER, PEM, JWK or provider keysets. The following strict validation policy narrows the acceptance permitted by the underlying RFCs; conformant implementations MUST enforce it consistently. It applies before trusting a pairing identity, and to signature/encapsulation inputs on receive.

**X25519.** Require exactly 32 bytes, bit 255 clear, and the little-endian unsigned u-coordinate strictly below `p = 2^255 − 19`. Reject low-order inputs (those whose X25519 operation with a correctly clamped scalar yields an all-zero output). A vetted low-order check or provider X25519 operation with a valid local scalar and all-zero rejection is sufficient. This definition covers the canonical low-order set independently of a provider's blacklist. Apply the same canonical and low-order requirements to HPKE `enc`. DH and HPKE MUST fail on an all-zero DH result; checking only the final derived key is insufficient. Do not reduce or mask a noncanonical input into an acceptable one. Other canonical, non-low-order X25519 inputs are subject to RFC 9180 / RFC 7748; do not introduce a different curve-membership restriction.

**Ed25519.** Require exactly 32-byte public key A and a 64-byte signature `R || S`. Decode A and R according to RFC 8032 §5.1.3: the low 255 bits encode y < p; a valid x must exist and its sign bit must be canonical (reject sign bit 1 when x = 0). Reject small-order A and R, defined as points P with `[8]P` equal to the identity (including the identity itself). Require unsigned little-endian `0 <= S < L`, where `L = 2^252 + 27742317777372353535851937790883648493`. Require the cofactorless RFC 8032 §5.1.7 equation `[S]B = R + [k]A`, where B is the standard base point and k is the RFC 8032 Pure Ed25519 challenge for the exact message bytes. Verification based solely on a cofactored equation is insufficient. The normative predicate does not otherwise exclude mixed-order points; provider conformance to this policy (including acceptance and rejection of mixed-order test cases where relevant) is a release gate. Reject signatures that fail any check, including S+L malleability.

For a pairing identity, the mandatory §5.1 self-signature verification of its artifact (§6.1, §6.2) establishes that A decodes to a valid point; no separate curve decoding step is required. The mathematical predicates define the required behavior, not instructions to implement elliptic-curve arithmetic. Use a maintained provider or supplementary validation dependency with documented behavior and test coverage. If providers cannot meet this precise policy, record a blocker and revise the specification through review rather than quietly accepting different inputs. Primitive verification alone is insufficient if the provider normalizes prohibited encodings. The implementation plan requires negative vectors for these rules.

The complete 32-byte identity ID is the fingerprint and security identifier. Display MAY use lowercase hex, grouping or a short preview, but trust comparisons MUST use all 32 bytes. Fingerprints are derived, not transmitted as independently authoritative fields. The encryption recipient identifier in §8 is this complete fingerprint, not a provider key ID. The stable identity is independent of transport credentials, names and routing endpoints.

A local identity contains the private keys, public identity and its one immutable configured context. Generate and persist it atomically before returning it to a caller. A normal load MUST NOT regenerate keys on a storage failure. Explicit reset creates a new identity, retires the old private keys and MUST disable all old pairing and trust state before enabling the new identity. Retired state MAY be discarded after the old keys can no longer be loaded; notify the application to reconcile transport cleanup. Private keys never leave their originating installation except as protected local provider storage; no peer export or migration feature is permitted in V1. Do not reuse keys between applications or installations.

### 5.2 Identifier summary

| Identifier | Representation and source |
|---|---|
| Identity ID | 32 bytes, hash above |
| Invitation ID | 32 random bytes from CSPRNG |
| Invitation hash | 32 bytes, H(exact signed invitation bytes) |
| Relationship ID | 32 bytes, transcript hash in §6.3 |
| Message ID | 16 random bytes from CSPRNG, per new logical E2EE message |

Identifiers are binary on wire. Textual hexadecimal representations are diagnostic only. Do not substitute transport UUIDs or display labels. Handle a locally detected random-ID collision by generating a new ID before publication; never reuse an existing ID with a different logical message.

## 6. Offline pairing

### 6.1 Invitation (A → B)

Device A explicitly starts pairing. Its signed payload is:

```text
invitation = [
  "arqs-e2ee.invitation", 1,
  invitation_id, application_context,
  initiator_identity, supported_profiles
]
supported_profiles = ["hpke-ed25519.v1"]
```

`invitation_id` is bstr(32); `initiator_identity` follows §5. The invitation is signed with A's Ed25519 private key using §4.2. V1-only implementations emit and accept exactly the one-element profile array above. A later profile-negotiation convention may expand it; no implicit downgrade or guessing is allowed in this version.

A MUST durably record the signed artifact bytes, invitation ID, creation time, expiration time and pending status before exposing the artifact. Store times locally; no timestamp travels on the wire. Default lifetime is 24 hours, configurable to a finite positive duration with overflow-checked arithmetic. The initiator's clock is the authority for expiry. At `now >= expiration`, completion is forbidden. Evaluate expiry on every pending-state use and persist EXPIRED at first observation. Terminal states cannot reopen.

Maintain a persistent wall-clock high-water mark for invitation operations, scoped to the local identity. Before creating or completing a pending invitation, evaluate the clock and update the mark transactionally with the state change. If current wall time is below the mark or time is otherwise known unreliable, invalidate all existing pending invitations: record EXPIRED only when reliable evidence independent of the unreliable wall clock establishes expiry (elapsed monotonic time in the same boot/time domain); otherwise record CANCELLED with a local clock-failure reason. The high-water mark is not such evidence, because it may itself be a wrong future time. Use elapsed monotonic time within the same boot/time domain when available as additional expiration evidence; either reliable clock indicating expiry is sufficient. Never compare monotonic values across incompatible boot domains. After explicit local acknowledgment of a corrected clock, a new high-water epoch may be established only after retiring every affected pending invitation; then a new invitation may be issued. Until that acknowledgment, creating or completing an invitation MUST fail with a local clock-failure error, even if wall time later passes the mark; the acknowledgment retires any remaining PENDING invitation and starts the new epoch at the current time. Read-only inspection neither consults nor advances the high-water mark. Ordinary clock corrections do not revoke existing relationships. This detects observed rollback, not every possible clock manipulation or local-state rollback; no online time authority is required.

B parses and checks all structure, identity keys, exact equality to B’s configured context and signature using the public signing key embedded in the artifact. Self-signature verification proves possession of the signing key, not that the key belongs to the intended person. B MUST explicitly approve the identity based on the externally authenticated transfer. Inspection alone never pins trust. Reject a self-pairing, or a peer using either of the local identity's public keys. The application SHOULD allow users to inspect the full peer fingerprint.

### 6.2 Response (B → A)

B generates its response only after explicit approval:

```text
response = [
  "arqs-e2ee.response", 1,
  invitation_id, invitation_hash, application_context,
  responder_identity, selected_profile
]
invitation_hash = H(signed_invitation_bytes)
selected_profile = "hpke-ed25519.v1"
```

B signs with its own Ed25519 key. The response binds to A's exact signed invitation. B atomically records the exact response and relationship before exposing the response, allowing retry of the external transfer after a crash. B cannot independently verify A's local expiration clock or know whether A has accepted the response. B's local approval is therefore not evidence of bilateral completion. The application SHOULD allow cancellation/revocation of an abandoned responder-side relationship.

A receives the response through an externally authenticated return channel. A validates the response's format, exact equality to A’s configured and pending-invitation context, responder keys, signature and profile; locates its exact pending invitation; compares invitation ID and invitation hash; verifies expiry and pending state; rejects self-pairing; and explicitly approves B's identity. A atomically persists the relationship, exact accepted response bytes and resulting relationship ID, and marks the invitation consumed before reporting success.

A response from an attacker who merely sees the public invitation can be correctly signed by the attacker. It MUST NOT be trusted solely because it binds to the invitation. A must authenticate the return artifact's provenance. No ARQS link code or public invitation ID is a shared secret.

### 6.3 Relationship derivation

Both parties compute the same value using invitation bytes and response bytes in initiator/responder order, regardless of their own role:

```text
relationship_id = H(C([
  "arqs-e2ee.relationship", 1,
  H(signed_invitation_bytes), H(signed_response_bytes)
]))
```

The inputs include the full tagged COSE_Sign1 objects, not decoded text or a re-encoded public identity. Store the relationship ID, local/peer identity IDs, verified peer keys, context, profile and status. A relationship is pairwise and may carry messages in either direction. Trust is not inherited by other relationships or applications. Business permissions remain the application's responsibility.

### 6.4 Pairing state, retries and revocation

Pairing and trust transitions MUST be serialized or transactionally compare-and-set against the state inspected and approved by the user. Inspection is read-only: it MUST NOT establish trust, revoke, consume an invitation, or mutate pairing state. Time checks at actual approval may invalidate previously inspected pending invitations. A declined response does not consume the invitation; the initiator may accept another response while it remains PENDING. Reject self-pairing or a peer presenting either local public key. Across distinct peer identities, a key is *reused* when its 32 bytes equal either public key of another known peer identity; "known peer identities" are the peer identities of every relationship record of the current local identity, ACTIVE or REVOKED (tombstoned); records retired by an identity reset are not consulted. (a) Reject a new peer identity if either of its keys equals the Ed25519 signing key of any known peer identity, in any relationship state: the self-signature proved possession of that key, so it stays reserved for its identity (V1 identity replacement therefore generates both keys anew). (b) Reject a new peer identity if either of its keys equals the X25519 encryption key of a known peer identity that has an ACTIVE relationship. Possession of the encryption key is never proven at pairing (§6.5), so a key previously associated only with REVOKED relationships does not block explicit pairing; this prevents a once-trusted peer that embedded another party's public encryption key from blocking that party after revocation. Two pinned peer identities (at most one of them ACTIVE) may therefore share an encryption key; diagnostics and storage MUST NOT assume uniqueness of peer encryption keys. Messages remain addressed by full identity ID and the signed inner message names sender and recipient (§7), so this does not let one peer receive another's messages. Re-pairing the same peer identity (equal identity ID) is never key reuse; it is governed by the single-ACTIVE and replacement rules below. An identity key change always requires new explicit approval. Inspection MAY report context mismatch, self-pairing or key reuse, but acceptance and completion MUST enforce them.

**Initiator invitation records.** Key by local identity and invitation ID; retain original signed bytes and context. Persist the accepted response bytes and relationship ID in the CONSUMED record. State transitions:

| Prior state | Event and guard | Persisted effect / result |
|---|---|---|
| Absent | Explicit create; reliable local clock; fresh ID | PENDING, signed artifact, creation/expiry and clock state |
| PENDING | Inspect or decline response | No trust change; decline leaves PENDING |
| PENDING | Cancel | CANCELLED |
| PENDING | Expiry observed | EXPIRED; reject completion |
| PENDING | Clock reliability lost | EXPIRED only with reliable independent evidence, else CANCELLED (clock failure), per §6.1; reject completion |
| PENDING | Valid response, external approval, unexpired, conflict checks pass | Atomically create ACTIVE relationship and CONSUMED record; revoke explicitly approved prior relationship if applicable |
| CONSUMED | Exact accepted response, resulting relationship still ACTIVE | Idempotent return of existing relationship after user action; no state change |
| CONSUMED | Different response or resulting relationship REVOKED | Reject; no reactivation |
| CANCELLED / EXPIRED | Any attempted completion | Reject; no reactivation |

**Responder records.** Key by `invitation_hash`; also maintain unique collision index `(initiator_identity_id, application_context, invitation_id)` mapping to that hash. An invitation with the same collision index but different signed bytes is rejected. Store exact invitation and response bytes, context, relationship ID and state. Responder states:

| Prior state | Event and guard | Persisted effect / result |
|---|---|---|
| Absent | Inspect / decline | No trust change; no response |
| Absent | Valid invitation, external approval, conflict checks pass | Atomically RESPONDED and ACTIVE relationship; store both artifacts; revoke explicitly approved prior relationship if applicable |
| RESPONDED | Exact invitation retried with user action and relationship ACTIVE | Return exact stored response bytes; no state change |
| RESPONDED | User abandons, revokes or replaces relationship | REVOKED and corresponding relationship tombstone |
| REVOKED | Same invitation retried | Reject; no reactivation |

B cannot enforce A’s clock expiry: an abandoned response may remain RESPONDED locally until explicit revocation. A will still reject its late response. Store and re-serve exact artifact bytes instead of re-signing; Ed25519 is deterministic for standard signing but verifiers MUST NOT rely on reproducibility to reconstruct a transcript.

**Relationship records.** At most one ACTIVE relationship per local identity and peer identity (context is fixed). ACTIVE is local cryptographic authorization, not bilateral pairing or communication confirmation. No overlap/grace period for replacement in V1. A new pairing may replace the old relationship only with explicit approval that names the exact old relationship, warns that communication may be interrupted until the other party completes pairing, and atomically revokes the old relationship and creates the new one. If state has changed since approval, reject and require new approval. If both parties initiate conflicting pairings, they must select one transcript and cancel/abandon the other; never resolve via timing, transport arrival order, or silent replacement. Responder-side records MUST transition to REVOKED when their associated relationship is revoked. Consumed initiator records remain CONSUMED even after revocation.

**Explicit relationship replacement (normative, Revision 4).** The relationship named in a replacement approval MAY belong to a different peer identity than the one being paired. This supports device replacement, reinstallation and identity loss, all of which produce a new identity (§11). Rules:

1. *Explicit designation only.* Replacement takes effect only through an explicit application or user authorization that identifies the exact old relationship by its relationship ID, given as part of the approval of the new peer identity. Implementations MUST NOT infer replacement, or choose the relationship to replace, from display names, labels, routing or transport identities, or any other unauthenticated metadata. Such metadata MAY be used only to present candidate relationships; the user (or an equally explicit application policy) MUST confirm the exact old relationship, shown together with its pinned peer fingerprint. Without a designation, pairing a different peer identity leaves existing relationships unchanged.
2. *Designation target.* The designated relationship MUST be ACTIVE and belong to the current local identity when local pairing completes. If an ACTIVE relationship with the new peer identity already exists, it MUST be the designated one. Otherwise reject, change nothing, and require new approval; a designation that has become stale (for example because the relationship was revoked or already replaced) is rejected the same way.
3. *Full pairing.* The new identity completes the complete §6.1–§6.4 procedure, including external fingerprint comparison, self-signature and key validation (§5.1), expiry and clock checks and cross-peer key reuse (above). Designation relaxes no check. In particular, rule (a) above keeps the old peer's signing key reserved, and rule (b) rejects a replacement identity that presents the encryption key of the still-ACTIVE relationship it replaces; a V1 replacement identity therefore generates both keys anew.
4. *Atomicity.* Revocation of the designated relationship and creation of the new ACTIVE relationship happen in the same atomic local transaction that completes pairing: on the responder, acceptance of the invitation (§6.2); on the initiator, consumption of the invitation by the response (§6.4). If local completion fails for any reason (validation, conflict, expiry, clock, storage or crash before commit), the designated relationship MUST remain ACTIVE and unchanged. A retry of an already committed completion returns the committed relationship and neither reactivates nor re-revokes anything (whether the retry result repeats the replaced relationship ID is implementation-defined).
5. *Terminal old state.* The replaced relationship becomes a REVOKED tombstone exactly as for explicit revocation, including its responder record (§6.4 tables); it is never reactivated.
6. *No transfer.* Replay records, deferral entries, trust or approval state, and any other security state of the old relationship are not transferred to, merged with, or consulted for the new relationship, which starts with fresh state under its own relationship ID. Envelopes for the old relationship are rejected as revoked.
7. *Out of scope.* Application-level contact continuity, display names and association of historical application data with the new relationship are application concerns outside this library. Replacement notifies nobody: the peer's side is unaffected until it completes its own pairing, so communication may be interrupted until then (no overlap or grace period in V1). On the responder the old relationship is revoked when the invitation is accepted; if the initiator never completes, the old relationship stays revoked and the parties must pair again. The approval warning SHOULD say so.

| Prior state | Event | Persisted effect |
|---|---|---|
| Absent | Successful local pairing commit | ACTIVE; communication unconfirmed |
| ACTIVE | Application verifies correlated communication evidence (§6.5) | ACTIVE; confirmation recorded separately if application supports it |
| ACTIVE | Explicit revoke or approved replacement | REVOKED; terminal tombstone; no further sealing or acceptance |
| REVOKED | Retry, replay or any reactivation attempt | Reject; no state change |
| REVOKED | Repeated explicit revoke | No state change; MAY be reported as success (idempotent) |

Retain terminal invitation records, responder collision indexes and relationship tombstones for the lifetime of the local identity. Never reconstruct trust from wire artifacts after local state loss. Local revocation is immediate; it does not revoke remote state, recall delivered plaintext, or prevent a peer decrypting already-created ciphertext. New pairing produces a distinct relationship ID. Applications MUST NOT silently replace a pinned identity on the basis of matching labels or routing addresses.

### 6.5 Communication confirmation

No third artifact is required. The baseline exchange proves signing-key possession and imports the encryption public keys; it does not prove that the peer possesses a usable private encryption key or has received its response. An authenticated application message proves the sender's signing-key possession, not its ability to decrypt. An application may track a successful authenticated challenge/response with a fresh unpredictable challenge sent in an encrypted payload, bound to the relationship, or equivalent correlated evidence. It must not infer a confirmed round trip from ARQS enrollment, an ACK, or a single inbound message. No additional core wire message types are defined for this in V1. One-way applications may operate without confirmed round trips. Applications can require confirmation before business actions if appropriate.

## 7. Signed inner message

A new logical E2EE message has the following exact typed payload:

```text
message = [
  "arqs-e2ee.message", 1, "hpke-ed25519.v1",
  application_context, relationship_id,
  sender_identity_id, recipient_identity_id,
  message_id, application_payload
]
```

All identifiers except message_id are bstr(32); message_id is bstr(16); application_payload is bstr (including empty). The sender signs the deterministic CBOR message as a COSE_Sign1 object (§4.2). No unsigned application fields are permitted. No timestamp, message type, compression flag, reply reference or receipt semantics are imposed on the application payload. Applications may define these inside their own byte format.

The sender MUST resolve an ACTIVE relationship and obtain its verified recipient key and selected profile from local trust state, never from the transport. The recipient and sender identities must be the two members of that relationship in the correct direction. New message IDs are generated once per logical E2EE message and retained alongside the encrypted envelope if retries are needed. Reuse of the same ID is allowed only for the identical canonical inner message within the same relationship; a fresh HPKE context must be used if it is re-encrypted. Prefer retransmitting the original envelope.

## 8. Outer envelope and HPKE inputs

```text
outer_header = [1, "hpke-ed25519.v1", recipient_identity_id]
info = C(["arqs-e2ee.hpke", outer_header])
aad = h''
plaintext = signed_message_bytes
(enc, ct) = HPKE_Base_Seal(recipient_x25519_public, info, aad, plaintext)
envelope = [outer_header, enc || ct]
wire_bytes = C(envelope)
```

`HPKE_Base_Seal` denotes RFC 9180's single-shot Base mode operation with the suite from §3, not a new cryptographic construction. `enc` is 32 bytes. `ct` contains encrypted plaintext followed by the 16-byte authentication tag. The second envelope element is a single bstr, minimum 48 bytes structurally; a valid signed plaintext necessarily makes it longer. The byte string contains only the RFC 9180 encapsulation and ciphertext. Do not add nonce bytes, provider prefixes, or any additional encoding. The `info` input contains the header only, not `enc`, ciphertext, transport headers or transport IDs. The inner signature independently binds the profile and recipient. The envelope is NOT a COSE_Encrypt object; only its plaintext uses COSE_Sign1.

Use fresh HPKE randomness for every new encryption, including a re-encryption of the same message. No sequence numbers are shared across envelopes. Release no plaintext until AEAD authentication, signature verification, context validation and trust checks succeed. Externally visible message lengths and recipient ID are not secret; the sender ID, relationship ID and application context remain encrypted in this format.

### 8.1 Receiver validation sequence

1. Bound input size and parse the exact canonical envelope. Check version, profile, recipient fingerprint, length and supported local identity before HPKE processing. Do not try arbitrary identities or profiles after failure.
2. Reconstruct the exact `info`; open the HPKE ciphertext using the local X25519 private key and empty AAD. Failure returns no plaintext.
3. Parse the strict COSE_Sign1 object and typed inner message under limits; check its version, profile, context and recipient ID against the local configuration and outer header. Reject an `application_payload` longer than the configured maximum payload (§10) as a policy size violation (PERMANENT_REJECT); the envelope bound alone does not enforce it.
4. Resolve the claimed relationship ID in local trust state; require ACTIVE state, exact match of inner context and profile to the stored relationship, inner sender equal to the pinned peer, and inner recipient equal to the local identity. If it matches a REVOKED tombstone, PERMANENT_REJECT; if it is unknown, apply the pre-deferral validation of §8.2.1; do not authenticate with keys attached to a transport packet or expose any decrypted bytes.
5. Verify the Ed25519 signature using the pinned peer signing key and exact Sig_structure. Treat all inner fields as untrusted until this succeeds. Validate message and payload bounds. Return an immutable verified message or opaque verified handle; do not perform business effects or mark acceptance here.
6. Use the transactional replay/acceptance contract (§9). Recheck current relationship authorization within the transaction or equivalent synchronization boundary, so a revocation concurrent with `open` cannot allow a later acceptance. An application dispatching queued effects must honor its own revocation policy.

Unknown versions, malformed objects, unknown relationships, revoked peers, wrong context, AEAD failure and signature failure are never a reason to try plaintext or a weaker profile. Do not expose remote cryptographic failure details automatically.

### 8.2 Receiver outcomes and failure disposition

Classify outcomes according to the following contract. An authenticated `open` result alone is not acceptance; only committed §9 operations yield ACCEPTED or DUPLICATE. Error names are illustrative, classification is normative. If several invalid conditions apply, exact diagnostic precedence is not prescribed, except that an input qualifies for pairing deferral only after passing every check of §8.2.1. No invalid or deferred plaintext may be returned to application business logic. Detailed classification and diagnostics are local only: a carrier acknowledgement status, or any other explicit field or message sent automatically to the transport, MUST NOT encode which outcome or category applied (the optional ARQS mapping uses one uniform acknowledgement status for every completed disposition). Residual timing and retry side channels are not covered by this requirement and are documented in the ARQS mapping.

| Outcome | Condition | Required action |
|---|---|---|
| ACCEPTED | NEW durable acceptance committed | Report success; carrier may release delivery |
| DUPLICATE | Active relationship, authenticated same replay key and digest | Report duplicate; no repeated durable effect; carrier may release |
| PERMANENT_REJECT | Invalid structure, unsupported version/profile, wrong local recipient/context, invalid encapsulation, AEAD or signature failure (including a key-independent signature encoding failure under §8.2.1), revoked relationship, mismatched sender/profile/relationship, conflicting ID, policy size violation (envelope or inner application payload) | Reject; no retry of unchanged input; carrier may release/discard per its mapping |
| PAIRING_DEFERRED | Unknown relationship ID and every check of §8.2.1 passed, including an eligible locally PENDING, unexpired invitation and available bounded deferral capacity | Unverified ciphertext and custody metadata only; bounded deferral per below; no acceptance, authentication or trust |
| PERMANENT_REJECT | Unknown relationship failing any check of §8.2.1 (including no eligible pending invitation or no deferral capacity), or deferral expired/exhausted | Reject; no trust or business effect |
| TRANSIENT | Temporary key/store unavailability, busy transaction or recoverable resource failure | Retry with backoff; no success or destructive release without durable custody |
| IDENTITY_UNAVAILABLE (terminal) | Confirmed lost identity or unrecoverable security state | Disable affected relationships; report failure and require explicit recovery/re-pairing. Do not retry indefinitely or silently regenerate keys |

Unknown relationship is not proof of an authenticated sender. PAIRING_DEFERRED may be reported only if every check of §8.2.1 succeeded. There is no trusted binding between the unknown message and that pending invitation yet. Never parse or trust a sender key from the envelope to bypass this rule. The application/carrier MUST bound deferral by count, total bytes and a finite residence time; suggested defaults per local identity are 32 envelopes, 8 MiB and 24 hours, shortened when no eligible pending invitation remains. Deduplicate exact ciphertext using its raw bytes or SHA-256 with collision-safe comparison. Associate each deferred entry with the set of pending invitation IDs eligible at its first receipt; later invitations do not extend its eligibility or deadline. Track first receipt, not most recent retry. Reject expired entries and entries whose relationship is revoked. Enforce quotas including terminal deferral markers; if quota is exhausted, reject further unknown inputs instead of evicting a still-needed marker. Once no associated invitation is pending, a later explicit pairing creates a new bounded opportunity for deferral, not a guarantee of recognizing previously rejected ciphertext. Persist deferred ciphertext, associated invitation IDs and its local deadline if custody is transferred from a carrier. Retain terminal deferral markers for that invitation set until its last pending invitation ends; these are not cryptographic replay records. On detected clock uncertainty expire deferrals that depend on a PENDING invitation rather than extending them; entries kept under bookkeeping rule 2 below (including after a temporary failure under rule 4) end only when their residence ends under rule 7 or after a complete reprocess. Enforce limits across restarts. No unauthenticated failure response or successful application receipt may be emitted for deferred input. Avoid head-of-line blocking; the optional ARQS mapping specifies one practical custody strategy. A sender needing guaranteed eventual application acceptance must retain its own durable outbox until an authenticated application receipt or explicit failure policy; no transport or cryptographic profile guarantees delivery.

**Deferral bookkeeping (normative, Revision 4).** "Reprocess" means running the retained envelope through the complete §8.1 sequence from step 1 (§8.2.1), which resolves relationships established since first receipt.

1. *Deadline.* An entry's deadline is its first receipt plus the configured residence time (its *holding period*). Retries or redelivery of the same ciphertext, reprocessing, and invitations created after first receipt never extend it. Whether the holding period has ended is decided under rule 7.
2. *Retention through pairing completion.* An entry associated with an invitation that becomes CONSUMED MUST be kept until it has been reprocessed or its residence ends (rule 7). Consuming the invitation is never by itself a reason to delete the ciphertext.
3. *Early removal.* An entry none of whose associated invitations is PENDING or CONSUMED (all CANCELLED or EXPIRED) is rejected and its ciphertext removed, before its deadline. Removal happens no later than the next deferral admission, reprocess or sweep; implementations SHOULD apply it when the invitation transition is recorded. Rule 3 takes precedence over rule 4: such an entry can no longer be verified, because the relationship that would verify it can only be created by consuming one of its associated invitations.
4. *Temporary failure.* A reprocess ending TRANSIENT, or IDENTITY_UNAVAILABLE while recovery is possible, MUST keep the ciphertext in custody, still bounded by its original holding period (rule 7) and subject to rule 3.
5. *Outcome of a complete reprocess.* ACCEPTED or DUPLICATE releases the entry. PERMANENT_REJECT removes the ciphertext (a terminal marker may remain, below). An entry that is still unverifiable (its relationship is still unknown) after a reprocess that did not end in a temporary failure is PERMANENT_REJECT at once, and its ciphertext removed, unless one of its **own** associated invitations is still PENDING; a pending invitation not associated with the entry does not keep it. An entry with an own PENDING invitation stays deferred under its original deadline. The decision to reject and the relationship lookup it relies on MUST be made against the same committed state (one transaction): a relationship established after the envelope was classified makes that classification stale, and the entry MUST then be reprocessed rather than rejected.
6. *New receipt after the marker ends.* Once an entry's terminal marker has ended (none of its associated invitations is still pending), a later receipt of the same ciphertext is a new receipt: if it passes every check of §8.2.1, including an eligible PENDING invitation and available quota, it starts a new deferral period, with first receipt and deadline taken from that receipt and eligibility limited to invitations pending at that receipt. While an entry or its terminal marker exists, duplicate deliveries and retries of the same ciphertext neither extend a deadline nor start a new period. Quotas, residence bounds and any carrier rate limits apply to new periods as to first receipts.

7. *Deferral clock (Revision 5).* At first receipt record, with the wall-clock first receipt and deadline, a *monotonic anchor*: the monotonic reading and its time domain (e.g. boot), when a monotonic clock is available. None of these values is ever updated; retries, duplicate deliveries, reprocessing, temporary failures and other invitations never change them. At every evaluation of an entry (admission of any input, reprocess, sweep or listing) take one clock sample and determine:
   - *monotonic evidence*: the entry has an anchor and the current monotonic reading is in the **same** domain and not below it. Readings from different domains (for example across a device restart) are never compared, and no offset between domains is inferred;
   - *usable wall clock*: the wall clock is not known or reported unreliable, no clock failure awaits acknowledgment under §6.1, the current wall time is not below the high-water mark, and it is not below the entry's first receipt.

   The entry's residence has ended when (a) monotonic evidence shows that at least the holding period has elapsed since the anchor; or (b) the wall clock is usable and the current wall time is at or after the deadline; or (c) neither monotonic evidence nor a usable wall clock is available: the remaining lifetime cannot be established and the entry ends at once (bounded recovery; discarding is preferred to indefinite retention). While the wall clock is not usable its deadline is ignored, neither applied nor extended. An ended entry is rejected and its ciphertext removed (a terminal marker may remain as above); an ended entry or terminal marker never becomes live again, and only rule 6 can start a new period for the same ciphertext. Entries persisted without an anchor (for example created before Revision 5) have no monotonic evidence. This rule bounds every entry, including those kept under rules 2 and 4; entries that depend on a PENDING invitation additionally end on detected clock uncertainty as stated above. *Residual limitation:* when the only evidence is a wall clock that is reported reliable, not rolled back below the high-water mark or first receipt, but was wrong at first receipt, and the monotonic anchor is unavailable (e.g. after a restart), the entry can be kept until the wall deadline; residence remains bounded by the deferral quota and by rule 3.

*Informative.* While any invitation is pending, anyone who has seen the receiver's public artifacts can construct correctly addressed, validly encrypted and validly signed (under its own key) envelopes that pass §8.2.1, and so fill the deferral quota. Quota exhaustion is therefore expected under attack. Pairing correctness does not depend on deferral; senders rely on their durable outbox and can retransmit after the peer confirms communication (§6.5).

### 8.2.1 Pre-deferral validation (normative)

An input whose inner relationship ID does not identify an ACTIVE relationship of the local identity may be classified PAIRING_DEFERRED only after it passes **every** check below, in any order consistent with §8.1 and §10 (size bounds before allocation or cryptographic work). None of these checks requires the trusted sender key. Failing any check is PERMANENT_REJECT.

1. **Input bounds and outer parsing.** The envelope is within the configured envelope bound (§10) and parses as the exact canonical envelope (§4.1, §8, Appendix A).
2. **Outer header.** Supported envelope version and profile; the recipient ID equals the local identity ID.
3. **HPKE.** Strict `enc` validation (§5.1: 32 bytes, bit 255 clear, u < p, not low order) and successful HPKE decryption with the exact `info` and empty AAD (§8.1 step 2).
4. **Signed object.** Canonical tagged COSE_Sign1 (§4.2): protected bytes exactly `h'a10132'`, empty unprotected map, embedded (not detached) payload, no trailing bytes; the embedded payload is the canonical inner message of §7 (domain, version, element count and types).
5. **Context and addressing.** Inner profile equals the outer header profile and the local profile; inner context equals the configured context; inner recipient ID equals the local identity ID and the outer header recipient.
6. **Identifier lengths and payload bounds.** Every identifier has its exact length (§5.2, §7), the decrypted signed message is within its bound and the inner `application_payload` is no longer than the configured maximum payload (§10).
7. **Key-independent Ed25519 signature encoding** (§5.1). The signature is exactly 64 bytes; `0 <= S < L`; R is canonical (the low 255 bits encode y < p, and the sign bit is not set when x = 0, i.e. for y ∈ {1, p−1}); R is not a small-order point. These are byte/integer checks only. Whether a canonical R decodes to a curve point is **not** a pre-deferral check (Revision 4, SPEC-18): deciding it needs curve decoding that maintained providers expose only inside signature verification with a key; an input that passes every listed check therefore qualifies for deferral (fixture `env-predefer-R-not-on-curve`) and is rejected by the complete §8.1 rerun after pairing. No custom curve arithmetic is needed or implied. Signature *validity* is not decided here: a well-encoded signature that would not verify under the eventual pinned key is not detectable before pairing and does not prevent deferral.
8. **No matching revoked relationship.** The inner relationship ID does not equal the relationship ID of any REVOKED (tombstoned) relationship of the local identity. The inner sender identity ID is **not** compared against revoked peers and MUST NOT be used to reject: it is unauthenticated, and a previously revoked peer may legitimately re-pair under a new relationship ID.
9. **Eligible invitation.** At least one locally PENDING, unexpired invitation of the local identity exists, evaluated with the clock rules of §6.1 (which may first persist EXPIRED or clock-failure state).
10. **Deferral capacity.** The bounded deferral store (count, total bytes, markers) has capacity for this input, or already holds this exact ciphertext.

Passing these checks never authenticates the sender, never establishes or implies trust, and never releases plaintext; the result MUST NOT be described as sender authentication before a trusted key exists. Retain only the original, unverified envelope bytes and the custody metadata of §8.2 (digest, first receipt, deadline, monotonic anchor, eligible invitation IDs, local identity scope, carrier metadata); do not retain decrypted or parsed inner content. After a pairing completes (or another eligible retry event), reprocess the retained envelope through the **complete** §8.1 sequence from step 1, including relationship resolution, pinned-key signature verification and the §9 acceptance transaction, before any acceptance; the outcome of the earlier pre-deferral checks is not reused. The two-artifact offline pairing, the one-active-relationship policy, deferral limits, replay protection and trust requirements are unchanged by this section.

## 9. Replay protection and durable acceptance

A verified ciphertext can be delivered repeatedly without ceasing to be cryptographically valid. A hostile relay and a legitimate retry are indistinguishable at this layer. This section specifies how the same authenticated logical message is accepted at most once, without losing a message if the application crashes before committing it.

For every accepted message, persist a record with unique key:

```text
(local_identity_id, relationship_id, sender_identity_id, message_id)
content_digest = H(canonical_inner_message_bytes)
```

The digest covers the COSE embedded payload bytes (the canonical array from §7), not its signature, outer envelope, or transport packet. The local identity component MAY be implicit in a store dedicated to one identity. The store MUST be scoped to the active local identity and enforce uniqueness atomically.

| Condition | Acceptance result |
|---|---|
| No record, relationship active | NEW; eligible for durable acceptance |
| Existing record, digest matches | DUPLICATE; no repeated business processing |
| Existing record, digest differs | MESSAGE_ID_CONFLICT; reject and record diagnostic |
| Relationship unknown or revoked | Reject regardless of replay record |
| Storage unavailable or transaction fails | Temporary failure; no successful acceptance |

`open` authenticates and returns a verified object; it MUST NOT permanently mutate replay records or apply application data. It MAY persist invitation expiry (EXPIRED at first observation) and clock high-water or clock-failure state as required by §6.1 when evaluating deferral eligibility; these are pairing-state effects, not acceptance. The replay check, insertion and durable application inbox write (or atomic business-state update) MUST occur in a single transaction or an equivalent crash-consistent protocol. A standalone `checkReplay` followed by an unrelated `recordAcceptance` call is not safe under concurrency and MUST NOT be presented as sufficient. The core MUST expose an acceptance contract allowing the application to supply the transaction boundary and recheck authorization. Only the winner of a concurrent unique insertion may commit a NEW acceptance. A failed application write rolls back the replay insertion. The verified object must not be forgeable via the normal public API or mutable after verification.

Illustrative application-side pseudocode:

```text
verified = e2ee.open(envelope)
result = database.atomic_transaction:
    require_active_relationship(verified.relationship)
    existing = replay_lookup(verified.replay_key)
    if existing:
        if existing.digest == verified.content_digest: return DUPLICATE
        return MESSAGE_ID_CONFLICT
    persist_application_inbox(verified.payload, verified.replay_key)
    insert_replay_record(verified.replay_key, verified.content_digest)
    return NEW
# only now ACK successful durable receipt to the transport
```

The database transaction must commit before the successful result is exposed. If a crash happens before commit, a retry remains eligible. If it happens after commit but before the ACK, a retry is a duplicate and can be acknowledged without repeating the application write. Concurrent workers must implement equivalent isolation; a uniqueness violation must roll back all associated writes and be reclassified against the committed digest. A duplicate need not release application payload again. Apply the outcomes in §8.2. A carrier may release custody only according to its mapping; deferred custody is not an E2EE acceptance.

For remote commands and other external effects that cannot participate in a transaction, use a durable inbox plus application-level idempotency/reconciliation. The E2EE layer provides at-most-once durable acceptance, not a guarantee of exactly-once physical effects or exactly-once delivery. A sender can always create a different authenticated message ID carrying identical business data. Application operation IDs remain necessary for synchronization and similar workflows.

Retain acceptance records for the lifetime of an active relationship. The raw fields occupy about 112 bytes per record when local identity is implicit (additional database/index overhead); normalizing relationship and sender fields can reduce that. Applications SHOULD budget and monitor storage growth. Do not prune by wall clock or message count. Once a relationship is permanently revoked and cannot be restored, its replay records MAY be deleted if a durable tombstone or equivalent terminal state prevents any future acceptance under that relationship ID. Removing chat history does not authorize removal of replay records. State loss or rollback invalidates the replay guarantee; if detected, disable affected relationships and require new pairing, or reset the identity when its integrity cannot be established. V1 does not promise detection of arbitrary malicious rollback of local storage.

## 10. Resource limits and parsing

These limits are part of the V1 implementation contract. Defaults are local policy; they are not negotiated on the wire. Applications MAY configure stricter limits or increase the payload limit deliberately, provided allocations remain bounded and carrier limits are respected.

| Item | Limit |
|---|---|
| Plaintext application payload | Default 1,048,576 bytes (1 MiB), configurable; enforced by the sender and, on receive, against the inner `application_payload` (§8.1 step 3, §8.2.1) |
| Signed pairing artifact | Maximum 4,096 decoded bytes |
| Pairing text | Maximum 5,468 ASCII bytes excluding trimmed exterior whitespace (5,462 encoded characters plus 6 prefix characters); raw input at most 5,724 bytes and trimmed exterior whitespace at most 256 bytes in total (§4.3) |
| Application context | 1–128 ASCII bytes |
| Envelope size | Configured maximum payload + 1,024 bytes; checked for integer overflow |
| Decrypted signed message | Configured maximum payload + 1,024 bytes |
| CBOR parsing | Exact schema-driven shapes in Appendix A; only the explicitly specified embedded protected and payload objects are decoded |
| Profile list | Exactly one element in V1 |
| Key, signature, ID and hash sizes | Exact lengths specified in §§3–7 |

Enforce encoded sizes before allocating decoded buffers and check declared CBOR lengths before allocation. Do not parse application payload recursively. A decoder MUST reject any additional containers or tags before recursively traversing them. No generic unbounded tree parsing is permitted; implementations may use a stricter bounded parser that still accepts every valid schema shape. Bound pending invitations, peer count, deferred envelopes, and the number of decrypt/verify operations accepted from untrusted sources through configurable application policies. The consuming application MUST enforce finite rate/concurrency and input-byte budgets before relationship resolution or expensive cryptographic work; public recipient keys permit attacker-generated valid HPKE ciphertext. Apply local backoff and bounded queues; do not use unverified identity fields as the sole throttle key. Do not silently discard valid replay records to free space; fail acceptance if storage is exhausted. The core provides no automatic network throttling or decompression. A transport or application may require smaller limits, timeouts and rate limits. The receiver must report size violations without partially accepting a message.

## 11. Persistence, local key protection and lifecycle

### 11.1 Required persisted security state

- Local private key material protected at rest, canonical public identity and context.
- Pending and terminal initiator invitation records, exact accepted response bytes and relationship ID; responder records, original artifacts and collision indexes; persistent clock high-water state and terminal reasons (§6).
- Relationship records, pinned peer keys, profile, state, and revocation tombstones.
- Accepted message IDs and content digests, coordinated with application transactions.
- Deferral custody entries and terminal markers with their custody metadata (§8.2, including the monotonic anchor of rule 7), so that bounds and deadlines hold across restarts.
- Application-owned pending encrypted envelopes and their message IDs when retry durability is required (the core does not operate an outbox).

The implementation MUST distinguish first initialization, successful load, explicit reset, incomplete/corrupt state and unavailable key storage. Missing or corrupt security state for an existing identity is not permission to generate new keys or trust old peers. Persist identity creation and pairing transitions atomically or via a documented recoverable transaction protocol; a returned artifact must correspond to committed state. Store schemas may be implementation-specific; the wire convention does not define provider keysets or database files.

### 11.2 Language-neutral storage requirements

Persistent deployments MUST protect local private keys at rest, limit access to cryptographic and storage operations, and maintain durable, transaction-capable trust and replay state. In-memory or deterministic test stores must be explicitly selected and must never silently replace failed production storage. Never log private keys, plaintext, unverified inner messages or provider secrets. Ordinary application backups and device transfers MUST exclude private identity material and trust, pairing, replay and clock state; restoring ordinary application data must not roll back active security state. V1 does not define private-key export or identity migration. A new installation without its original security state must create a new identity and pair again. The core does not encrypt application history or backups. Platform-specific reference requirements are in IMPLEMENTATION_PLAN.md.

## 12. Conformance and status

**Wire-conformant** means an implementation implements the exact encoding, cryptographic profile, strict validation, identity and artifact derivations, and envelope processing in §§3–8 and 10 and Appendices A–B. A codec or cryptographic component may claim wire conformance only within its stated supported operations; it MUST NOT imply that it implements persistent trust or replay resistance.

**Fully V1-conformant** means a deployed implementation additionally implements the complete pairing, context, trust, revocation, receiver disposition, resource and persistence rules in §§5–11, including atomic replay acceptance at the application boundary. A library alone cannot guarantee the deployed application's persistence contract. It MUST document its obligations and expose the capabilities needed to satisfy them. Failure outcomes and side-effect rules are language-independent; API names, provider choices and storage schemas are not normative wire requirements.

**ARQS carrier-conformant** means the optional mapping in [ARQS_INTEGRATION.md](ARQS_INTEGRATION.md) is satisfied in addition to full V1 conformance. ARQS itself need not implement or understand this protocol.

This revision is the official project baseline for implementation, not a frozen or audited standard. No full vectors, provider conformance or independent executable interoperability results are asserted. Any normative changes discovered during validation require review, documented revision and updated fixtures before wire freeze. See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for release gates. Known limitations in §2 are intentional V1 scope.

## 13. Versioning and future profiles

Convention version, identity format version, artifact version, message format version, profile identifier, portable text-wrapper version, ARQS envelope version and library release version are separate concepts. Their V1 wire values happen to be `1`; do not assume all will advance together. All unknown required versions, types and profiles are rejected. A new protocol/profile needs its own precisely specified cryptographic inputs, serialization rules, state transitions and security properties. V1 has no runtime cipher negotiation beyond the fixed profile and no automatic fallback. Profile upgrades require authenticated agreement and may require a new pairing/session. Preserve previous security state as required by the relevant profile; never silently weaken it.

A future Double Ratchet profile may use a different handshake, evolving state and transaction contracts. The public abstraction should leave room for it, but V1 must not claim that a future ratchet can be substituted without any migration or new handshake. No speculative ratchet code or plugin system is required.

## Appendix A — Normative CDDL (RFC 8610)

The following grammar describes CBOR values. Entry points are `invitation-artifact`, `response-artifact`, `signed-message`, `envelope`, and `identity` as applicable. Canonical encodings, exact consumption of the embedded byte strings, cryptographic checks, context equality, configured size caps and state semantics in the prose are additional requirements. In particular, the grammar does not establish that a signature is valid. CDDL field labels are documentation, not transmitted keys. Integer fields and literals denote CBOR major type 0/1 integers in shortest form: floating-point values and tagged integers (bignums) are invalid under §4.1 even where a CDDL tool's data model would match them against an integer literal or `int` (see `spec/cddl/README.md`).

```cddl
profile = "hpke-ed25519.v1"
context = tstr .regexp "[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
id32 = bstr .size 32
id16 = bstr .size 16
identity = [identity_version: 1, x25519: id32, ed25519: id32]

invitation = ["arqs-e2ee.invitation", artifact_version: 1,
              invitation_id: id32, application_context: context,
              initiator_identity: identity, supported_profiles: [profile]]
response = ["arqs-e2ee.response", artifact_version: 1,
            invitation_id: id32, invitation_hash: id32,
            application_context: context, responder_identity: identity,
            selected_profile: profile]
message = ["arqs-e2ee.message", message_version: 1,
           selected_profile: profile, application_context: context,
           relationship_id: id32, sender_identity_id: id32,
           recipient_identity_id: id32, message_id: id16,
           application_payload: bstr]

protected = h'a10132'
invitation-artifact = #6.18([protected, {}, bstr .cbor invitation, bstr .size 64])
response-artifact = #6.18([protected, {}, bstr .cbor response, bstr .size 64])
signed-message = #6.18([protected, {}, bstr .cbor message, bstr .size 64])
outer-header = [envelope_version: 1, selected_profile: profile, recipient_identity_id: id32]
envelope = [outer-header, enc-and-ct: bstr .size (48..18446744073709551615)]

signature-input = ["Signature1", protected, h'', payload: bstr]
identity-hash-input = ["arqs-e2ee.identity", identity_format_version: 1, identity]
relationship-hash-input = ["arqs-e2ee.relationship", relationship_format_version: 1,
                           invitation_hash: id32, response_hash: id32]
hpke-info-input = ["arqs-e2ee.hpke", outer-header]
```

The envelope bstr's structural upper bound is CBOR's unsigned length range, **not** an allocation permission. §10's configured bound is mandatory and arithmetic must be checked before parsing/allocating. The context expression is a full-string ASCII match. Reject noncanonical encodings even when a generic CDDL validator would accept them. The grammar allows only the three specifically tagged signed objects; arbitrary application bytes remain opaque. The grammar itself must be machine-validated during implementation before freeze.

## Appendix B — Normative byte derivations

Every hash output is a raw `bstr(32)` when embedded in a CBOR value; never hexadecimal or Base64 text. `C` and `H` follow §4.1. `signed_invitation_bytes`, `signed_response_bytes`, and `signed_message_bytes` mean the complete original canonical tagged COSE_Sign1 encoding (including the `d2` tag byte), not its text representation, payload alone or reconstructed signature. `canonical_inner_message_bytes` means the exact COSE embedded message payload bytes, after canonical/schema checks. In the table `protected` is the literal byte string `h'a10132'`; `payload` is the exact embedded typed CBOR bytes, as a byte string inside Sig_structure.

| Result | Exact derivation | Type |
|---|---|---|
| Identity ID | `H(C(["arqs-e2ee.identity", 1, identity]))` | bstr(32) |
| Invitation hash | `H(signed_invitation_bytes)` | bstr(32) |
| Response hash (intermediate) | `H(signed_response_bytes)` | bstr(32) |
| Relationship ID | `H(C(["arqs-e2ee.relationship", 1, invitation_hash, response_hash]))` | bstr(32) |
| COSE signature input | `C(["Signature1", protected, h'', payload])` | bytes |
| HPKE info | `C(["arqs-e2ee.hpke", outer_header])` | bytes |
| HPKE AAD | `h''` | zero bytes |
| HPKE plaintext | `signed_message_bytes` | bytes |
| Envelope wire bytes | `C([outer_header, enc || ct])` | bytes |
| Replay digest | `H(canonical_inner_message_bytes)` | bstr(32) |
| Replay key | tuple `(local_identity_id, relationship_id, sender_identity_id, message_id)` | 32/32/32/16-byte fields; local storage tuple, not a new wire object |
| Portable artifact | literal ASCII `e2ee1:` + unpadded canonical Base64URL of the complete signed artifact | ASCII text |

The relationship hash format version is fixed at 1 in V1; it is distinct from artifact and identity format versions. The identity hash domain version is fixed at 1 and corresponds to the V1 identity derivation. Hash inputs use initiator/responder order, never lexicographic sorting. Use actual validated artifact bytes for retry and transcript derivation. The sender uses a fresh HPKE context for each new encryption; a retry may reuse the entire previously generated ciphertext unchanged.

## References

Normative standards:

- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174), requirement language.
- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html), HPKE, including security limitations and test vectors.
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), X25519.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), HKDF.
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), Ed25519 and test vectors.
- [RFC 8610](https://www.rfc-editor.org/rfc/rfc8610), CDDL.
- [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html), deterministic CBOR.
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html), COSE structures and signature input.
- [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), fully specified Ed25519 COSE identifier.
- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648), Base64 and Base64URL.
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), GCM; [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), SHA-256.

