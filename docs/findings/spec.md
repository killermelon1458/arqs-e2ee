# Findings — specification / standards / adversarial-validation workstream

Scope: PROTOCOL_V1.md Revision 2, IMPLEMENTATION_PLAN.md, ARQS_INTEGRATION.md,
INTEROP_CLI.md (baseline, not open to redesign). Branch `ws/spec`. Every
"evidence" item below was executed; commands are in `spec/cddl/README.md`,
`test-vectors/generator/README.md` and `interop/README.md`. No normative text was
changed; proposals need user approval.

**Revision 3 update (2026-11-30).** The user approved SPEC-02 and SPEC-03 (with SPEC-05); they are applied
in Draft Revision 3 together with editorial items on which both implementations already agree. Statuses
below are current; the consolidated cross-workstream table is [`../FINDINGS.md`](../FINDINGS.md).

Classes: **N** = normative specification issue (wire-observable divergence or
security-relevant ambiguity), **N-ed** = normative but editorial/clarifying,
**I** = implementation/provider hazard (spec is fine, implementations are at risk),
**T** = project tooling (INTEROP_CLI, validators), **Info** = verified/recorded fact.

| ID | Sev | Class | Summary | Status |
|---|---|---|---|---|
| SPEC-01 | high | I | pyca/cryptography (OpenSSL 4.0.3) Ed25519 verify accepts small-order A, small-order R and noncanonical small-order A; not a §5.1 verifier on its own | resolved (both implementations: K-03, PY-F03) |
| SPEC-02 | medium | N | ARQS ACK statuses give the hostile relay a classification oracle (relationship active/revoked/unknown, pending invitation present) and some outcomes have no mapping | approved-and-applied-rev3 |
| SPEC-03 | medium | N | Checks required before PAIRING_DEFERRED (key-independent signature checks, tombstone "match") are underspecified → wire-observable divergence | approved-and-applied-rev3 |
| SPEC-04 | medium | I | OpenSSL HPKE decrypts an envelope whose `enc` has bit 255 set; explicit `enc` canonical checks are mandatory | resolved (both implementations: K-01, PY-F02) |
| SPEC-05 | low | N | Receive-side enforcement of the application-payload limit is implicit; envelope bound alone admits payloads up to ~max+550 | approved-and-applied-rev3 |
| SPEC-06 | low | N | §4.3 exterior-whitespace handling (MAY trim; "at most 256 bytes") permits divergent acceptance of pasted text | bound wording applied (editorial, Rev 3); MUST trim applied in Rev 4 (user-approved) |
| SPEC-07 | low | N | Key-reuse rule ("distinct known peer identities") does not say whether revoked peers count; inspect vs accept responsibility for local-state checks unclear | resolved (editorial, Rev 3 §6.4) |
| SPEC-08 | low | N-ed | Clock-rollback recovery: whether `invite` is blocked until acknowledgment, and which operations update the high-water mark | resolved (editorial, Rev 3 §6.1; INTEROP_CLI rev 2) |
| SPEC-09 | low | N-ed | Deferral quota can be exhausted by anyone holding the receiver's public artifacts while an invitation is pending | resolved (informative note, Rev 3 §8.2) |
| SPEC-10 | low | T | INTEROP_CLI gaps (store flag position, verify-vectors store, exit codes, inspect semantics, clock acknowledgment, relocatable stores) | resolved (INTEROP_CLI rev 2) |
| SPEC-11 | info | T | Appendix A CDDL machine-validated; no grammar defect; cddl-rs 0.10.7 unusable as reference, Ruby cddl lenient on float/bignum literals | resolved |
| SPEC-12 | info | Info | §4.3/§10 size arithmetic verified consistent; envelope overhead ≤ 474 bytes | resolved |
| SPEC-13 | info | I | RFC 8032 §6 reference code fails to reject sign bit with x = 0 for y = p−1; unsafe as a canonicality oracle | resolved (generator oracle reduces first) |
| SPEC-14 | info | Info | RFC 9180 text has no vector for the V1 suite; CFRG JSON vector has non-empty AAD at seq 0 | resolved (fixtures; plan wording Rev 3) |
| SPEC-15 | info | I | Wycheproof `acceptable` does not map to V1; use `key-validation.json` expectations | resolved |
| SPEC-16 | info | Info | Non-committing AES-GCM: multi-recipient ciphertexts are possible for a malicious sender but neutralised by outer recipient check + inner binding | accepted-limitation |
| SPEC-17 | info | Info | Low-order X25519 and small-order Ed25519 encoding sets enumerated and shown complete (14 each) | resolved |
| SPEC-18 | low | N | Rev 3 §8.2.1: whether R must be shown to decode to a curve point (x exists) before deferral is not decided | resolved (Rev 4, user-approved: not a pre-deferral check) |

---

## SPEC-01 — OpenSSL-backed Ed25519 is not a §5.1 verifier (high, I)

**Evidence.** `test-vectors/v1/key-validation.json`, `provider_observations`
(pyca/cryptography 50.0.2 with OpenSSL 4.0.3; PyNaCl 1.6.2/libsodium):

- Crafted corpus (44 signature vectors): OpenSSL disagrees with the §5.1 expectation on
  16, all of them *accepting* what V1 rejects: all 8 canonical small-order A, all 6
  noncanonical small-order A encodings (y ≥ p and sign-bit-with-x=0), `R = identity`
  with `S = k·a`, and `A = R = identity, S = 0`.
- Wycheproof ed25519 tcId 152–159 (`SmallOrderPublicKey`): OpenSSL accepts; V1 rejects.
- ed25519-speccheck cases 0, 1, 2, 11: OpenSSL accepts; V1 rejects.
- `Ed25519PublicKey.from_public_bytes` loads 49 of the 49 public keys V1 rejects.
- libsodium (PyNaCl) agreed with the §5.1 oracle on **every** crafted, speccheck and
  Wycheproof case (0 disagreements), including accepting the two mixed-order
  cofactorless-valid vectors and rejecting cofactored-only ones.

**Impact.** A small-order A (e.g. the identity point) makes `[S]B = R + [k]A` hold for
`R = [r]B, S = r` on *every* message: anyone can produce "signatures" for such an
identity. V1 forbids importing it; an implementation that relies on OpenSSL alone would
pair with it and accept forged messages for it. Wire-observable divergence and a
release-gate failure (IMPLEMENTATION_PLAN "provider conformance … is a release gate").

**Resolution (implementation).** Python: use libsodium (PyNaCl) for Ed25519 verify, or add
explicit pre-checks (canonical y < p, sign bit, small-order via a vetted routine, S < L)
before OpenSSL. Kotlin/Tink: run `key-validation.json` (all three arrays) as a gate; the
spec already says to record a blocker if the provider cannot meet §5.1. No spec change.

## SPEC-02 — ARQS ACK statuses are a remote classification oracle (medium, N)

**Affected.** ARQS_INTEGRATION.md "Receiver disposition and custody" table; PROTOCOL_V1
§8.1 last sentence ("Do not expose remote cryptographic failure details automatically"),
§8 ("relationship ID … remain encrypted"), §2 metadata row.

**Analysis.** The relay is the adversary (§2). The normative mapping sends it distinct
statuses: `invalid` (AEAD, signature, context, ID conflict), `rejected`
(unknown/revoked relationship, size), `received` (PAIRING_DEFERRED), `unsupported`.
Pairing artifacts are not confidential (§2), so a party that saw A's invitation and B's
response knows B's X25519 key, B's recipient ID and the relationship ID R. It can seal
its own valid HPKE envelope to B carrying an inner message that claims relationship R and
sender = A's identity ID (both public) but is signed with its own key, and observe the ACK:
`invalid` ⇒ R is ACTIVE at B (signature fails under A's pinned key), `rejected` ⇒ R revoked or
unknown, `received` ⇒ R unknown *and B currently has a pending invitation*. A random
relationship ID probes "pending invitation present" alone. This leaks pairing,
revocation and invitation state that §8 implies is hidden, contradicting §8.1's
no-failure-details rule. Also, the table has **no row** for "wrong local recipient"
(outer recipient ≠ local identity) or "invalid encapsulation" (low-order/noncanonical
`enc`), so two carriers can legitimately send different statuses for them.

**Proposed resolution.** (1) Map every PERMANENT_REJECT arising after the outer header
parses (AEAD, encapsulation, inner structure, signature, context, unknown/revoked
relationship, ID conflict, recipient mismatch, policy size) to one status (`rejected`),
keeping `unsupported` only for unknown outer version/profile, which is visible in clear
anyway. (2) Add to §2's metadata row: "the carrier can learn whether an unknown-relationship
envelope was quarantined (pending invitation present)", or require deferral-eligible and
non-eligible unknown inputs to be indistinguishable to the relay (ACK `received` for both
and drop the latter locally), at the cost of local quota. Requires user approval.

**Rev 3 (approved and applied).** Uniform ARQS status `received` for every completed custody disposition
(ACCEPTED, DUPLICATE, every PERMANENT_REJECT, PAIRING_DEFERRED after quarantine commit); TRANSIENT
unacknowledged; classification local; residual timing/retry/receipt side channels documented
(ARQS_INTEGRATION.md; PROTOCOL_V1 §2, §8.2). This takes the stronger alternative of (2) and covers the two
missing rows (wrong recipient, invalid encapsulation).

## SPEC-03 — Pre-deferral checks underspecified (medium, N)

**Affected.** §8.2 (PAIRING_DEFERRED row; "an input must pass all applicable structural,
local-context, recipient and size checks"; "no revoked tombstone matches"), §8.1 steps 3–5.

**Divergence 1.** For an unknown relationship the signature cannot be verified, but several
signature checks are key-independent: 64-byte length, `S < L`, R canonical and not small
order. One careful implementation classifies an unknown-relationship message with
`S ≥ L` as "invalid structure/signature" → PERMANENT_REJECT (ARQS `invalid`); another
treats signature validation as deferred → PAIRING_DEFERRED (ARQS `received`). Both are
defensible readings. Fixtures `env-inner-S-plus-L` / `env-inner-small-order-R` cover only
the known-relationship case for that reason.

**Divergence 2.** "No revoked tombstone matches": matching the relationship ID only, or
also the inner `sender_identity_id` against revoked peers? A revoked peer (whose key B
still knows) sending under a fresh random relationship ID is deferred by one reading and
rejected by the other.

**Proposed resolution.** State explicitly: before deferral the receiver MUST complete
§8.1 steps 1–3 including the COSE_Sign1 structure, the protected-header bytes, signature
length, `S < L` and R decoding / small-order rejection (key-independent, cheap, reduces
quarantine abuse), and "tombstone matches" means the inner relationship ID equals a
tombstoned relationship ID (sender-ID matching MAY additionally reject). Add fixtures for
both once decided.

**Rev 3 (approved and applied, §8.2.1).** Ten explicit checks; key-independent signature checks are
64-byte length, `S < L`, R canonical (y < p, no sign bit for x = 0) and R not small order; tombstone
matching by relationship ID only and the sender ID MUST NOT be used to reject (the "MAY additionally
reject" option above was **not** adopted, because a revoked peer may legitimately re-pair). R point
decodability is not in the approved list: SPEC-18. Fixtures: `env-predefer-*` (10 cases).

## SPEC-04 — OpenSSL HPKE accepts high-bit `enc` (medium, I)

**Evidence.** `negative-envelopes.json` case `env-enc-high-bit`: `enc` = genuine ephemeral
key with bit 255 set; ciphertext crafted (test-only key schedule, self-tested against the
RFC 9180 vector) so that `kem_context` uses the transmitted bytes. pyca/cryptography 50.0.2
`hpke.Suite.decrypt` (OpenSSL 4.0.3) **decrypts it** to A's validly signed `m1`
(`verify_fixtures.py` asserts the hazard reproduces). OpenSSL also reduces u ≥ p and masks
bit 255 for X25519 public keys (`key-validation.json`, 19 noncanonical u values all
produce shared secrets). Low-order `enc` (all 7 masked values, crafted with the all-zero
DH) is rejected by OpenSSL HPKE.

**Impact.** Only the holder of the ephemeral secret (the sender) can craft this, so it is
not third-party malleability; replay protection would classify the result as DUPLICATE
or ACCEPTED rather than PERMANENT_REJECT — wire-observable divergence, release-gate failure.

**Resolution (implementation).** Check `enc` (exactly 32 bytes, bit 255 clear, u < p,
not low order) before calling the provider; same for identity X25519 keys at import.
§5.1 already requires this. No spec change; optionally add an informative note that common
providers mask/reduce silently.

## SPEC-05 — Receive-side application-payload limit implicit (low, N)

**Analysis.** §10 bounds the envelope at `max_payload + 1,024` and the decrypted signed
message at the same value, but measured overhead is at most 474 bytes (SPEC-12), so an
envelope within the bound can carry an application payload up to ≈ `max_payload + 550`.
§8.1 step 5 says "validate message and payload bounds" without saying the payload must be
≤ the configured maximum. One implementation may accept a 1,048,600-byte payload, another
reject it → ACCEPTED vs PERMANENT_REJECT.

**Proposed resolution.** §8.1 step 5 / §10: "The receiver MUST reject (PERMANENT_REJECT,
policy size violation) an application payload longer than its configured maximum." Fixtures
`env-payload-at-limit` / `env-payload-over-limit` (limit 64) already assume this.

**Rev 3 (approved and applied):** §8.1 step 3, §8.2.1 item 6, §10. Added `env-predefer-payload-{over,at}-limit`.

## SPEC-06 — Exterior whitespace in artifact text (low, N)

**Affected.** §4.3 ("MAY trim leading/trailing ASCII space, tab, CR or LF … after bounding
the raw input to 5,724 bytes (at most 256 bytes of exterior whitespace)"), §10 pairing text row.

**Analysis.** (a) MAY means a pasted artifact with a trailing newline is accepted by one
implementation and rejected by another — user-visible cross-implementation behaviour.
(b) It is unclear whether "> 256 bytes of exterior whitespace" is an independent rejection
rule when the raw input is still ≤ 5,724 bytes (e.g. 300 spaces + a 514-character artifact).
Fixtures `text-exterior-whitespace` and `text-exterior-whitespace-257` are therefore marked
`implementation-defined` with the required decoded bytes if accepted.

**Proposed resolution.** Make the decoding API behaviour fixed: either MUST trim exactly that
set (recommended; copy/paste realities) or MUST NOT trim; and either delete the parenthetical
or say "reject if leading plus trailing whitespace exceeds 256 bytes". Non-ASCII whitespace,
VT, FF, BOM remain rejected (fixtures already).

**Rev 3.** Both implementations trim exactly SP/HT/CR/LF and reject raw > 5,724, total exterior
whitespace > 256, trimmed > 5,468 (K-05, PY-F12), so the bound wording was applied editorially (§4.3, §10)
and `text-exterior-whitespace-257` is now `reject` (a non-trimming implementation rejects it too);
boundary case `text-exterior-whitespace-256` added. MAY → MUST trim remains awaiting approval.

**Rev 4 (user-approved 2026-11-30).** §4.3 now requires trimming exactly ASCII SP, HT, CR and LF within the
existing bounds; `text-exterior-whitespace` and `text-exterior-whitespace-256` are required `accept` with the
decoded bytes checked. No implementation change was needed.

## SPEC-07 — Key-reuse and local-state checks (low, N)

**Analysis.** §6.4: "reject reuse of either key across distinct known peer identities". It is
not stated whether peers whose relationships are REVOKED (tombstoned) are "known". Also,
§6.1 lists context equality and self-pairing among things B "checks", but INTEROP_CLI's
`inspect` is "strict parse + signature verification" — whether inspection reports
context mismatch / local-key reuse as invalid is open. The fixtures use
`expected.rejected_by: ["accept-invitation"]` for these.

**Proposed resolution.** Define "known peer identities" as all peer identities in any
relationship record, including tombstones, for the identity lifetime (consistent with
"retain … tombstones for the lifetime of the local identity"). State that inspection MAY
report but acceptance MUST enforce context, self-pairing and key-reuse rules.

## SPEC-08 — Clock-rollback recovery details (low, N-ed)

**Analysis.** §6.1: after rollback detection pending invitations are invalidated; "after
explicit local acknowledgment of a corrected clock, a new high-water epoch may be
established … then a new invitation may be issued." Not stated: (a) whether `invite` MUST
fail while wall time < mark and no acknowledgment happened (the harness stub fails it; a
real implementation might silently re-epoch); (b) whether `open` (deferral expiry, which also
uses time) and `inspect` update or consult the mark. INTEROP_CLI exposes no acknowledgment
command, so recovery cannot be tested cross-language.

**Proposed resolution.** State (a) MUST fail until acknowledged; (b) deferral deadlines use
the same mark and expire on rollback (already hinted in §8.2), inspection is read-only and
must not advance the mark. Add an `acknowledge-clock` test command to INTEROP_CLI (lead-owned).

## SPEC-09 — Deferral quota exhaustion (low, N-ed)

**Analysis.** While any invitation is pending, every structurally valid, correctly
addressed envelope with an unknown relationship qualifies for deferral. B's X25519 key and
recipient ID are in B's public response; A's are in A's invitation; so anyone who saw an
artifact can fill the suggested 32-entry / 8 MiB quota with valid HPKE ciphertexts, after
which genuine early messages from the real peer are rejected ("reject further unknown inputs
instead of evicting"). §10 asks for rate limits but no throttle key is trustworthy before
authentication.

**Proposed resolution.** Informative note in §8.2: quota exhaustion is expected under attack;
pairing correctness must not depend on deferral; senders rely on their outbox and SHOULD
retry after the peer confirms (§6.5). No wire change.

## SPEC-10 — INTEROP_CLI gaps (low, T; lead-owned document)

Found while writing `interop/harness.py`:
1. Position of `--store DIR` relative to the subcommand is unspecified (harness has
   `--store-position before|after`, default before).
2. `verify-vectors DIR` needs a store under the literal "missing store is an error for
   every command except init" rule; harness runs `init` first. Say whether a store is needed.
3. Exit codes for failing `seal` (revoked/unknown relationship, oversize), `revoke`,
   `cancel-invitation`, and their stdout are unspecified (harness only checks non-zero).
4. `inspect` behaviour for context mismatch / self keys (SPEC-07) and `kind` naming.
5. `open` `category` value on ACCEPTED/DUPLICATE (null vs absent).
6. `ARQS_E2EE_TEST_NOW_EPOCH_MS` replaces the wall clock only; implementations that also
   use monotonic elapsed time as expiry evidence (§6.1) need that disabled/faked too, or
   expiry tests become nondeterministic.
7. No `acknowledge-clock` command (SPEC-08).
8. The `pairing-deferred` scenario snapshots a receiver store by directory copy; INTEROP_CLI
   should state stores are relocatable directories (or provide a test-only snapshot command).

## SPEC-11 — CDDL machine validation (info, T)

Appendix A extracted verbatim (`spec/cddl/arqs-e2ee-v1.cddl`, SHA-256
`27f250dd…9b1d`). Ruby `cddl` 0.12.14 parses it; 274 instances over all five entry points
(+ signed-message plaintexts inside envelopes): 272/274 agree with the generator's
structural expectation. The two disagreements are Ruby leniency (half-float `1.0` and tag-2
bignum `1` match literal `1`). `.regexp` is implicitly anchored in Ruby (trailing LF,
embedded LF, prefix-match rejected); `bstr .size (48..18446744073709551615)` works (47
rejected, 48 accepted; the Ruby *generator* overflows on that range); `.cbor` validates the
embedded item and rejects embedded trailing bytes. cddl-rs 0.10.7 rejects the verbatim file
(lowercase hex in `h'a10132'`), panics on byte-string literals inside arrays, does not anchor
`.regexp`, and ignores trailing bytes (247/274 with a documented workaround grammar). Neither
tool checks deterministic encoding (32 noncanonical/indefinite instances validate in both), as
Appendix A already warns. **No grammar defect.** Recommendation: use the Ruby tool as the
reference validator; never use a generic CDDL validator as an acceptance check.

**Revision 4 confirmation (2026-11-30).** Re-run on the Revision 4 corpus: Ruby 294/296, cddl-rs
269/296 (same disagreements). The two Ruby disagreements were reproduced with one-line grammars
(`spec/cddl/repro/ruby_numeric_literal.py`, results in `spec/cddl/README.md`): Ruby matches the
literal `1` against 1.0 (any float width) and against tag-2 bignum 1, where cddl-rs rejects both.
Both tools accept a tag-2 bignum as `int`/`uint`, so the grammar alone does not exclude bignum
integer encodings with these tools; §4.1 does, and both implementations reject both instances.
Editorial sentence added to the Appendix A prose (grammar and its SHA-256 unchanged).

## SPEC-12 — Size arithmetic (info)

4,096 bytes → ⌈4096·4/3⌉ = 5,462 unpadded Base64URL characters (4096 = 3·1365 + 1 →
1365·4 + 2); + 6 prefix = 5,468; + 256 = 5,724. §4.3 and §10 agree. Largest valid
artifact (128-byte context): invitation 350 bytes, response 381 bytes (514 text chars).
Envelope overhead over the application payload (128-byte context): 466–474 bytes for
payloads < 4 GiB, 486 above; the decrypted signed message is payload + ≤ 376. The
`+1,024` margins hold; the decrypted-message bound is never the binding one (max signed
message within the envelope bound is payload + 918). ARQS: 256 KiB packet ⇒ envelope
≤ 196,608 bytes before JSON overhead ⇒ payload well below the 1 MiB default (already noted
in ARQS_INTEGRATION).

## SPEC-13 — RFC 8032 §6 reference code canonicality bug (info, I)

`recover_x` computes `x2 = (y*y-1) * modp_inv(d*y*y+1)` without reducing mod p before
`if x2 == 0`, so for y = p−1 (point (0,−1)) with sign bit 1 it returns x = p instead of
rejecting. Anyone using the RFC code as a test oracle for §5.1 "sign bit with x = 0" will
misclassify `ecff…ff` with the top bit set. The generator's oracle reduces first
(documented in `vecgen/oracle_ed25519.py`).

## SPEC-14 — RFC 9180 vector coverage (info)

RFC 9180 Appendix A contains no vector for DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
AES-256-GCM. The CFRG companion `test-vectors.json` has exactly one Base-mode entry for it
(extracted to `test-vectors/external/derived/`), whose sequence-0 encryption uses a non-empty
AAD, so it does not exercise V1's exact `aad = h''` single-shot shape; pyca/cryptography's
single-shot HPKE API has no AAD parameter and cannot be checked against it. The V1 fixtures
(`valid.json` messages: pyhpke seal with `DeriveKeyPair(ikmE)`, OpenSSL open) fill that gap.
IMPLEMENTATION_PLAN's "Use RFC 9180 … published vectors" should read "the RFC 9180 companion
vectors (CFRG repository)".

## SPEC-15 — Wycheproof result mapping (info, I)

Wycheproof marks small-order Ed25519 keys (tcId 152–159) and low-order / noncanonical X25519
public keys `acceptable`; V1 rejects them. Mixed-order Ed25519 keys (tcId 160–180) are
`acceptable`; V1 accepts them when the cofactorless equation holds. 474/518 Wycheproof
x25519 cases are V1-accept (all canonical, non-low-order, including 210 twist points), 44
reject. Implementations must take expectations from `key-validation.json`
(`cross_reference`), not from the Wycheproof `result` field.

## SPEC-16 — Non-committing AEAD (info, accepted limitation)

AES-256-GCM is not key-committing; a malicious *sender* (who knows the HPKE shared secrets
for any recipients it chooses) can craft one ciphertext that authenticates under two
recipients' key schedules. V1 neutralises this: the outer recipient ID is checked against the
local identity before HPKE (§8.1 step 1) and binds the `info`, and the inner signed message
binds recipient, relationship and context. No action; could be noted in security considerations.

## SPEC-17 — Low-order / small-order enumeration (info)

Computed (not hard-coded) in `gen_key_validation.py`: the canonical X25519 low-order set is
{0, 1, p−1, two order-8 u values} — from the Edwards 8-torsion mapped to Montgomery u plus the
twist 4-torsion (A²−4 is a non-residue, twist order 4·q′ with q′ prime by 16-base
Miller–Rabin). Over all 2²⁵⁶ 32-byte strings exactly 14 encodings are low order after RFC 7748
decoding (5 canonical, p and p+1, and those 7 with bit 255 set). For Ed25519 exactly 14
encodings decode (laxly) to the 8 small-order points: 8 canonical, y ∈ {p, p+1} with either
sign (4), and sign bit 1 with x = 0 for y ∈ {1, p−1} (2). All are in `key-validation.json`,
supporting §5.1's claim that the definition covers the canonical set independently of
provider blacklists.

---

## SPEC-18 — R decodability before deferral (low, N; resolved Rev 4)

**Affected.** PROTOCOL_V1 Draft Rev 3 §8.2.1 item 7.

**Issue.** The approved key-independent checks are 64-byte length, `0 <= S < L`, R canonical (y < p,
no sign bit when x = 0) and R not small order. A canonical R whose y has no valid x (not a curve point) is
also detectable without the sender key, but only by a curve decoding (square root), which both reference
implementations obtain from the provider during verification only (Kotlin: "an R with no valid x can never
match" inside Tink; Python: libsodium `crypto_sign_open`). Draft Rev 3 does not list it, so such an
input is PAIRING_DEFERRED as drafted; an implementation that decodes R eagerly would reject it, a
divergence in local outcome (carrier-visible only through timing, since the ACK is uniform).

**Evidence.** Rev 3 §8.2.1; `key-validation.json` `ed25519-sig-R-not-on-curve`; feasibility docs
(Kotlin §4, Python §3). No fixture added for the unknown-relationship case pending decision.

**Proposed resolution.** State explicitly that R point decodability is **not** a pre-deferral check (it
is decided by the full §8.1 rerun after pairing), giving deterministic PAIRING_DEFERRED; add fixture
`env-predefer-R-not-on-curve` → PAIRING_DEFERRED. **Alternative:** require it (MUST reject), which needs
a provider decode API or a vetted supplementary routine in both implementations.

**Resolution (Draft Revision 4, user-approved 2026-11-30).** The proposed clarification was adopted
(§8.2.1 item 7): curve-point decodability of R, which needs full signature verification, is not a
pre-deferral check; no custom curve arithmetic is introduced. Fixture `env-predefer-R-not-on-curve`
(R = canonical y = 2, which has no x) → PAIRING_DEFERRED was added; `verify_fixtures.py` re-derives it
from the byte/integer checks only, and both implementations' unit tests confirm rejection
(INVALID_SIGNATURE) by the full rerun after pairing.

## Non-findings checked (no issue)

Transcript/relationship derivation order; domain separation of the three signed payload types;
response bound to exact invitation bytes (fixtures `resp-hash-of-text`, `-of-payload`,
`-of-untagged`); reflection and re-encryption to another recipient rejected by inner recipient
binding; replay key includes sender so both directions share one relationship safely; digest
over the inner payload makes re-encryption and signature re-randomisation DUPLICATE;
framing examples in IMPLEMENTATION_PLAN reproduce exactly (`846a5369…404100`); §9's
112-byte record figure (32+32+16+32) and Appendix B replay-key sizes are consistent.
