# Specification decisions — plain-language handoff (resolved)

**Status 2026-11-30: all seven decisions below were reviewed by the user and applied in Draft Revision 4**
(PROTOCOL_V1.md Revision 4 changelog; implementation and test evidence in FINDINGS.md). The explanations
below are kept as the rationale record; they describe Revision 3 behaviour. K-07 (replacement target), which
was not part of this handoff, was approved separately and applied in Draft Revision 4 (FINDINGS.md). The
last open question from the Revision 4 review (KR4-02 / PR4-07, deferral clock) was approved on 2026-12-01 and
applied in Draft Revision 5 (§8.2 rule 7). No decision is pending.

| Finding | Authorized resolution | Differs from the recommendation below? |
|---|---|---|
| KR-R8 | Keep rejecting local-key reuse and historical signing-key reuse across distinct identities; reject encryption-key reuse across distinct **active** peers; allow explicit pairing when the encryption key was previously associated only with revoked relationships | Yes: an encryption key held by an ACTIVE peer still blocks (the recommendation allowed it with a warning) |
| SPEC-18 | Curve-point decodability of R is not a pre-deferral check; fixture added; no custom curve mathematics | No |
| SPEC-06 part b | MUST trim exactly surrounding ASCII SP, HT, CR, LF within existing limits | No |
| PY-F06 part b | Kotlin's rule: cancellation unless reliable evidence independently establishes expiry | No |
| PY-F08 (1)–(3) | All three, plus: never extend the deadline through retries or unrelated invitations; check new relationships before deleting ciphertext of consumed invitations; keep ciphertext on transient failure; remove permanently invalid messages promptly after complete revalidation | No |

**Correction (PY-F08 case 3).** The "Current behaviour" text below says Kotlin kept a still-unverifiable
message until its 24-hour deadline. That was wrong (taken from a Kotlin code comment): Kotlin already
rejected it during reprocessing. Codifying the rules instead found that Python discarded held messages tied
to a just-completed pairing when it detected a clock rollback; Python was changed. See FINDINGS.md.

## KR-R8 — Someone you once paired with can block a future pairing (medium)

**Example.** Alice pairs with Eve. Eve's pairing identity contains Bob's public *encryption* key, copied from any
of Bob's public pairing codes, instead of her own. Pairing never proves that someone owns the encryption key they
present; it only proves ownership of the signing key. Later Alice revokes Eve. When Alice tries to pair with Bob,
her library refuses: "Bob's encryption key was already used by another peer (Eve)". The refusal is permanent until
Alice or Bob resets their identity, which discards all their other relationships.

**Current behaviour.** Both implementations reject reuse of either public key across different peer identities,
including revoked ones (§6.4, worded in Rev 3).

**Consequences.** Availability only: a targeted denial of a future relationship. Eve gains no ability to read or
forge Alice's or Bob's messages. It needs Eve to have been trusted once. Affects every application that pairs with
more than one party (messaging, notifications); low practical risk for an app that pairs one user's own devices.

**Proposed change.** Apply the cross-peer reuse rule only to the signing key, whose ownership is proven. Treat a
reused encryption key as a warning, not a rejection. Keep rejecting reuse of the local identity's own keys.
- Why it is safe: messages are addressed by full identity fingerprint and the signed inner message names the
  recipient, so Bob would never accept a message meant for Eve. Eve choosing Bob's key only stops *Eve* from
  reading her own mail; she could forward plaintext anyway.
- Trade-off: two pinned peers may share an encryption key; diagnostics must not assume uniqueness.
- Alternatives: (a) ignore revoked peers for the encryption-key check only, which still blocks while Eve is active;
  (b) keep current behaviour as an accepted limitation; (c) a future profile with proof of encryption-key ownership.

**Category.** Reliability/availability. It is interoperability-relevant only if implementations diverge; today
both behave the same.

**Recommendation.** Adopt "signing key only" before wire freeze. Medium urgency; not a blocker for initial
Pumping Tracker integration.

## SPEC-18 — A malformed signature component in a message from an unknown sender (low)

**Example.** Alice has a pending invitation. An attacker sends her a message claiming a relationship she doesn't
know yet. Its signature's first half (R) is a correctly formatted number that is not a valid curve point. Checking
that needs elliptic-curve decoding, which the libraries only do while verifying a signature, and that needs the
sender's key, which Alice doesn't have yet.

**Current behaviour.** Both implementations hold the message as PAIRING_DEFERRED. When pairing completes they
re-verify it in full and reject it.

**Consequences.** At most one quarantine slot is used until pairing ends. An attacker can achieve the same with a
well-formed but wrong signature, which must be deferred anyway because Alice can't check it yet. So this adds no
new abuse. With the uniform ARQS `received` ACK it is not visible to the relay either.

**Proposed change.** State explicitly that curve-point validity of R is *not* a pre-deferral check, and add a
fixture. Alternative: require it, which needs a curve-decoding API from the provider or extra vetted code in both
implementations, for no security gain.

**Category.** Consistency of local outcome; no security or wire effect.

**Recommendation.** Approve "not a pre-deferral check". Low urgency, documentation plus one fixture.

## SPEC-06 part b — Whitespace around pasted pairing codes (low)

**Example.** A user copies an `e2ee1:` invitation from a chat app that appends a newline, or pastes it with a
leading space. The spec says implementations MAY trim spaces, tabs, CR and LF around the code.

**Current behaviour.** Both implementations trim exactly those four characters, within the size bounds now stated
in Rev 3.

**Consequences.** A third-party implementation that chooses not to trim would reject the same pasted text: "invalid
code" in one app, accepted in another. The trimmed whitespace is never part of the signed bytes, so there is no
security effect.

**Proposed change.** MUST trim exactly SP/HT/CR/LF, and nothing else. All other characters, including other
Unicode whitespace, stay rejected. Trade-off: none practical; slightly more prescriptive. Alternative: keep MAY
(the boundary fixtures stay "implementation-defined"), or MUST NOT trim (worse usability).

**Category.** Interoperability and usability of the text format.

**Recommendation.** Approve MUST trim. Low urgency, no code change needed.

## PY-F06 part b — What a clock rollback records for an invitation that may already have expired (low)

**Example.** At 09:00 Alice creates an invitation valid for 24 hours. Her clock briefly jumps to 11:00 the next
day (the stored "latest time seen" becomes that), then is corrected back to 10:00 today. The library detects the
rollback and must retire pending invitations.

**Current behaviour.**
- Python marks the invitation EXPIRED, because its expiry is before the latest time seen.
- Kotlin marks it CANCELLED with a clock-failure reason, unless monotonic (since-boot) time independently proves
  24 hours have passed.

Both refuse to complete it either way, and the user must issue a new invitation.

**Consequences.** Only the recorded terminal reason differs: "expired" versus "cancelled: clock problem", visible in
app UI and diagnostics. Nothing is visible on the wire, and security is identical.

**Proposed change.** Record EXPIRED only when expiry is proven by a trustworthy observation (monotonic evidence);
otherwise CANCELLED with a clock-failure reason (Kotlin's rule). The "latest time seen" may itself be the bogus
future time, so calling the invitation "expired" on that basis is misleading. Alternative: Python's rule.

**Category.** Consistency of local state and diagnostics only.

**Recommendation.** Adopt Kotlin's rule; change Python (small). Low urgency.

## PY-F08 — Housekeeping of messages held while pairing is in progress

Context: when a message arrives for a relationship that is still being paired, the receiver may hold the
encrypted message (quarantine) for a bounded time, then re-check it once pairing completes.

### Case 1 — Don't discard held messages at the moment pairing completes (medium)

**Example.** Bob sends his first message before Alice finishes pairing; Alice holds it. Alice completes pairing,
so the invitation becomes CONSUMED. A literal reading of "retain until the last pending invitation ends" would
delete Bob's message immediately, because no invitation is *pending* any more, before it is re-checked.

**Current behaviour.** Both implementations now keep such messages until they are reprocessed or their deadline
passes. Kotlin got there through review fix KR-R7, which also keeps messages whose reprocessing hit a temporary
failure.

**Consequences if unspecified.** Another implementation could silently lose the peer's first messages after
pairing. Reliability, for any application with early messages, such as a notification sent right after pairing.

**Proposed change.** State that held messages tied to a CONSUMED invitation are kept until reprocessed to a final
outcome or their deadline, and that a temporary reprocessing failure never deletes them.

**Recommendation.** Approve. Both implementations already agree, so this is close to editorial. Medium urgency,
because it protects against message loss in other implementations.

### Case 2 — Is the holding deadline limited by the invitation's expiry? (low)

**Example.** An invitation expires in 2 hours; a message is held at its first receipt with the default 24-hour
holding period.

**Current behaviour.** Both use deadline = first receipt + holding period, not capped by the invitation's expiry.
Both discard the message as soon as none of its associated invitations is still pending or awaiting reprocessing.
In practice the message never outlives a usable invitation.

**Consequences.** Slight differences in how long a quarantine slot stays occupied; no security effect.

**Proposed change.** Codify: deadline = first receipt + holding period, plus early removal when no associated
invitation remains pending or consumed-awaiting-reprocess. Alternative: cap the deadline at the latest associated
invitation's expiry; it adds little given early removal.

**Category.** Consistency/resource use. **Recommendation:** approve as codification. Low urgency.

### Case 3 — A held message still unverifiable after a successful reprocess (low–medium)

**Example.** An attacker who saw Alice's invitation sends a deferrable message. Alice pairs with Bob and reprocesses
it. It still doesn't belong to any known relationship, and no other invitation is pending.

**Current behaviour.**
- Python rejects it immediately and frees the quarantine slot.
- Kotlin keeps it until its 24-hour deadline.

**Consequences.** Kotlin holds junk longer, using quota that could be needed for a later pairing's early messages.
The result is local and not wire-visible (the ACK is uniform), but it is a resource/reliability difference.
Rejecting is safe: a complete, non-temporary reprocess has shown the message matches no relationship, and no
pending invitation remains that it could belong to.

**Proposed change.** After a reprocess that completes without temporary failure, a still-unverifiable message
with no remaining pending associated invitation is rejected (Python's rule). Kotlin needs a small change.
Alternative: keep holding until the deadline.

**Category.** Reliability/resource use. **Recommendation:** approve Python's rule. Low–medium urgency.

## Summary

| Finding | Category | Implementations today | Recommendation | Urgency |
|---|---|---|---|---|
| KR-R8 | availability | agree (reject) | signing-key-only reuse rule | medium, before wire freeze |
| SPEC-18 | consistency | agree (defer) | codify "not a pre-deferral check" | low |
| SPEC-06b | interoperability/usability | agree (trim) | MUST trim SP/HT/CR/LF | low |
| PY-F06b | consistency | differ | Kotlin's rule | low |
| PY-F08 (1) | reliability | agree | codify | medium |
| PY-F08 (2) | consistency | agree | codify | low |
| PY-F08 (3) | reliability/resource | differ | Python's rule | low–medium |

None blocks starting a Pumping Tracker integration branch. KR-R8 and PY-F08 (1) and (3) should be decided before
wire freeze or a stable release.
