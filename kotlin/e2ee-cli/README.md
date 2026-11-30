# e2ee-cli — Kotlin interop CLI (TEST-ONLY)

Implements [docs/INTEROP_CLI.md](../../docs/INTEROP_CLI.md) **contract revision 2**. The store is the
explicitly insecure `FileSecurityStore` from `e2ee-testing` (directory with a `TEST-ONLY-INSECURE`
marker, `state.bin` holding **unprotected private keys**, `lock`). Never use it for real data.
Stores are relocatable: the directory holds only relative state, so a copy taken while no CLI
process uses it is an independent, equivalent store.

```
cd kotlin && ./gradlew :e2ee-cli:installDist
C=e2ee-cli/build/install/e2ee-cli/bin/e2ee-cli
$C --store A init --context com.example.chat
$C --store A invite --lifetime-seconds 600          # prints e2ee1:...
$C --store B inspect "$TEXT"
$C --store B accept "$TEXT" --approve <A identity_id hex> [--replace <relationship hex>]
$C --store A complete "$RESP" --approve <B identity_id hex> [--replace <relationship hex>]
$C --store A seal <relationship hex> in.bin env.bin
$C --store B open env.bin out.bin
$C --store A acknowledge-clock
$C verify-vectors ../test-vectors/v1                 # no store needed
```

`--store DIR` is a global option before the subcommand (also accepted after it). It is required for
every command except `verify-vectors`. `ARQS_E2EE_TEST_NOW_EPOCH_MS` replaces the wall clock; while it
is set the CLI provides **no** monotonic clock, so expiry is decided by the test clock alone (without
it the monotonic domain is per process and never comparable across invocations either).

## Outputs and exit codes

| Command | Output |
|---|---|
| any protocol-level rejection | `{"outcome":"PERMANENT_REJECT","category":…}`, exit 2 (transient storage/key failure: `{"outcome":"TRANSIENT",…}`, exit 1); usage errors exit 1 with a message on stderr only |
| `cancel-invitation` | `{"invitation_id":…,"state":"CANCELLED"}`; unknown → `UNKNOWN_INVITATION`, already CANCELLED/EXPIRED/CONSUMED → `PAIRING_CANCELLED`/`PAIRING_EXPIRED`/`PAIRING_ALREADY_USED`, exit 2 |
| `revoke` | `{"relationship_id":…,"state":"REVOKED"}`; idempotent for REVOKED (exit 0, same output); unknown → exit 2 |
| `peers` | `state` ∈ `ACTIVE`/`REVOKED`, `role` ∈ `initiator`/`responder` |
| `seal` | `{"message_id":…}`; unknown/revoked relationship or payload over limit → exit 2 failure JSON |
| `inspect` | success `{"kind","valid":true,"identity_id","invitation_id","context"}`; failure `{"valid":false,"outcome":"PERMANENT_REJECT","category":…}`, exit 2. Strict parsing, signature and configured-context checks; self-pairing / key-reuse / local-state checks are left to `accept`/`complete` |
| `open` | `{"outcome","category","relationship_id","sender_identity_id","message_id"}`; `category` is `null` for ACCEPTED/DUPLICATE; the three IDs are present iff the signature verified under the pinned key (any outcome after a VERIFIED open, e.g. DUPLICATE, MESSAGE_ID_CONFLICT), never for deferred/unauthenticated input. Exit 0 ACCEPTED/DUPLICATE; 2 PERMANENT_REJECT/PAIRING_DEFERRED/IDENTITY_UNAVAILABLE; 1 TRANSIENT. The CLI never takes custody of deferred input. |
| `acknowledge-clock` | `{"ok":true,"retired_invitations":N}`. Retires PENDING invitations still affected by a detected (or ongoing) rollback and starts a new high-water epoch. `invite` exits 2 with `CLOCK_UNRELIABLE` while a detected rollback is unacknowledged |
| `verify-vectors DIR` | `{"passed","failed","files","skipped","failures","category_hint_mismatches","notes"}`; exit 0 iff `failed == 0` and at least one recognised file was processed, else 2 |

The OUT_FILE of `open` is the CLI's "inbox": written to `OUT_FILE.e2ee-tmp` inside the acceptance
transaction and renamed after commit.

## `verify-vectors` (SCHEMA.md fixtures)

`SchemaVectors` (e2ee-testing) processes every recognised file directly inside DIR
(`valid.json`, `negative-artifacts.json`, `negative-text.json`, `negative-envelopes.json`,
`sequences.json`, `key-validation.json`); everything else (`cddl-instances/`, `generated/`, …) is
listed in `skipped`.

* `valid.json`: re-derives every value (keys from seeds, identity CBOR/hash input/ID, payloads,
  Sig_structures, deterministic Ed25519 signatures, COSE bytes, text, hashes, relationship IDs,
  outer header/info, RFC 9180 DeriveKeyPair skE/pkE, deterministic HPKE enc/ct (BouncyCastle,
  test-only), envelopes, replay keys/digests); then the **production engine** opens and accepts every
  message in the named receiver state and reproduces the pairing transcript (`acceptInvitation`
  returns exactly `valid.response`, `completePairing` yields `valid.relationship`).
* case files and `sequences.json`: each case runs on a fresh in-memory store materialised from
  `valid.states` (`FixtureReceivers`; fixture identity loaded through `FixedKeysTestProtector`),
  with `receiver_limits` applied, through `inspectBytes`/`acceptInvitation`/`completePairing`/`open`
  + `acceptVerified`/`revokeRelationship`. `expected.outcome`/`expected.result` must match exactly;
  `category_hint` mismatches are only listed. Without `rejected_by`, a rejected artifact must also
  fail read-only inspection of the required kind; for `stage: pairing` cases (local-state checks,
  which INTEROP_CLI lets `inspect` skip) a mismatch is listed under `notes` (findings K-14).
* `key-validation.json`: every entry through the production §5.1 predicates
  (`WireCodec.isAcceptableX25519`, `isAcceptableEd25519Point`, `verifyEd25519`), plus the
  speccheck and Wycheproof-x25519 cross-reference entries. (Wycheproof-ed25519 cross-reference rows
  carry no message/signature; e2ee-core's `KeyValidationCorpusTest` joins them with the Wycheproof
  file.)

## Generated fixtures

`./gradlew :e2ee-testing:generateFixtures` writes `test-vectors/v1/generated/kotlin/`
(`valid.json`, `negative-artifacts.json`, `negative-envelopes.json`; byte-for-byte reproducible;
`FixtureAndVectorTest` fails if the committed files differ). `valid.json` uses the SCHEMA seed
convention and labels, and is asserted equal to `test-vectors/v1/valid.json` in every field except
`generator`. Negative cases (ids `kt-*`) are Kotlin-crafted; `notes` mark the Rev 3 pre-deferral cases.
