# arqs-e2ee (Python) — ARQS E2EE Convention V1, profile `hpke-ed25519.v1`

**Experimental development preview. Not frozen, not audited.** Independent clean-room
implementation of `docs/PROTOCOL_V1.md` (V1 Revision 2). Findings: `docs/findings/python.md`;
provider feasibility: `docs/feasibility/python.md`.

## Install / test

```sh
cd python
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.lock && .venv/bin/pip install -e .
.venv/bin/python -m pytest                       # full suite
.venv/bin/python -I tools/feasibility.py tests/vectors/external
.venv/bin/python -I tools/gen_fixtures.py fixtures-out/v1      # reproducible, byte-identical
.venv/bin/python -I tools/cddl_check.py ../docs/PROTOCOL_V1.md fixtures-out/v1
```

Runtime dependencies (pinned): `cryptography==50.0.2` (HPKE, X25519), `PyNaCl==1.6.2`
(libsodium Ed25519). Test/tooling only: pytest, hypothesis, pyhpke (deterministic fixture HPKE),
pycddl. Python ≥ 3.10 declared; only CPython 3.12 tested.

## Module map

| Module | Contents |
|---|---|
| `errors` | `Category` (structured error categories), `Outcome` (§8.2), `E2EEError` |
| `limits` | `Limits` (§10 local policy: payload, pending invitations, relationships, deferral quotas) |
| `cbor` | minimal deterministic encoder; strict schema-driven `Reader` (no generic decoder) |
| `text` | `e2ee1:` unpadded canonical Base64URL with bounds (§4.3) |
| `crypto` | provider adapter: §5.1 X25519/Ed25519 predicates, HPKE seal/open, SHA-256, CSPRNG, redacted key holders |
| `wire` | COSE_Sign1 (-19 only), identity/invitation/response/message/envelope shapes, Appendix B derivations |
| `store` | `SqliteStore` (durable), `InMemoryTestStore` (TEST-ONLY), `KeyProtector`, `AesGcmKeyProtector`, `InsecurePlaintextKeys` |
| `clock` | `SystemClock` (wall + boot-scoped monotonic), `ManualClock` (tests) |
| `api` | `E2EE` engine: identity lifecycle, pairing state machines, seal/open, transactional acceptance, deferral |
| `cli` | interop CLI (docs/INTEROP_CLI.md), TEST-ONLY store |
| `vectors` | `verify-vectors` checker for the fixture format below |
| `testing` | TEST-ONLY: engines from fixed keys, pending-invitation import |

## Usage sketch

```python
from arqs_e2ee import E2EE, SqliteStore, AesGcmKeyProtector, Outcome

store = SqliteStore("e2ee.db", key_protector=AesGcmKeyProtector(get_wrapping_key_from_keyring), create=True)
e2ee = E2EE.initialize(store, "org.example.app")     # first run; later: E2EE.load(store)
text = e2ee.create_invitation()                      # PENDING, persisted before return
# peer: resp = peer.accept_invitation(text, approve_identity_id=<initiator id shown to user>)
rel = e2ee.complete_pairing(resp, approve_identity_id=<responder id>).relationship_id
env = e2ee.seal(rel, b"payload").envelope            # retain envelope+message_id for retries
r = peer.open(env)                                   # authenticates; no side effects
if r.verified:
    res = peer.accept_verified(r.verified, write_inbox=lambda conn, v: conn.execute(
        "INSERT INTO inbox VALUES (?, ?)", (v.message_id, v.payload)))
    # ACK the transport only for res.outcome in (ACCEPTED, DUPLICATE)
elif r.outcome is Outcome.PAIRING_DEFERRED:
    peer.defer(env, r)                               # bounded persistent custody; later reprocess_deferred()
```

## Application obligations (§§8–11)

* **Transactions.** `accept_verified(v, write_inbox)` runs the replay check, the application's
  inbox write (on the same SQLite database, `conn` argument) and the replay insertion in one
  `BEGIN IMMEDIATE` transaction, rechecking that the relationship is still ACTIVE inside it. If
  `write_inbox` raises, everything rolls back and the exception propagates. Applications owning
  their own transaction use `accept_in_transaction(conn, v)` on a connection from
  `store.connect_application()` already inside `BEGIN IMMEDIATE`, then write their inbox and
  commit/roll back themselves. There is deliberately no standalone `check_replay`.
* **Throttling.** The core performs no rate limiting. Bound decrypt/verify work, input bytes and
  concurrency before calling `open` (§10).
* **Deferral.** `open` returns PAIRING_DEFERRED only after all structural/context/recipient/size
  checks with a pending unexpired invitation. Carriers record custody with `defer()` (32 entries /
  8 MiB / 24 h defaults, markers count against quotas), call `reprocess_deferred()` after pairing,
  accept verified items and `release_deferred()`.
* **Outbox / message-ID collisions.** The core keeps no outbox; retain `SealedMessage` for retries
  (prefer resending the same envelope; `reencrypt()` re-encrypts the identical signed message).
* **Identity.** `initialize` vs `load` are distinct; `load` never generates keys and reports
  NOT_INITIALIZED / STATE_CORRUPT / KEY_UNAVAILABLE. `reset_identity()` revokes all relationships,
  cancels pending invitations, retires the old keys and returns the revoked relationship IDs for
  transport cleanup. `disable_all_relationships()` for detected state loss/rollback.
* **Clock.** Rollback below the persistent high-water mark retires pending invitations and blocks
  invitation operations until `acknowledge_clock_correction()`.
* **Backups.** Exclude the store database (keys, trust, replay, clock state) from ordinary backups.

### Private keys at rest

`SqliteStore` requires an explicit `KeyProtector`. **`InsecurePlaintextKeys` stores private keys
unprotected** (tests/development only; recorded in the database, and reopening with a different
protector is refused). `AesGcmKeyProtector(wrapping_key_callable)` wraps each key with AES-256-GCM
(fresh nonce, storage label as AAD) under a 32-byte key the application obtains from OS credential
storage; failures surface as KEY_UNAVAILABLE (transient) or STATE_CORRUPT (tampering). Implement
`KeyProtector` (`name`, `protect(plaintext, label)`, `unprotect(blob, label)`) for other backends.
CPython cannot zeroize key memory.

### Thread-safety and blocking

An `E2EE` instance may be shared across threads; `SqliteStore` uses one connection per thread and
WAL mode, so several processes may share a database. All state changes are serialised by
`BEGIN IMMEDIATE` (compare-and-set against committed state); calls block on disk I/O and up to the
5 s busy timeout, after which STORAGE_FAILURE (TRANSIENT) is returned. `InMemoryTestStore`
serialises all transactions with a lock.

## Interop CLI

`python -m arqs_e2ee.cli --store DIR <command>` or the console script `arqs-e2ee-test-cli`.
Implements docs/INTEROP_CLI.md; decisions on open points are in findings PY-F17. The store
directory contains `TEST-ONLY-INSECURE` and `state.sqlite3` (keys unencrypted).

## Fixture format (`fixtures-out/v1`, format id `arqs-e2ee-python-fixtures/1`)

Generated by `tools/gen_fixtures.py` (byte-identical on re-run; `manifest.json` lists SHA-256 of
each file and generator dependency versions). All `TEST_ONLY_*` values are public test-only
secrets. Hex is lowercase; text artifacts are `e2ee1:` strings.

* `transcript.json` — `context`, `invitation_created_ms`, `invitation_lifetime_ms`;
  `parties.{A,B}`: `TEST_ONLY_x25519_private`, `TEST_ONLY_ed25519_seed`, `x25519_public`,
  `ed25519_public`, `identity_cbor`, `identity_hash_input`, `identity_id`; `cose_protected`;
  `invitation`: `invitation_id`, `payload_cbor`, `sig_structure`, `signature`, `signed`, `text`,
  `invitation_hash`; `response`: `payload_cbor`, `sig_structure`, `signature`, `signed`, `text`,
  `response_hash`; `relationship_hash_input`, `relationship_id`; `messages[]`: `sender`,
  `recipient`, `application_payload`, `message_id`, `inner_message_cbor`, `sig_structure`,
  `signature`, `signed_message`, `outer_header_cbor`, `hpke_info`, `hpke_aad` (always ""),
  `TEST_ONLY_hpke_ikmE` (RFC 9180 DeriveKeyPair input of the ephemeral key), `TEST_ONLY_hpke_skE`,
  `enc`, `ct`, `envelope`, `replay_key{local_identity_id, relationship_id, sender_identity_id,
  message_id}`, `replay_digest`. A is initiator, B responder.
* `negative_envelopes.json` — `steps[]` applied **in order** to the paired transcript state:
  `{id, receiver: "A"|"B", envelope, expected_outcome, expected_category}` (open, then accept when
  authenticated) or `{id, action: "revoke", receiver}` (revoke the transcript relationship at the
  receiver). Includes ACCEPTED/DUPLICATE/conflict sequencing.
* `negative_artifacts.json` — `cases[]`: `{id, text, expected_valid, expected_category}` inspected
  by B (B's context = transcript context).
* `negative_pairing.json` — `cases[]`: `{id, text, approve, expected_category}`; each must be
  rejected by A's completion while the invitation is PENDING (run before the valid response).
* `framing.json` — the plan's framing examples.

`expected_outcome` / validity are normative; `expected_category` is informative (implementation
defined). `verify-vectors DIR` reports `passed`, `failed`, `failures`, `category_mismatches` and
exits 0 only if nothing failed. Verification uses only production code paths (envelopes are
opened, not re-encrypted; Ed25519 signatures are re-derived since Ed25519 is deterministic).
