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
.venv/bin/python -I tools/gen_fixtures.py       # -> ../test-vectors/v1/generated/python (byte-identical)
.venv/bin/python -m arqs_e2ee.cli verify-vectors ../test-vectors/v1                    # shared corpus
.venv/bin/python -m arqs_e2ee.cli verify-vectors ../test-vectors/v1/generated/python   # own output
.venv/bin/python -I tools/cddl_check.py ../docs/PROTOCOL_V1.md ../test-vectors/v1/generated/python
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

* **Transactions.** `accept_verified(v, write_inbox)` runs the replay check, the replay insertion
  and then the application's inbox write (on the same SQLite database, `conn` argument, inside a
  library SAVEPOINT) in one `BEGIN IMMEDIATE` transaction, rechecking that the relationship is
  still ACTIVE inside it. If `write_inbox` raises, everything rolls back and the exception
  propagates. `write_inbox` must not end the transaction: COMMIT/ROLLBACK/BEGIN/END,
  `conn.commit()`, `executescript()` (implicit COMMIT) and releasing the library savepoint are
  refused by an SQLite authorizer; any such violation rolls back and returns TRANSIENT /
  STORAGE_FAILURE (own nested savepoints are fine). Applications owning
  their own transaction use `accept_in_transaction(conn, v)` on a connection from
  `store.connect_application()` already inside `BEGIN IMMEDIATE`, then write their inbox and
  commit/roll back themselves. There is deliberately no standalone `check_replay`.
* **Throttling.** The core performs no rate limiting. Bound decrypt/verify work, input bytes and
  concurrency before calling `open` (§10).
* **Deferral.** `open` returns PAIRING_DEFERRED only after every check of draft Rev 4 §8.2.1 that
  needs no sender key: canonical envelope, version/profile/recipient, strict `enc` + HPKE, canonical
  COSE/inner message, context/recipient/profile, ID lengths and payload limit, key-independent
  signature encoding (64 bytes, S < L, canonical R, R not small order; R curve-point decodability is not a
  pre-deferral check, Rev 4 / SPEC-18), no tombstone with that relationship ID (the sender ID is never used), an eligible
  pending unexpired invitation, and deferral capacity. Anything else is PERMANENT_REJECT. Carriers record custody with `defer(envelope[, result])` (32 entries /
  8 MiB / 24 h defaults, markers count against quotas), call `reprocess_deferred()` after pairing,
  accept verified items and `release_deferred()`. `defer` re-classifies the envelope bytes itself
  (the `OpenResult` is only a hint) and admits atomically; if the relationship became ACTIVE since
  `open` it stores nothing and returns TRANSIENT (open again). Receive-path checks compare against
  the clock high-water mark but never advance it. A TRANSIENT result in `reprocess_deferred()`
  leaves the custody entry untouched. Retention follows the Rev 4 §8.2 bookkeeping rules (entries tied
  to a consumed invitation are kept until reprocessed or their original deadline, including across a
  detected clock rollback; a still-unverifiable entry with no own pending invitation is rejected).
* **Input types.** `open`/`defer` accept `bytes`, `bytearray` or `memoryview` (size bound applied
  before copying); any other type raises `TypeError` (a caller bug, never an outcome to ACK).
* **Outbox / message-ID collisions.** The core keeps no outbox; retain `SealedMessage` for retries
  (prefer resending the same envelope; `reencrypt()` re-encrypts the identical signed message).
* **Identity.** `initialize` vs `load` are distinct; `load` never generates keys and reports
  NOT_INITIALIZED / STATE_CORRUPT / KEY_UNAVAILABLE. `reset_identity()` revokes all relationships,
  cancels pending invitations, retires the old keys and returns the revoked relationship IDs for
  transport cleanup. `disable_all_relationships()` for detected state loss/rollback.
* **Clock.** Rollback below the persistent high-water mark retires pending invitations and blocks
  invitation operations until `acknowledge_clock_correction()` (returns the number of invitations it
  retired).
* **Clock sampling.** Every write path samples wall and monotonic time only after the write lock
  (`BEGIN IMMEDIATE`) is held, so concurrent threads/processes observe time in commit order.
* **Store files.** The database is created with mode 0600 (`-wal`/`-shm` inherit it). On POSIX a
  store whose database, `-wal` or `-shm` file is group/other-accessible is refused with
  INVALID_ARGUMENT (`chmod 600` the files). `secure_delete=ON` is set on every connection and the
  WAL is truncated after `reset_identity()` (best effort if another connection is reading), so
  retired private keys do not remain in the store files; filesystem free blocks, backups and
  snapshots are outside the library's control.
* **Backups.** Exclude the store database (keys, trust, replay, clock state) from ordinary backups.

### Private keys at rest

`SqliteStore` requires an explicit `KeyProtector`. **`InsecurePlaintextKeys` stores private keys
unprotected** (tests/development only; recorded in the database, and reopening with a different
protector is refused). `AesGcmKeyProtector(wrapping_key_callable)` wraps each key with AES-256-GCM
(fresh nonce, storage label as AAD) under a 32-byte key the application obtains from OS credential
storage. A wrapped key-check constant (own AAD label, `meta.key_check`) separates the cases: a
wrong or unavailable wrapping key is KEY_UNAVAILABLE (transient); a key record that fails while
the key check passes is STATE_CORRUPT (tampering). Stores created before the key check (none in
`meta`) report any unwrap failure as STATE_CORRUPT until the next `reset_identity()`. Implement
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
Implements docs/INTEROP_CLI.md contract revision 2 (findings PY-F27), including
`acknowledge-clock`. The store directory contains only `TEST-ONLY-INSECURE` and `state.sqlite3`
(keys unencrypted); it is closed (WAL checkpointed) before every exit and is relocatable by copying.
`open` takes no custody of deferred envelopes. `ARQS_E2EE_TEST_NOW_EPOCH_MS` replaces the wall clock
and disables monotonic evidence.

## Fixtures

`verify-vectors DIR` reads `test-vectors/v1/SCHEMA.md` files (`valid.json`, `negative-artifacts.json`,
`negative-text.json`, `negative-envelopes.json`, `sequences.json`, `key-validation.json`; any subset)
and drives the production engine: receiver states are built with real responder acceptance /
initiator completion / revocation on test stores (the only test helpers are `testing.engine_from_keys`
and `testing.import_pending_invitation`), envelopes go through `open` + `accept_verified` (+ `defer`
for PAIRING_DEFERRED), artifacts through strict `inspect_artifact` and `accept_invitation` /
`complete_pairing` with explicit approval, sequences run against one SQLite store per receiver that is
reloaded before each step, and key-validation entries through identity import, HPKE `enc` handling
and `ed25519_verify` (plus all Wycheproof/speccheck cross references; the Wycheproof Ed25519 messages
are read from `../external/wycheproof/ed25519_test.json` when present). Normative expectations must
match exactly; `category_hint` differences are listed in `category_hint_mismatches` only.

`tools/gen_fixtures.py` writes SCHEMA-conformant `valid.json`, `negative-envelopes.json` (including
the `pd-*` Rev 3 pre-deferral cases), `negative-artifacts.json`, `negative-text.json`,
`sequences.json` and `MANIFEST.json` (SHA-256 per file) to `test-vectors/v1/generated/python/`.
Seeds are `SHA-256("arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:" || "python/" || label)`; HPKE
sealing is deterministic via pyhpke `DeriveKeyPair(ikmE)` (tooling only). All private values are
PUBLIC TEST-ONLY.
