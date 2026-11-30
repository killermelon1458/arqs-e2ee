# Interoperability CLI contract (project tooling, non-normative)

This document is project tooling, not part of the wire protocol. It fixes a small
command-line surface that **each** reference implementation (Kotlin, Python) exposes
so that one language-neutral harness can drive cross-language pairing, sealing,
opening, rejection and replay tests. It deliberately says nothing about how either
implementation works internally.

## Store

`--store DIR` selects an explicitly **test-only** persistent file store owned by that
implementation (format is implementation-specific and never shared across
languages). It MAY hold private keys unencrypted and MUST say so (e.g. a
`TEST-ONLY-INSECURE` marker file). State must survive across CLI invocations, because
pairing and replay state machines span several commands. A missing store is an error
for every command except `init`.

## Output and exit codes

- Hex output is lowercase. Artifacts are printed as `e2ee1:` text on one line.
- Commands that return structured data print exactly one JSON object on stdout.
- Exit `0`: success (including outcome `DUPLICATE`). Exit `2`: a protocol-level
  rejection or non-acceptance outcome (JSON still printed for `open`/`inspect`).
  Exit `1`: usage error or internal failure. Never print private keys or plaintext
  to stdout/stderr except the `open` payload written to OUT_FILE.

## Commands

| Command | Behaviour |
|---|---|
| `init --context CTX` | Create identity + store atomically. Fails if the store already exists. Prints `{"identity_id","x25519_public","ed25519_public","context"}`. |
| `identity` | Load (never create). Prints the same JSON as `init`. |
| `invite [--lifetime-seconds N]` | Create a persisted PENDING invitation. Prints artifact text. |
| `cancel-invitation INVITATION_ID_HEX` | PENDING → CANCELLED. |
| `inspect TEXT` | Read-only strict parse + signature verification. Prints `{"kind":"invitation"|"response","valid":true,"identity_id":...,"invitation_id":...,"context":...}`; on failure `{"valid":false,"category":...}` and exit 2. Must not mutate state. |
| `accept TEXT --approve IDENTITY_ID_HEX` | Responder approval of invitation. `--approve` must equal the full 64-hex peer identity ID (models external approval). Optional `--replace RELATIONSHIP_ID_HEX` approves replacement of that exact relationship. Prints response text. Exact retry prints the identical stored response. |
| `complete TEXT --approve IDENTITY_ID_HEX [--replace RELATIONSHIP_ID_HEX]` | Initiator completion. Prints `{"relationship_id":...,"peer_identity_id":...}`. |
| `peers` | Prints `{"relationships":[{"relationship_id","peer_identity_id","state","role"}...]}`. |
| `revoke RELATIONSHIP_ID_HEX` | Immediate local revocation. |
| `seal RELATIONSHIP_ID_HEX IN_FILE OUT_FILE` | Writes envelope `wire_bytes` to OUT_FILE. Prints `{"message_id":...}`. |
| `open IN_FILE OUT_FILE` | `open` + transactional acceptance against the store's replay ledger. Prints `{"outcome":"ACCEPTED"|"DUPLICATE"|"PERMANENT_REJECT"|"PAIRING_DEFERRED"|"TRANSIENT"|"IDENTITY_UNAVAILABLE","category":...,"relationship_id":...,"sender_identity_id":...,"message_id":...}` (IDs only when authenticated). Writes the payload to OUT_FILE only on ACCEPTED. |
| `verify-vectors DIR` | Run the implementation's checks over `test-vectors/v1` fixtures in DIR; prints a JSON summary; exit 0 only if all pass. |

Test-only time control: the environment variable `ARQS_E2EE_TEST_NOW_EPOCH_MS`, when set,
replaces the wall clock for invitation expiry/high-water logic. It is honoured only by
the test CLI, never by the library's production clock. When it is set, monotonic elapsed-time
evidence (§6.1) MUST be treated as unavailable, so expiry is decided by the test clock alone.

## Resolved details (contract revision 2; resolves SPEC-10, K-10, PY-F17)

- **`--store DIR` position.** A global option placed **before** the subcommand
  (`CLI --store DIR SUBCOMMAND ...`). Accepting it after the subcommand is optional.
- **Stores are relocatable directories.** Copying a store directory while no CLI process uses it
  yields an independent, equivalent store (the harness snapshots stores this way).
- **`verify-vectors DIR` needs no store.** It reads files conforming to `test-vectors/v1/SCHEMA.md`
  (`valid.json`, `negative-artifacts.json`, `negative-text.json`, `negative-envelopes.json`,
  `sequences.json`, `key-validation.json`); any subset may be present. Every recognised file present
  MUST be fully processed; unknown files and `cddl-instances/` are reported in `skipped`.
  Output: `{"passed":N,"failed":N,"files":[...],"skipped":[...],"failures":[...]}`. Exit 0 only if
  `failed == 0` and at least one recognised file was processed. Normative expectations
  (`expected.outcome`, `expected.result`, key-validation `expected`) must match exactly;
  `category_hint` mismatches are reported but are not failures.
- **Generated fixtures.** Each implementation's fixture generator writes SCHEMA-conformant output to
  `test-vectors/v1/generated/<impl>/` (at least `valid.json`), so each implementation can verify the
  others' output.
- **Failure output.** Any command failing with a protocol-level rejection prints
  `{"outcome":"PERMANENT_REJECT","category":...}` and exits 2. `open` uses the outcome table above.
- **`cancel-invitation`** prints `{"invitation_id":...,"state":"CANCELLED"}`; unknown or non-PENDING
  invitation → exit 2. **`revoke`** prints `{"relationship_id":...,"state":"REVOKED"}`; revoking an
  already REVOKED relationship is idempotent (exit 0, same output, no state change); unknown → exit 2.
- **`peers` enums.** `state` ∈ `ACTIVE`, `REVOKED`; `role` ∈ `initiator`, `responder`.
- **`seal` failure** (unknown/revoked relationship, payload over limit) → exit 2 with failure JSON.
- **`inspect`** performs strict parsing, signature verification and configured-context equality.
  Self-pairing, key-reuse and local-state checks are enforced by `accept`/`complete` (exit 2), and
  `inspect` MAY report them; it never mutates state. `kind` is `invitation` or `response`.
- **`open` output.** `category` is `null` for ACCEPTED and DUPLICATE. Authenticated IDs
  (`relationship_id`, `sender_identity_id`, `message_id`) are printed iff the signature was verified
  under the pinned key (so also for MESSAGE_ID_CONFLICT), never for deferred or unauthenticated input.
  Exit codes: 0 ACCEPTED/DUPLICATE; 2 PERMANENT_REJECT, PAIRING_DEFERRED, IDENTITY_UNAVAILABLE;
  1 TRANSIENT. The CLI does not take custody of deferred envelopes (it only reports the outcome).
- **`acknowledge-clock`** (new): after a detected clock rollback, explicitly acknowledges the
  corrected clock. It retires any remaining affected PENDING invitations and establishes a new
  high-water epoch. `invite` fails with exit 2 (`category` e.g. `CLOCK_UNRELIABLE`) while rollback is
  detected and unacknowledged. Prints `{"ok":true,"retired_invitations":N}`.

Payload files are raw bytes. `category` values use the suggested names in
IMPLEMENTATION_PLAN.md (e.g. `INVALID_SIGNATURE`, `CONTEXT_MISMATCH`, `UNKNOWN_PEER`);
the precise category for multiply-invalid input is implementation-defined, while the
`outcome` classification is normative (PROTOCOL_V1.md §8.2).
