# Cross-language interoperability harness

`harness.py` (Python 3.10+, **stdlib only**) drives two implementations of the
`docs/INTEROP_CLI.md` command surface against each other. Each scenario runs twice,
once with each implementation in the initiator/sender role, using fresh temporary
test-only stores and the `ARQS_E2EE_TEST_NOW_EPOCH_MS` test clock (fixed epoch
1,800,000,000,000 ms, advanced monotonically except in `clock-rollback`).

```sh
python3 interop/harness.py \
  --a "java -jar kotlin/e2ee-cli/build/libs/e2ee-cli.jar" --a-name kotlin \
  --b "python3 -m arqs_e2ee.cli" --b-name python \
  --vectors test-vectors/v1 --report interop-report.json
```

Options: `--store-position before|after` (INTEROP_CLI does not fix where `--store DIR`
goes; default `CMD --store DIR SUBCOMMAND ...`), `--only a,b`, `--keep` (keep the work
directory for debugging), `--timeout SECONDS`, `--context CTX`.

## Scenarios

| Name | Checks |
|---|---|
| `pairing` | X invites, Y inspects/accepts, X inspects/completes; fingerprints from `init`/`inspect` agree; both `peers` list the same relationship ID, ACTIVE. |
| `messages` | Seal/open X→Y and Y→X with 4 KiB random, empty and 1,048,576-byte payloads; payload and IDs round-trip. |
| `oversize-seal` | Sealing 1,048,577 bytes fails under the default limit. |
| `duplicate` | Second `open` of the same envelope → `DUPLICATE`, exit 0. |
| `tamper` | Bit flips (tag, middle, enc region), truncation and a trailing byte → `PERMANENT_REJECT`, no authenticated IDs; the original still opens. |
| `revoked` | Revoke at Y → `open` is `PERMANENT_REJECT`, `seal` fails, `accept` retry does not reactivate. |
| `wrong-context` | Context mismatch at `accept` → exit 2, no response emitted. |
| `wrong-approval` | `--approve` with a wrong identity ID → failure, no relationship. |
| `expired` | 60 s invitation; completion at `now == expiration` and later → exit 2. |
| `expiry-boundary-ok` | Completion at expiration − 1 ms succeeds. |
| `cancelled` | `cancel-invitation` then completion → exit 2. |
| `clock-rollback` | Completion with the wall clock below the high-water mark → exit 2, and the invitation stays terminal afterwards (PROTOCOL_V1 §6.1). |
| `retry-idempotent` | Responder retry returns identical response text; initiator retry returns the same relationship. |
| `second-responder` | A second, different valid response to a consumed invitation → exit 2. |
| `inspect-readonly` | Inspect twice creates no trust; corrupted and padded text → `valid:false`, exit 2. |
| `wrong-recipient` | Envelope for one identity opened by another identity of the same implementation → `PERMANENT_REJECT`. |
| `pairing-deferred` | Receiver snapshot (directory copy of its store taken before `accept`) with a pending invitation → `PAIRING_DEFERRED`, no plaintext, no sender ID; snapshot without pending invitation → `PERMANENT_REJECT`; real receiver → `ACCEPTED`. Requires relocatable test stores. |
| `self-pairing` | Accepting one's own invitation → exit 2. |
| `store-lifecycle` | `identity` on a missing store fails; second `init` fails. |
| `verify-vectors` | `verify-vectors test-vectors/v1` on a fresh store prints one JSON object and exits 0. |

## Status

The real CLIs were not available to this workstream. The harness was executed against
`stub_cli.py`, a deliberately **non-cryptographic** test double that models only the
observable state machine (it must never be used for anything else):

- `python3 interop/harness.py --a "python3 interop/stub_cli.py" --b "python3 interop/stub_cli.py"`
  → 40/40 scenarios passed, 420 CLI invocations (2026-11-30).
- Fault injection (`STUB_BUG=...` on one side) is detected: `no_replay` → `duplicate` fails;
  `ignore_expiry` → `expired`, `cancelled` fail; `ignore_context` → `wrong-context` fails;
  `nondeterministic_retry` → `retry-idempotent` fails; `corrupt_payload` → `messages`,
  `duplicate` fail; `ignore_rollback` → `clock-rollback` fails; `no_size_limit` → `oversize-seal` fails.

The fixture corpus itself is consumed by each implementation's `verify-vectors`; the
harness only checks that command's exit status and JSON shape.
