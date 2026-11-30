# Android adapter workstream findings

Format follows IMPLEMENTATION_PLAN.md "Audit resolution and baseline tracking". IDs are `AND-nn`.
Classes: **impl** (handled in code), **platform** (Android behaviour), **spec/fixture** (needs
lead review), **consumer** (an acceptance gate for the consuming app). Spec baseline: PROTOCOL_V1.md
revision 2, with main merged at 2414989. Every result below comes from executed tests. The tested
environment and its results are listed at the end.

| ID | Sev | Class | Summary | Status |
|---|---|---|---|---|
| AND-01 | high | platform | Conscrypt XDH (API 36.1) masks bit 255 and reduces u ≥ p exactly as Tink pure-Java does; API 26 has no Conscrypt XDH | resolved by the core's exact prevalidation; K-04 Android run done |
| AND-02 | medium | platform | Tink `Ed25519Verify.create` without prechecks accepts 16 policy-reject cases on Android | resolved (library pins pure-Java verification plus prechecks: 0 mismatches) |
| AND-03 | medium | platform | Removing the lock screen for an auth-bound key: API 26 reports "User authentication required" (not `KeyPermanentlyInvalidatedException`); API 36 deletes the key | resolved (typed, permanent mapping; `create(context, …)`) |
| AND-04 | low | impl (core suggestion) | `E2ee.load` drops the `KeyUnavailableException` cause | worked around in adapter; core change suggested |
| AND-05 | low | spec/fixture | SCHEMA.md "must fail strict inspection" contradicts INTEROP_CLI rev 2 "inspect MAY report" for 7 pairing-stage response cases | open (lead) |
| AND-06 | low | impl (doc) | `WireCodec.isAcceptableEd25519Point` does not check point decodability | open (doc clarification); production path rejects |
| AND-07 | medium | consumer | Android 12+: `allowBackup=false` does not disable device-to-device transfer; shared-DB mode must exclude the whole database | documented; runtime check provided |
| AND-08 | medium | impl | Android nested transactions silently roll back the outer transaction after an inner failure | resolved (store rejects nesting explicitly) |
| AND-09 | low | platform | Emulator Keystore is software-backed; StrongBox absent | accepted (hardware backing unverified; not claimed) |
| AND-10 | low | impl | R8/minify behaviour unverified | open (Pumping Tracker has minify off) |
| AND-11 | info | platform | API 26 ships SQLite 3.18.2 (no UPSERT) | resolved (update-then-insert, never `OR REPLACE`) |
| AND-12 | medium | consumer | Durability in shared mode depends on the app database settings | consumer gate |
| AND-13 | low | platform | API 26 cannot delete an invalidated auth-bound key | accepted (orphan key harmless; reported) |

## Entries

### AND-01: Conscrypt X25519 behaviour (high, platform)
**Evidence.** `ProviderPathDeviceTest.rawX25519ProviderBehaviourWithoutPrechecks` and
`recordProviderPaths`, with logcat lines tagged `ARQSTEST`:
- **API 36.1:** Tink's HPKE KEM uses `X25519Conscrypt` (Conscrypt `XDH`). For all 37
  `key-validation.json` X25519 values, Conscrypt and Tink pure-Java gave identical results.
  Low-order inputs were errors. The 17 non-canonical `p+k` inputs and the 3 inputs with bit 255
  set were accepted and reduced or masked, for 20 mismatches against the §5.1 policy.
- **API 26:** Conscrypt has no `XDH`, so Tink falls back to `X25519Java`.

**Resolution.** The core's `X25519Policy` runs before any provider call. The full corpus passes
through the production engine on both API levels: every X25519 value as HPKE `enc` gives
PERMANENT_REJECT, and every X25519 value as an identity key in a self-signed invitation gives the
expected inspect result.

### AND-02: Ed25519 provider path (medium, platform)
On both API levels, `Ed25519Verify.create` resolved to `Ed25519Verify$PureJavaImpl`; no Conscrypt
Ed25519 was used. Without prechecks it accepts 16 of 56 policy-reject cases: small-order A and R,
non-canonical small-order A, and speccheck 0–2. The library's `WireCodec.verifyEd25519` (pinned
pure-Java plus `Ed25519Policy` prechecks) matched all 44 + 12 + 210 cases on device.

### AND-03: Key invalidation semantics differ by release (medium, platform)
`KeyInvalidationDeviceTest` creates an auth-bound wrapping key (300 s validity), sets a PIN with
`locksettings`, then clears it.
- **API 26:** `KeyStore.getKey` throws `UnrecoverableKeyException("Failed to obtain information
  about key")`, caused by `KeyStoreException("User authentication required")`. No
  `KeyPermanentlyInvalidatedException` is thrown.
- **API 36.1:** the platform deletes the entry, giving `KEY_MISSING`.

**Resolution.** If the protector was created with a `Context` (`create(context, …)`) and the
device has no secure lock screen, an "authentication required" failure is classified as
`KEY_INVALIDATED` (permanent). Otherwise it is `USER_AUTHENTICATION_REQUIRED` (transient). Both
outcomes surface as IDENTITY_UNAVAILABLE. No key is regenerated, the identity record is unchanged,
and `AndroidE2ee.reset` recovers. Applications that use the optional auth policy MUST pass a
`Context`; otherwise the failure looks transient forever on API 26.

### AND-04: `E2ee.load` loses the typed cause (low, core suggestion)
`E2ee.load` maps `KeyUnavailableException` to `E2eeException` without a cause. The adapter recovers
the typed reason through a thread-local "last failure" in the protector (`AndroidE2ee.load`).

**Suggested backward-compatible core change, not made here:** pass `e` as the cause in that
`throw`.

**Lead resolution (2026-11-30):** applied in core (`E2ee.load` now passes the `KeyUnavailableException` as cause).

### AND-05: Fixture schema and INTEROP_CLI disagree on inspect strictness (low, spec/fixture)
`test-vectors/v1/SCHEMA.md` says a case without `rejected_by` "must also fail strict inspection".
INTEROP_CLI rev 2 says inspect MAY leave self-pairing, key-reuse and local-state checks to
accept/complete. The following cases (stage `pairing`, no `rejected_by`) pass Kotlin inspect and
fail completion:
- `resp-wrong-invitation-hash`, `resp-wrong-invitation-id`
- `resp-hash-of-text`, `resp-hash-of-payload`, `resp-hash-of-untagged`
- `resp-self-pairing`, `resp-reuses-initiator-x25519`

The adapter's corpus runner applies INTEROP_CLI semantics: strict inspection is required for every
stage except `pairing`, and the artifact kind must match the operation.

**Proposal:** add `rejected_by` to these cases, or amend SCHEMA.md.

**Lead resolution:** already fixed on main by corpus commit 785a29e (PY-F23/K-14): the seven cases now carry `rejected_by: ["complete-pairing"]`.

### AND-06: Ed25519 point predicate scope (low)
`WireCodec.isAcceptableEd25519Point` accepts `ed25519-pk-not-on-curve` (`0200…00`: canonical y, no
valid x). It checks only canonical encoding and small order. In production, Tink rejects the key
during decoding inside verification, so a self-signed artifact cannot verify; the corpus checks
this path. **Proposal:** document the predicate's scope, or add decodability.

**Lead resolution:** resolved on main by K-13: `Ed25519Policy.isAcceptablePoint` now includes provider decodability (`decodesByProvider`).

### AND-07: Backup and device transfer (medium, consumer)
On Android 12+ (targetSdk ≥ 31), `allowBackup=false` disables cloud backup but not device-to-device
transfer. A library cannot set or merge application backup attributes. The adapter therefore:
- ships rules files the app copies from (manifest merger would require `tools:replace` and would
  discard the app's own rules);
- keeps the standalone store in `no_backup/`;
- provides `BackupExclusion.check`.

Shared/Room mode puts the security tables in the app database, so that whole database must be
excluded. Pumping Tracker already excludes every domain in both sections and sets
`allowBackup=false`. Still open: its own export/backup format must not include `arqs_e2ee_*`
tables, and restoring a Pumping backup must not roll back security state.

### AND-08: Nested transactions (medium, impl)
Android's `SQLiteDatabase` nested transactions mark the outer transaction failed when an inner one
ends without success, and the outer `endTransaction` then rolls back **silently**. Engine calls
made inside an app transaction could therefore report ACCEPTED while the outer commit is discarded.
The store throws `StoreException(UNAVAILABLE)` when the calling thread already holds a transaction
on the store connection. Apps put their writes in the `AcceptanceHandler`, and the store opens the
transaction through the app's `TransactionRunner` (e.g. Room `runInTransaction`).

Tested in `SqliteStoreJvmTest.nestedTransactionsAreRejected` and
`StoreDeviceTest.sharedDatabaseModeWithApplicationTransactionBoundary`.

### AND-09: Hardware backing (low, platform)
`KeyInfo` reported the following:
- **API 26:** `insideSecureHardware=false`.
- **API 36.1:** `securityLevel=SOFTWARE`.

`preferStrongBox` fell back to the default key on both. Hardware backing is not claimed for any
device. It must be checked on a physical device; `describeKey` logs it.

### AND-10: R8 (low)
Not executed. The adapter uses no reflection, and `consumer-rules.pro` is a placeholder. Tink ships
its own consumer rules. Pumping Tracker has `isMinifyEnabled = false`.

### AND-11: SQLite 3.18 on API 26
There is no `ON CONFLICT DO UPDATE`. Writes use UPDATE by key and then INSERT. `OR REPLACE` would
silently delete a row that conflicts on the responder collision index. The partial unique index
(`one_active_per_peer`) works on 3.18; the device schema was created on both API levels.

### AND-12: Durability in shared mode (medium, consumer)
The standalone store sets and verifies `synchronous=FULL` with a rollback journal (`truncate`) on
both API levels. In shared mode the app's database settings apply. Room uses WAL, and the
framework's WAL sync mode may be NORMAL, in which case a power loss can lose a committed acceptance.
That is not a crash-consistency issue, but a "durable before ACK" issue. Pumping Tracker should
verify `PRAGMA synchronous` on its database, or accept and document the window.

### AND-13: Invalidated key deletion (low)
On API 26, `KeyStore.deleteEntry` of the invalidated auth-bound key throws. `AndroidE2ee.reset`
prunes old keys best-effort and ignores this, so an inert alias remains.

## Tested environment and results

The SDK root was separate, at `~/.cache/arqs-e2ee-android-sdk`: cmdline-tools 16111833 (SHA-1
checked against `repository2-3.xml`), emulator 37.3.10, platform-tools 37.0.3, build-tools 36.1.0,
platforms 36 and 37.0, and the image `system-images;android-26;google_apis;x86_64` r16. The API
36.1 run used the existing `~/Android/Sdk/.../android-36.1/google_apis_playstore/x86_64` r4 image
read-only, through `-sysdir`. AVDs were run headless with
`-no-window -no-audio -no-snapshot -gpu swiftshader_indirect -memory 2048 -partition-size 2048`.
Because disk space was short, the AVD data directory was placed in `/dev/shm` for the final runs.

| Suite | API 26 (8.0.0 OSR1.180418.026) | API 36.1 (16 BE4B.251210.005) | JVM |
|---|---|---|---|
| Adapter instrumented (`e2ee-android` androidTest) | **24/24 pass** | **24/24 pass** | — |
| Corpus inside the run above: `key-validation.json` (37 + 51 + 44 entries, 518 Wycheproof X25519, 12 speccheck, 210 Wycheproof Ed25519) | 946 checks, 0 failed | 946, 0 | 946, 0 |
| `valid.json` | 98 checks, 0 failed | 98, 0 | 98, 0 |
| `negative-envelopes` / `-artifacts` / `-text` | 105 / 233 / 28, 0 failed | same | same |
| Consumer `RoomIntegrationTest` (local Maven, Room 2.7.2) | **1/1 pass** | **1/1 pass** | — |
| Adapter JVM unit tests (Robolectric, SDK 35) | — | — | **45/45 pass** |
| Pure-JVM `cd kotlin && ./gradlew clean build --rerun-tasks` with no `ANDROID_HOME` and no `local.properties` | — | — | BUILD SUCCESSFUL, 129 tests, 0 failures |

Not run: API 30 and API 34 images (not installed; there was not enough disk space), physical
devices, R8 builds, and process-kill crash injection on a device. Crash before and after commit is
covered by handler-exception rollback and by close/reopen.
