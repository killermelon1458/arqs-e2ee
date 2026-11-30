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
| AND-14 | medium | impl | AR-01: a caught nested DAO failure in a shared/Room-mode handler silently rolled back the acceptance, yet the engine reported ACCEPTED | resolved (commit token per writing transaction; silent rollback is TRANSIENT) |
| AND-15 | low | impl | AR-02: the single-row reset journal was overwritten before a reset committed, and its snapshot was taken outside the reset transaction | resolved (append-only notices written in the reset transaction) |
| AND-16 | medium | impl | AR-03/AR-04: pruning ("all aliases except mine") deleted other identities' keys in a shared namespace, and a concurrent reset's uncommitted key | resolved (store-owned key registry, namespace pin, per-namespace lock) |
| AND-17 | medium | platform | AR-05: a Keystore "not found" can be a daemon failure; it was reported as permanent KEY_MISSING immediately | resolved (transient until confirmed by persisted observations) |
| AND-18 | low | platform | AR-06: API 26 with the auth policy: an invalidated key can look like "authentication required" forever | resolved (escalates to KEY_INVALIDATION_SUSPECTED, transient) |
| AND-19 | info | impl | (AR-06 support) Device lock state is now reported to the protector | resolved |
| AND-20 | info | impl | AR-07: `unlockedDeviceRequired` was silently ignored below API 28 | resolved (factories throw) |
| AND-21 | low | impl | AR-08: BackupExclusion trimmed paths, assumed a database rule covers `-shm`, trusted the given resource IDs and ignored custom backup agents | resolved (platform-literal paths; manifest cross-check on API 31+; agent reported) |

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
prunes old keys best-effort and ignores this, so an inert alias remains. Since AND-16, the alias
stays RETIRED in the key registry and pruning retries it later.

### AND-14: Silent rollback of the acceptance transaction (review AR-01, medium, impl)
**Defect.** In shared/Room mode, a Room DAO call inside the `AcceptanceHandler` opens a nested
framework transaction. If that call fails and the handler catches the exception (for example,
"operation already applied"), Android marks the outer transaction failed, and its `endTransaction`
rolls back **without throwing**. `acceptVerified` therefore returned ACCEPTED although neither the
replay record nor the inbox row had committed. The carrier then ACKed and the message was lost.

**Fix (store only, `AndroidSqliteSecurityStore.inTransaction`).** Each transaction that wrote
anything inserts a random 16-byte row into `arqs_e2ee_commit_token` as its last statement. A
transaction counts as writing if it called any security-record write or used
`SqliteStoreTransaction.sql`. After the `TransactionRunner` returns, a new autocommit statement
deletes the row by key. If 0 rows are affected, the store throws
`StoreException(UNAVAILABLE, "transaction silently rolled back")`, which the engine already maps to
TRANSIENT/`STORAGE_FAILURE`. If the delete itself fails, the outcome is unknown; that is also
reported as UNAVAILABLE, and redelivery then yields DUPLICATE. Stale tokens older than one day are
removed when the store opens.

**Core.** Not changed. The optional core-side post-commit capability was not needed, because the
existing `acceptVerified` mapping of `StoreException` already gives TRANSIENT.

**Documentation.** The README states that handlers must never swallow nested DAO or
`runInTransaction` failures.

**Tests.** `ReviewFindingsJvmTest.r01_*` (Room-like runner on a `SupportSQLiteDatabase`);
`ReviewFixesJvmTest.ar01_frameworkModeSilentRollbackIsTransientAndRetrySucceeds` (TRANSIENT, then
ACCEPTED and DUPLICATE on redelivery, no tokens left); and
`ar01_storeDetectsRunnerThatDoesNotCommit`.

### AND-15: Reset notification journal (review AR-02, low, impl)
**Defect.** The journal was a single row (`id=1`) written before `E2ee.reset`. A second reset
overwrote a pending notice before it knew whether it would commit. If it then failed,
`deliverPendingResetNotification` discarded the journal, and the first reset's revoked
relationships were lost.

**Fix.** Schema v2 adds the append-only table `arqs_e2ee_reset_notice` (`seq` AUTOINCREMENT, old
identity, new identity, relationships, time). `AndroidE2ee.reset` passes `E2ee.reset` a wrapper
`SecurityStore` (`JournalingStore`). Inside the reset transaction itself, the wrapper snapshots
the identity and the ACTIVE relationships, runs the core body, and appends the notice when the
identity changed. A notice therefore exists if and only if the reset committed. Each notice is
deleted individually, by `seq`, after its listener returns. `deliverPendingResetNotification`
delivers every pending notice, oldest first.

**Migration.** A v1 journal row is migrated only if the identity changed (that is, the reset had
committed); the old table is then dropped.

**Tests.** `ReviewFindingsJvmTest.r02_*`, `ReviewFixesJvmTest.ar02_*` (two pending notices
delivered in order; a failing redelivery keeps them) and `migratesV1StorePreservingCommittedResetJournal`.

### AND-16: Key pruning and concurrent resets (review AR-03 + AR-04, medium, impl)
**Defect.** `deleteKeysExcept` deleted every alias in the namespace except the store's current
one. Two stores sharing a namespace (the default `identity`) destroyed each other's keys. A
concurrent reset could also delete a key that another reset had generated but not yet committed.

**Fix.** The store now owns a key registry (`arqs_e2ee_key_registry`):
- `AndroidE2ee.initialize`/`reset` record the alias as PENDING in a committed transaction *before*
  the key is generated, using the internal `wrapReserving` hook.
- `SqliteStoreTransaction.writeIdentity` marks the new alias ACTIVE, and the replaced alias
  RETIRED, in the transaction that commits the identity blob. `clearAll` (reset) retires the
  outgoing identity's alias in the same transaction.
- Pruning deletes only RETIRED aliases. It also deletes PENDING aliases that are at least
  `PENDING_KEY_ABANDON_MILLIS` (24 h) old and are not the committed identity's key; each is
  re-checked as still PENDING under the store lock before deletion. A failed initialize or reset
  immediately abandons the PENDING alias it reserved.
- Pruning never deletes "all except" anything. Unregistered aliases (another store's, or
  pre-registry v1 keys) are never deleted; this can leak a key, but never deletes a wrong one.
- `deleteKeysExcept` was removed. `deleteAlias` (internal) deletes one alias of the namespace.
- The namespace is pinned in `arqs_e2ee_attr` on first use. A mismatched protector is refused
  with `INVALID_ARGUMENT` (load, initialize, reset, prune).
- Prune is a no-op if the committed blob's alias is outside the protector prefix.
- An in-process `ReentrantLock` per namespace serializes initialize, reset and prune. The
  registry also protects against a second process.

**Test adjustment (property unchanged).** `ReviewFindingsJvmTest.r04_*` now runs the competing
reset through the lock-free internal `resetUnlocked`, which simulates a second process; under the
new lock, an in-thread `join` would deadlock. It also triggers on "key generated but not
committed" instead of on a transaction-call count, and asserts that the trigger fired.

**Tests.** `r03_*`, `r04_*`, `ReviewFixesJvmTest.ar03_*` (namespace pin; foreign blob) and
`ar04_registryLifecycle` (RETIRED deletion; a young PENDING key kept; an abandoned one deleted
after 24 h; unregistered aliases never touched), plus `ar04_concurrentInProcessResetsAreSerialized`
(4 threads).

### AND-17: Unconfirmed "key not found" (review AR-05, medium, plausible platform)
**Defect.** `KeyStore.containsAlias` and `getKey` can return false or null on daemon errors (API
26 keystore; keystore2 does not surface the codes). That produced a permanent KEY_MISSING, and
with it IDENTITY_UNAVAILABLE, on the first observation.

**Fix.**
- The protector reports a null lookup as transient `KEYSTORE_UNAVAILABLE` with
  `KeystoreKeyException.keyNotFound = true`.
- `AndroidE2ee.load` records each observation per alias in the store (count and first-seen wall
  time), so the record persists across process starts.
- It reports permanent `KEY_MISSING` (`IDENTITY_UNAVAILABLE`) only after `KEY_MISSING_OBSERVATIONS`
  (3) observations spanning at least `KEY_MISSING_MIN_SPAN_MILLIS` (10 min). If the wall clock
  moves backwards, the span restarts.
- A successful load clears the observations.
- Core `E2ee.load` alone never confirms a missing key.

**Documentation.** The README states that apps must not reset on the first KEY_MISSING-like failure.

**Tests.**
- `ReviewFixesJvmTest.ar05_*`, with a fake source that returns null for an existing key: many
  quick observations stay transient; observations persist across reopen; confirmation comes at the
  threshold.
- `KeyProtectorLogicTest.missingKeyIsUnconfirmedTransientAndNeverRegenerated`.
- The shared scenario `deletedWrappingKeyIsExplicitAndNotRegenerated` (JVM and device).
- The device tests `KeystoreDeviceTest.deletedKeyIsMissingAndNotRecreated` and
  `KeyInvalidationDeviceTest` were updated to the confirmation flow.

### AND-18: Auth-bound key invalidated on API 26 (review AR-06, low)
**Defect.** With the optional auth policy on API 26, an invalidated key can fail as "User
authentication required" while a lock screen still exists (AND-03 covers only the case where the
lock screen was removed), so the failure stayed transient forever.

**Fix.**
- The source reports the device lock state (`!KeyguardManager.isDeviceLocked`, via
  `create(context, …)`), and the protector flags USER_AUTHENTICATION_REQUIRED observed while the
  device is unlocked (`authRequiredWhileUnlocked`).
- `AndroidE2ee.load` escalates to the new reason `KEY_INVALIDATION_SUSPECTED` after
  `AUTH_SUSPECT_OBSERVATIONS` (5) such observations spanning 10 minutes.
- The reason remains non-permanent. The device can be unlocked while the auth validity window has
  expired, so the cause cannot be proven; apps should stop silent retries, ask the user to
  authenticate, and offer a reset if loading still fails.
- A successful load clears the count.

**Tests.** `ReviewFixesJvmTest.ar06_*`, with a fake: a locked device never escalates; an unlocked
one escalates at the threshold; the count clears on success.

### AND-19: Device-unlock signal (supporting AND-18)
`WrappingKeySource.deviceUnlocked()` (default null) and `AndroidKeystoreSource(…, unlocked)`.

### AND-20: `unlockedDeviceRequired` below API 28 (review AR-07, info)
Both `AndroidKeystoreKeyProtector.create(…)` factories now throw `IllegalArgumentException` for
this policy below API 28, instead of silently generating an unrestricted key. Key generation
refuses it too, as defence in depth.

**Tests.** `KeyProtectorLogicTest.unlockedDeviceRequiredRefusedBelowApi28` and
`UnlockedDeviceRequiredApi26JvmTest` (Robolectric at SDK 26).

### AND-21: Backup-rule fidelity (review AR-08, low)
**(a) Rule paths.** Paths are no longer trimmed. `canonicalRulePath` mirrors `FullBackup.BackupScheme`
(`extractCanonicalFile`, checked in the API 26 and API 31 framework bytecode):
- a null path is "";
- a path containing `..` or `//` makes the platform skip the rule;
- otherwise `new File(domainDir, path).getCanonicalFile()`, which removes `.` segments and a
  trailing `/`.

**(b) Manifest cross-check.** On API 31+, `check()` compares the given resource IDs with the
hidden `ApplicationInfo.dataExtractionRulesRes` and `fullBackupContent`, read by reflection. A
mismatch is an issue; an unreadable field (hidden-API policy) gives a `Report.notes` entry.
Verified on device: **API 26 does not parcel `fullBackupContent` to the app process** (always 0;
confirmed in the API 26 bytecode), whereas the API 31 and API 35 framework jars parcel both
fields. Below API 31, the cross-check is therefore a note, not an issue.

**(c) Custom backup agent.** A custom `backupAgentName` is reported as an issue (unverifiable)
when `allowBackup` is true or targetSdk is at least 31.

**(d) `-shm`.** The platform extends a `database` rule to `-journal` and `-wal` only. `covers()` no
longer claims `-shm`, which stays a protected path. Shared-mode apps must add a `<db>-shm` rule (or
a directory or domain rule); the shipped XML comments, the README and the consumer rules were updated.

**Tests.** `BackupExclusionJvmTest` (5 new or extended tests) and `ReviewFindingsJvmTest.r08_*`.
The androidTest manifest now declares the shipped rules, so `StoreDeviceTest` checks them against
the real manifest.

### Consumer sample (review note)
`SecureSync.open` calls `deliverPendingResetNotification` before loading. `SecureSync.backupReport`
calls `BackupExclusion.check` for the real Room database and its siblings, using the manifest's
rules. `RoomIntegrationTest` checks both: it runs a reset whose listener fails, then reopens and
verifies redelivery. Its rules now exclude `consumer.db-shm`.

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

**Review fixes AND-14..AND-21 (2026-11-30, branch ws/android).**
- Adapter JVM tests (Robolectric SDK 35, plus one SDK 26 class): **65/65 pass**.
- API 26 emulator (same AVD, data dir on `/dev/shm`, port 5570): adapter instrumented **24/24
  pass**; consumer `RoomIntegrationTest` **1/1 pass**.
- Pure-JVM build without `ANDROID_HOME`: BUILD SUCCESSFUL, **128 tests**, 0 failures. That is cli
  4, core 123 and testing 1. Core, cli and testing are unchanged from c3d9699; the earlier "129"
  figure does not match this tree.
- API 36.1 was not rerun for these fixes.

Not run: API 30 and API 34 images (not installed; there was not enough disk space), physical
devices, R8 builds, and process-kill crash injection on a device. Crash before and after commit is
covered by handler-exception rollback and by close/reopen.
