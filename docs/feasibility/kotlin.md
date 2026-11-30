# Kotlin/JVM provider feasibility gate (Phase 1)

**Workstream:** Kotlin/JVM (`ws/kotlin`). **Date:** 2026-11-29. **Spec baseline:** PROTOCOL_V1.md revision 2.
All results below were produced by executed tests; nothing is asserted from documentation alone unless
explicitly labelled *unverified*.

## Environment

| Item | Value |
|---|---|
| Build JDK / test runtime | OpenJDK 21.0.13.1+2 (Ubuntu), `java -version` |
| Gradle | 9.3.1 wrapper (distribution SHA-256 `b266d5ff6b90eada6dc3b20cb090e3731302e553a27c5d3e4df1f0d76beaff06`) |
| Kotlin | 2.2.10 (`kotlin("jvm")`), production bytecode `jvmTarget=11` + `-Xjdk-release=11` |
| Conscrypt | not on the JVM test classpath (Tink therefore uses its pure-Java code paths on the JVM) |

## Dependencies examined (Maven Central, 2026-11-29)

| Artifact | Pinned | Release date (Last-Modified) | License | Advisories (GitHub Advisory DB, `api.github.com/advisories?ecosystem=maven&affects=…`) | Role |
|---|---|---|---|---|---|
| `com.google.crypto.tink:tink` | **1.24.0** (latest) | 2026-10-16 | Apache-2.0 | only GHSA-g5vf-v6wf-7w2r (< 1.5.0); none for 1.24.0 | **production**: HPKE, Ed25519 sign/verify, X25519 keygen |
| `com.google.crypto.tink:tink-android` | 1.24.0 (not yet used) | 2026-10-16 | Apache-2.0 | none listed | Android substitute for `tink` (later phase) |
| `com.google.protobuf:protobuf-java` | 4.33.6 (transitive from Tink, locked) | — | BSD-3 | all listed advisories fixed before 3.25.5 / 4.28.2 | transitive |
| `com.google.code.gson:gson` | 2.13.2 (transitive from Tink; also test/CLI JSON) | — | Apache-2.0 | GHSA-4jrv-ppp4-jm57 (< 2.8.9) only | transitive / tooling |
| `org.bouncycastle:bcprov-jdk18on` | **1.87** (latest, 2026-11-11) | 2026-11-11 | MIT (Bouncy Castle licence) | all 2026 advisories fixed in ≤ 1.85 | **test-only**: independent HPKE cross-check and deterministic fixture sender |
| `org.junit:junit-bom` | 5.14.5 | — | EPL-2.0 | — | tests |

Commands: `curl -s https://repo1.maven.org/maven2/<group>/<artifact>/maven-metadata.xml`, `curl -sI …jar`
(Last-Modified), the advisory query above. Versions are pinned in `kotlin/gradle/libs.versions.toml`
and locked with Gradle dependency locking (`gradle.lockfile` per module).

## Test vectors (downloaded, hashed, committed under `kotlin/e2ee-core/src/test/resources/vectors/`)

| File | Source | Upstream commit (`git ls-remote … HEAD`) | SHA-256 |
|---|---|---|---|
| CFRG HPKE `test-vectors.json` (full, not committed, 5.9 MB) | https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json | `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb` | `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` |
| `rfc9180-base-x25519-sha256-aes256gcm.json` (subset: mode 0, KEM 0x0020, KDF 0x0001, AEAD 0x0002 — exactly 1 vector) | extracted from the file above with a Python `json` filter | — | `748685c06d1a8630cfc5d9cd4a25a86455534013b188bf46cd4de2b09a23e6ba` |
| `ed25519_test.json` (Wycheproof v1, 210 tests) | https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/ed25519_test.json | `c0cfeee0654850a5f407628a00381e6e685227cd` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `x25519_test.json` (Wycheproof v1, informational) | https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/x25519_test.json | `c0cfeee0…` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `ed25519-speccheck-cases.json` (12 cases) | https://raw.githubusercontent.com/novifinancial/ed25519-speccheck/main/cases.json | `65519336fda78a3d016e947df6d82848aca0c9da` | `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450` |
| `rfc8032-ed25519.json` (RFC 8032 §7.1, 5 vectors) | parsed from https://www.rfc-editor.org/rfc/rfc8032.txt (SHA-256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`) | — | see file |

Note: RFC 9180's printed Appendix A does not contain the X25519/HKDF-SHA256/AES-256-GCM Base suite; the
CFRG machine-readable vector file (the RFC's published companion) does. The seq-0 vector uses a
non-empty AAD (`436f756e742d30`), so it can only be checked through Tink's internal context API.

## Command

```
cd kotlin && ./gradlew :e2ee-core:test --tests '*ProviderFeasibilityTest*' -i | grep 'FEAS|'
```

Result (latest run): `ProviderFeasibilityTest` 8 tests, 0 failures, 0 errors
(`e2ee-core/build/test-results/test/TEST-…ProviderFeasibilityTest.xml`). Test code:
`kotlin/e2ee-core/src/test/kotlin/us/voidpoint/arqs/e2ee/feasibility/` (`ProviderFeasibilityTest.kt`,
`Ed25519Oracle.kt`).

## 1. HPKE RAW format, `info`, empty AAD — PASS

| Check | Method | Observed |
|---|---|---|
| Primitive correctness vs RFC 9180 seq-0 vector | Tink **internal** `HpkeContext.createRecipientContext(enc, skR, X25519/HKDF-SHA256/AES-256-GCM, info).open(ct, aad)` (test code only) | plaintext matches |
| KEM shared secret | Tink internal `HpkeKem.decapsulate` | equals vector `shared_secret` |
| Independent provider | BouncyCastle `HPKE.deriveKeyPair(ikmE)` + `setupBaseS(pkR, info, kpE).seal(aad, pt)` | `enc` and `ct` equal the vector byte-for-byte |
| Public Tink API decrypt maps `contextInfo` → `info`, AAD = empty | BC deterministic sender with explicit `info` and **empty** AAD → `enc‖ct`; Tink public `HybridDecrypt` (keyset of an imported `HpkePrivateKey`, `Variant.NO_PREFIX`) `.decrypt(enc‖ct, info)` | opens; with `info‖00` fails; a BC ciphertext sealed with AAD `01` fails |
| Public Tink API encrypt output | `HybridEncrypt.encrypt(pt, info)` | length = 32 + \|pt\| + 16; first 32 bytes = `enc`; opened by BC `open(enc, sk, info, aad=empty, ct)` and by Tink internal context with empty AAD; two encryptions differ (fresh randomness) |

Conclusion: Tink 1.24.0 `HpkeParameters{DHKEM_X25519_HKDF_SHA256, HKDF_SHA256, AES_256_GCM, NO_PREFIX}`
produces/consumes exactly `enc(32) ‖ ct` with RFC 9180 `info = contextInfo` and empty AAD. Production
uses only the public keyset API (`KeysetHandle.importKey(HpkePublicKey|HpkePrivateKey)` →
`HybridEncrypt`/`HybridDecrypt`). Tink exposes no deterministic-ephemeral hook publicly; fixed
envelope fixtures are produced in test code with BouncyCastle's `setupBaseS(pkR, info, kpE)` and
verified by the production (Tink) open path.

## 2. Raw key import/export — PASS

* `HpkePublicKey.create(params, Bytes(pk32), null)` / `HpkePrivateKey.create(pub, SecretBytes(sk32))`;
  private import with a mismatched public key throws `GeneralSecurityException`.
* `Ed25519PublicKey.create(NO_PREFIX, Bytes(pk32), null)` / `Ed25519PrivateKey.create(pub, SecretBytes(seed32))`;
  mismatched public key throws. Raw public export via `getPublicKeyBytes()`.
* RFC 8032 §7.1 (5 vectors): Tink `Ed25519Sign` (keyset and subtle) reproduces each signature exactly.
* Private material is only reachable through `SecretBytes.toByteArray(InsecureSecretKeyAccess.get())`.
  The library never returns private bytes from its public API; they cross only the
  `KeyProtector` SPI (wrap/unwrap for at-rest protection — see core README).

## 3. X25519 strict policy (§5.1) — provider behaviour; exact prevalidation REQUIRED

Matrix (`FEAS|x25519|…`), local scalar = RFC 7748 Alice:

| input u | Tink `subtle.X25519` DH | Tink HPKE decrypt (`enc`=u) | BC `X25519` DH | BC HPKE | JDK XDH |
|---|---|---|---|---|---|
| 0, 1, p−1, order-8 a, order-8 b | reject (banned list) | reject | reject (zero output) | reject | reject |
| p (≡0), p+1 (≡1) | reject | reject | reject | reject | reject |
| **p+9 (non-canonical 9)** | **accepted, reduced to 9** | (AEAD failure on junk ct) | accepted | — | accepted |
| **9 with bit 255 set** | **accepted, bit silently masked** (= result for 9) | — | masked | — | accepted (different value) |
| 0 / order-8 a with bit 255 set | reject (masked then banned) | reject | reject | reject | accepted (non-zero!) |
| 2^255−1 | accepted | — | accepted | — | accepted |

Findings: no provider enforces "bit 255 clear" or "u < p"; Tink masks and reduces (forbidden by §5.1:
"do not reduce or mask"). Tink rejects every low-order value (via a banned list *after* masking), and
its HPKE decapsulation fails for them, but on Android Tink switches to Conscrypt's XDH
(`X25519HpkeKem` prefers `X25519Conscrypt`), whose behaviour is not covered here.

**Decision:** the library enforces the exact §5.1 predicate itself, before any provider call, with
byte/integer comparisons only (`internal/KeyPolicy.kt`, `X25519Policy.isAcceptable`): length 32,
bit 255 clear, u < p (constant comparison against `p`), and u not one of the five canonical low-order
u-coordinates {0, 1, p−1, `e0eb7a7c…b800`, `5f9c95bc…1157`}. With a clamped scalar (multiple of 8,
< 2^255) those are exactly the canonical inputs whose X25519 output is all-zero (curve 8-torsion and
twist 4-torsion u-coordinates); every one is confirmed rejected by Tink, BC and JDK above, so an
all-zero DH result cannot reach HPKE. Applied to identity X25519 keys and to HPKE `enc`.

## 4. Ed25519 strict policy (§5.1) — PASS with Tink pure-Java verifier + exact prechecks

Expected values come from the normative predicate, evaluated by a **test-only** BigInteger oracle
(`Ed25519Oracle.kt`, never used in production) that decodes per RFC 8032 §5.1.3, checks [8]P = O,
S < L, and both equations. The oracle agrees with the speccheck table (cofactorless/cofactored
columns) and never contradicts a Wycheproof `valid`/`invalid` label.

Speccheck (`V` accept, `X` reject):

| verifier | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | mismatches |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **expected (§5.1 policy)** | X | X | X | V | X | X | X | X | X | X | X | X | 0 |
| Tink 1.24.0 `subtle.Ed25519Verify(pk)` (pure Java) | V | V | V | V | X | X | X | X | X | X | X | X | 3 |
| **Tink pure Java + exact prechecks** | X | X | X | V | X | X | X | X | X | X | X | X | **0** |
| Tink `Ed25519Verify.create(key)` (JVM: no Conscrypt → pure Java) | V | V | V | V | X | X | X | X | X | X | X | X | 3 |
| Tink create + prechecks | X | X | X | V | X | X | X | X | X | X | X | X | 0 |
| BouncyCastle 1.87 `math.ec.rfc8032.Ed25519.verify` | X | X | V | V | **V** | **V** | X | X | X | X | X | X | 3 |
| BC + prechecks | X | X | X | V | **V** | **V** | X | X | X | X | X | X | **2** |
| JDK 21 SunEC `Ed25519` | V | V | V | V | X | X | X | X | X | X | X | X | 3 |
| SunEC + prechecks | X | X | X | V | X | X | X | X | X | X | X | X | 0 |

Wycheproof `ed25519_test.json` (210 tests; 8 `acceptable` small-order-A cases are policy-reject, 21
`acceptable` mixed-order-A cases satisfy the cofactorless equation and are policy-accept):

| verifier | mismatches vs policy |
|---|---|
| Tink pure Java | 8 (tc152–159, small-order A accepted) |
| **Tink pure Java + prechecks** | **0** |
| BC 1.87 | 0 (BC rejects small-order A itself) |
| SunEC | 8 → 0 with prechecks |

Interpretation:
* Tink pure-Java computes the **cofactorless** equation (rejects speccheck 4/5), rejects S ≥ L
  (6/7) and non-canonical A/R (8–11). It does **not** reject small-order A or R (0–2, tc152–159).
* BouncyCastle 1.87 rejects small-order A and non-canonical encodings, but uses a **cofactored**
  equation (accepts speccheck 4 and 5, which the policy rejects). It cannot be the equation provider.
* SunEC is cofactorless but unavailable on Java 11 targets and Android, so it is not used.

**Decision:** verify with Tink `com.google.crypto.tink.subtle.Ed25519Verify(byte[])` — the public
constructor that always uses Tink's pure-Java implementation, giving identical behaviour on JVM and
Android (unlike `Ed25519Verify.create`, which prefers Conscrypt when present, i.e. on Android).
Before calling it, `Ed25519Policy.precheck` enforces with byte/integer checks only: |A| = 32,
|sig| = 64, canonical y < p for A and R, sign bit not set when y ∈ {1, p−1} (exactly the x = 0
points), A and R not one of the 8 canonical small-order encodings (table proven exact by a test-only
check that the 8 entries decode to 8 distinct points with [8]P = O), and 0 ≤ S < L. Existence of x
for A is checked by Tink's decoding; R is compared by Tink against the canonical encoding of
[S]B − [k]A, so an R with no valid x can never match. The equation itself is computed by Tink.
Signing uses Tink `subtle.Ed25519Sign(seed)` (deterministic; RFC 8032 vectors reproduced).

## 5. JVM / Android compatibility

Pumping Tracker (read-only, `~/Documents/Syncthing-Git/pumping-tracker`): `build.gradle.kts` declares
`com.android.application` **9.1.1**, `org.jetbrains.kotlin.plugin.compose` **2.2.10**, KSP
2.2.10-2.0.2; `gradle-wrapper.properties` → Gradle **9.3.1**; `app/build.gradle.kts`:
`compileSdk 37`, `minSdk 26`, `targetSdk 36`, Java source/target **17**. (AGP 9 built-in Kotlin; no
`kotlin-android` plugin.)

* Core library targets JVM bytecode 11 (Tink 1.24.0 itself declares `java.version` 11; its classes
  are major version 55), consumable from Java 17 / AGP 9 D8.
* `tink` depends on full `protobuf-java` 4.33.6; `tink-android` 1.24.0 is a jar that **shades
  protobuf-lite** (`com.google.crypto.tink.shaded.protobuf`, 541 entries) and adds
  `integration.android.*` (AndroidKeystoreAesGcm etc.). Both contain the same `com.google.crypto.tink`
  classes used here (`subtle.Ed25519Verify`, `subtle.Ed25519Sign`, `subtle.X25519`,
  `hybrid.HpkePrivateKey`), so an Android consumer must **replace** `tink` with `tink-android`
  (e.g. Gradle `modules { module("com.google.crypto.tink:tink") { replacedBy("com.google.crypto.tink:tink-android") } }`)
  rather than include both.
* On Android Tink HPKE uses Conscrypt XDH instead of the pure-Java X25519; the library's exact
  prevalidation makes the accepted input set provider-independent, and Ed25519 verification is pinned
  to the pure-Java implementation.
* *Unverified:* Tink's documented minimum Android API level (not found in the README/docs fetched);
  actual on-device behaviour at minSdk 26; R8/minify behaviour (Pumping Tracker currently has
  `isMinifyEnabled = false`). These are gates for the later `e2ee-android` phase.

## Gate verdict

No blocker. The exact §5.1 semantics are met with maintained providers (Tink 1.24.0) plus exact
non-arithmetic checks. BouncyCastle is retained as a test-only independent implementation.
