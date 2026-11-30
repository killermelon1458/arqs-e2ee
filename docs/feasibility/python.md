# Python provider feasibility (ARQS E2EE V1, `hpke-ed25519.v1`)

Workstream: independent Python implementation (`ws/python`). Date: 2026-11-29.
Environment: Linux 6.17.0 x86_64, CPython 3.12.3, virtualenv `python/.venv`.
Harness: `python/tools/feasibility.py` (test tooling only). Raw output committed as
[`python_feasibility_output.json`](python_feasibility_output.json).

Reproduce:

```sh
cd python
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.lock   # exact pins (see table)
.venv/bin/python -I tools/feasibility.py tests/vectors/external
```

## Selected providers

| Purpose | Provider | Version | License | Python | Advisories (OSV + PyPI, 2026-11-29) |
|---|---|---|---|---|---|
| HPKE Base, DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM | pyca/cryptography `hazmat.primitives.hpke.Suite` (native, Rust + bundled OpenSSL 4.0.3, "added in 47.0.0") | 50.0.2 (2026-09-30) | Apache-2.0 OR BSD-3-Clause | >=3.9 (classifiers 3.9–3.15) | none |
| X25519 key generation / raw import | pyca/cryptography `x25519` | 50.0.2 | same | same | none |
| Ed25519 sign / verify | PyNaCl (bundled libsodium 1.0.20-stable, 2025-12-31 build) `crypto_sign_seed_keypair`, `crypto_sign`, `crypto_sign_open`, `crypto_sign_ed25519_pk_to_curve25519` | 1.6.2 (2026-01-01) | Apache-2.0 (libsodium ISC) | >=3.8 | none |
| SHA-256 | `hashlib.sha256` (stdlib, OpenSSL) | CPython 3.12.3 | PSF | — | — |
| CSPRNG | `os.urandom` / `secrets.token_bytes` (getrandom(2)) | stdlib | PSF | — | — |
| Test-only deterministic HPKE (fixtures) | pyhpke (pure-Python HPKE key schedule over pyca/cryptography primitives) | 0.6.5 (2026-07-16) | MIT | >=3.10,<4 | none |
| Tests | pytest 9.2.0 (MIT), hypothesis 6.170.15 (MPL-2.0, requires >=3.11) | | | | none |
| CDDL tooling | pycddl 0.6.4 (cddl-rs 0.9.5; MIT; 2025-06-11) — defects, degraded mode only (findings PY-F10) | | | | none |

Library minimum: Python 3.10 (pyhpke and pytest floor; cryptography supports it). Only CPython
3.12.3 was available and executed here; 3.10/3.11/3.13 are untested.

**Independence from Google Tink:** none of the selected providers uses Tink. HPKE runs in
pyca/cryptography's Rust layer over OpenSSL 4.0.3 primitives; Ed25519 runs in libsodium
(a separate code base from OpenSSL and from Tink/BoringSSL). The fixture-only path uses
pyhpke (independent Python key schedule) over pyca/cryptography primitives, so the two HPKE
paths share OpenSSL's X25519/AES-GCM/HMAC primitives but not the HPKE key schedule.
Disclosed limitation: whether the JVM side's Tink build shares any primitive code with
OpenSSL/BoringSSL is for the lead to assess.

No handwritten HPKE, curve arithmetic, AES or signature primitive is present in the library.

## 1. HPKE (RFC 9180)

Vectors: CFRG `test-vectors.json`
`https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json`,
downloaded 2026-11-29, 5,892,257 bytes, SHA-256
`61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` (128 vectors). The single
vector for mode 0 / kem 0x0020 / kdf 0x0001 / aead 0x0002 was extracted verbatim to
`python/tests/vectors/external/hpke_base_x25519_sha256_aes256gcm.json` (SHA-256
`748685c06d1a8630cfc5d9cd4a25a86455534013b188bf46cd4de2b09a23e6ba`); the full file is not
committed.

| Check | Result |
|---|---|
| pyca: `skRm` raw import yields `pkRm` | pass |
| pyca: open of published `enc || ct[0]` with vector `info` and seq-0 `aad` (private `_decrypt_with_aad`, test only, since vector AAD is non-empty) | pass |
| pyhpke: `DeriveKeyPair(ikmR)` == `skRm`; sender ctx with `ikmE` gives `enc` | pass |
| pyhpke: all 257 sequence encryptions and all exports match | pass |
| pyca public `Suite.encrypt(pt, pk, info)` output length == 32 + len(pt) + 16 | pass |
| pyhpke opens pyca output split as `enc = out[:32]`, `ct = out[32:]` with `aad = b""` at seq 0 | pass (proves output is exactly `enc || ct` and AAD is empty) |
| same with `aad = b"x"` | rejected (pass) |
| pyca decrypt with altered `info` | `InvalidTag` (pass) |
| pyca opens deterministic pyhpke seal (empty AAD, seq 0) | pass |
| empty plaintext → 48-byte `enc || ct` | pass |

`info` maps directly to RFC 9180 `info` (public API parameter). The public pyca API has no AAD
parameter; it uses empty AAD, exactly as the profile requires. Each `encrypt` uses a fresh
ephemeral key; no deterministic-ephemeral hook exists in the production provider (fixtures use
pyhpke in tooling only).

## 2. X25519 (§5.1)

| Input | pyca import | `exchange` | HPKE encrypt to it | HPKE decrypt with it as `enc` |
|---|---|---|---|---|
| u = 0 | accepted | raises (all-zero) | ValueError | InvalidTag |
| u = 1 | accepted | raises | ValueError | InvalidTag |
| u = p−1 | accepted | raises | ValueError | InvalidTag |
| u = e0eb7a7c…5f49b800 (order 8) | accepted | raises | ValueError | InvalidTag |
| u = 5f9c95bc…d09f1157 (order 8) | accepted | raises | ValueError | InvalidTag |
| bit 255 set on a valid key | **accepted and masked** (same shared secret as unmasked) | — | — | — |

Conclusion: the provider rejects an all-zero DH result in both raw exchange and HPKE
encap/decap, but it **masks bit 255** and (per RFC 7748) would reduce u ≥ p. The library
therefore performs exact pre-checks before any provider call, on identity keys and on HPKE `enc`:
length 32, `b[31] & 0x80 == 0`, little-endian integer `< p`, and not in the fixed set of the five
canonical low-order encodings above. Noncanonical input is rejected, never masked. Policy unit
results: rejects bit-255, p, p+1, 2^255−1; accepts p−2.

Wycheproof `testvectors_v1/x25519_test.json` (C2SP, SHA-256
`35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d`, 518 tests): expected =
accept iff policy pre-check passes and shared secret nonzero (and not `invalid`), with matching
shared secret. **0 mismatches** (twist and other canonical non-low-order points are accepted, as
§5.1 requires).

## 3. Ed25519 (§5.1 strict predicate)

Vectors: Wycheproof `testvectors_v1/ed25519_test.json` (210 tests, SHA-256
`ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`) and ed25519-speccheck
`cases.json` (12 cases, SHA-256
`08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450`).

Supplementary non-arithmetic checks ("+supp"): A and R each 32 bytes, `y = int(b) & (2^255−1) < p`,
not one of the two x = 0 sign-bit-1 encodings, not one of the eight canonical small-order
encodings; `int(S) < L`. These encode the predicate exactly given canonical y (every small-order
point has exactly one canonical encoding in the list). Existence of x and the cofactorless
equation come from the provider.

Speccheck matrix (expected per §5.1: only case 3 valid — 0–2 small A/R, 4–5 fail cofactorless,
6–7 S ≥ L, 8–9 noncanonical R, 10–11 noncanonical A):

| Candidate | 0 1 2 3 4 5 6 7 8 9 10 11 | Matches |
|---|---|---|
| expected | X X X V X X X X X X X X | |
| PyNaCl/libsodium 1.0.20 | X X X V X X X X X X X X | yes |
| pyca/OpenSSL 4.0.3 | V V V V X X X X X X X V | no (accepts small A/R, noncanonical A) |
| PyNaCl/libsodium + supp | X X X V X X X X X X X X | yes |
| pyca/OpenSSL + supp | X X X V X X X X X X X X | yes |

Wycheproof (expected: `valid` → accept unless small-order/noncanonical per supp; `invalid` →
reject; `acceptable`+SmallOrderPublicKey → reject; `acceptable`+MixedOrderPublicKey → decided by
the cofactorless equation, required to agree across both providers):

| Candidate | Mismatches |
|---|---|
| PyNaCl/libsodium | 0 / 189 |
| pyca/OpenSSL | 8 (tc 152–159: small-order A accepted) |
| either + supp | 0 |

MixedOrderPublicKey `acceptable` cases tc 160–180 (21): both cofactorless providers accept all
21 (full agreement); tc 210 (mixed-order, `invalid`) rejected by all. Synthetic: S+L malleated
signature rejected by all; identity A rejected by libsodium (and by supp).
pyca and libsodium produce byte-identical signatures for the same seed.

**Selection:** PyNaCl/libsodium `crypto_sign_open` + the supplementary checks (defence in depth,
and independence from libsodium build-time compatibility flags). A public key's decodability
(x exists) is additionally checked with libsodium `crypto_sign_ed25519_pk_to_curve25519` when an
identity is parsed, and every pairing identity's Ed25519 key is exercised by self-signature
verification before trust. pyca/OpenSSL alone does **not** meet the predicate.

## Blockers

None. All three predicates can be met exactly with maintained providers plus exact byte/integer
checks and fixed canonical-encoding lists.
