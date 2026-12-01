# Independent fixture generator (TEST TOOLING ONLY)

Third, independent encoder for ARQS E2EE V1 fixtures. **Never import this from the
Kotlin or Python implementations and never ship it.** It contains test-only oracles
(`vecgen/oracle_ed25519.py`, `vecgen/oracle_x25519.py`: pure-Python, non-constant-time
curve arithmetic adapted from RFC 8032 §6 / RFC 7748 §5) used solely to classify and
craft vectors, and a test-only restatement of the RFC 9180 key schedule
(`vecgen/protocol.py: crafted_*`) used solely to build malicious envelopes that
maintained providers refuse to produce (low-order / high-bit `enc`). The crafting
schedule is self-tested against the RFC 9180 companion vector and pyhpke on every run.

Valid objects use: own deterministic CBOR encoder (`vecgen/cbor.py`), pyca/cryptography
(Ed25519, X25519, AES-GCM, and its OpenSSL HPKE as an independent cross-check) and
pyhpke (RFC 9180 sealing with an injected `DeriveKeyPair(ikmE)` ephemeral key).

## Reproduce

```sh
python3 -m venv .venv && .venv/bin/pip install -r test-vectors/generator/requirements.txt
.venv/bin/python -I test-vectors/generator/extract_external.py    # derived external subsets
.venv/bin/python -I test-vectors/generator/check_external.py      # RFC 8032/9180/Wycheproof sanity
.venv/bin/python -I test-vectors/generator/gen_key_validation.py  # v1/key-validation.json
.venv/bin/python -I test-vectors/generator/gen_fixtures.py        # v1/{valid,negative-*,sequences}.json + cddl-instances
.venv/bin/python -I test-vectors/generator/verify_fixtures.py     # schema + independent re-derivation
python3 -I spec/cddl/validate.py                                   # CDDL tools (docker)
```

Pinned environment used for the committed outputs: Python 3.12.3, cryptography 50.0.2
(OpenSSL 4.0.3), pyhpke 0.6.5, PyNaCl 1.6.2, cbor2 6.3.0, jsonschema 4.26.0
(`requirements.txt`). Output is byte-for-byte deterministic: two consecutive runs
produced identical SHA-256 for every file (checked 2026-11-30). Provider versions
appear in each file's `generator.versions` and only influence the informative
`provider_observations` fields.

Draft Revision 4 corpus (2026-11-30): expected outcomes follow PROTOCOL_V1.md Draft Revision 4
(Revision 4 adds `env-predefer-R-not-on-curve` and turns the exterior-whitespace cases
`text-exterior-whitespace` and `text-exterior-whitespace-256` from implementation-defined into
required accepts). Revision 3 introduced the pre-deferral corpus,
including the §8.2.1 pre-deferral cases `env-predefer-*`. `verify_fixtures.py` re-derives the
PAIRING_DEFERRED / PERMANENT_REJECT expectation of every unknown-relationship envelope case from
§8.2.1 using byte/integer checks only (independent of the generator's curve oracle).

## Observations recorded while generating (see docs/findings/spec.md)

- pyca/cryptography 50.0.2 (OpenSSL 4.0.3) Ed25519 verification accepts small-order A,
  small-order (identity) R and noncanonical-y small-order A encodings; it is not a
  sufficient §5.1 verifier on its own. PyNaCl 1.6.2 (libsodium) agreed with the §5.1
  oracle on every crafted, speccheck and Wycheproof case.
- OpenSSL's X25519 masks bit 255 and reduces u ≥ p; its HPKE **successfully decrypts**
  the crafted `env-enc-high-bit` envelope (validly signed m1). Explicit canonical checks
  of `enc` before HPKE are required.
