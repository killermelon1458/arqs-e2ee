# ARQS E2EE Convention V1 — reference libraries

**Status: experimental development source. Not a stable release, not audited.** The V1 feature scope is
frozen (Draft Revision 5); the wire format is not yet declared final. No professional security audit or
formal verification has been performed. The reviews recorded in this repository are independent
AI-assisted reviews; they are useful evidence but are not equivalent to a professional audit. Do not rely
on this code to protect real users' data until the outstanding validation below is complete.

ARQS E2EE is a transport-independent, authenticated, asynchronous end-to-end encryption protocol and
security-state engine for binary payloads (`hpke-ed25519.v1`: HPKE X25519/HKDF-SHA256/AES-256-GCM,
Ed25519 COSE_Sign1, deterministic CBOR). It is not a communications framework: applications own
transport, queues, user interfaces and trust decisions ([docs/SCOPE.md](docs/SCOPE.md)).

## Documents

- [docs/PROTOCOL_V1.md](docs/PROTOCOL_V1.md) — normative wire and state contract (authoritative)
- [docs/SCOPE.md](docs/SCOPE.md) — library/application boundary and frozen V1 feature scope
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — reference project plan and release gates
- [docs/ARQS_INTEGRATION.md](docs/ARQS_INTEGRATION.md) — optional ARQS carrier mapping
- [docs/FINDINGS.md](docs/FINDINGS.md) — feasibility, test and review findings
- [docs/VALIDATION.md](docs/VALIDATION.md) — executed validation results and remaining gates
- [docs/REVIEW_GUIDE.md](docs/REVIEW_GUIDE.md) — orientation for independent reviewers
- [docs/INTEROP_CLI.md](docs/INTEROP_CLI.md) — test CLI contract used by the cross-language harness

## Layout

```text
docs/            specification, scope, plan, findings, validation, reviews
test-vectors/v1/ machine-readable fixtures (generated or spec-derived; test-only key material)
spec/cddl/       Appendix A CDDL validation with two independent tools
kotlin/          Kotlin/JVM core, testing support, CLI; opt-in Android adapter (kotlin/android)
examples/        Java consumer and Android consumer examples
python/          independent Python implementation
interop/         cross-language harness
```

No component depends on ARQS transport APIs, Android UI, Room, or any consuming application.

## Building and testing

```sh
cd kotlin && ./gradlew build                         # JVM core, testing, CLI (JDK 21)
cd python && python3 -m venv .venv && .venv/bin/pip install -e '.[test]' && .venv/bin/python -m pytest
```

The Android adapter, vector verification, interop harness and CDDL checks are described in
[docs/VALIDATION.md](docs/VALIDATION.md) and [docs/REVIEW_GUIDE.md](docs/REVIEW_GUIDE.md).

## Outstanding validation

- Professional security review (none performed).
- Android instrumented tests on the current revision (last run before Revision 4), physical devices, other
  API levels and minified (R8) builds.
- Consumer integration (Pumping Tracker) and a deployed ARQS carrier.
- Full list: "Not validated" and the remaining gates in [docs/VALIDATION.md](docs/VALIDATION.md).

## Versions

Development checkpoints are local, versioned snapshots (`checkpoint/*` tags), currently `0.2.0-dev.2`
([docs/CHECKPOINT_0.2.0-dev.2.md](docs/CHECKPOINT_0.2.0-dev.2.md)). No packages are published.

## Security and license

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

ARQS E2EE is licensed under the [Apache License, Version 2.0](LICENSE) (SPDX: `Apache-2.0`). This covers
the specification, both implementations, the interoperability tooling, the project's own test vectors, the
examples and the documentation. The third-party test files in `test-vectors/external/` keep their own
licenses, listed in [PROVENANCE.md](test-vectors/external/PROVENANCE.md). The bundled Gradle wrapper
(`kotlin/gradlew*`, `kotlin/gradle/wrapper/`) is third-party Gradle code, also under Apache-2.0.
