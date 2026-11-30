# ARQS E2EE Convention V1 — reference libraries

**Status: experimental development preview. Not frozen, not audited.**

Transport-independent authenticated asynchronous E2EE for binary payloads
(`hpke-ed25519.v1`). The specification is authoritative:

- [docs/PROTOCOL_V1.md](docs/PROTOCOL_V1.md) — normative wire and state contract
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — reference project plan and release gates
- [docs/ARQS_INTEGRATION.md](docs/ARQS_INTEGRATION.md) — optional ARQS carrier mapping
- [docs/FINDINGS.md](docs/FINDINGS.md) — feasibility, test and review findings
- [docs/INTEROP_CLI.md](docs/INTEROP_CLI.md) — test CLI contract used by the cross-language harness

Layout:

```text
docs/            specification, plan, findings
test-vectors/v1/ machine-readable fixtures (generated, never hand-fabricated)
kotlin/          Kotlin/JVM core, testing support, Android adapter, CLI (Gradle build)
examples/java/   Java consumer example
python/          independent Python implementation
interop/         cross-language harness
```

No component depends on ARQS transport APIs, Android UI, Room, or any consuming application.
