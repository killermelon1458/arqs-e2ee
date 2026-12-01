# Security policy

ARQS E2EE is **experimental, unaudited development source**. It has had independent AI-assisted
reviews but no professional security audit or formal verification. It is not yet suitable for
protecting real users' data, and no released version is supported.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, not in public issues or pull requests:

1. Use GitHub's **"Report a vulnerability"** button on this repository's *Security* tab (private
   vulnerability reporting), if it is enabled.
2. If it is not available, open a public issue that says only that you have a security report and
   asks for a private contact channel. Do not include details, proof-of-concept code or affected
   inputs in that issue.

Helpful details: the affected commit or checkpoint tag, the implementation (Kotlin/JVM, Android
adapter or Python), the section of `docs/PROTOCOL_V1.md` concerned, and a minimal reproduction.

## Scope

In scope: the specification (`docs/PROTOCOL_V1.md`), the Kotlin/JVM core, the Android adapter, the
Python implementation, the test-vector generators and the interop tooling in this repository.
Out of scope: consuming applications, ARQS servers and transports, and third-party cryptographic
providers (report those upstream; tell us if this project uses them incorrectly).

All private keys, seeds and secrets under `test-vectors/` are public, test-only values by design.
