# Appendix A CDDL — machine validation record

`arqs-e2ee-v1.cddl` is Appendix A of `docs/PROTOCOL_V1.md` (Revision 2; Appendix A is
unchanged in Draft Revisions 3 and 4, same SHA-256, re-checked for Revision 4) extracted
**verbatim** with:

```sh
awk '/^## Appendix A/{a=1} a&&/^```cddl/{f=1;next} f&&/^```/{exit} f' docs/PROTOCOL_V1.md > spec/cddl/arqs-e2ee-v1.cddl
sha256sum spec/cddl/arqs-e2ee-v1.cddl   # 27f250dd5e110e6af340c67edd1836b6bf12aec50a3fd2c26d5e1162fdfb9b1d
```

## Tools (exact versions)

| Tool | Version | Image (built locally, throwaway containers, `--network none`) |
|---|---|---|
| Ruby `cddl` gem (C. Bormann) | 0.12.14 (with `cbor-diag` 0.11.8, `regexp-examples` 1.5.1), Ruby 3.3.14 | `arqs-tools-ruby-cddl` from `docker/ruby/Dockerfile` (`ruby:3.3`) |
| Rust `cddl` crate (cddl-rs) | 0.10.7, built with `cargo install cddl --version 0.10.7 --locked` on Rust 1.91 | `arqs-tools-rust-cddl` from `docker/rust/Dockerfile` (`rust:1.91`) |

Build: `docker build -t arqs-tools-ruby-cddl spec/cddl/docker/ruby && docker build -t arqs-tools-rust-cddl spec/cddl/docker/rust`.

Run everything: `python3 -I spec/cddl/validate.py` (≈2 min). Results:
`results/ruby.json`, `results/rust.json`, `results/summary.json`.

For each entry point the harness prepends `start = <entry>` to the verbatim
grammar (both tools use the first rule as the root). Instances are produced by
`test-vectors/generator/gen_fixtures.py` into `test-vectors/v1/cddl-instances/`
with an `index.json` recording the entry point and the generator's expectation
(`expect_valid`: is the value *structurally* valid per the grammar, ignoring
canonical encoding, signatures and state).

## Results (executed 2026-11-30)

**Grammar well-formedness**

- Ruby 0.12.14: parses the verbatim grammar (`cddl arqs.cddl generate`, rc 0;
  only "Unused rule" notices). Generation works for every entry point except
  `envelope`, where the generator (not the validator) crashes with
  `bignum too big to convert into 'long'` on the `.size (48..18446744073709551615)`
  range — a tool limitation for instance *generation* only.
- Rust 0.10.7: **rejects the verbatim grammar** (`Invalid base16 encoding` at
  `protected = h'a10132'`). It accepts the literal only with uppercase hex
  (`h'A10132'`); RFC 8610 inherits RFC 5234 case-insensitive literals, so this is a
  tool defect, not a grammar defect. With that change `compile-cddl` reports
  "conformant".

**Instance validation** (re-run 2026-11-30 for the Revision 4 corpus) — 296 instances,
covering all five entry points plus `signed-message` checks of the HPKE
plaintexts inside envelope fixtures:

| Tool | Agree with expectation | Disagree | Crashed |
|---|---|---|---|
| Ruby 0.12.14 (verbatim grammar) | 294 | 2 | 0 |
| Rust 0.10.7 (workaround grammar, see below) | 269 | 27 | 3 |

Ruby disagreements (both lead to *acceptance* of invalid input):
`inv-p-version-float` (1.0 as half-float matched literal `1`) and
`inv-p-version-bignum` (tag-2 bignum 1 matched literal `1`). Cddl-rs rejects both.

**Confirmation of the two Ruby disagreements (2026-11-30, Revision 4).** Reproduced
independently of the ARQS grammar with `python3 -I spec/cddl/repro/ruby_numeric_literal.py`,
which validates one-line grammars against single CBOR items with both tools:

| Grammar | Item | Ruby 0.12.14 | cddl-rs 0.10.7 |
|---|---|---|---|
| `start = 1` | `01` (int 1) | valid | valid |
| `start = 1` | `f93c00` / `fa3f800000` / `fb3ff0000000000000` (1.0 half/single/double) | **valid** | reject |
| `start = 1` | `c24101` / `c2420001` (tag-2 bignum 1, also with a leading zero byte) | **valid** | reject |
| `start = 1` | `02`, `f94000`, `c34101` | reject | reject |
| `start = int` / `uint` | 1.0 in any float width | reject | reject |
| `start = int` / `uint` | `c24101` (tag-2 bignum) | valid | valid |
| `start = [1, bstr]` | `[1.0, h'']`, `[2(h'01'), h'']` | **valid** | reject |

Conclusions:

1. The Ruby tool compares a numeric literal by value across CBOR kinds (1 == 1.0, and a
   tag-2 bignum is decoded to the integer it denotes). This is tool behaviour, not a
   property of Appendix A: the same grammar rejects these items in cddl-rs, and the
   grammar's `version` field is the literal `1` in both entry points.
2. Both tools accept a tag-2 bignum where `int`/`uint` is required, i.e. both treat
   bignums as integers. So Appendix A alone cannot be relied on, with these tools, to
   exclude bignum encodings of integer fields. (cddl-rs additionally accepts the negative
   bignum `c34101` as `uint`, a further cddl-rs defect.)
3. Exclusion is normative elsewhere and enforced: §4.1 forbids floating-point values, all
   tags other than the COSE tag and non-shortest integer encodings, and Appendix A's prose
   says canonical encoding and the other prose rules are additional requirements. Both
   implementations reject both instances (`negative-artifacts.json` cases
   `inv-p-version-float` and `inv-p-version-bignum`, part of the `verify-vectors` runs
   recorded in `docs/VALIDATION.md`). Draft Revision 4 adds an editorial sentence to
   Appendix A making this explicit; the grammar is unchanged.

Status: both disagreements are confirmed, explained and accepted as known tool behaviour.
They do not indicate a grammar or implementation defect.

Rust disagreements, all tool defects: (a) `.regexp` is **not anchored** — `"zabc"`,
`"abc\n"`, `".abc"`, 129-char and non-ASCII contexts validate; (b) trailing bytes
after the top-level item and inside `bstr .cbor` are ignored; (c) the
`protected` literal had to be replaced by `bstr .size 3` because cddl-rs panics
(`validator/cbor.rs:4957`, `Option::unwrap()` on `None`) whenever a byte-string
literal is used as a type inside an array, so `alg -8` artifacts pass under the
workaround; (d) 3 panics (`cbor.rs:4907`) when a byte string appears where a text
literal is expected.

### Per-instance discrepancy register (Revision 5)

Every instance on which a tool disagrees with the expectation, with the byte-level property of the
instance (verified by decoding it with `cbor2`, 2026-12-01), the normative requirement it violates
and the tool behaviour responsible. All 29 are *invalid* instances that a tool **accepted** or
crashed on; no tool rejected a valid instance. "Corpus" names the `test-vectors/v1` negative case
that both implementations reject in their `verify-vectors` runs (0 failures, `docs/VALIDATION.md`);
the five `cddl-ctx-*` probes exist only for the CDDL tools, and the equivalent context cases are
given.

| # | Instance (entry point) | Tool → result | Verified property of the instance | Normative requirement violated | Tool cause | Corpus |
|---|---|---|---|---|---|---|
| 1 | `inv-p-version-float` (invitation-artifact) | Ruby → valid | payload `version` encoded as half-float `1.0` (`f93c00`) | §4.1: no floating-point values; integer fields use shortest integer encoding; Appendix A `version: 1` | Ruby compares the literal `1` by numeric value across CBOR kinds | `inv-p-version-float` |
| 2 | `inv-p-version-bignum` (invitation-artifact) | Ruby → valid | payload `version` encoded as tag-2 bignum `c24101` | §4.1: no tags other than the COSE_Sign1 tag; shortest integer encoding | Ruby decodes the bignum to 1 before comparing with the literal | `inv-p-version-bignum` |
| 3 | `cddl-ctx-129` (invitation-artifact) | Rust → valid | context of 129 ASCII characters | §4.1: context is 1–128 bytes matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` | cddl-rs `.regexp` is not anchored (substring match) | `inv-p-ctx-129` |
| 4 | `cddl-ctx-embedded-lf` (invitation-artifact) | Rust → valid | context `"abc\ndef"` | §4.1 context pattern (LF not allowed) | unanchored `.regexp` | `inv-p-ctx-trailing-newline` |
| 5 | `cddl-ctx-leading-dot` (invitation-artifact) | Rust → valid | context `".abc"` | §4.1 context pattern (first character alphanumeric) | unanchored `.regexp` | `inv-p-ctx-leading-dot` |
| 6 | `cddl-ctx-trailing-lf` (invitation-artifact) | Rust → valid | context `"abc\n"` | §4.1 context pattern | unanchored `.regexp` (a match before the final LF suffices) | `inv-p-ctx-trailing-newline` |
| 7 | `cddl-ctx-unicode` (invitation-artifact) | Rust → valid | context `"abé"` (non-ASCII) | §4.1: ASCII only | unanchored `.regexp` | `inv-p-ctx-non-ascii` |
| 8 | `inv-p-ctx-129` (invitation-artifact) | Rust → valid | 129-byte context | §4.1 context length | unanchored `.regexp` | itself |
| 9 | `inv-p-ctx-leading-dash` (invitation-artifact) | Rust → valid | context `"-org"` | §4.1 context pattern (first character alphanumeric) | unanchored `.regexp` | itself |
| 10 | `inv-p-ctx-leading-dot` (invitation-artifact) | Rust → valid | context `".org.arqs"` | §4.1 context pattern | unanchored `.regexp` | itself |
| 11 | `inv-p-ctx-non-ascii` (invitation-artifact) | Rust → valid | context `"org.arqé"` | §4.1: ASCII only | unanchored `.regexp` | itself |
| 12 | `inv-p-ctx-slash` (invitation-artifact) | Rust → valid | context `"org/arqs"` | §4.1 context pattern (`/` not allowed) | unanchored `.regexp` | itself |
| 13 | `inv-p-ctx-space` (invitation-artifact) | Rust → valid | context `"org arqs"` | §4.1 context pattern (space not allowed) | unanchored `.regexp` | itself |
| 14 | `inv-p-ctx-trailing-newline` (invitation-artifact) | Rust → valid | context with trailing LF | §4.1 context pattern | unanchored `.regexp` | itself |
| 15 | `inv-p-ctx-trailing-nul` (invitation-artifact) | Rust → valid | context with trailing NUL | §4.1 context pattern | unanchored `.regexp` | itself |
| 16 | `env-inner-ctx-invalid-regex--plaintext` (signed-message) | Rust → valid | inner message context `"org arqs"` | §4.1 context pattern; §7 | unanchored `.regexp` | `env-inner-ctx-invalid-regex` |
| 17 | `inv-cose-trailing-byte` (invitation-artifact) | Rust → valid | one extra byte after the COSE_Sign1 item | §4.1/§4.2: an artifact is exactly one data item, no trailing bytes | cddl-rs ignores bytes after the top-level item | itself |
| 18 | `inv-cose-concatenated-copy` (invitation-artifact) | Rust → valid | a complete second copy (247 bytes) after the first item | §4.1/§4.2: exactly one data item | trailing data ignored | itself |
| 19 | `resp-trailing-byte` (response-artifact) | Rust → valid | one extra byte after the COSE_Sign1 item | §4.2 | trailing data ignored | itself |
| 20 | `env-trailing-byte` (envelope) | Rust → valid | one extra byte after the envelope array | §8: the envelope is exactly one canonical item | trailing data ignored | itself |
| 21 | `env-inner-trailing-byte--plaintext` (signed-message) | Rust → valid | one extra byte after the decrypted COSE_Sign1 | §4.2, §8.2.1 item 4 (no trailing bytes) | trailing data ignored | `env-inner-trailing-byte` |
| 22 | `inv-p-payload-trailing-byte` (invitation-artifact) | Rust → valid | embedded payload (`bstr .cbor`) has one extra byte | §4.2: the embedded payload is exactly the canonical payload | trailing data inside `.cbor` ignored | itself |
| 23 | `env-inner-payload-trailing-byte--plaintext` (signed-message) | Rust → valid | inner message payload has one extra byte | §4.2, §7 | trailing data inside `.cbor` ignored | `env-inner-payload-trailing-byte` |
| 24 | `inv-cose-alg-eddsa-minus8` (invitation-artifact) | Rust → valid | protected header `a10127` (`{1: -8}`, generic EdDSA) | §4.2: protected bytes exactly `h'a10132'` (`{1: -19}`) | **workaround grammar**: the literal `protected = h'a10132'` had to be replaced by `bstr .size 3` because cddl-rs panics on a byte-string literal inside an array | itself |
| 25 | `resp-alg-minus8` (response-artifact) | Rust → valid | protected header `a10127` | §4.2 | workaround grammar (as 24) | itself |
| 26 | `env-inner-alg-minus8--plaintext` (signed-message) | Rust → valid | protected header `a10127` in the inner COSE_Sign1 | §4.2, §8.2.1 item 4 | workaround grammar (as 24) | `env-inner-alg-minus8` |
| 27 | `inv-p-domain-bstr` (invitation-artifact) | Rust → **crash** | payload domain separator encoded as a byte string instead of text | §6.1/Appendix A: domain is the text `"arqs-e2ee.invitation"` | panic `validator/cbor.rs:4907` when a bstr meets a text literal | itself |
| 28 | `inv-p-profiles-bstr` (invitation-artifact) | Rust → **crash** | `supported_profiles` element encoded as a byte string | §6.1: `["hpke-ed25519.v1"]` (text) | same panic | itself |
| 29 | `env-outer-header-2` (envelope) | Rust → **crash** | outer header has 2 elements `[1, recipient_id]` (profile missing), so a bstr is where the profile text is expected | §8: outer header is exactly `[1, profile, recipient_id]` | same panic | itself |

Cause totals: Ruby 2 (numeric-literal comparison, items 1–2). Rust 27: 14 unanchored `.regexp`
(3–16), 7 ignored trailing data (17–23), 3 consequences of the required grammar workaround (24–26),
3 panics (27–29). No instance shows a defect in the Appendix A grammar or in either implementation.
Every requirement involved is stated normatively in the prose (§4.1, §4.2, §6.1, §7, §8), which
both implementations enforce; the grammar is not the sole enforcement point.

**Semantics confirmed with the Ruby tool**

- `.regexp` is implicitly anchored (full-string match): `"abc\n"`, `"zabc"`,
  embedded LF, leading `.`, 129 bytes and `é` are rejected; 1 and 128 bytes accepted.
- `bstr .size (48..18446744073709551615)`: supported; 47 bytes rejected, 48 accepted.
- `bstr .cbor rule`: decodes the embedded bytes and validates them; embedded
  trailing bytes, a response inside an invitation artifact and tag-24 wrapping are
  rejected.
- **Canonical encoding is not checked by either tool**: 32 of the noncanonical /
  indefinite-length instances validate in both tools as expected. Deterministic
  encoding, duplicate-key rejection, signature validity, context equality and
  size caps must be enforced by the implementations (PROTOCOL_V1 Appendix A
  prose already says so).

No defect in the Appendix A grammar itself was found. Grammar-adjacent
observations are recorded in `docs/findings/spec.md` (SPEC-CDDL-*).
