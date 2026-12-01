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
