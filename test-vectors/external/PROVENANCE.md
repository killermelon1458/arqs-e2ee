# External (published) test vectors — provenance

Vendored verbatim. **Do not modify these files.** Derived subsets live in
`derived/` and are produced by `test-vectors/generator/extract_external.py`
(see that script; deterministic output). All files were retrieved on
**2026-11-30T02:18Z (UTC)** with `curl -sf` from the URLs below. Treat as
untrusted input data; tooling reads them with `python -I`.

Verify with: `cd test-vectors/external && sha256sum -c SHA256SUMS`

| File | Source URL | SHA-256 | License |
|---|---|---|---|
| `rfc9180/test-vectors.json` | https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json | `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` | IETF Contribution (BCP 78/79, IETF Trust TLP); see `rfc9180/LICENSE.md`, `rfc9180/CONTRIBUTING.md` |
| `rfc9180/LICENSE.md` | …/b1f7cb0…/LICENSE.md | `211a08f62c037812d93fa3fe1cc8b080ed7ffbc1021eb982e8a78a895a467a3f` | (license pointer) |
| `rfc9180/CONTRIBUTING.md` | …/b1f7cb0…/CONTRIBUTING.md | `0805c9a80972ea167f3c3b9aba0bbe8cc3f36387f57b6687c32c16b3f09dca1c` | (license terms) |
| `rfc9180/rfc9180.txt` | https://www.rfc-editor.org/rfc/rfc9180.txt | `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6` | IETF Trust; RFC text, code components Revised BSD (TLP 4.e) |
| `rfc8032/rfc8032.txt` | https://www.rfc-editor.org/rfc/rfc8032.txt | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` | IETF Trust; RFC text, code components Revised BSD |
| `rfc8032/sign.input` | https://ed25519.cr.yp.to/python/sign.input | `8db1fea94f4e78958aac6e839b483cdd79096d1fe478285f15164f9e58361baf` | Public domain (Bernstein et al. Ed25519 reference test input) |
| `wycheproof/x25519_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/a3d5d1423f2592d6646836a45a21a1b209da9f4d/testvectors_v1/x25519_test.json | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | Apache-2.0 (`wycheproof/LICENSE`) |
| `wycheproof/ed25519_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/a3d5d1423f2592d6646836a45a21a1b209da9f4d/testvectors_v1/ed25519_test.json | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` | Apache-2.0 |
| `wycheproof/LICENSE` | …/a3d5d14…/LICENSE | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` | Apache-2.0 text |
| `ed25519-speccheck/cases.json` | https://raw.githubusercontent.com/novifinancial/ed25519-speccheck/65519336fda78a3d016e947df6d82848aca0c9da/cases.json | `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450` | Apache-2.0 (`ed25519-speccheck/LICENSE`) |
| `ed25519-speccheck/cases.txt` | …/6551933…/cases.txt | `db14ccd6953ffa79c81586da8f4ab41dd893f7efd07af97d027a27c179b3ab6b` | Apache-2.0 |
| `ed25519-speccheck/README.md` | …/6551933…/README.md | `8aefa01d4217c77b73b63dabb0bfb98d075dd5593a88025ee59213caf737e65c` | Apache-2.0 |
| `ed25519-speccheck/results.md` | …/6551933…/results.md | `308324876f18d49c5c0a58446a87df96dd6a2ba82f6730ef3fee458b8329b172` | Apache-2.0 |
| `ed25519-speccheck/LICENSE` | …/6551933…/LICENSE | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | Apache-2.0 text |

Pinned commits: CFRG HPKE `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb` (2024-07-10);
Wycheproof `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (last commit touching
`testvectors_v1/ed25519_test.json`, 2026-10-23; x25519 file last changed in
`531e301a…`, 2025-12-08, identical at the pinned commit); ed25519-speccheck
`65519336fda78a3d016e947df6d82848aca0c9da` (2021-02-26; repository archived).

## Notes

- **RFC 9180 itself has no vector for the V1 suite** (DHKEM(X25519, HKDF-SHA256),
  HKDF-SHA256, AES-256-GCM). Appendix A of the RFC covers X25519 only with
  AES-128-GCM / ChaCha20-Poly1305 / export-only. The CFRG repository JSON (the
  RFC's companion vector file) does contain it: one Base-mode entry, extracted to
  `derived/hpke_base_x25519_hkdfsha256_aes256gcm.json` (257 encryptions; its
  sequence-0 encryption uses a non-empty AAD, so it does not exercise V1's
  exact `aad = h''` single-shot shape — the V1 fixtures in `test-vectors/v1/` do).
- `derived/rfc8032_ed25519_section7_1.json`: the five RFC 8032 §7.1 Ed25519
  vectors parsed from the RFC text.
- Verification of these vectors against the generator's providers:
  `.venv/bin/python -I test-vectors/generator/check_external.py`.
- Profile-specific classification of Wycheproof and speccheck cases under V1
  §5.1 is in `test-vectors/v1/key-validation.json` (`cross_reference`).
