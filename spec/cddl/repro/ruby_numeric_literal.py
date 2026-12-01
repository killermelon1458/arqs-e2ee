"""Minimal reproduction of the two known Ruby `cddl` 0.12.14 disagreements.

Run from the repository root (needs the arqs-tools-ruby-cddl and arqs-tools-rust-cddl images):

    python3 -I spec/cddl/repro/ruby_numeric_literal.py

The corpus instances `inv-p-version-float` (version 1 encoded as half-float 1.0) and
`inv-p-version-bignum` (version 1 encoded as tag-2 bignum h'01') are structurally invalid under
Appendix A: the version field is the literal `1`, and the RFC 8610 prelude defines `int` as
`uint / nint` (major types 0/1) and bignums as separate tagged types (#6.2 / #6.3). Independently
of the grammar, PROTOCOL_V1 §4.1 forbids floating-point values and every tag other than the COSE
tag, so both implementations must reject them (they do: negative-artifacts.json).

This script validates tiny grammars against single CBOR items with both tools, showing that the
Ruby tool compares numeric literals by value across CBOR major types (1 == 1.0) and treats tag-2/3
bignums as integers, while the Rust tool keeps the types distinct. Nothing here depends on the
ARQS grammar. Output is printed; the recorded result is in spec/cddl/README.md.
"""
import binascii
import os
import subprocess
import tempfile

GRAMMARS = {"lit": "start = 1", "int": "start = int", "uint": "start = uint", "arr": "start = [1, bstr]"}
ITEMS = {
    "int1": "01", "int2": "02", "half1": "f93c00", "f32_1": "fa3f800000", "f64_1": "fb3ff0000000000000",
    "tag2_1": "c24101", "tag2_lead0": "c2420001", "tag3_m2": "c34101",
    "arr_int": "820140", "arr_half": "82f93c0040", "arr_tag2": "82c2410140",
}
CASES = [(g, i) for g in ("lit", "int", "uint") for i in ITEMS if not i.startswith("arr")] + \
        [("arr", i) for i in ITEMS if i.startswith("arr")]


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        for g, text in GRAMMARS.items():
            with open(os.path.join(td, g + ".cddl"), "w") as f:
                f.write(text + "\n")
        for k, v in ITEMS.items():
            with open(os.path.join(td, k + ".cbor"), "wb") as f:
                f.write(binascii.unhexlify(v))
        rb = "; ".join("cddl /w/%s.cddl validate /w/%s.cbor >/dev/null 2>&1; echo $?" % c for c in CASES)
        # cddl-rs exits 0 even on failure; detect its error marker instead.
        rs = "; ".join("cddl validate --cddl /w/%s.cddl --cbor /w/%s.cbor 2>&1 | grep -q -i error && echo 1 || echo 0" % c
                       for c in CASES)
        out = {}
        for name, img, script in (("ruby", "arqs-tools-ruby-cddl", rb), ("rust", "arqs-tools-rust-cddl", rs)):
            r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", td + ":/w:ro", img, "sh", "-c", script],
                               capture_output=True, text=True, check=True)
            out[name] = r.stdout.split()
    print("%-5s %-11s %-6s %-6s" % ("rule", "item", "ruby", "rust"))
    for n, (g, i) in enumerate(CASES):
        v = lambda s: "valid" if s == "0" else "reject"  # noqa: E731
        print("%-5s %-11s %-6s %-6s" % (g, i, v(out["ruby"][n]), v(out["rust"][n])))


if __name__ == "__main__":
    main()
