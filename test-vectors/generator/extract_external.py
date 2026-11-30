#!/usr/bin/env python3
"""Derive small subsets from the vendored external vectors (TEST TOOLING ONLY).

Reads (never modifies) files under test-vectors/external/ and writes derived
files under test-vectors/external/derived/. Run with:

    .venv/bin/python -I test-vectors/generator/extract_external.py

Outputs are deterministic (sorted keys, fixed formatting).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # test-vectors/
EXT = os.path.join(ROOT, "external")
OUT = os.path.join(EXT, "derived")


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def dump(name: str, obj) -> None:
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    print("wrote", os.path.relpath(path, ROOT), sha256_file(path))


def hpke_subset() -> None:
    src = os.path.join(EXT, "rfc9180", "test-vectors.json")
    with open(src, "rb") as f:
        data = json.load(f)
    sel = [v for v in data if v["mode"] == 0 and v["kem_id"] == 0x0020
           and v["kdf_id"] == 0x0001 and v["aead_id"] == 0x0002]
    dump("hpke_base_x25519_hkdfsha256_aes256gcm.json", {
        "description": "Subset of the CFRG HPKE test-vectors.json (RFC 9180 companion) with "
                       "mode=0 (Base), kem_id=0x0020, kdf_id=0x0001, aead_id=0x0002. "
                       "Unmodified entries. Note: RFC 9180 Appendix A text itself contains no "
                       "vector for this exact suite; these come from the CFRG repository JSON.",
        "source_file": "external/rfc9180/test-vectors.json",
        "source_sha256": sha256_file(src),
        "filter": {"mode": 0, "kem_id": 32, "kdf_id": 1, "aead_id": 2},
        "vectors": sel,
    })


def rfc8032_section71() -> None:
    src = os.path.join(EXT, "rfc8032", "rfc8032.txt")
    with open(src, "r", encoding="ascii") as f:
        text = f.read()
    start = text.index("7.1.  Test Vectors for Ed25519\n")
    end = text.index("7.2.  Test Vectors for Ed25519ctx\n")
    sec = text[start:end]
    # strip page breaks (form feed + header/footer lines)
    sec = re.sub(r"\n+Josefsson & Liusvaara[^\n]*\n\x0c\nRFC 8032[^\n]*\n+", "\n", sec)
    sec = sec.replace("\x0c", "")
    vectors = []
    for block in [b + "\n" for b in re.split(r"\n   -----TEST ", sec)[1:]]:
        name = block.split("\n", 1)[0].strip()

        def field(label: str) -> str:
            m = re.search(label + r"[^\n]*:\n((?:   [0-9a-f]*\n)*)", block)
            if not m:
                raise ValueError("missing %s in TEST %s" % (label, name))
            return "".join(m.group(1).split())

        msg_len = int(re.search(r"MESSAGE \(length (\d+) byte", block).group(1))
        vectors.append({
            "name": "TEST " + name,
            "secret_key": field("SECRET KEY"),
            "public_key": field("PUBLIC KEY"),
            "message": field(r"MESSAGE \(length"),
            "signature": field("SIGNATURE"),
        })
        assert len(vectors[-1]["message"]) == 2 * msg_len, name
    for v in vectors:
        assert len(v["secret_key"]) == 64 and len(v["public_key"]) == 64 and len(v["signature"]) == 128, v["name"]
    dump("rfc8032_ed25519_section7_1.json", {
        "description": "RFC 8032 Section 7.1 Ed25519 test vectors, parsed from the vendored RFC text.",
        "source_file": "external/rfc8032/rfc8032.txt",
        "source_sha256": sha256_file(src),
        "vectors": vectors,
    })


def main() -> int:
    hpke_subset()
    rfc8032_section71()
    return 0


if __name__ == "__main__":
    sys.exit(main())
