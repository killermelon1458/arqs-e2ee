"""Shared helpers for the TEST-ONLY generator."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
from importlib import metadata

GEN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # test-vectors/generator
TV_DIR = os.path.dirname(GEN_DIR)  # test-vectors
V1_DIR = os.path.join(TV_DIR, "v1")

SEED_PREFIX = b"arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:"

TEST_ONLY_NOTICE = ("ALL PRIVATE KEYS, SEEDS AND EPHEMERAL SECRETS IN THIS FILE ARE PUBLIC, "
                    "TEST-ONLY VALUES DERIVED FROM FIXED LABELS. NEVER USE THEM OUTSIDE TESTS.")


def seed(label: str, n: int = 32) -> bytes:
    """Deterministic test-only bytes: SHA-256(prefix || label), extended if n > 32."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(SEED_PREFIX + label.encode() + (b"" if i == 0 else b"#%d" % i)).digest()
        i += 1
    return out[:n]


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hx(b: bytes) -> str:
    return bytes(b).hex()


def tool_versions() -> dict:
    v = {"python": platform.python_version()}
    for pkg in ("cryptography", "pyhpke", "PyNaCl", "cbor2", "jsonschema"):
        try:
            v[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            v[pkg] = None
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        v["openssl"] = backend.openssl_version_text()
    except Exception:  # pragma: no cover
        v["openssl"] = None
    try:
        import nacl.bindings
        v["libsodium"] = nacl.bindings.sodium_version_string() if hasattr(nacl.bindings, "sodium_version_string") else "bundled"
    except Exception:  # pragma: no cover
        v["libsodium"] = None
    return v


def write_json(name: str, obj) -> str:
    os.makedirs(V1_DIR, exist_ok=True)
    path = os.path.join(V1_DIR, name)
    data = json.dumps(obj, indent=1, sort_keys=False, ensure_ascii=True) + "\n"
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(data)
    print("wrote %s sha256=%s" % (os.path.relpath(path, TV_DIR), hashlib.sha256(data.encode()).hexdigest()),
          file=sys.stderr)
    return path
