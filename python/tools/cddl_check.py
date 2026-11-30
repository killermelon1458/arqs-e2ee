"""Validate Appendix A CDDL (docs/PROTOCOL_V1.md) and generated fixtures with pycddl (cddl-rs).

    python -I tools/cddl_check.py ../docs/PROTOCOL_V1.md fixtures-out/v1
TEST TOOLING ONLY (pycddl is not a library dependency).
"""
import json
import os
import re
import sys

import pycddl


def extract(md: str) -> str:
    m = re.search(r"## Appendix A.*?```cddl\n(.*?)```", md, re.S)
    return m.group(1)


def main(doc: str, fx: str) -> int:
    cddl = extract(open(doc, encoding="utf-8").read())
    # cddl-rs (pycddl 0.6.4) lexer rejects the empty byte-string literal h'' although RFC 8610's
    # ABNF permits it; substitute the semantically equivalent ".size 0" form (see findings PY-F10).
    cddl = cddl.replace("h''", "bstr .size 0")
    # cddl-rs 0.9.5 panics on byte-string literal values (h'a10132') and applies ".cbor" to the
    # wrong array element. Degraded mode: replace both; the exact protected bytes are checked by
    # the library, and embedded payloads are validated separately against their own entry points.
    cddl = cddl.replace("protected = h'a10132'", "protected = bstr .size 3")
    cddl = re.sub(r"bstr \.cbor [a-z]+", "bstr", cddl)
    # cddl-rs evaluates .regexp as an unanchored search (RFC 8610 specifies XSD regexps, which are
    # implicitly anchored); anchor explicitly for this validator only.
    cddl = cddl.replace('.regexp "[A-Za-z0-9][A-Za-z0-9._-]{0,127}"', '.regexp "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"')
    results = []

    def check(entry: str, data: bytes, expect: bool, name: str) -> None:
        schema = pycddl.Schema(f"root = {entry}\n" + cddl)
        try:
            schema.validate_cbor(data)
            ok = True
            err = None
        except BaseException as e:  # noqa: BLE001  (pyo3 PanicException is a BaseException)
            ok = False
            err = str(e)[:160]
        results.append({"entry": entry, "case": name, "expected": expect, "actual": ok, "pass": ok == expect,
                        **({"error": err} if err and ok != expect else {})})

    t = json.load(open(os.path.join(fx, "transcript.json")))
    h = bytes.fromhex
    for n, p in t["parties"].items():
        check("identity", h(p["identity_cbor"]), True, f"identity {n}")
        check("identity-hash-input", h(p["identity_hash_input"]), True, f"identity-hash-input {n}")
    check("invitation", h(t["invitation"]["payload_cbor"]), True, "invitation payload")
    check("invitation-artifact", h(t["invitation"]["signed"]), True, "invitation artifact")
    check("signature-input", h(t["invitation"]["sig_structure"]), True, "invitation sig_structure")
    check("response", h(t["response"]["payload_cbor"]), True, "response payload")
    check("response-artifact", h(t["response"]["signed"]), True, "response artifact")
    check("relationship-hash-input", h(t["relationship_hash_input"]), True, "relationship-hash-input")
    for m in t["messages"]:
        check("message", h(m["inner_message_cbor"]), True, "message " + m["message_id"])
        check("signed-message", h(m["signed_message"]), True, "signed-message " + m["message_id"])
        check("outer-header", h(m["outer_header_cbor"]), True, "outer-header")
        check("hpke-info-input", h(m["hpke_info"]), True, "hpke-info-input")
        check("envelope", h(m["envelope"]), True, "envelope " + m["message_id"])
    # cross-entry negatives: wrong type for entry point
    check("invitation", h(t["response"]["payload_cbor"]), False, "response payload as invitation")
    check("message", h(t["invitation"]["payload_cbor"]), False, "invitation payload as message")
    check("envelope", h(t["messages"][0]["signed_message"]), False, "signed-message as envelope")
    # structural negative envelopes (CDDL-detectable only; crypto/state cases are skipped)
    structural = {"header-version-2", "header-profile-unknown", "header-recipient-short", "enc-ct-47-bytes",
                  "tagged-envelope", "envelope-three-elements", "float-version"}
    for s in json.load(open(os.path.join(fx, "negative_envelopes.json")))["steps"]:
        if s.get("id") in structural:
            check("envelope", h(s["envelope"]), False, "neg " + s["id"])
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    from arqs_e2ee import wire
    from arqs_e2ee.text import decode_artifact
    for c in json.load(open(os.path.join(fx, "negative_artifacts.json")))["cases"]:
        if c["id"] in ("context-invalid-chars", "context-too-long", "invitation-id-31", "profiles-two",
                       "profiles-empty", "profile-not-array", "extra-element", "wrong-domain"):
            payload, _ = wire.parse_sign1(decode_artifact(c["text"]), max_payload=4096)
            check("invitation", payload, False, "neg payload " + c["id"])
    passed = sum(r["pass"] for r in results)
    print(json.dumps({"mode": "degraded (see tool comments)", "pycddl": pycddl.__version__ if hasattr(pycddl, "__version__") else "0.6.4", "checks": len(results),
                      "passed": passed, "failures": [r for r in results if not r["pass"]]}, indent=1))
    return 0 if passed == len(results) else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
