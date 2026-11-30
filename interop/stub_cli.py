#!/usr/bin/env python3
"""HARNESS SELF-TEST STUB. NOT CRYPTOGRAPHY. NOT AN IMPLEMENTATION OF THE PROTOCOL.

A trivial stand-in that speaks the docs/INTEROP_CLI.md command surface with
fake, unauthenticated JSON "artifacts" and "envelopes", so the interop harness
can be exercised before the real Kotlin/Python CLIs exist. It models the
observable state machine (pending/consumed/cancelled/expired invitations,
relationships, revocation, replay ledger, pairing deferral) closely enough to
pass the harness, and can inject deliberate bugs via STUB_BUG=<name> to prove
the harness detects failures. Stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import time

MAX_PAYLOAD = 1_048_576
BUGS = set(filter(None, os.environ.get("STUB_BUG", "").split(",")))


def h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def now_ms() -> int:
    v = os.environ.get("ARQS_E2EE_TEST_NOW_EPOCH_MS")
    return int(v) if v else int(time.time() * 1000)


def out(obj, code=0):
    print(json.dumps(obj))
    sys.exit(code)


def fail(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def enc_text(obj) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return "e2ee1:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def dec_text(t: str):
    t = t.strip(" \t\r\n")
    if not t.startswith("e2ee1:"):
        raise ValueError("prefix")
    b = t[6:]
    raw = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != b:
        raise ValueError("noncanonical")
    return raw, json.loads(raw)


class Store:
    def __init__(self, d):
        self.d = d
        self.path = os.path.join(d, "state.json")

    def exists(self):
        return os.path.exists(self.path)

    def load(self):
        with open(self.path) as f:
            self.s = json.load(f)
        return self.s

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.s, f)
        os.replace(tmp, self.path)


def ident_out(s):
    i = s["identity"]
    return {"identity_id": i["id"], "x25519_public": i["x"], "ed25519_public": i["ed"], "context": s["context"]}


def main(argv):
    if len(argv) < 3 or argv[0] != "--store":
        fail("usage: stub_cli.py --store DIR COMMAND ...")
    st = Store(argv[1])
    cmd, args = argv[2], argv[3:]
    if cmd == "init":
        if st.exists():
            fail("store exists")
        ctx = args[args.index("--context") + 1]
        os.makedirs(st.d, exist_ok=True)
        open(os.path.join(st.d, "TEST-ONLY-INSECURE"), "w").write("stub\n")
        x, ed = secrets.token_hex(32), secrets.token_hex(32)
        st.s = {"context": ctx, "identity": {"x": x, "ed": ed, "id": h(bytes.fromhex(x + ed))},
                "invitations": {}, "responded": {}, "relationships": {}, "replay": {}, "deferred": []}
        st.save()
        out(ident_out(st.s))
    if not st.exists():
        fail("missing store")
    s = st.load()
    me = s["identity"]

    def clock_guard():
        """High-water mark for invitation operations (PROTOCOL_V1 s6.1)."""
        t = now_ms()
        if t < s.get("high_water", 0) and "ignore_rollback" not in BUGS:
            for inv in s["invitations"].values():
                if inv["state"] == "PENDING":
                    inv["state"] = "CANCELLED"
                    inv["reason"] = "clock-rollback"
            return False
        s["high_water"] = max(t, s.get("high_water", 0))
        return True

    def expire():
        t = now_ms()
        for inv in s["invitations"].values():
            if inv["state"] == "PENDING" and t >= inv["expires"]:
                inv["state"] = "EXPIRED"

    if cmd == "identity":
        out(ident_out(s))
    if cmd == "invite":
        life = int(args[args.index("--lifetime-seconds") + 1]) if "--lifetime-seconds" in args else 86400
        if not clock_guard():
            st.save()
            fail("clock rollback detected; acknowledge corrected clock first", 2)
        iid = secrets.token_hex(32)
        obj = {"kind": "invitation", "inv_id": iid, "ctx": s["context"], "identity": {k: me[k] for k in ("x", "ed", "id")}}
        text = enc_text(obj)
        s["invitations"][iid] = {"state": "PENDING", "expires": now_ms() + life * 1000, "text": text}
        st.save()
        print(text)
        return 0
    if cmd == "cancel-invitation":
        inv = s["invitations"].get(args[0])
        if not inv or inv["state"] != "PENDING":
            fail("not pending", 2)
        inv["state"] = "CANCELLED"
        st.save()
        out({"result": "ok"})
    if cmd == "inspect":
        try:
            raw, obj = dec_text(args[0])
            out({"kind": obj["kind"], "valid": True, "identity_id": obj["identity"]["id"], "invitation_id": obj["inv_id"],
                 "context": obj["ctx"]})
        except Exception:
            out({"valid": False, "category": "INVALID_ARTIFACT"}, 2)
    if cmd == "accept":
        approve = args[args.index("--approve") + 1]
        try:
            raw, obj = dec_text(args[0])
        except Exception:
            out({"category": "INVALID_ARTIFACT"}, 2)
        if obj.get("kind") != "invitation":
            out({"category": "INVALID_ARTIFACT"}, 2)
        if obj["ctx"] != s["context"] and "ignore_context" not in BUGS:
            out({"category": "CONTEXT_MISMATCH"}, 2)
        if obj["identity"]["id"] != approve:
            out({"category": "PAIRING_CONFLICT"}, 2)
        if obj["identity"]["id"] == me["id"]:
            out({"category": "PAIRING_CONFLICT"}, 2)
        ih = h(raw)
        if ih in s["responded"]:
            r = s["responded"][ih]
            if s["relationships"][r["rel"]]["state"] != "ACTIVE":
                out({"category": "PEER_REVOKED"}, 2)
            print(r["text"] if "nondeterministic_retry" not in BUGS else r["text"] + "A")
            return 0
        resp = {"kind": "response", "inv_id": obj["inv_id"], "inv_hash": ih, "ctx": s["context"],
                "identity": {k: me[k] for k in ("x", "ed", "id")}}
        text = enc_text(resp)
        rraw = dec_text(text)[0]
        rel = h(bytes.fromhex(ih + h(rraw)))
        s["relationships"][rel] = {"peer": obj["identity"]["id"], "state": "ACTIVE", "role": "responder"}
        s["responded"][ih] = {"text": text, "rel": rel}
        st.save()
        print(text)
        return 0
    if cmd == "complete":
        approve = args[args.index("--approve") + 1]
        try:
            raw, obj = dec_text(args[0])
        except Exception:
            out({"category": "INVALID_ARTIFACT"}, 2)
        clock_guard()
        expire()
        inv = s["invitations"].get(obj.get("inv_id", ""))
        if obj.get("kind") != "response" or obj["ctx"] != s["context"] or not inv:
            st.save()
            out({"category": "INVALID_ARTIFACT"}, 2)
        iraw = dec_text(inv["text"])[0]
        if obj["inv_hash"] != h(iraw) or obj["identity"]["id"] != approve or obj["identity"]["id"] == me["id"]:
            out({"category": "PAIRING_CONFLICT"}, 2)
        rel = h(bytes.fromhex(h(iraw) + h(raw)))
        if inv["state"] == "CONSUMED":
            if inv.get("response") == args[0].strip() and s["relationships"].get(rel, {}).get("state") == "ACTIVE":
                out({"relationship_id": rel, "peer_identity_id": obj["identity"]["id"]})
            out({"category": "PAIRING_ALREADY_USED"}, 2)
        if inv["state"] != "PENDING" and "ignore_expiry" not in BUGS:
            st.save()
            out({"category": "PAIRING_EXPIRED"}, 2)
        inv["state"] = "CONSUMED"
        inv["response"] = args[0].strip()
        s["relationships"][rel] = {"peer": obj["identity"]["id"], "state": "ACTIVE", "role": "initiator"}
        st.save()
        out({"relationship_id": rel, "peer_identity_id": obj["identity"]["id"]})
    if cmd == "peers":
        out({"relationships": [{"relationship_id": k, "peer_identity_id": v["peer"], "state": v["state"], "role": v["role"]}
                               for k, v in sorted(s["relationships"].items())]})
    if cmd == "revoke":
        r = s["relationships"].get(args[0])
        if not r:
            fail("unknown", 2)
        r["state"] = "REVOKED"
        st.save()
        out({"result": "ok"})
    if cmd == "seal":
        rel, inf, outf = args
        r = s["relationships"].get(rel)
        if not r or r["state"] != "ACTIVE":
            fail("no active relationship", 2)
        payload = open(inf, "rb").read()
        if len(payload) > MAX_PAYLOAD and "no_size_limit" not in BUGS:
            fail("payload too large", 2)
        mid = secrets.token_hex(16)
        inner = {"ctx": s["context"], "rel": rel, "sender": me["id"], "recipient": r["peer"], "mid": mid,
                 "payload": base64.b64encode(payload).decode()}
        body = json.dumps(inner, sort_keys=True).encode()
        env = json.dumps({"recipient": r["peer"], "nonce": secrets.token_hex(16), "inner": inner, "check": h(body)}).encode()
        open(outf, "wb").write(env)
        out({"message_id": mid})
    if cmd == "open":
        inf, outf = args
        data = open(inf, "rb").read()
        PR = lambda c: out({"outcome": "PERMANENT_REJECT", "category": c}, 2)  # noqa: E731
        try:
            env = json.loads(data)
            inner = env["inner"]
            body = json.dumps(inner, sort_keys=True).encode()
            if h(body) != env["check"]:
                raise ValueError
        except Exception:
            PR("DECRYPTION_FAILED")
        if env["recipient"] != me["id"] or inner["recipient"] != me["id"]:
            PR("WRONG_RECIPIENT")
        if inner["ctx"] != s["context"]:
            PR("CONTEXT_MISMATCH")
        r = s["relationships"].get(inner["rel"])
        if r is None:
            expire()
            st.save()
            if any(i["state"] == "PENDING" for i in s["invitations"].values()):
                out({"outcome": "PAIRING_DEFERRED", "category": "UNKNOWN_PEER"}, 2)
            PR("UNKNOWN_PEER")
        if r["state"] != "ACTIVE":
            PR("PEER_REVOKED")
        if inner["sender"] != r["peer"]:
            PR("INVALID_SIGNATURE")
        key = "%s|%s|%s" % (inner["rel"], inner["sender"], inner["mid"])
        dig = h(body)
        ids = {"relationship_id": inner["rel"], "sender_identity_id": inner["sender"], "message_id": inner["mid"]}
        if key in s["replay"] and "no_replay" not in BUGS:
            if s["replay"][key] == dig:
                out({"outcome": "DUPLICATE", "category": None, **ids})
            PR("MESSAGE_ID_CONFLICT")
        payload = base64.b64decode(inner["payload"])
        open(outf, "wb").write(payload if "corrupt_payload" not in BUGS else payload[::-1])
        s["replay"][key] = dig
        st.save()
        out({"outcome": "ACCEPTED", "category": None, **ids})
    if cmd == "verify-vectors":
        d = args[0]
        files = sorted(f for f in os.listdir(d) if f.endswith(".json"))
        out({"stub": True, "note": "stub does not check vectors; real CLIs must", "files_seen": files, "passed": 0, "failed": 0})
    fail("unknown command %s" % cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
