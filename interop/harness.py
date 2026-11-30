#!/usr/bin/env python3
"""ARQS E2EE V1 cross-language interoperability harness (stdlib only).

Drives two command-line implementations of docs/INTEROP_CLI.md against each
other with temporary, test-only stores and controlled time.

    python3 interop/harness.py --a "java -jar kotlin/cli.jar" --b "python3 -m arqs_e2ee.cli"
    python3 interop/harness.py --a "python3 interop/stub_cli.py" --b "python3 interop/stub_cli.py"   # self-test

Every scenario runs in both directions (a->b and b->a) unless noted. Exit status
0 only if every executed scenario passed. A JSON report is written with
--report. Payload plaintext is only ever written to temporary files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

HEX64 = re.compile(r"^[0-9a-f]{64}$")
TEXT = re.compile(r"^e2ee1:[A-Za-z0-9_-]+$")
BASE_TIME_MS = 1_800_000_000_000  # fixed test epoch (2027-01-15T08:00:00Z)
MAX_PAYLOAD = 1_048_576


class ScenarioFailure(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise ScenarioFailure(msg)


class Clock:
    """Monotonic test clock shared by all stores (never moves backwards)."""

    def __init__(self, start=BASE_TIME_MS):
        self.t = start

    def advance(self, ms):
        self.t += ms
        return self.t


class Impl:
    def __init__(self, name, cmd, store_position, timeout, log):
        self.name = name
        self.cmd = shlex.split(cmd)
        self.store_position = store_position
        self.timeout = timeout
        self.log = log

    def run(self, store, *args, now=None, expect=None):
        argv = list(self.cmd)
        if self.store_position == "before":
            argv += ["--store", store] + list(args)
        else:
            argv += list(args[:1]) + ["--store", store] + list(args[1:])
        env = dict(os.environ)
        if now is not None:
            env["ARQS_E2EE_TEST_NOW_EPOCH_MS"] = str(now)
        t0 = time.time()
        p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout, env=env)
        rec = {"impl": self.name, "argv": [a if len(a) < 200 else a[:60] + "...(%d chars)" % len(a) for a in argv],
               "rc": p.returncode, "stdout": p.stdout[-2000:], "stderr": p.stderr[-2000:], "seconds": round(time.time() - t0, 3)}
        self.log.append(rec)
        if expect is not None:
            check(p.returncode in (expect if isinstance(expect, tuple) else (expect,)),
                  "%s %s: exit %d, expected %s; stderr=%s" % (self.name, args[0], p.returncode, expect, p.stderr.strip()[-300:]))
        return p

    def json(self, store, *args, now=None, expect=0):
        p = self.run(store, *args, now=now, expect=expect)
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        check(len(lines) == 1, "%s %s: expected exactly one JSON line on stdout, got %r" % (self.name, args[0], p.stdout[:300]))
        try:
            return json.loads(lines[0])
        except json.JSONDecodeError as e:
            raise ScenarioFailure("%s %s: invalid JSON (%s): %r" % (self.name, args[0], e, lines[0][:200]))

    def text(self, store, *args, now=None, expect=0):
        p = self.run(store, *args, now=now, expect=expect)
        t = p.stdout.strip()
        check(TEXT.match(t) is not None and "\n" not in t, "%s %s: expected one e2ee1: line, got %r" % (self.name, args[0], p.stdout[:200]))
        return t


class Ctx:
    def __init__(self, a, b, workdir, clock, context, vectors):
        self.impls = {"a": a, "b": b}
        self.work = workdir
        self.clock = clock
        self.context = context
        self.vectors = vectors
        self.n = 0

    def store(self, label):
        self.n += 1
        return os.path.join(self.work, "%02d-%s" % (self.n, label))

    def file(self, label, data=None):
        self.n += 1
        path = os.path.join(self.work, "%02d-%s.bin" % (self.n, label))
        if data is not None:
            with open(path, "wb") as f:
                f.write(data)
        return path

    def now(self, step=1000):
        return self.clock.advance(step)


def init(ctx, impl, label, context=None):
    st = ctx.store(label)
    ident = impl.json(st, "init", "--context", context or ctx.context, now=ctx.now())
    for k in ("identity_id", "x25519_public", "ed25519_public"):
        check(HEX64.match(str(ident.get(k, ""))) is not None, "%s init: bad %s" % (impl.name, k))
    check(ident.get("context") == (context or ctx.context), "%s init: context echo" % impl.name)
    again = impl.json(st, "identity", now=ctx.now())
    check(again == ident, "%s identity: differs from init output" % impl.name)
    return st, ident


def pair(ctx, ini, res, label, lifetime=None):
    """ini invites, res accepts, ini completes. Returns dict with stores, identities, artifacts, relationship."""
    si, ii = init(ctx, ini, label + "-ini")
    sr, ir = init(ctx, res, label + "-res")
    extra = ["--lifetime-seconds", str(lifetime)] if lifetime else []
    inv = ini.text(si, "invite", *extra, now=ctx.now())
    insp = res.json(sr, "inspect", inv, now=ctx.now())
    check(insp.get("valid") is True and insp.get("kind") == "invitation", "inspect invitation: %r" % insp)
    check(insp.get("identity_id") == ii["identity_id"], "fingerprint mismatch: inspect %s vs init %s" % (insp.get("identity_id"), ii["identity_id"]))
    check(insp.get("context") == ctx.context, "inspect context")
    resp = res.text(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    insp2 = ini.json(si, "inspect", resp, now=ctx.now())
    check(insp2.get("valid") is True and insp2.get("kind") == "response", "inspect response: %r" % insp2)
    check(insp2.get("identity_id") == ir["identity_id"], "responder fingerprint mismatch")
    check(insp2.get("invitation_id") == insp.get("invitation_id"), "invitation id mismatch between artifacts")
    done = ini.json(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.now())
    check(HEX64.match(done.get("relationship_id", "")) is not None, "complete: relationship id")
    check(done.get("peer_identity_id") == ir["identity_id"], "complete: peer id")
    return {"si": si, "sr": sr, "ii": ii, "ir": ir, "inv": inv, "resp": resp, "rel": done["relationship_id"]}


def peers(impl, st, ctx):
    return impl.json(st, "peers", now=ctx.now())["relationships"]


def seal_open(ctx, snd, ss, rcv, sr, rel, payload, label, expect_outcome="ACCEPTED"):
    pin = ctx.file(label + "-pt", payload)
    env = ctx.file(label + "-env")
    s = snd.json(ss, "seal", rel, pin, env, now=ctx.now())
    check(re.match(r"^[0-9a-f]{32}$", s.get("message_id", "")) is not None, "seal: message_id")
    pout = ctx.file(label + "-out")
    rc_ok = 0 if expect_outcome in ("ACCEPTED", "DUPLICATE") else 2
    o = rcv.json(sr, "open", env, pout, now=ctx.now(), expect=rc_ok)
    check(o.get("outcome") == expect_outcome, "open: outcome %r, expected %s" % (o, expect_outcome))
    if expect_outcome == "ACCEPTED":
        with open(pout, "rb") as f:
            check(f.read() == payload, "open: payload mismatch")
        check(o.get("message_id") == s["message_id"] and o.get("relationship_id") == rel, "open: ids %r" % o)
    return env, s["message_id"], o


# ------------------------------------------------------------------ scenarios (x invites/sends, y responds/receives)

def sc_pairing(ctx, x, y):
    p = pair(ctx, x, y, "pair")
    px, py = peers(x, p["si"], ctx), peers(y, p["sr"], ctx)
    check([r["relationship_id"] for r in px] == [p["rel"]], "initiator peers: %r" % px)
    check([r["relationship_id"] for r in py] == [p["rel"]], "responder relationship id differs: %r vs %s" % (py, p["rel"]))
    check(px[0]["peer_identity_id"] == p["ir"]["identity_id"] and py[0]["peer_identity_id"] == p["ii"]["identity_id"], "peer ids")
    check(px[0]["state"] == py[0]["state"] == "ACTIVE", "states ACTIVE")
    return p


def sc_messages(ctx, x, y):
    p = pair(ctx, x, y, "msg")
    rnd = os.urandom(4096)
    seal_open(ctx, x, p["si"], y, p["sr"], p["rel"], rnd, "x2y")
    seal_open(ctx, y, p["sr"], x, p["si"], p["rel"], rnd[::-1], "y2x")
    seal_open(ctx, x, p["si"], y, p["sr"], p["rel"], b"", "x2y-empty")
    seal_open(ctx, y, p["sr"], x, p["si"], p["rel"], b"", "y2x-empty")
    big = os.urandom(MAX_PAYLOAD)
    seal_open(ctx, x, p["si"], y, p["sr"], p["rel"], big, "x2y-max")
    seal_open(ctx, y, p["sr"], x, p["si"], p["rel"], big, "y2x-max")


def sc_oversize(ctx, x, y):
    p = pair(ctx, x, y, "big")
    pin = ctx.file("over-pt", os.urandom(MAX_PAYLOAD + 1))
    env = ctx.file("over-env")
    r = x.run(p["si"], "seal", p["rel"], pin, env, now=ctx.now())
    check(r.returncode != 0, "seal of MAX_PAYLOAD+1 bytes must fail under the default limit")


def sc_duplicate(ctx, x, y):
    p = pair(ctx, x, y, "dup")
    env, mid, _ = seal_open(ctx, x, p["si"], y, p["sr"], p["rel"], b"once", "dup")
    o = y.json(p["sr"], "open", env, ctx.file("dup-out2"), now=ctx.now(), expect=0)
    check(o.get("outcome") == "DUPLICATE" and o.get("message_id") == mid, "second open: %r" % o)


def sc_tamper(ctx, x, y):
    p = pair(ctx, x, y, "tamper")
    pin = ctx.file("t-pt", b"tamper me")
    env = ctx.file("t-env")
    x.json(p["si"], "seal", p["rel"], pin, env, now=ctx.now())
    data = open(env, "rb").read()
    for label, pos in (("last", len(data) - 1), ("mid", len(data) // 2), ("enc", min(len(data) - 1, 60))):
        b = bytearray(data)
        b[pos] ^= 0x01
        bad = ctx.file("t-bad-" + label, bytes(b))
        o = y.json(p["sr"], "open", bad, ctx.file("t-out-" + label), now=ctx.now(), expect=2)
        check(o.get("outcome") == "PERMANENT_REJECT", "tampered (%s): %r" % (label, o))
        check("relationship_id" not in o or o.get("relationship_id") is None, "tampered: must not report authenticated ids")
    for label, mut in (("trunc", data[:-1]), ("trailing", data + b"\x00")):
        o = y.json(p["sr"], "open", ctx.file("t-" + label, mut), ctx.file("t-out2-" + label), now=ctx.now(), expect=2)
        check(o.get("outcome") == "PERMANENT_REJECT", "%s: %r" % (label, o))
    # the untouched original is still accepted afterwards
    o = y.json(p["sr"], "open", env, ctx.file("t-out-orig"), now=ctx.now(), expect=0)
    check(o.get("outcome") == "ACCEPTED", "original after tampering attempts: %r" % o)


def sc_revoked(ctx, x, y):
    p = pair(ctx, x, y, "rev")
    pin = ctx.file("r-pt", b"before revoke")
    env = ctx.file("r-env")
    x.json(p["si"], "seal", p["rel"], pin, env, now=ctx.now())
    y.run(p["sr"], "revoke", p["rel"], now=ctx.now(), expect=0)
    check(peers(y, p["sr"], ctx)[0]["state"] == "REVOKED", "peers after revoke")
    o = y.json(p["sr"], "open", env, ctx.file("r-out"), now=ctx.now(), expect=2)
    check(o.get("outcome") == "PERMANENT_REJECT", "open after revoke: %r" % o)
    r = y.run(p["sr"], "seal", p["rel"], pin, ctx.file("r-env2"), now=ctx.now())
    check(r.returncode != 0, "seal on revoked relationship must fail")
    # responder retry of the same invitation after revocation must not reactivate
    r = y.run(p["sr"], "accept", p["inv"], "--approve", p["ii"]["identity_id"], now=ctx.now())
    check(r.returncode == 2, "accept retry after revoke: exit %d" % r.returncode)


def sc_wrong_context(ctx, x, y):
    si, ii = init(ctx, x, "ctx-ini", context=ctx.context)
    sr, ir = init(ctx, y, "ctx-res", context=ctx.context + ".other")
    inv = x.text(si, "invite", now=ctx.now())
    r = y.run(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    check(r.returncode == 2, "accept with mismatched context: exit %d (expected 2)" % r.returncode)
    check(not r.stdout.strip().startswith("e2ee1:"), "no response may be emitted")


def sc_wrong_approval(ctx, x, y):
    si, ii = init(ctx, x, "appr-ini")
    sr, ir = init(ctx, y, "appr-res")
    inv = x.text(si, "invite", now=ctx.now())
    wrong = ("0" if ii["identity_id"][0] != "0" else "1") + ii["identity_id"][1:]
    r = y.run(sr, "accept", inv, "--approve", wrong, now=ctx.now())
    check(r.returncode != 0 and not r.stdout.strip().startswith("e2ee1:"), "accept with wrong --approve must fail")
    check(peers(y, sr, ctx) == [], "no relationship after failed approval")


def sc_expired(ctx, x, y):
    si, ii = init(ctx, x, "exp-ini")
    sr, ir = init(ctx, y, "exp-res")
    t0 = ctx.now()
    inv = x.text(si, "invite", "--lifetime-seconds", "60", now=t0)
    resp = y.text(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    ctx.clock.t = max(ctx.clock.t, t0 + 60_000)  # exactly at expiration: completion forbidden (now >= expiration)
    r = x.run(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.clock.t)
    check(r.returncode == 2, "complete at now == expiration: exit %d (expected 2)" % r.returncode)
    r = x.run(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.now(3_600_000))
    check(r.returncode == 2, "complete after expiration: exit %d" % r.returncode)
    check(peers(x, si, ctx) == [], "no relationship after expiry")


def sc_not_expired_boundary(ctx, x, y):
    si, ii = init(ctx, x, "exp2-ini")
    sr, ir = init(ctx, y, "exp2-res")
    t0 = ctx.now()
    inv = x.text(si, "invite", "--lifetime-seconds", "60", now=t0)
    resp = y.text(sr, "accept", inv, "--approve", ii["identity_id"], now=t0 + 1)
    ctx.clock.t = max(ctx.clock.t, t0 + 59_999)
    x.json(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.clock.t, expect=0)


def sc_clock_rollback(ctx, x, y):
    """Wall clock observed below the high-water mark invalidates pending invitations (s6.1)."""
    si, ii = init(ctx, x, "clk-ini")
    sr, ir = init(ctx, y, "clk-res")
    t0 = ctx.now()
    inv = x.text(si, "invite", now=t0)
    resp = y.text(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    r = x.run(si, "complete", resp, "--approve", ir["identity_id"], now=t0 - 60_000)  # rollback, before expiry
    check(r.returncode == 2, "complete with wall clock below the high-water mark: exit %d (expected 2)" % r.returncode)
    r = x.run(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.now())
    check(r.returncode == 2, "invitation invalidated by rollback must stay terminal: exit %d" % r.returncode)
    check(peers(x, si, ctx) == [], "no relationship after clock rollback")


def sc_cancelled(ctx, x, y):
    si, ii = init(ctx, x, "cxl-ini")
    sr, ir = init(ctx, y, "cxl-res")
    inv = x.text(si, "invite", now=ctx.now())
    iid = y.json(sr, "inspect", inv, now=ctx.now())["invitation_id"]
    resp = y.text(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    x.run(si, "cancel-invitation", iid, now=ctx.now(), expect=0)
    r = x.run(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.now())
    check(r.returncode == 2, "complete after cancel: exit %d" % r.returncode)


def sc_retry_idempotent(ctx, x, y):
    p = pair(ctx, x, y, "retry")
    resp2 = y.text(p["sr"], "accept", p["inv"], "--approve", p["ii"]["identity_id"], now=ctx.now())
    check(resp2 == p["resp"], "responder retry must return the identical stored response text")
    done = x.json(p["si"], "complete", p["resp"], "--approve", p["ir"]["identity_id"], now=ctx.now(), expect=0)
    check(done.get("relationship_id") == p["rel"], "initiator retry must be idempotent: %r" % done)
    check(len(peers(x, p["si"], ctx)) == 1 and len(peers(y, p["sr"], ctx)) == 1, "no duplicate relationships")


def sc_second_responder(ctx, x, y):
    si, ii = init(ctx, x, "two-ini")
    s1, i1 = init(ctx, y, "two-res1")
    s2, i2 = init(ctx, y, "two-res2")
    inv = x.text(si, "invite", now=ctx.now())
    r1 = y.text(s1, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    r2 = y.text(s2, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    x.json(si, "complete", r1, "--approve", i1["identity_id"], now=ctx.now(), expect=0)
    r = x.run(si, "complete", r2, "--approve", i2["identity_id"], now=ctx.now())
    check(r.returncode == 2, "second distinct response to a consumed invitation must be rejected (exit %d)" % r.returncode)


def sc_inspect_readonly(ctx, x, y):
    si, ii = init(ctx, x, "ro-ini")
    sr, ir = init(ctx, y, "ro-res")
    inv = x.text(si, "invite", now=ctx.now())
    for _ in range(2):
        y.json(sr, "inspect", inv, now=ctx.now())
    check(peers(y, sr, ctx) == [], "inspect must not create trust")
    bad = inv[:-2] + ("A" if inv[-2] != "A" else "B") + inv[-1]
    o = y.json(sr, "inspect", bad, now=ctx.now(), expect=2)
    check(o.get("valid") is False, "inspect of corrupted text: %r" % o)
    o = y.json(sr, "inspect", inv + "=", now=ctx.now(), expect=2)
    check(o.get("valid") is False, "inspect of padded text: %r" % o)


def sc_wrong_recipient(ctx, x, y):
    p = pair(ctx, x, y, "wr")
    q = pair(ctx, x, y, "wr2")  # a different receiver identity of the same implementation
    pin = ctx.file("wr-pt", b"for p only")
    env = ctx.file("wr-env")
    x.json(p["si"], "seal", p["rel"], pin, env, now=ctx.now())
    o = y.json(q["sr"], "open", env, ctx.file("wr-out"), now=ctx.now(), expect=2)
    check(o.get("outcome") == "PERMANENT_REJECT", "envelope for another identity: %r" % o)


def sc_deferred(ctx, x, y):
    """Unknown relationship while a pending invitation exists -> PAIRING_DEFERRED.

    The receiver's store is snapshotted (directory copy) before it accepts the
    sender's invitation, so the snapshot is the same identity without the
    relationship. Requires the CLI's test store to be relocatable."""
    si, ii = init(ctx, x, "def-ini")
    sr, ir = init(ctx, y, "def-res")
    snap = ctx.store("def-res-snapshot")
    snap_np = ctx.store("def-res-snapshot-nopending")
    shutil.copytree(sr, snap)
    shutil.copytree(sr, snap_np)
    inv = x.text(si, "invite", now=ctx.now())
    resp = y.text(sr, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    rel = x.json(si, "complete", resp, "--approve", ir["identity_id"], now=ctx.now())["relationship_id"]
    check(y.json(snap, "identity", now=ctx.now())["identity_id"] == ir["identity_id"], "snapshot identity differs (store not relocatable?)")
    y.text(snap, "invite", now=ctx.now())  # pending invitation at the snapshot receiver
    pin = ctx.file("def-pt", b"early message")
    env = ctx.file("def-env")
    x.json(si, "seal", rel, pin, env, now=ctx.now())
    pout = ctx.file("def-out")
    o = y.json(snap, "open", env, pout, now=ctx.now(), expect=2)
    check(o.get("outcome") == "PAIRING_DEFERRED", "unknown relationship + pending invitation: %r" % o)
    check(not os.path.exists(pout) or os.path.getsize(pout) == 0, "deferred input must not release plaintext")
    check(o.get("sender_identity_id") in (None, ""), "deferred result must not report an authenticated sender")
    o = y.json(snap_np, "open", env, ctx.file("def-out2"), now=ctx.now(), expect=2)
    check(o.get("outcome") == "PERMANENT_REJECT", "unknown relationship without pending invitation: %r" % o)
    o = y.json(sr, "open", env, ctx.file("def-out3"), now=ctx.now(), expect=0)
    check(o.get("outcome") == "ACCEPTED", "real receiver accepts: %r" % o)


def sc_self_pairing(ctx, x, y):
    si, ii = init(ctx, x, "self")
    inv = x.text(si, "invite", now=ctx.now())
    r = x.run(si, "accept", inv, "--approve", ii["identity_id"], now=ctx.now())
    check(r.returncode == 2, "self-pairing must be rejected (exit %d)" % r.returncode)


def sc_missing_store(ctx, x, y):
    st = ctx.store("missing")
    r = x.run(st, "identity", now=ctx.now())
    check(r.returncode != 0, "identity on a missing store must fail (never create)")
    s2, _ = init(ctx, x, "dupinit")
    r = x.run(s2, "init", "--context", ctx.context, now=ctx.now())
    check(r.returncode != 0, "init on an existing store must fail")


def sc_vectors(ctx, x, y):
    check(ctx.vectors and os.path.isdir(ctx.vectors), "vectors directory missing: %r" % ctx.vectors)
    # INTEROP_CLI: a missing store is an error for every command except init, so create one first.
    st, _ = init(ctx, x, "vec")
    p = x.run(st, "verify-vectors", ctx.vectors, now=ctx.now())
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    check(len(lines) == 1, "verify-vectors must print one JSON object")
    summary = json.loads(lines[0])
    check(p.returncode == 0, "verify-vectors exit %d: %s" % (p.returncode, lines[0][:500]))
    return summary


SCENARIOS = [
    ("pairing", sc_pairing, True), ("messages", sc_messages, True), ("oversize-seal", sc_oversize, False),
    ("duplicate", sc_duplicate, True), ("tamper", sc_tamper, True), ("revoked", sc_revoked, True),
    ("wrong-context", sc_wrong_context, True), ("wrong-approval", sc_wrong_approval, True),
    ("expired", sc_expired, True), ("expiry-boundary-ok", sc_not_expired_boundary, True),
    ("cancelled", sc_cancelled, True), ("clock-rollback", sc_clock_rollback, True), ("retry-idempotent", sc_retry_idempotent, True),
    ("second-responder", sc_second_responder, True), ("inspect-readonly", sc_inspect_readonly, True),
    ("wrong-recipient", sc_wrong_recipient, True), ("pairing-deferred", sc_deferred, True),
    ("self-pairing", sc_self_pairing, False), ("store-lifecycle", sc_missing_store, False),
    ("verify-vectors", sc_vectors, False),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True, help="command line for implementation A (shell-quoted)")
    ap.add_argument("--b", required=True, help="command line for implementation B")
    ap.add_argument("--a-name", default="a")
    ap.add_argument("--b-name", default="b")
    ap.add_argument("--store-position", choices=("before", "after"), default="before",
                    help="'before': CMD --store DIR SUBCOMMAND ...; 'after': CMD SUBCOMMAND --store DIR ...")
    ap.add_argument("--context", default="org.arqs.e2ee.interop")
    ap.add_argument("--vectors", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test-vectors", "v1"))
    ap.add_argument("--only", default="", help="comma-separated scenario names")
    ap.add_argument("--keep", action="store_true", help="keep the temporary work directory")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--report", default="", help="write JSON report here")
    args = ap.parse_args(argv)

    log: list = []
    a = Impl(args.a_name, args.a, args.store_position, args.timeout, log)
    b = Impl(args.b_name, args.b, args.store_position, args.timeout, log)
    only = set(filter(None, args.only.split(",")))
    work = tempfile.mkdtemp(prefix="arqs-e2ee-interop-")
    clock = Clock()
    results = []
    try:
        for name, fn, both in SCENARIOS:
            if only and name not in only:
                continue
            dirs = [(a, b), (b, a)]  # every scenario runs with each implementation in the x (initiator/sender) role
            for x, y in dirs:
                label = "%s:%s->%s" % (name, x.name, y.name)
                sub = os.path.join(work, label.replace(":", "_").replace(">", ""))
                os.makedirs(sub)
                ctx = Ctx(a, b, sub, clock, args.context, args.vectors)
                start = len(log)
                try:
                    detail = fn(ctx, x, y)
                    results.append({"scenario": label, "status": "PASS",
                                    **({"detail": detail} if isinstance(detail, dict) and name == "verify-vectors" else {})})
                except ScenarioFailure as e:
                    results.append({"scenario": label, "status": "FAIL", "reason": str(e), "commands": log[start:][-6:]})
                except Exception as e:  # noqa: BLE001
                    results.append({"scenario": label, "status": "ERROR", "reason": "%s: %s" % (type(e).__name__, e),
                                    "trace": traceback.format_exc()[-1500:], "commands": log[start:][-6:]})
                print("%-6s %s%s" % (results[-1]["status"], label,
                                     "" if results[-1]["status"] == "PASS" else "  -- " + results[-1]["reason"][:300]))
    finally:
        if args.keep:
            print("work directory kept:", work)
        else:
            shutil.rmtree(work, ignore_errors=True)
    passed = sum(r["status"] == "PASS" for r in results)
    summary = {"a": args.a, "b": args.b, "passed": passed, "total": len(results), "results": results,
               "commands_run": len(log)}
    if args.report:
        with open(args.report, "w") as f:
            json.dump(summary, f, indent=1)
    print("%d/%d scenarios passed (%d CLI invocations)" % (passed, len(results), len(log)))
    return 0 if passed == len(results) and results else 1


if __name__ == "__main__":
    sys.exit(main())
