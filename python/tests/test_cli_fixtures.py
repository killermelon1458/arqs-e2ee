"""Interop CLI contract (docs/INTEROP_CLI.md) and generated fixtures."""
import filecmp
import json
import os
import sqlite3
import subprocess
import sys

import pytest

from arqs_e2ee.vectors import verify_directory

ROOT = os.path.join(os.path.dirname(__file__), "..")
CORPUS = os.path.join(ROOT, "..", "test-vectors", "v1")
FIX = os.path.join(CORPUS, "generated", "python")


def cli(*args, env=None, check=None):
    e = dict(os.environ)
    e.pop("ARQS_E2EE_TEST_NOW_EPOCH_MS", None)
    e.update(env or {})
    p = subprocess.run([sys.executable, "-m", "arqs_e2ee.cli", *args], cwd=ROOT, env=e, capture_output=True, text=True)
    if check is not None:
        assert p.returncode == check, (p.returncode, p.stdout, p.stderr)
    return p


def j(p):
    lines = p.stdout.strip().splitlines()
    assert len(lines) == 1
    return json.loads(lines[0])


def test_cli_full_flow(tmp_path):
    A, B = str(tmp_path / "a"), str(tmp_path / "b")
    ia = j(cli("--store", A, "init", "--context", "org.example.cli", check=0))
    ib = j(cli("init", "--context", "org.example.cli", "--store", B, check=0))
    assert set(ia) == {"identity_id", "x25519_public", "ed25519_public", "context"}
    assert os.path.isfile(os.path.join(A, "TEST-ONLY-INSECURE"))
    assert j(cli("--store", A, "identity", check=0)) == ia
    cli("--store", A, "init", "--context", "org.example.cli", check=1)  # store exists
    cli("--store", str(tmp_path / "missing"), "identity", check=1)
    inv = cli("--store", A, "invite", check=0).stdout.strip()
    assert inv.startswith("e2ee1:") and "\n" not in inv
    db_b = os.path.join(B, "state.sqlite3")
    snap = sqlite3.connect(db_b).execute("SELECT COUNT(*) FROM responder").fetchone()
    ins = j(cli("--store", B, "inspect", inv, check=0))
    assert ins["kind"] == "invitation" and ins["valid"] and ins["identity_id"] == ia["identity_id"]
    assert sqlite3.connect(db_b).execute("SELECT COUNT(*) FROM responder").fetchone() == snap
    bad = j(cli("--store", B, "inspect", inv[:-2] + "AA", check=2))
    assert bad == {"valid": False, "category": bad["category"]}
    cli("--store", B, "accept", inv, "--approve", "00" * 32, check=2)
    resp = cli("--store", B, "accept", inv, "--approve", ia["identity_id"], check=0).stdout.strip()
    assert cli("--store", B, "accept", inv, "--approve", ia["identity_id"], check=0).stdout.strip() == resp
    done = j(cli("--store", A, "complete", resp, "--approve", ib["identity_id"], check=0))
    rid = done["relationship_id"]
    assert done["peer_identity_id"] == ib["identity_id"]
    peers = j(cli("--store", B, "peers", check=0))["relationships"]
    assert peers == [{"relationship_id": rid, "peer_identity_id": ia["identity_id"], "state": "ACTIVE",
                      "role": "responder"}]
    pin, env, out = tmp_path / "p.bin", tmp_path / "e.bin", tmp_path / "o.bin"
    pin.write_bytes(os.urandom(5000))
    mid = j(cli("--store", A, "seal", rid, str(pin), str(env), check=0))["message_id"]
    o = j(cli("--store", B, "open", str(env), str(out), check=0))
    assert o == {"outcome": "ACCEPTED", "category": None, "relationship_id": rid,
                 "sender_identity_id": ia["identity_id"], "message_id": mid}
    assert out.read_bytes() == pin.read_bytes()
    out.unlink()
    assert j(cli("--store", B, "open", str(env), str(out), check=0))["outcome"] == "DUPLICATE"
    assert not out.exists()
    r = j(cli("--store", A, "open", str(env), str(out), check=2))
    assert r == {"outcome": "PERMANENT_REJECT", "category": "WRONG_RECIPIENT"}
    assert j(cli("--store", B, "revoke", rid, check=0))["state"] == "REVOKED"
    assert j(cli("--store", B, "open", str(env), str(out), check=2))["category"] == "PEER_REVOKED"
    # no secret material printed: compare against stored private keys
    keys = sqlite3.connect(os.path.join(A, "state.sqlite3")).execute(
        "SELECT x25519_private, ed25519_seed FROM identity").fetchone()
    for args in (("identity",), ("peers",)):
        p = cli("--store", A, *args, check=0)
        for k in keys:
            assert k.hex() not in p.stdout + p.stderr


def test_cli_test_clock_expiry_and_cancel(tmp_path):
    A, B = str(tmp_path / "a"), str(tmp_path / "b")
    env = {"ARQS_E2EE_TEST_NOW_EPOCH_MS": "1800000000000"}
    ia = j(cli("--store", A, "init", "--context", "c1", env=env, check=0))
    ib = j(cli("--store", B, "init", "--context", "c1", env=env, check=0))
    inv = cli("--store", A, "invite", "--lifetime-seconds", "60", env=env, check=0).stdout.strip()
    resp = cli("--store", B, "accept", inv, "--approve", ia["identity_id"], env=env, check=0).stdout.strip()
    late = {"ARQS_E2EE_TEST_NOW_EPOCH_MS": str(1800000000000 + 60_000)}
    r = j(cli("--store", A, "complete", resp, "--approve", ib["identity_id"], env=late, check=2))
    assert r["category"] == "PAIRING_EXPIRED"
    inv2 = cli("--store", A, "invite", env=late, check=0).stdout.strip()
    inv2_id = j(cli("--store", B, "inspect", inv2, check=0))["invitation_id"]
    assert j(cli("--store", A, "cancel-invitation", inv2_id, env=late, check=0))["state"] == "CANCELLED"
    cli("--store", A, "invite", "--lifetime-seconds", "0", check=1)
    back = {"ARQS_E2EE_TEST_NOW_EPOCH_MS": "1700000000000"}
    assert j(cli("--store", A, "invite", env=back, check=2))["category"] == "CLOCK_UNRELIABLE"


def test_cli_pairing_deferred(tmp_path):
    A, B = str(tmp_path / "a"), str(tmp_path / "b")
    ia = j(cli("--store", A, "init", "--context", "c1", check=0))
    ib = j(cli("--store", B, "init", "--context", "c1", check=0))
    inv = cli("--store", A, "invite", check=0).stdout.strip()
    resp = cli("--store", B, "accept", inv, "--approve", ia["identity_id"], check=0).stdout.strip()
    rid = j(cli("--store", B, "peers", check=0))["relationships"][0]["relationship_id"]
    (tmp_path / "p").write_bytes(b"early")
    cli("--store", B, "seal", rid, str(tmp_path / "p"), str(tmp_path / "e"), check=0)
    r = j(cli("--store", A, "open", str(tmp_path / "e"), str(tmp_path / "o"), check=2))
    assert r == {"outcome": "PAIRING_DEFERRED", "category": "UNKNOWN_PEER"}
    cli("--store", A, "complete", resp, "--approve", ib["identity_id"], check=0)
    assert j(cli("--store", A, "open", str(tmp_path / "e"), str(tmp_path / "o"), check=0))["outcome"] == "ACCEPTED"


def test_cli_verify_vectors_spec_corpus():
    p = cli("--store", "/nonexistent-store-is-ignored", "verify-vectors", CORPUS, check=0)
    s = j(p)
    assert s["failed"] == 0 and s["passed"] >= 1800, s["failures"][:5]
    assert set(s["files"]) == {"valid.json", "negative-artifacts.json", "negative-text.json",
                               "negative-envelopes.json", "sequences.json", "key-validation.json"}
    assert "cddl-instances" in s["skipped"]
    assert set(s) >= {"passed", "failed", "files", "skipped", "failures"}


def test_cli_verify_vectors_generated():
    s = j(cli("verify-vectors", FIX, check=0))
    assert s["failed"] == 0 and s["passed"] >= 300 and "valid.json" in s["files"]


def test_cli_verify_vectors_no_recognised_files(tmp_path):
    (tmp_path / "other.json").write_text("{}")
    s = j(cli("verify-vectors", str(tmp_path), check=2))
    assert s["files"] == [] and s["skipped"] == ["other.json"]


def test_fixtures_reproducible_and_verified(tmp_path):
    out = str(tmp_path / "py")
    subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "gen_fixtures.py"), out], check=True,
                   capture_output=True)
    names = sorted(os.listdir(FIX))
    assert names == sorted(os.listdir(out))
    match, mismatch, errors = filecmp.cmpfiles(FIX, out, names, shallow=False)
    assert mismatch == [] and errors == []
    s = verify_directory(out)
    assert s["failed"] == 0 and s["category_hint_mismatches"] == []


@pytest.mark.parametrize("mutate", [
    lambda v, c: v["relationship"].__setitem__("relationship_id", "00" * 32),
    lambda v, c: c[0]["expected"].__setitem__("outcome", "PERMANENT_REJECT"),
    lambda v, c: next(x for x in c if x["id"] == "pd-sig-S-plus-L")["expected"].__setitem__(
        "outcome", "PAIRING_DEFERRED"),
])
def test_verify_detects_corrupted_fixture(tmp_path, mutate):
    import shutil
    d = tmp_path / "v1"
    shutil.copytree(FIX, d)
    v = json.loads((d / "valid.json").read_text())
    e = json.loads((d / "negative-envelopes.json").read_text())
    mutate(v, e["cases"])
    (d / "valid.json").write_text(json.dumps(v))
    (d / "negative-envelopes.json").write_text(json.dumps(e))
    assert verify_directory(str(d))["failed"] > 0


def test_cddl_degraded_validation():
    pytest.importorskip("pycddl")
    doc = os.path.join(ROOT, "..", "docs", "PROTOCOL_V1.md")
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "cddl_check.py"), doc, FIX],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stdout
